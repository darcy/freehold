package console

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"freehold/contract/crypto"
	"freehold/control-plane/api/cpbuild"
	"freehold/control-plane/state"
	cert "freehold/platform/services/certificates/letsencrypt"
)

// mcpList serves the world's MCP capability records plus whether each
// capability's own credential (the Google service-account key) is sealed — the
// console's MCP tile. Only PRESENCE is reported; the value never leaves the CP.
func (s *Server) mcpList(w http.ResponseWriter, r *http.Request) {
	if _, err := s.requireAdmin(r); err != nil {
		writeErr(w, statusFor(err), err.Error())
		return
	}
	if err := checkOrigin(r, s.PublicOrigin, s.WorldDomain); err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	fresh, err := state.Open(s.stateDir())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "open state: "+err.Error())
		return
	}
	sealed := s.sealedMCPSA()
	out := []map[string]interface{}{}
	for name, rec := range fresh.MCPCapabilityRecords() {
		out = append(out, map[string]interface{}{
			"name":           name,
			"url":            rec.URL,
			"scope":          rec.Scope,
			"namespace":      rec.Namespace,
			"service_port":   rec.ServicePort,
			"spreadsheet_id": rec.SpreadsheetID,
			"grantees":       rec.Grantees,
			"sa_filled":      sealed[name],
		})
	}
	sort.Slice(out, func(i, j int) bool {
		return out[i]["name"].(string) < out[j]["name"].(string)
	})
	writeJSON(w, http.StatusOK, map[string]interface{}{"capabilities": out})
}

// sealedMCPSA returns the capability names whose SA key is present in the CP
// litellm store (`mcp-<slug>-sa`). A store that cannot be opened yields an empty
// set (every capability reads "unfilled"); the check never exposes the value.
func (s *Server) sealedMCPSA() map[string]bool {
	out := map[string]bool{}
	secret, err := s.consoleEncSecret()
	if err != nil {
		return out
	}
	path := filepath.Join(s.stateDir(), "world-secrets", "litellm.json")
	if _, err := os.Stat(path); err != nil {
		return out
	}
	open := func(sec, aad, blob []byte) ([]byte, error) { return crypto.Open(sec, aad, blob) }
	_, env, err := cert.LoadCreds(path, open, secret)
	if err != nil {
		return out
	}
	for k, v := range env {
		if strings.HasPrefix(k, "mcp-") && strings.HasSuffix(k, "-sa") && strings.TrimSpace(v) != "" {
			out[strings.TrimSuffix(strings.TrimPrefix(k, "mcp-"), "-sa")] = true
		}
	}
	return out
}

// mcpSA seals a capability's own credential (the Google service-account JSON)
// into the CP litellm store (`mcp-<slug>-sa`) — the console form for
// `freehold-console mcp-sa` — then re-applies the capability's service so a
// freshly filled key rolls the pod without a full build. The value is sealed to
// the console identity and never enters the response or a log.
func (s *Server) mcpSA(w http.ResponseWriter, r *http.Request) {
	if _, err := s.requireAdmin(r); err != nil {
		writeErr(w, statusFor(err), err.Error())
		return
	}
	if err := checkOrigin(r, s.PublicOrigin, s.WorldDomain); err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	var req struct {
		Capability string `json:"capability"`
		SA         string `json:"sa"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad body: "+err.Error())
		return
	}
	slug := strings.TrimSpace(req.Capability)
	sa := strings.TrimSpace(req.SA)
	if slug == "" || sa == "" {
		writeErr(w, http.StatusBadRequest, "capability + sa are required")
		return
	}
	// The key the service can actually use: valid JSON with the three fields
	// its auth reads (a bad paste would render a Secret the service fails to
	// start on — main.go's own GOOGLE_SA_JSON check).
	var key struct {
		ClientEmail string `json:"client_email"`
		PrivateKey  string `json:"private_key"`
		TokenURI    string `json:"token_uri"`
	}
	if err := json.Unmarshal([]byte(sa), &key); err != nil ||
		key.ClientEmail == "" || key.PrivateKey == "" || key.TokenURI == "" {
		writeErr(w, http.StatusBadRequest, "the value must be a Google service-account JSON key (client_email, private_key and token_uri)")
		return
	}
	fresh, err := state.Open(s.stateDir())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "open state: "+err.Error())
		return
	}
	if _, ok := fresh.GetMCPCapability(slug); !ok {
		writeErr(w, http.StatusBadRequest, "no MCP capability named "+slug)
		return
	}
	secret, err := s.consoleEncSecret()
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "console identity: "+err.Error())
		return
	}
	path := filepath.Join(s.stateDir(), "world-secrets", "litellm.json")
	if _, err := os.Stat(path); err != nil {
		writeErr(w, http.StatusInternalServerError, "no CP litellm store at "+path)
		return
	}
	open := func(sec, aad, blob []byte) ([]byte, error) { return crypto.Open(sec, aad, blob) }
	_, env, err := cert.LoadCreds(path, open, secret)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "open CP litellm store: "+err.Error())
		return
	}
	if env == nil {
		env = map[string]string{}
	}
	env["mcp-"+slug+"-sa"] = sa
	pub, err := crypto.X25519PublicKey(secret)
	if err != nil {
		writeErr(w, http.StatusInternalServerError, err.Error())
		return
	}
	if err := cert.SaveCreds(path, "litellm", env, crypto.Seal, pub, "litellm"); err != nil {
		writeErr(w, http.StatusInternalServerError, "seal: "+err.Error())
		return
	}
	// Re-apply so the service pod picks the key up now. The seal already
	// landed; a re-apply failure is reported, never fatal.
	report := "the next build applies it"
	if s.Builder != nil {
		if rpt, rerr := cpbuild.ReapplyMCPServices(s.Builder, fresh); rerr != nil {
			report = "sealed; re-apply failed: " + rerr.Error()
		} else if rpt != "" {
			report = rpt
		} else {
			report = "sealed"
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "report": report})
}
