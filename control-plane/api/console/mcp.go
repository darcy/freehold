package console

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"freehold/contract/crypto"
	"freehold/control-plane/api/agent"
	"freehold/control-plane/api/agenttools"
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
			"tools":          rec.Tools,
			"transport":      rec.Transport,
			"origin":         rec.Origin,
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

// splitAgents parses a comma-separated agent-name list (blank entries dropped).
func splitAgents(s string) []string {
	out := []string{}
	for _, p := range strings.Split(s, ",") {
		if t := strings.TrimSpace(p); t != "" {
			out = append(out, t)
		}
	}
	return out
}

// mcpProvision provisions (or re-provisions) an MCP capability from the console
// — the operator's "add a sheet": a slotted read-only capability pinned to a
// spreadsheet and granted to an agent. It auto-allocates the service port and
// defaults the secret ref + scope + tools, then stands the service up.
func (s *Server) mcpProvision(w http.ResponseWriter, r *http.Request) {
	if _, err := s.requireAdmin(r); err != nil {
		writeErr(w, statusFor(err), err.Error())
		return
	}
	if err := checkOrigin(r, s.PublicOrigin, s.WorldDomain); err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	if s.Builder == nil {
		writeErr(w, http.StatusServiceUnavailable, "the console has no build engine bound — provision from the CPA or a build box")
		return
	}
	reg, err := agenttools.OpenRegistry(filepath.Join(s.AgentToolsDir, "registry.json"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "open agent registry: "+err.Error())
		return
	}
	var req struct {
		Name          string   `json:"name"`
		SpreadsheetID string   `json:"spreadsheet_id"`
		Scope         string   `json:"scope"`
		Tools         []string `json:"tools"`
		GrantTo       string   `json:"grant_to"`
		Namespace     string   `json:"namespace"`
		ServicePort   int      `json:"service_port"`
		SecretRef     string   `json:"secret_ref"`
		Transport     string   `json:"transport"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad body: "+err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	grantTo := splitAgents(req.GrantTo)
	if len(grantTo) == 0 {
		writeErr(w, http.StatusBadRequest, "grant_to is required (which agent does this capability belong to?)")
		return
	}
	ns := strings.TrimSpace(req.Namespace)
	if ns == "" {
		ns = "mcp"
	}
	port := req.ServicePort
	if port == 0 {
		port = s.capabilityPortAbove(s.Builder)
	}
	secretRef := strings.TrimSpace(req.SecretRef)
	if secretRef == "" {
		secretRef = name + "-token"
	}
	transport := strings.TrimSpace(req.Transport)
	if transport == "" {
		transport = "http"
	}
	scope := strings.TrimSpace(req.Scope)
	if scope == "" {
		scope = "spreadsheet:readonly"
	}
	tools := req.Tools
	if len(tools) == 0 {
		tools = []string{"get_info", "get_cells"}
	}
	fn := cpbuild.BuildProvisionMCP(s.Builder, reg)
	report, err := fn(agent.ProvisionMCPArgs{
		Name: name, Namespace: ns, ServicePort: port, Transport: transport,
		Scope: scope, SpreadsheetID: strings.TrimSpace(req.SpreadsheetID),
		Tools: tools, GrantTo: grantTo, SecretRef: secretRef,
	}, true)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	// Stand the service up: the record + gateway registration landed above; the
	// Deployment/Service are stageMCPServices' leg (it would otherwise wait for
	// the next build).
	if fresh, serr := state.Open(s.stateDir()); serr == nil {
		if rpt, rerr := cpbuild.ReapplyMCPServices(s.Builder, fresh); rerr != nil {
			report += "\nservice re-apply failed: " + rerr.Error()
		} else if rpt != "" {
			report += "\n" + rpt
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "report": report})
}

// mcpGrant adds or removes agents on an existing MCP capability (grant_to /
// revoke_from) — a live key-permission rewrite, no pod re-apply.
func (s *Server) mcpGrant(w http.ResponseWriter, r *http.Request) {
	if _, err := s.requireAdmin(r); err != nil {
		writeErr(w, statusFor(err), err.Error())
		return
	}
	if err := checkOrigin(r, s.PublicOrigin, s.WorldDomain); err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	if s.Builder == nil {
		writeErr(w, http.StatusServiceUnavailable, "the console has no build engine bound")
		return
	}
	reg, err := agenttools.OpenRegistry(filepath.Join(s.AgentToolsDir, "registry.json"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "open agent registry: "+err.Error())
		return
	}
	var req struct {
		Name       string `json:"name"`
		GrantTo    string `json:"grant_to"`
		RevokeFrom string `json:"revoke_from"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad body: "+err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	fn := cpbuild.BuildGrantCapability(s.Builder, reg)
	report, err := fn(agent.CapabilityGrantArgs{
		Name: name, GrantTo: splitAgents(req.GrantTo), RevokeFrom: splitAgents(req.RevokeFrom),
	}, true)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "report": report})
}

// mcpRevoke retires an MCP capability (revoke_from empty) or removes named
// grantees — the console's take-away. A runner-plane name delegates to
// revoke_runner's audited path unchanged.
func (s *Server) mcpRevoke(w http.ResponseWriter, r *http.Request) {
	if _, err := s.requireAdmin(r); err != nil {
		writeErr(w, statusFor(err), err.Error())
		return
	}
	if err := checkOrigin(r, s.PublicOrigin, s.WorldDomain); err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	if s.Builder == nil {
		writeErr(w, http.StatusServiceUnavailable, "the console has no build engine bound")
		return
	}
	reg, err := agenttools.OpenRegistry(filepath.Join(s.AgentToolsDir, "registry.json"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "open agent registry: "+err.Error())
		return
	}
	var req struct {
		Name       string `json:"name"`
		RevokeFrom string `json:"revoke_from"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad body: "+err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	fn := cpbuild.BuildRevokeCapability(s.Builder, reg, cpbuild.BuildRevokeRunner(s.Builder, reg))
	report, err := fn(agent.CapabilityGrantArgs{Name: name, RevokeFrom: splitAgents(req.RevokeFrom)}, true)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "report": report})
}

// dedupTools trims a tool list, dropping blanks + duplicates (the operator's
// comma-separated tools field). An empty result = the server's whole catalog.
func dedupTools(in []string) []string {
	out := []string{}
	seen := map[string]bool{}
	for _, t := range in {
		t = strings.TrimSpace(t)
		if t != "" && !seen[t] {
			seen[t] = true
			out = append(out, t)
		}
	}
	return out
}

// mcpEdit edits an existing capability's editable fields — the pinned tools,
// scope, spreadsheet pin, and grantees — keeping the capability's fixed shape
// (namespace, port, secret ref, transport). It re-drives the provision builder
// (the record is overwritten in place + the gateway's allowed_tools follow)
// and re-applies the service.
func (s *Server) mcpEdit(w http.ResponseWriter, r *http.Request) {
	if _, err := s.requireAdmin(r); err != nil {
		writeErr(w, statusFor(err), err.Error())
		return
	}
	if err := checkOrigin(r, s.PublicOrigin, s.WorldDomain); err != nil {
		writeErr(w, http.StatusForbidden, err.Error())
		return
	}
	var req struct {
		Name          string    `json:"name"`
		Scope         *string   `json:"scope"`
		SpreadsheetID *string   `json:"spreadsheet_id"`
		Tools         *[]string `json:"tools"`
		GrantTo       *string   `json:"grant_to"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "bad body: "+err.Error())
		return
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		writeErr(w, http.StatusBadRequest, "name is required")
		return
	}
	// provision_mcp requires at least one grantee; an explicitly emptied
	// Grantees field must say so rather than silently keep the old roster.
	if req.GrantTo != nil && len(splitAgents(*req.GrantTo)) == 0 {
		writeErr(w, http.StatusBadRequest, "keep at least one grantee — retire the capability to take it from everyone")
		return
	}
	if s.Builder == nil {
		writeErr(w, http.StatusServiceUnavailable, "the console has no build engine bound")
		return
	}
	reg, err := agenttools.OpenRegistry(filepath.Join(s.AgentToolsDir, "registry.json"))
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "open agent registry: "+err.Error())
		return
	}
	fresh, err := state.Open(s.stateDir())
	if err != nil {
		writeErr(w, http.StatusInternalServerError, "open state: "+err.Error())
		return
	}
	rec, ok := fresh.GetMCPCapability(name)
	if !ok {
		writeErr(w, http.StatusBadRequest, "no MCP capability named "+name)
		return
	}
	scope := rec.Scope
	if req.Scope != nil {
		scope = strings.TrimSpace(*req.Scope)
	}
	sheet := rec.SpreadsheetID
	if req.SpreadsheetID != nil {
		sheet = strings.TrimSpace(*req.SpreadsheetID)
	}
	tools := rec.Tools
	if req.Tools != nil {
		tools = dedupTools(*req.Tools)
	}
	grantTo := rec.Grantees
	if req.GrantTo != nil {
		grantTo = splitAgents(*req.GrantTo)
	}
	args := agent.ProvisionMCPArgs{
		Name: name, Transport: rec.Transport, Scope: scope,
		SpreadsheetID: sheet, Tools: tools, GrantTo: grantTo,
	}
	if rec.Namespace == "" {
		args.URL = rec.URL // external shape: carry its endpoint
	} else {
		// Slotted: keep the fixed shape (the namespace is fixed at first
		// provision; carrying it + the port + the secret ref re-provisions
		// in place instead of creating a new capability).
		args.Namespace = rec.Namespace
		args.ServicePort = rec.ServicePort
		args.SecretRef = rec.SecretRef
	}
	fn := cpbuild.BuildProvisionMCP(s.Builder, reg)
	report, err := fn(args, true)
	if err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if fresh2, serr := state.Open(s.stateDir()); serr == nil {
		if rpt, rerr := cpbuild.ReapplyMCPServices(s.Builder, fresh2); rerr != nil {
			report += "\nservice re-apply failed: " + rerr.Error()
		} else if rpt != "" {
			report += "\n" + rpt
		}
	}
	writeJSON(w, http.StatusOK, map[string]interface{}{"ok": true, "report": report})
}
