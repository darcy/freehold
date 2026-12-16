package console

import (
	"bytes"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"

	"freehold/contract/crypto"
	"freehold/control-plane/state"
	cert "freehold/platform/services/certificates/letsencrypt"
)

// mcpServer builds a console Server over a temp CP state dir (no auth — the
// loopback posture) with a console identity, a sealed litellm store, and one
// slotted MCP capability record.
func mcpServer(t *testing.T) (*Server, string, []byte) {
	t.Helper()
	dir := t.TempDir()
	secret := make([]byte, 32)
	for i := range secret {
		secret[i] = byte(i + 1)
	}
	if err := os.MkdirAll(filepath.Join(dir, "console"), 0o700); err != nil {
		t.Fatal(err)
	}
	id, _ := json.Marshal(map[string]string{"enc_secret_hex": hex.EncodeToString(secret)})
	if err := os.WriteFile(filepath.Join(dir, "console", "identity.json"), id, 0o600); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "world-secrets"), 0o700); err != nil {
		t.Fatal(err)
	}
	pub, err := crypto.X25519PublicKey(secret)
	if err != nil {
		t.Fatal(err)
	}
	if err := cert.SaveCreds(filepath.Join(dir, "world-secrets", "litellm.json"), "litellm",
		map[string]string{"master": "mk"}, crypto.Seal, pub, "litellm"); err != nil {
		t.Fatal(err)
	}
	store, err := state.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if err := store.InsertMCPCapability("sheet-a-ro", state.MCPCapabilityRecord{
		ServerName: "sheet-a-ro", Namespace: "mcp", ServicePort: 8101,
		URL:    "http://sheet-a-ro.mcp.svc.cluster.local:8101/mcp",
		Scope:  "spreadsheet:abc:readonly", SecretRef: "sheet-a-ro-token",
		Grantees: []string{"ai"}, Origin: state.OriginOperator,
	}); err != nil {
		t.Fatal(err)
	}
	return &Server{Store: store}, dir, secret
}

func postMCP(t *testing.T, url, body string) int {
	t.Helper()
	res, err := http.Post(url+"/api/mcp-sa", "application/json", bytes.NewReader([]byte(body)))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	return res.StatusCode
}

// TestMCPSASealAndList: the console seals a capability's service-account key
// into the CP litellm store (the UI's form for `mcp-sa`), refuses a bad key or
// an unknown capability, and the list reports the sealed PRESENCE — never the
// value.
func TestMCPSASealAndList(t *testing.T) {
	srv, dir, secret := mcpServer(t)
	h := httptest.NewServer(srv)
	defer h.Close()

	good := `{"type":"service_account","client_email":"x@y.iam.gserviceaccount.com","private_key":"-----BEGIN PRIVATE KEY-----\nabc\n-----END PRIVATE KEY-----\n","token_uri":"https://oauth2.googleapis.com/token"}`
	bad := `{"client_email":"x@y","private_key":"p"}`

	if code := postMCP(t, h.URL, `{"capability":"sheet-a-ro","sa":`+quote(bad)+`}`); code != 400 {
		t.Fatalf("a key missing token_uri must be refused, got %d", code)
	}
	if code := postMCP(t, h.URL, `{"capability":"nope","sa":`+quote(good)+`}`); code != 400 {
		t.Fatalf("an unknown capability must be refused, got %d", code)
	}
	if code := postMCP(t, h.URL, `{"capability":"sheet-a-ro","sa":`+quote(good)+`}`); code != 200 {
		t.Fatalf("a valid key must seal, got %d", code)
	}

	// The value landed, sealed to the console identity.
	open := func(sec, aad, blob []byte) ([]byte, error) { return crypto.Open(sec, aad, blob) }
	_, env, err := cert.LoadCreds(filepath.Join(dir, "world-secrets", "litellm.json"), open, secret)
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	if env["mcp-sheet-a-ro-sa"] != good {
		t.Fatalf("sealed value mismatch")
	}

	// The list reports presence, not the value.
	res, err := http.Get(h.URL + "/api/mcp")
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	var list struct {
		Capabilities []map[string]interface{} `json:"capabilities"`
	}
	if err := json.NewDecoder(res.Body).Decode(&list); err != nil {
		t.Fatal(err)
	}
	if len(list.Capabilities) != 1 {
		t.Fatalf("capabilities = %+v", list.Capabilities)
	}
	c := list.Capabilities[0]
	if c["name"] != "sheet-a-ro" || c["sa_filled"] != true {
		t.Fatalf("list row = %+v", c)
	}
	if _, leaked := c["sa"]; leaked {
		t.Fatalf("the list must never carry the key value")
	}
}

// quote JSON-encodes a string for embedding in a JSON body.
func quote(s string) string {
	b, _ := json.Marshal(s)
	return string(b)
}

// TestMCPProvisionGrantGuards: without a build engine the provision / grant /
// revoke handlers refuse (503) — the operator gets a clear error, not a silent
// no-op — and splitAgents drops blank entries.
func TestMCPProvisionGrantGuards(t *testing.T) {
	srv, _, _ := mcpServer(t) // Builder is nil
	h := httptest.NewServer(srv)
	defer h.Close()

	post := func(path, body string) int {
		res, err := http.Post(h.URL+path, "application/json", bytes.NewReader([]byte(body)))
		if err != nil {
			t.Fatal(err)
		}
		defer res.Body.Close()
		return res.StatusCode
	}
	for _, c := range []struct{ path, body string }{
		{"/api/mcp-provision", `{"name":"x","spreadsheet_id":"s","grant_to":"ai"}`},
		{"/api/mcp-grant", `{"name":"x","grant_to":"ai"}`},
		{"/api/mcp-revoke", `{"name":"x"}`},
	} {
		if code := post(c.path, c.body); code != http.StatusServiceUnavailable {
			t.Fatalf("%s without a builder = %d, want 503", c.path, code)
		}
	}
	if got := splitAgents(" ai , , data "); len(got) != 2 || got[0] != "ai" || got[1] != "data" {
		t.Fatalf("splitAgents = %v", got)
	}
}

// TestMCPEditGuardsAndDedupTools: without a build engine the edit handler
// refuses (503), and dedupTools trims + drops blanks/dupes (empty = the whole
// catalog).
func TestMCPEditGuardsAndDedupTools(t *testing.T) {
	srv, _, _ := mcpServer(t) // Builder is nil
	h := httptest.NewServer(srv)
	defer h.Close()

	res, err := http.Post(h.URL+"/api/mcp-edit", "application/json",
		bytes.NewReader([]byte(`{"name":"sheet-a-ro","tools":["get_info"]}`)))
	if err != nil {
		t.Fatal(err)
	}
	defer res.Body.Close()
	if res.StatusCode != http.StatusServiceUnavailable {
		t.Fatalf("edit without a builder = %d, want 503", res.StatusCode)
	}
	// An explicitly emptied Grantees field is refused up front (not silently
	// keeping the old roster): provision_mcp requires at least one grantee.
	res2, err := http.Post(h.URL+"/api/mcp-edit", "application/json",
		bytes.NewReader([]byte(`{"name":"sheet-a-ro","grant_to":""}`)))
	if err != nil {
		t.Fatal(err)
	}
	defer res2.Body.Close()
	if res2.StatusCode != http.StatusBadRequest {
		t.Fatalf("empty grantee edit = %d, want 400", res2.StatusCode)
	}
	if got := dedupTools([]string{" get_info ", "", "get_info", "get_cells"}); len(got) != 2 || got[0] != "get_info" || got[1] != "get_cells" {
		t.Fatalf("dedupTools = %v", got)
	}
	if got := dedupTools([]string{" ", ""}); len(got) != 0 {
		t.Fatalf("blank tools must empty the pin (whole catalog), got %v", got)
	}
}
