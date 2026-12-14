package main

import (
	"bytes"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	"freehold/contract/crypto"
	"freehold/contract/wire"
	"freehold/control-plane/api/agenttools"
)

// fakeDevSrc is a stdlib-only fake buzz-dev-mcp: respond to requests with a
// canned tools/list (one "buzz_send" tool) and a canned tools/call result.
const fakeDevSrc = `package main

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"strings"
)

func main() {
	sc := bufio.NewScanner(os.Stdin)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req map[string]interface{}
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			continue
		}
		if _, ok := req["id"]; !ok {
			continue // notification
		}
		var resp map[string]interface{}
		if req["method"] == "tools/list" {
			resp = map[string]interface{}{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]interface{}{
					"tools": []map[string]interface{}{{"name": "buzz_send", "description": "send a buzz message", "inputSchema": map[string]interface{}{"type": "object"}}},
				},
			}
		} else {
			resp = map[string]interface{}{
				"jsonrpc": "2.0", "id": req["id"],
				"result": map[string]interface{}{"content": []map[string]interface{}{{"type": "text", "text": "dev-ok"}}},
			}
		}
		b, _ := json.Marshal(resp)
		fmt.Println(string(b))
	}
}
`

// buildFakeDev compiles the stdlib-only fake dev-mcp to a temp binary.
func buildFakeDev(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	src := filepath.Join(dir, "fakedev.go")
	if err := os.WriteFile(src, []byte(fakeDevSrc), 0o600); err != nil {
		t.Fatal(err)
	}
	bin := filepath.Join(dir, "fakedev")
	if out, err := exec.Command("go", "build", "-o", bin, src).CombinedOutput(); err != nil {
		t.Fatalf("build fake dev: %v\n%s", err, out)
	}
	return bin
}

// TestBridgeProxyAndDispatch drives the bridge end-to-end with a fake
// buzz-dev-mcp + a fake agent-tools server: the tools/list must merge both
// toolkits, a buzz tool call must route to dev-mcp, and a freehold call must
// route to agent-tools WITH the signed headers.
func TestBridgeProxyAndDispatch(t *testing.T) {
	devBin := buildFakeDev(t)

	var gotPub, gotSig, gotTS string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotPub, gotSig, gotTS = r.Header.Get(agentToolPubHeader()), r.Header.Get(agentToolSigHeader()), r.Header.Get(agentToolTSHeader())
		io.ReadAll(r.Body)
		w.Write([]byte(`{"jsonrpc":"2.0","id":4,"result":{"content":[{"type":"text","text":"from-agent-tools"}]}}`))
	}))
	defer ts.Close()

	secret := [32]byte{}
	secret[0] = 42
	b := &mcpBridge{
		devCmd:        devBin,
		agentToolsURL: ts.URL,
		agentToolsPub: strings.Repeat("ab", 32),
		secret:        secret,
		callerPubkey:  strings.Repeat("cd", 32),
		hc:            ts.Client(),
	}

	input := `{"jsonrpc":"2.0","id":1,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}
{"jsonrpc":"2.0","id":2,"method":"tools/list","params":{}}
{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"buzz_send","arguments":{"text":"hi"}}}
{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"manage_agent","arguments":{}}}
{"jsonrpc":"2.0","id":5,"method":"tools/call","params":{"name":"revoke_runner","arguments":{"name":"rtx3090-ssh-root"}}}
`
	var out bytes.Buffer
	if err := runBridge(strings.NewReader(input), &out, b); err != nil {
		t.Fatalf("runBridge: %v", err)
	}
	// Exactly one NDJSON line per response — a doubled trailing newline would
	// emit a blank line that desyncs the harness's reader.
	if strings.Contains(out.String(), "\n\n") {
		t.Fatalf("blank line emitted between responses:\n%q", out.String())
	}
	lines := nonEmptyLines2(out.String())
	if len(lines) != 5 {
		t.Fatalf("expected 5 response lines, got %d:\n%s", len(lines), out.String())
	}

	// revoke_runner must be advertised too, or the CPA's harness never sees the
	// take-away half of the capability pair and the tool is unreachable in practice.
	if listLine := findJSONByID2(lines, 2); !strings.Contains(listLine, "buzz_send") || !strings.Contains(listLine, "create_agent") || !strings.Contains(listLine, "manage_agent") || !strings.Contains(listLine, "revoke_runner") {
		t.Fatalf("tools/list not merged: %s", listLine)
	}
	// Both freehold calls (manage_agent, revoke_runner) must reach agent-tools,
	// not the dev server: the fake agent-tools answers "from-agent-tools" and the
	// fake dev answers "dev-ok". A revoke_runner that leaked to dev would be
	// answered by the chat server — freehold's own semantic tool, not chat. (The
	// fake agent-tools pins id 4, so this counts payloads rather than ids.)
	if got := countContains(lines, "from-agent-tools"); got != 2 {
		t.Fatalf("expected 2 freehold calls forwarded to agent-tools, got %d:\n%s", got, out.String())
	}
	if callLine := findJSONByID2(lines, 3); !strings.Contains(callLine, "dev-ok") {
		t.Fatalf("buzz tools/call not proxied to dev: %s", callLine)
	}
	if fhLine := findJSONByID2(lines, 4); !strings.Contains(fhLine, "from-agent-tools") {
		t.Fatalf("freehold tools/call not forwarded to agent-tools: %s", fhLine)
	}
	if gotPub == "" || gotSig == "" || gotTS == "" {
		t.Fatalf("signed headers missing: pub=%q sig=%q ts=%q", gotPub, gotSig, gotTS)
	}
}

func agentToolPubHeader() string { return "x-freehold-pubkey" }
func agentToolSigHeader() string { return "x-freehold-sig" }
func agentToolTSHeader() string  { return "x-freehold-ts" }

func nonEmptyLines2(s string) []string {
	var out []string
	for _, l := range strings.Split(s, "\n") {
		if l = strings.TrimSpace(l); l != "" {
			out = append(out, l)
		}
	}
	return out
}

func findJSONByID2(lines []string, wantID int) string {
	for _, l := range lines {
		var v struct {
			ID interface{} `json:"id"`
		}
		_ = json.Unmarshal([]byte(l), &v)
		if f, ok := v.ID.(float64); ok && int(f) == wantID {
			return l
		}
	}
	return ""
}

func countContains(lines []string, needle string) int {
	n := 0
	for _, l := range lines {
		if strings.Contains(l, needle) {
			n++
		}
	}
	return n
}

// TestBridgeByDefault pins the regression that broke the CPA: buzz-agent spawns
// the MCP server with NO subcommand over a pipe (build_mcp_servers sets
// args=[]), so a bare invocation on a pipe MUST run the mcp bridge, not print
// usage and exit. Argument order: (argc past argv[0], isTTY).
func TestBridgeByDefault(t *testing.T) {
	if !bridgeByDefault(0, false) {
		t.Fatal("no subcommand + piped stdin must run the mcp bridge (buzz-agent spawns like this)")
	}
	if bridgeByDefault(0, true) {
		t.Fatal("no subcommand on a real TTY must print usage, not silently run the bridge")
	}
	if bridgeByDefault(1, false) {
		t.Fatal("a subcommand must not be treated as the bridge")
	}
}

// TestMergeToolsListPreservesEnvelope pins the deadlock root cause: merging
// freehold tools into tools/list must keep jsonrpc + id so the harness's rmcp
// parser accepts the response (it rejects a reply lacking jsonrpc with a
// -32700 parse error).
func TestMergeToolsListPreservesEnvelope(t *testing.T) {
	merged := []byte(mergeToolsList(`{"jsonrpc":"2.0","id":9,"result":{"tools":[{"name":"buzz_send"}]}}`, false, nil))
	var m map[string]interface{}
	if err := json.Unmarshal(merged, &m); err != nil {
		t.Fatalf("merged tools/list is not valid JSON: %v\n%s", err, merged)
	}
	if m["jsonrpc"] != "2.0" {
		t.Fatalf("jsonrpc dropped: %s", merged)
	}
	if _, ok := m["id"]; !ok {
		t.Fatalf("id dropped: %s", merged)
	}
	res, ok := m["result"].(map[string]interface{})
	if !ok {
		t.Fatalf("result missing: %s", merged)
	}
	tools, _ := res["tools"].([]interface{})
	nameSet := map[string]bool{}
	for _, tl := range tools {
		if mm, ok := tl.(map[string]interface{}); ok {
			nameSet[mm["name"].(string)] = true
		}
	}
	for _, want := range []string{"buzz_send", "create_agent", "manage_agent"} {
		if !nameSet[want] {
			t.Fatalf("merged tools/list missing %q:\n%s", want, merged)
		}
	}
	// gate_fetch is the bridge-LOCAL tool — every pod gets it (runnerless
	// included); it is how an agent verifies an exposure it made.
	if !nameSet["gate_fetch"] {
		t.Fatalf("merged tools/list missing the bridge-local gate_fetch:\n%s", merged)
	}
	if nameSet["exec"] || nameSet["list"] {
		t.Fatalf("no-runner pod must not advertise exec/list:\n%s", merged)
	}
}

// TestRunnerCallRequestPinsTargetAndID pins the two safety properties of the
// runner proxy: the target/credential come from the pod env (an agent-supplied
// target or secret is overwritten), and the caller's JSON-RPC id is preserved
// (the harness matches replies by id).
func TestRunnerCallRequestPinsTargetAndID(t *testing.T) {
	raw := []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"exec","arguments":{"cmd":"id","target":"evil","secrets":["steal"]}}}`)
	out, err := runnerCallRequest(raw, &runnerCoords{url: "http://r", pub: "pk", target: "data-pve", secret: "data-pve"})
	if err != nil {
		t.Fatal(err)
	}
	var req struct {
		ID     json.RawMessage `json:"id"`
		Params struct {
			Arguments struct {
				Cmd     string   `json:"cmd"`
				Target  string   `json:"target"`
				Secrets []string `json:"secrets"`
			} `json:"arguments"`
		} `json:"params"`
	}
	if err := json.Unmarshal(out, &req); err != nil {
		t.Fatal(err)
	}
	if string(req.ID) != "7" {
		t.Fatalf("id not preserved: %s", req.ID)
	}
	if req.Params.Arguments.Target != "data-pve" {
		t.Fatalf("target not pinned: %q", req.Params.Arguments.Target)
	}
	if len(req.Params.Arguments.Secrets) != 1 || req.Params.Arguments.Secrets[0] != "data-pve" {
		t.Fatalf("secrets not pinned: %v", req.Params.Arguments.Secrets)
	}
	if req.Params.Arguments.Cmd != "id" {
		t.Fatalf("cmd mangled: %q", req.Params.Arguments.Cmd)
	}
	// list is answered LOCALLY from the pod's config (the routing table), so
	// only exec is rewritten per runner — and the id is still preserved.
	lraw := []byte(`{"jsonrpc":"2.0","id":"abc","method":"tools/call","params":{"name":"exec","arguments":{"cmd":"uptime"}}}`)
	lout, err := runnerCallRequest(lraw, &runnerCoords{url: "http://r", pub: "pk", target: "data-pve", secret: "data-pve"})
	if err != nil {
		t.Fatal(err)
	}
	var lreq struct {
		ID json.RawMessage `json:"id"`
	}
	if err := json.Unmarshal(lout, &lreq); err != nil {
		t.Fatal(err)
	}
	if string(lreq.ID) != `"abc"` {
		t.Fatalf("string id not preserved: %s", lreq.ID)
	}
}

// TestMergeToolsListRunnerGated pins the department boundary: exec/list appear
// ONLY when the pod carries capability-runner coords, so a runnerless pod (the
// CPA and every custom agent) can never call the runner.
func TestMergeToolsListRunnerGated(t *testing.T) {
	merged := []byte(mergeToolsList(`{"jsonrpc":"2.0","id":9,"result":{"tools":[{"name":"buzz_send"}]}}`, true, []string{"data-pve"}))
	var m map[string]interface{}
	if err := json.Unmarshal(merged, &m); err != nil {
		t.Fatalf("merged tools/list is not valid JSON: %v", err)
	}
	tools, _ := m["result"].(map[string]interface{})["tools"].([]interface{})
	nameSet := map[string]bool{}
	for _, tl := range tools {
		if mm, ok := tl.(map[string]interface{}); ok {
			nameSet[mm["name"].(string)] = true
		}
	}
	for _, want := range []string{"create_agent", "manage_agent", "exec", "list"} {
		if !nameSet[want] {
			t.Fatalf("runner pod tools/list missing %q:\n%s", want, merged)
		}
	}
}

// TestGateFetchSignsAsTheAgent pins the bridge-local tool: the request goes
// out with an Authorization: Nostr header that verifies AS THIS AGENT'S KEY
// for the requested URL (the console gate reconstructs the URL and compares
// the u tag), and the app's own response (status + body) rides back into the
// agent's context. A pathless URL is normalized to "/" before signing.
func TestGateFetchSignsAsTheAgent(t *testing.T) {
	var gotAuth string
	var gotMethod string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		gotAuth = r.Header.Get("Authorization")
		gotMethod = r.Method
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("app-body"))
	}))
	defer ts.Close()

	secret := [32]byte{}
	secret[0] = 7
	b := &mcpBridge{secret: secret, hc: ts.Client()}

	input := `{"jsonrpc":"2.0","id":11,"method":"tools/call","params":{"name":"gate_fetch","arguments":{"url":"` + ts.URL + `"}}}` + "\n"
	var out bytes.Buffer
	if err := runBridge(strings.NewReader(input), &out, b); err != nil {
		t.Fatalf("runBridge: %v", err)
	}
	if !strings.Contains(out.String(), "status: 200") || !strings.Contains(out.String(), "app-body") {
		t.Fatalf("gate_fetch must return the app's own response: %s", out.String())
	}
	if gotMethod != http.MethodGet {
		t.Fatalf("the fetch must be a GET, got %s", gotMethod)
	}

	// The header verifies as this agent's key over the URL the gate sees.
	pk, err := crypto.PubkeyFromSecret(secret[:])
	if err != nil {
		t.Fatal(err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimPrefix(gotAuth, "Nostr "))
	if err != nil {
		t.Fatalf("header is not the Nostr b64 shape: %v (%q)", err, gotAuth)
	}
	var ev struct {
		Pubkey    string     `json:"pubkey"`
		CreatedAt int64      `json:"created_at"`
		Kind      uint32     `json:"kind"`
		Tags      [][]string `json:"tags"`
		Content   string     `json:"content"`
		Sig       string     `json:"sig"`
	}
	if err := json.Unmarshal(raw, &ev); err != nil {
		t.Fatal(err)
	}
	if ev.Kind != wire.KINDHTTPAuth {
		t.Fatalf("not a kind-27235 event: %d", ev.Kind)
	}
	if ev.Pubkey != pk {
		t.Fatalf("signed as %q, want the agent's key %q", ev.Pubkey, pk)
	}
	if _, err := wire.VerifyEvent(ev.Pubkey, ev.CreatedAt, ev.Kind, ev.Tags, ev.Content, ev.Sig); err != nil {
		t.Fatalf("the header's signature does not verify: %v", err)
	}
	wantU := ts.URL + "/" // the pathless input normalized
	found := false
	for _, tg := range ev.Tags {
		if len(tg) >= 2 && tg[0] == "u" && tg[1] == wantU {
			found = true
		}
	}
	if !found {
		t.Fatalf("no u tag naming %q in %v", wantU, ev.Tags)
	}
}

// TestGateFetchNormalizesQueryOnlyURLs pins the query-only edge: a URL with
// no path but a query ("https://host?x=1") must gain its "/" in the PATH
// (https://host/?x=1) — appending it to the string puts it in the query and
// the gate's u check would 401 forever.
func TestGateFetchNormalizesQueryOnlyURLs(t *testing.T) {
	var gotU string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		raw, _ := base64.StdEncoding.DecodeString(strings.TrimPrefix(h, "Nostr "))
		var ev struct {
			Tags [][]string `json:"tags"`
		}
		_ = json.Unmarshal(raw, &ev)
		for _, tg := range ev.Tags {
			if len(tg) >= 2 && tg[0] == "u" {
				gotU = tg[1]
			}
		}
	}))
	defer ts.Close()

	secret := [32]byte{}
	secret[0] = 9 // a zero scalar cannot sign — any nonzero seed works
	b := &mcpBridge{secret: secret, hc: ts.Client()}
	input := `{"jsonrpc":"2.0","id":12,"method":"tools/call","params":{"name":"gate_fetch","arguments":{"url":"` + ts.URL + `?x=1"}}}` + "\n"
	var out bytes.Buffer
	if err := runBridge(strings.NewReader(input), &out, b); err != nil {
		t.Fatal(err)
	}
	if gotU != ts.URL+"/?x=1" {
		t.Fatalf("a query-only URL must normalize the slash into the path: u=%q", gotU)
	}
}

// TestParseRunnerLists pins the aligned comma-list config: each column maps
// 1:1 per runner, and a missing secrets column defaults each secret to its
// target name (the provision convention).
func TestParseRunnerLists(t *testing.T) {
	runners := parseRunnerLists(
		"http://a:8791,http://b:8792",
		"pka,pkb",
		"pve-ssh-root,kube-api-caddysa",
		"", // secrets unset -> default to target names
	)
	if len(runners) != 2 {
		t.Fatalf("want 2 runners, got %d", len(runners))
	}
	if runners[0].url != "http://a:8791" || runners[0].pub != "pka" || runners[0].target != "pve-ssh-root" || runners[0].secret != "pve-ssh-root" {
		t.Fatalf("runner 0 mangled: %+v", runners[0])
	}
	if runners[1].secret != "kube-api-caddysa" {
		t.Fatalf("runner 1 secret should default to the target name: %+v", runners[1])
	}
}

// TestConfFileSequentialFill pins the conf-file fill order (the pod bootstrap
// writes runner_urls BEFORE the other columns): a url-only seed survives the
// column fills with its URL intact — the regression where URLs were dropped
// and every exec posted to "/mcp".
func TestConfFileSequentialFill(t *testing.T) {
	runners := parseRunnerLists("http://a:8791,http://b:8792", "", "", "")
	if len(runners) != 2 || runners[0].url != "http://a:8791" {
		t.Fatalf("url-only seed dropped: %+v", runners)
	}
	runners = fillRunnersFrom(runners, []string{"pka", "pkb"}, nil, nil)
	runners = fillRunnersFrom(runners, nil, []string{"pve-ssh-root", "kube-api-caddysa"}, nil)
	runners = fillRunnersFrom(runners, nil, nil, nil)
	for i, want := range []struct{ url, pub, target, secret string }{
		{"http://a:8791", "pka", "pve-ssh-root", "pve-ssh-root"},
		{"http://b:8792", "pkb", "kube-api-caddysa", "kube-api-caddysa"},
	} {
		if runners[i].url != want.url || runners[i].pub != want.pub || runners[i].target != want.target || runners[i].secret != want.secret {
			t.Fatalf("runner %d mangled: %+v (want %+v)", i, runners[i], want)
		}
	}
}

// TestRouteRunnerFailClosed pins the containment boundary: an exec names a
// target the pod holds or it is refused; a multi-runner pod with no target
// named is refused (never a silent default), and a single-runner pod pins.
func TestRouteRunnerFailClosed(t *testing.T) {
	b := &mcpBridge{runners: []runnerCoords{
		{url: "http://a", pub: "pka", target: "pve-ssh-root", secret: "pve-ssh-root"},
		{url: "http://b", pub: "pkb", target: "kube-api-caddysa", secret: "kube-api-caddysa"},
	}}
	b.byTarget = map[string]*runnerCoords{"pve-ssh-root": &b.runners[0], "kube-api-caddysa": &b.runners[1]}

	if _, err := b.routeRunner(&struct {
		Name      string                 `json:"name"`
		Arguments map[string]interface{} `json:"arguments"`
	}{Arguments: map[string]interface{}{"target": "kube-api-root"}}); err == nil {
		t.Fatal("an unlisted target must be refused")
	}
	if _, err := b.routeRunner(&struct {
		Name      string                 `json:"name"`
		Arguments map[string]interface{} `json:"arguments"`
	}{Arguments: map[string]interface{}{}}); err == nil {
		t.Fatal("a multi-runner pod must refuse a target-less exec")
	}
	rc, err := b.routeRunner(&struct {
		Name      string                 `json:"name"`
		Arguments map[string]interface{} `json:"arguments"`
	}{Arguments: map[string]interface{}{"target": "kube-api-caddysa"}})
	if err != nil || rc.target != "kube-api-caddysa" {
		t.Fatalf("routed to %v (err %v)", rc, err)
	}

	single := &mcpBridge{runners: []runnerCoords{{url: "http://a", pub: "pk", target: "pve-ssh-root", secret: "pve-ssh-root"}}}
	rc, err = single.routeRunner(&struct {
		Name      string                 `json:"name"`
		Arguments map[string]interface{} `json:"arguments"`
	}{Arguments: map[string]interface{}{}})
	if err != nil || rc.target != "pve-ssh-root" {
		t.Fatalf("single-runner pod must pin its one target: %v (err %v)", rc, err)
	}

	// The fail-closed error is SELF-EXPLANATORY: it names what arrived (the
	// argument KEYS — the agent corrects the omission in one turn instead of
	// guessing).
	_, err = b.routeRunner(&struct {
		Name      string                 `json:"name"`
		Arguments map[string]interface{} `json:"arguments"`
	}{Arguments: map[string]interface{}{"cmd": "pct list"}})
	if err == nil || !strings.Contains(err.Error(), "arrived with arguments [cmd]") || !strings.Contains(err.Error(), "target missing or empty") {
		t.Fatalf("the fail-closed error must carry the arrived keys: %v", err)
	}
}

// TestExecSchemaRequiresTargetOnMultiRunnerPods pins the honest contract: a
// multi-runner pod has NO default route, so the exec schema's required list
// carries target (the harness enforces it before the bridge is ever woken);
// a single-runner pod pins and keeps target optional.
func TestExecSchemaRequiresTargetOnMultiRunnerPods(t *testing.T) {
	required := func(t *testing.T, defs []map[string]interface{}, name string) []string {
		t.Helper()
		for _, d := range defs {
			if d["name"] != name {
				continue
			}
			schema, _ := d["inputSchema"].(map[string]interface{})
			switch req := schema["required"].(type) {
			case []string:
				return req
			case []interface{}:
				out := make([]string, 0, len(req))
				for _, v := range req {
					out = append(out, v.(string))
				}
				return out
			}
			t.Fatalf("no required list on %s", d["name"])
			return nil
		}
		return nil // the tool absent = nil (the caller asserts)
	}
	multi := required(t, freeholdToolDefs(true, []string{"pve-ssh-root", "kube-api-caddysa"}), "exec")
	if len(multi) != 2 || multi[0] != "cmd" || multi[1] != "target" {
		t.Fatalf("a multi-runner pod's exec must require cmd+target: %v", multi)
	}
	single := required(t, freeholdToolDefs(true, []string{"pve-ssh-root"}), "exec")
	if len(single) != 1 || single[0] != "cmd" {
		t.Fatalf("a single-runner pod's exec keeps target optional: %v", single)
	}
	norunner := required(t, freeholdToolDefs(false, nil), "exec")
	if norunner != nil {
		t.Fatalf("no runner coords = no exec tool at all: %v", norunner)
	}
}

// TestFreeholdToolSchemasMatchServer pins the bridge's mirrored tool schemas
// against the agent-tools server's ToolList. The failure mode this prevents:
// a new tool argument ships in the server's schema + handler but a stale
// bridge def never advertises it, so the agent's calls arrive without it and
// are refused at the server (the probe parameter shipped exactly this way).
func TestFreeholdToolSchemasMatchServer(t *testing.T) {
	propKeys := func(schema map[string]interface{}) map[string]bool {
		out := map[string]bool{}
		schemaMap, _ := schema["inputSchema"].(map[string]interface{})
		props, _ := schemaMap["properties"].(map[string]interface{})
		for k := range props {
			out[k] = true
		}
		return out
	}
	server := map[string]map[string]bool{}
	for _, tool := range agenttools.ToolList() {
		name, _ := tool["name"].(string)
		server[name] = propKeys(tool)
	}
	for _, tool := range freeholdToolDefs(false, nil) {
		name, _ := tool["name"].(string)
		bridge := propKeys(tool)
		want, ok := server[name]
		if !ok {
			t.Fatalf("bridge advertises %q but the server's ToolList does not", name)
		}
		for k := range bridge {
			if !want[k] {
				t.Fatalf("tool %s: bridge schema advertises %q — the server's ToolList does not (drift)", name, k)
			}
		}
		for k := range want {
			if !bridge[k] {
				t.Fatalf("tool %s: server ToolList advertises %q — the bridge schema does not (drift)", name, k)
			}
		}
	}
}

// TestMCPPayloadJSONAndSSE: the gateway answers JSON or SSE; both parse to the
// JSON-RPC envelope, and a notification's empty 202 yields nil.
func TestMCPPayloadJSONAndSSE(t *testing.T) {
	if j, err := mcpPayload([]byte(`{"jsonrpc":"2.0","id":1,"result":{}}`)); err != nil || string(j) != `{"jsonrpc":"2.0","id":1,"result":{}}` {
		t.Fatalf("json: %v %s", err, j)
	}
	if s, err := mcpPayload([]byte("event: message\ndata: {\"a\":1}\n\n")); err != nil || string(s) != `{"a":1}` {
		t.Fatalf("sse: %v %s", err, s)
	}
	if b, err := mcpPayload(nil); err != nil || b != nil {
		t.Fatalf("empty: %v %v", err, b)
	}
}

// TestLitellmUpstreamSessionListCall drives the upstream client against a fake
// gateway: initialize establishes the session (id echoed on later calls),
// tools/list (SSE) caches the names, tools/call forwards the request verbatim.
func TestLitellmUpstreamSessionListCall(t *testing.T) {
	var sessions []string
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "sess-42")
			io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{"serverInfo":{"name":"litellm"}}}`)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			sessions = append(sessions, r.Header.Get("Mcp-Session-Id"))
			w.Header().Set("Content-Type", "text/event-stream")
			io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"sheet_a_ro-get_info\"},{\"name\":\"sheet_a_ro-get_cells\"}]}}\n\n")
		case "tools/call":
			sessions = append(sessions, r.Header.Get("Mcp-Session-Id"))
			w.Header().Set("Content-Type", "text/event-stream")
			fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"real\"}]}}\n\n", req.ID)
		}
	}))
	defer ts.Close()

	c := newLitellmMCPClient(ts.URL, "sk-mcp")
	tools, err := c.listTools()
	if err != nil || len(tools) != 2 {
		t.Fatalf("listTools: %v %v", err, tools)
	}
	if !c.has("sheet_a_ro-get_info") || c.has("nope") {
		t.Fatal("the tool cache is wrong")
	}
	raw := []byte(`{"jsonrpc":"2.0","id":7,"method":"tools/call","params":{"name":"sheet_a_ro-get_info","arguments":{}}}`)
	resp, err := c.call(raw)
	if err != nil || !strings.Contains(string(resp), `"id":7`) || !strings.Contains(string(resp), "real") {
		t.Fatalf("call: %v %s", err, resp)
	}
	for _, s := range sessions {
		if s != "sess-42" {
			t.Fatalf("session not reused: %q", s)
		}
	}
}

// TestBridgeMergesUpstreamAndRoutes: the bridge lists the gateway's tools
// alongside its local ones (a name collision drops the upstream copy — local
// wins), and a gateway tool call routes to LiteLLM, not buzz-dev-mcp.
func TestBridgeMergesUpstreamAndRoutes(t *testing.T) {
	devBin := buildFakeDev(t)
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			ID     json.RawMessage `json:"id"`
			Method string          `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "initialize":
			w.Header().Set("Mcp-Session-Id", "s1")
			io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			io.WriteString(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":2,\"result\":{\"tools\":[{\"name\":\"sheet_a_ro-get_info\"},{\"name\":\"buzz_send\"}]}}\n\n")
		case "tools/call":
			fmt.Fprintf(w, "event: message\ndata: {\"jsonrpc\":\"2.0\",\"id\":%s,\"result\":{\"content\":[{\"type\":\"text\",\"text\":\"upstream-ok\"}]}}\n\n", req.ID)
		}
	}))
	defer ts.Close()

	b := &mcpBridge{
		devCmd:   devBin,
		hc:       ts.Client(),
		upstream: newLitellmMCPClient(ts.URL, "sk"),
	}
	input := `{"jsonrpc":"2.0","id":1,"method":"tools/list","params":{}}
{"jsonrpc":"2.0","id":2,"method":"tools/call","params":{"name":"sheet_a_ro-get_info","arguments":{}}}
`
	var out bytes.Buffer
	if err := runBridge(strings.NewReader(input), &out, b); err != nil {
		t.Fatalf("runBridge: %v", err)
	}
	lines := nonEmptyLines2(out.String())
	if len(lines) != 2 {
		t.Fatalf("expected 2 lines, got %d:\n%s", len(lines), out.String())
	}
	list := findJSONByID2(lines, 1)
	if !strings.Contains(list, "sheet_a_ro-get_info") || !strings.Contains(list, "buzz_send") {
		t.Fatalf("tools/list not merged: %s", list)
	}
	// buzz_send exists both locally (dev) and upstream: local wins, so the
	// name appears exactly once.
	if strings.Count(list, `"name":"buzz_send"`) != 1 {
		t.Fatalf("the upstream collision was not dropped: %s", list)
	}
	if call := findJSONByID2(lines, 2); !strings.Contains(call, "upstream-ok") {
		t.Fatalf("gateway tool not routed upstream: %s", call)
	}
}

// TestMergeUpstreamDegrades: a gateway outage leaves tools/list unchanged
// (local tools keep listing) rather than failing the whole bridge.
func TestMergeUpstreamDegrades(t *testing.T) {
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		http.Error(w, "down", http.StatusInternalServerError)
	}))
	defer ts.Close()
	b := &mcpBridge{upstream: newLitellmMCPClient(ts.URL, "sk")}
	line := []byte(`{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"buzz_send"}]}}`)
	if got := b.mergeUpstream(line); string(got) != string(line) {
		t.Fatalf("an outage must degrade unchanged, got %s", got)
	}
}

// TestLitellmUpstreamRecoversStaleSession: a gateway restart invalidates the
// cached Mcp-Session-Id; a 404 on a session-bearing request clears the id,
// re-initializes ONCE, and retries — the bridge self-heals instead of failing
// every round until the pod is re-applied.
func TestLitellmUpstreamRecoversStaleSession(t *testing.T) {
	var inits int
	ts := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		var req struct {
			Method string `json:"method"`
		}
		_ = json.NewDecoder(r.Body).Decode(&req)
		switch req.Method {
		case "initialize":
			inits++
			w.Header().Set("Mcp-Session-Id", fmt.Sprintf("sess-%d", inits))
			io.WriteString(w, `{"jsonrpc":"2.0","id":1,"result":{}}`)
		case "notifications/initialized":
			w.WriteHeader(http.StatusAccepted)
		case "tools/list":
			if r.Header.Get("Mcp-Session-Id") == "sess-1" {
				http.Error(w, "session expired", http.StatusNotFound)
				return
			}
			io.WriteString(w, `{"jsonrpc":"2.0","id":2,"result":{"tools":[{"name":"sheet_a_ro-get_info"}]}}`)
		}
	}))
	defer ts.Close()

	c := newLitellmMCPClient(ts.URL, "sk")
	tools, err := c.listTools()
	if err != nil || len(tools) != 1 || tools[0]["name"] != "sheet_a_ro-get_info" {
		t.Fatalf("must recover from a stale session: %v %v", err, tools)
	}
	if inits != 2 {
		t.Fatalf("expected exactly one re-initialize, got %d", inits)
	}
}
