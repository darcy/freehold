// The `mcp` subcommand: a stdio MCP bridge the CPA pod's harness spawns
// (BUZZ_ACP_MCP_COMMAND). buzz-acp builds exactly ONE stdio MCP server from
// that env, so this binary must aggregate BOTH the Buzz message tools (via a
// spawned buzz-dev-mcp) AND the freehold create/grant/manage tools (forwarded
// to the CP's freehold-agent-tools server over the shared signed-header
// scheme, signed as the agent whose nsec buzz-acp injects as BUZZ_PRIVATE_KEY).
//
// It is NDJSON in / NDJSON out on stdin/stdout, id-matched so unsolicited
// buzz-dev-mcp notifications are relayed without desyncing request/response.
package main

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"crypto/tls"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"freehold/contract/crypto"
	"freehold/contract/wire"
	"freehold/control-plane/api/agent"
	"freehold/control-plane/api/agenttools"
)

// freeholdToolDefs are the create/grant/manage tool schemas merged into
// buzz-dev-mcp's tools/list (they mirror internal/agenttools/server.go). When
// the pod holds capability runners (`hasRunner`), the runner's exec/list are
// advertised too — the department's scoped path to its own runners. The CPA
// and custom agents have no runner coords, so they never see exec.
func freeholdToolDefs(hasRunner bool, targets []string) []map[string]interface{} {
	i := func(props map[string]interface{}, req []string) map[string]interface{} {
		return map[string]interface{}{"type": "object", "properties": props, "required": req}
	}
	defs := []map[string]interface{}{
		{"name": "create_agent", "description": "Create a new conversational agent (name + one-line purpose + the channel(s) to add it to; each channel is created if it doesn't exist, the operator is added, the CPA is added to every channel, and the agent always also joins #freehold — the shared agent workroom where all hand-offs happen). model (optional) picks the LiteLLM alias the agent reasons on — Code for coding agents, ExtraThinking for deep architecture/thinking work, General (the default) otherwise. Returns the new agent's pubkey.",
			"inputSchema": i(map[string]interface{}{
				"name":     map[string]interface{}{"type": "string"},
				"purpose":  map[string]interface{}{"type": "string"},
				"channel":  map[string]interface{}{"type": "string"},
				"channels": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}},
				"private":  map[string]interface{}{"type": "boolean"},
				"model":    map[string]interface{}{"type": "string", "enum": agent.CustomLiteLLMModels},
			}, []string{"name"})},
		{"name": "update_agent", "description": "Update an existing agent you created: replace its purpose (the one-liner its system prompt is rendered from — live on the agent's next spawn), switch its litellm model, replace its channel list (private applies only then), or rename it. A rename moves the durable identity dir, workspace, pod objects and registry row to the new name while KEEPING the agent's pubkey — chat history, grants and memory follow. Absent fields keep the row's current values. Core identities (the CPA and the four departments) are refused — their prompts live in the repo.",
			"inputSchema": i(map[string]interface{}{
				"name":     map[string]interface{}{"type": "string"},
				"rename":   map[string]interface{}{"type": "string"},
				"purpose":  map[string]interface{}{"type": "string"},
				"channel":  map[string]interface{}{"type": "string"},
				"channels": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}},
				"private":  map[string]interface{}{"type": "boolean"},
				"model":    map[string]interface{}{"type": "string", "enum": agent.CustomLiteLLMModels},
			}, []string{"name"})},
		{"name": "manage_agent", "description": "List registered agents, or (remove=<name>) retire one's pod + derived k8s objects and drop its registry row (the durable workspace dir is kept — it is data).",
			"inputSchema": i(map[string]interface{}{"remove": map[string]interface{}{"type": "string"}}, []string{})},
		{"name": "create_job", "description": "Schedule a job. At its schedule the control plane fires prompt as a mention to agent in the world's freehold-scheduled-jobs channel (only that agent wakes), and the agent's reply there is the delivery. channel is the HUMAN channel where the agent's visible update belongs — it cross-posts that update as itself, opening with attribution (the owner's name for a human ask; marked self-initiated for an agent's own job, whose update stays in the jobs channel unless the prompt names another channel). cron is a standard 5-field expression or an @every/@hourly descriptor; tz the IANA zone (default UTC) — resolve the asker's actual clock before writing either; or pass at (a unix timestamp) INSTEAD of cron/at for a one-shot reminder. owner is the asker's npub for a human ask; omit it for your own self-initiated job (owner defaults to your pubkey). thread_root (optional) is the human-channel event id the visible update threads under. label is a short human name for it. The owner + agent are added to the jobs channel. The prompt is REDACTED from every console viewer who is not the owner — including the operator. Confirm the schedule with the asker before creating.",
			"inputSchema": i(map[string]interface{}{
				"prompt":      map[string]interface{}{"type": "string"},
				"cron":        map[string]interface{}{"type": "string"},
				"at":          map[string]interface{}{"type": "integer"},
				"tz":          map[string]interface{}{"type": "string"},
				"channel":     map[string]interface{}{"type": "string"},
				"agent":       map[string]interface{}{"type": "string"},
				"owner":       map[string]interface{}{"type": "string"},
				"label":       map[string]interface{}{"type": "string"},
				"thread_root": map[string]interface{}{"type": "string"},
			}, []string{"prompt", "channel"})},
		{"name": "list_jobs", "description": "List scheduled jobs. With owner set, only that npub's jobs (what to show a user who asks about their own); without, all jobs. Returns id, owner, agent, channel, schedule, next run, last run status — and the prompt only on jobs you created or that name you as agent.",
			"inputSchema": i(map[string]interface{}{"owner": map[string]interface{}{"type": "string"}}, []string{})},
		{"name": "delete_job", "description": "Delete a scheduled job by id (the way a user stops a job).",
			"inputSchema": i(map[string]interface{}{"id": map[string]interface{}{"type": "string"}}, []string{"id"})},
		{"name": "pause_job", "description": "Pause or resume a scheduled job by id (paused=true pauses, false resumes).",
			"inputSchema": i(map[string]interface{}{"id": map[string]interface{}{"type": "string"}, "paused": map[string]interface{}{"type": "boolean"}}, []string{"id", "paused"})},
		{"name": "provision_runner", "description": "Stage a NEW capability runner on the fly and grant the named agents onto its roster (the grant-giving flow: new capability = new runner, named <target>-<protocol>-<identity>). The tool takes NO credential: kind=ssh mints the runner's own keypair and returns the public key to install on the target; api-class kinds ship EMPTY — DM the operator the returned door page link and they fill the credential in the console web UI. api-class kinds REQUIRE probe — the door's verify arm as data, since you know the API: \"<METHOD> <path> [auth] [want] [insecure]\" (e.g. \"GET /user/tokens/verify bearer\"; auth one of bearer (default) | basic | json-body — the credential IS the POST body, unifi-style | none; want a 3-digit status, default 200; the literal token \"insecure\" composes curl -k for a private-CA target like a k3s API) and optionally probe_body (a literal JSON request body alongside the credential — kubernetes' SelfSubjectReview; kind=kubernetes injects its own verify arm — never send a probe or probe_body on a kube door). The runner composes the curl itself; no rebuild is ever needed for a new kind. unifi doors: the operator fills username+password in the console and the exec env carries UNIFI_API_ADMIN as a JSON object with the keys username and password — POST it to <controller>/api/auth/login, take the session token from the response, and call the API with it; there is no X-API-KEY on this door (probe: \"POST /api/auth/login json-body\"). hosted=\"self\" (kind=local) enrolls a runner RESIDENT on the target instead of staging one on the CP guest: the runner-client was installed on the box and `runner enroll` printed its pubkeys — pass them (pubkey, enc_pubkey) plus host (the box's PINNED NAME — a bare host, no port; the CP allocates the port); the CP records the identity, starts nothing, and the target runs its own unit. The operator must confirm the enrollment on the door page (verifying the pubkeys against the guest's own enroll output) before the credential fill unlocks. kind=kubernetes is a KUBE SLOT — a namespace-scoped door for an agent's own workloads, NEVER cluster scope (the cluster itself is Compute's, kube-api-root): name it kube-api-<slot>, pass ns (the slot's namespace — a fresh DNS label, not a platform namespace (kube-*, default, caddy, litellm, agents)) and optionally quota (\"cpu=4,memory=8Gi,pods=32\"), and the slot must be CARVED FIRST by Compute through kube-api-root — ask Compute in conversation to apply the slot manifest (a missing slot's error carries it) — then this tool verifies the slot, reads its SA token and seals it CP-side: the door is live immediately, no console fill, no door page. The record re-creates the slot and re-seals the token on every rebuild (a k3s rebuild rotates the CA); the ns is fixed at first provision, and one slot per namespace — share the door via grant_to instead of re-slicing it. grant_to is the agent whose workloads live in the namespace (the service's owner) — the carving department's part ends at the carve. Grants land live; the grantees' pods are re-applied with the new coords. address is the target endpoint (user@host[:port] for ssh, the base URL for api-class) — REFUSED for kind=kubernetes (the CP derives the k3s API route; an agent-stated endpoint would hand the sealed token to a server the agent controls).",
			"inputSchema": i(map[string]interface{}{
				"name":       map[string]interface{}{"type": "string"},
				"kind":       map[string]interface{}{"type": "string"},
				"address":    map[string]interface{}{"type": "string"},
				"grant_to":   map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}},
				"probe":      map[string]interface{}{"type": "string"},
				"probe_body": map[string]interface{}{"type": "string"},
				"hosted":     map[string]interface{}{"type": "string"},
				"host":       map[string]interface{}{"type": "string"},
				"pubkey":     map[string]interface{}{"type": "string"},
				"enc_pubkey": map[string]interface{}{"type": "string"},
				"ns":         map[string]interface{}{"type": "string"},
				"quota":      map[string]interface{}{"type": "string"},
				"no_secret":  map[string]interface{}{"type": "boolean"},
			}, []string{"name", "kind", "grant_to"})},
		{"name": "revoke_runner", "description": "Take a capability away — the counterpart of provision_runner. With revoke_from set, those agent NAMES lose their grant on the door while it keeps serving the rest of its roster; with revoke_from empty the WHOLE door is retired (roster cleared, credential erased from the CP, its unit stopped where freehold hosts it, its record dropped). Every leg says whether it was VERIFIED (the roster is re-read from the relay, the unit is asked whether it is still active and its port probed, the sealed package is re-opened). Relay the unverified legs to the operator verbatim rather than claiming a clean teardown: a revoked door that is still running is a known state, never a silent one. The door's audit channel is KEPT read-only. Only doors provision_runner gave are touchable — build-time, cloudflare-api-, and console-provisioned doors stay operator-scoped.",
			"inputSchema": i(map[string]interface{}{
				"name":        map[string]interface{}{"type": "string"},
				"revoke_from": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}},
			}, []string{"name"})},
		{"name": "provision_mcp", "description": "Register an MCP capability and grant it (the MCP plane's grant-giving flow, the sibling of provision_runner): an MCP server registered on the LiteLLM gateway + the named agents' MCP keys granted its tools. The tool is CREDENTIAL-BLIND — no secret field exists (the broker token is CP-generated and sealed; the MCP service's own Google SA key never enters this flow). Two shapes: SLOTTED (namespace + service_port — the URL DERIVES as http://<name>.<namespace>.svc.cluster.local:<port>/{/mcp|/sse}; url is REFUSED — an agent-stated endpoint would hand the broker token to a server the agent controls; the mcp slot's door (kube-api-<namespace>) must exist — Compute carves it through kube-api-root) and EXTERNAL (url required; secret_ref refused — an external server carries no freehold-sealed credential). transport: http (streamable, default) | sse. tools (optional) pins the capability's allowed tool subset. scope (optional) documents the bound. The confirmation discipline + granting skill are the same as provision_runner's; the agent_grants kill switch governs this too.",
			"inputSchema": i(map[string]interface{}{
				"name":         map[string]interface{}{"type": "string"},
				"transport":    map[string]interface{}{"type": "string", "enum": []string{"http", "sse"}},
				"namespace":    map[string]interface{}{"type": "string"},
				"service_port": map[string]interface{}{"type": "integer"},
				"url":          map[string]interface{}{"type": "string"},
				"scope":        map[string]interface{}{"type": "string"},
				"spreadsheet_id": map[string]interface{}{"type": "string"},
				"tools":        map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}},
				"grant_to":     map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}},
				"secret_ref":   map[string]interface{}{"type": "string"},
			}, []string{"name", "grant_to"})},
		{"name": "grant_capability", "description": "Grant agents onto an MCP capability (grant_to adds agent names, revoke_from removes them — one call can do both). Each grant is a KEY-PERMISSION write on the granted agent's MCP key (the capability's server + tools appear in /mcp tools/list for that agent) — not an exec seat. Runner DOORS are refused with routing: a runner's roster grants stay operator-scoped (the console's grant page, grant_agent, or a re-provision's unioned roster). An operator-provisioned MCP capability is not the CPA's to grant. The agent_grants kill switch governs this.",
			"inputSchema": i(map[string]interface{}{
				"name":        map[string]interface{}{"type": "string"},
				"grant_to":    map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}},
				"revoke_from": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}},
			}, []string{"name"})},
		{"name": "revoke_capability", "description": "Take an MCP capability away. With revoke_from set, those agent NAMES lose the capability (their MCP keys are rewritten without it) while the capability keeps serving the rest of its roster; with revoke_from empty the capability is RETIRED: the gateway registration is deleted, every grantee's key re-stamped, the record dropped under a re-enablable guard note (the operator re-enables by provisioning again). The MCP service's DEPLOYMENT is the owner's to remove — a retired capability whose service still runs with its SA key is a known state, never a silent one: relay that verbatim. A RUNNER door delegates to revoke_runner's audited path unchanged. The agent_grants kill switch governs this.",
			"inputSchema": i(map[string]interface{}{
				"name":        map[string]interface{}{"type": "string"},
				"revoke_from": map[string]interface{}{"type": "array", "items": map[string]interface{}{"type": "string"}},
			}, []string{"name"})},
		{"name": "fill_door", "description": "Seal a NON-SECRET credential value into a door you provisioned with no_secret=true — config you stated in conversation (an address, a public token). A door WITHOUT that declaration is refused: its credential is operator-sealed (the console's fill is the only path), and \"is this one secret?\" is never your judgment call — the declaration at provision time is. The value rides the same seal path the console uses (sealed to the door's own key, never plaintext on disk); a CP-guest door restarts to pick it up, a resident door's grantee then fetches the package with door_package.",
			"inputSchema": i(map[string]interface{}{
				"name":  map[string]interface{}{"type": "string"},
				"value": map[string]interface{}{"type": "string"},
			}, []string{"name", "value"})},
		{"name": "door_package", "description": "Fetch a self-hosted door's ready-to-ship package JSON (secrets.json: the sealed credential + the door's connection spec) from the control plane's own record — the operator never copy-pastes it through chat. Only the door's GRANTEES may fetch: the gate is the door's live relay roster (the same signed source the runner checks per call), failing closed on a relay outage. Write the package beside the runner's identity.json on the guest and restart the unit there.",
			"inputSchema": i(map[string]interface{}{
				"name": map[string]interface{}{"type": "string"},
			}, []string{"name"})},
		{"name": "expose_app", "description": "Make a service reachable by the people it serves: a public TLS vhost on the edge (DNS pointed, cert issued, Caddy config applied live), gated by the member login. auth=gate is the STANDING DEFAULT POSTURE — every app is member-gated unless the operator says otherwise for that app; auth=app (the app has its own auth) | none, and visibility=public, are operator-only exceptions, never an agent's default. name is a DNS label — the app's hostname is <name>.<the world's own domain>, the world's subtree derived from YOUR cp host (cp.librem.freehold.technology → librem.freehold.technology; sandbox.freehold.technology → itself — so an app named litellm lands at litellm.librem.freehold.technology or litellm.sandbox.freehold.technology; the member cookie scopes to the same world domain). NEVER compose the hostname from the DNS zone, another world's records, or a guess — derive it from your own world's cp host. SCOPE: exposure is Network's capability — only the network department (or the operator) may call this; other agents are refused, so route the ask through Network in conversation. group is the relay CHANNEL the access rides (name or id; default general — the everyone-channel): the requester must ALREADY be in it — access narrows to groups the requester belongs to and never widens; the gate enforces the channel per request (IsMemberAuth), so removing someone from the channel revokes them within the cache TTL. requester is the pubkey of whoever asked (default: you). target is the service's internal host:port (the edge proxies plain HTTP to it). visibility: family (public DNS + gate — the default) | public (NO gate — operator-only) | lan (no public DNS). The record survives rebuilds; a failed apply is re-ensured by the next build and the report names which legs landed. VERIFY your work with gate_fetch: your own signed request passes the same channel check a member session does (expose validated the requester is in the group — verify as yourself only when requester defaults to you), so a 200 with the app's body proves the exposure serves through the edge; a 403 names the signer out of the group.",
			"inputSchema": i(map[string]interface{}{
				"name":       map[string]interface{}{"type": "string"},
				"target":     map[string]interface{}{"type": "string"},
				"group":      map[string]interface{}{"type": "string"},
				"requester":  map[string]interface{}{"type": "string"},
				"visibility": map[string]interface{}{"type": "string", "enum": []string{"family", "public", "lan"}},
				"auth":       map[string]interface{}{"type": "string", "enum": []string{"gate", "app", "none"}},
			}, []string{"name", "target"})},
		{"name": "unexpose_app", "description": "Take an exposed app down: the record is removed, the edge config re-applied without its vhost, its A record best-effort removed. The cert's durable mirror entry is kept (harmless). Network's capability — same scope as expose_app.",
			"inputSchema": i(map[string]interface{}{
				"name": map[string]interface{}{"type": "string"},
			}, []string{"name"})},
	}
	if hasRunner {
		execDesc := "Run a shell command VERBATIM on a capability runner's target through the runner-owned connection (the credential is fixed per target by this pod's config). Pass no secrets. Returns {stdout, stderr, exit_code, timed_out}."
		// The schema tells the truth about routing: a multi-runner pod has NO
		// default route, so target is REQUIRED there — an optional target
		// invites an omitted field, and the bridge's fail-closed error is a
		// wasted round trip. A single-runner pod pins; target stays optional.
		required := []string{"cmd"}
		if len(targets) > 1 {
			execDesc += " target is REQUIRED on this pod — there is no default route."
			required = []string{"cmd", "target"}
		} else if len(targets) == 1 {
			execDesc += " target: this pod pins to " + targets[0] + "."
		}
		defs = append(defs,
			map[string]interface{}{"name": "exec", "description": execDesc,
				"inputSchema": i(map[string]interface{}{
					"cmd":        map[string]interface{}{"type": "string"},
					"target":     map[string]interface{}{"type": "string"},
					"stream":     map[string]interface{}{"type": "boolean"},
					"session_id": map[string]interface{}{"type": "string"},
					"timeout_s":  map[string]interface{}{"type": "integer"},
				}, required)},
			map[string]interface{}{"name": "list", "description": "List the capability targets this pod can reach.",
				"inputSchema": i(map[string]interface{}{}, []string{})},
		)
	}
	return defs
}

// bridgeToolDefs are answered LOCALLY by the bridge (never forwarded, no
// server-side counterpart — they ride THIS agent's identity, not the CP's).
// gate_fetch is the machine path through a member-gated app: the agent's own
// key signs the request (NIP-98) and the console's gate applies the same
// channel check a member session passes — how an agent verifies an exposure
// it made (the expose validation put it in the group, so its key admits).
func bridgeToolDefs() []map[string]interface{} {
	return []map[string]interface{}{
		{"name": "gate_fetch", "description": "Fetch a URL AS YOURSELF through the member gate: your key signs the request and the gate applies the same channel check your membership passes. This is how you VERIFY an exposure: status + body prove the app serves through the edge to someone in its group; 403 means the signing key is not in the app's group; 401 names a gate problem. body (optional) sends a request body (method defaults GET); insecure (optional) skips TLS verification for a private-CA world.",
			"inputSchema": map[string]interface{}{"type": "object", "properties": map[string]interface{}{
				"url":      map[string]interface{}{"type": "string"},
				"method":   map[string]interface{}{"type": "string"},
				"body":     map[string]interface{}{"type": "string"},
				"insecure": map[string]interface{}{"type": "boolean"},
			}, "required": []string{"url"}}},
	}
}

func isFreeholdTool(name string) bool {
	switch name {
	// grant_agent is deliberately absent: it is operator-scoped (a grant hands
	// direct exec access to a runner), so the CPA's conversation+create-only
	// harness must not advertise or call it. provision_runner IS the CPA's
	// narrow grant-giving carve-out: it stages NEW capability runners only —
	// grants onto the build-time capability runners stay operator-only.
	// revoke_runner is its take-away twin and is advertised for the same reason:
	// the half that hands capability out is not governable without the half that
	// takes it back, and it is bounded by the same ownership guards (only doors
	// the agent flow gave) and the same agent_grants kill switch. fill_door is
	// the grant flow's seal leg for declared no-secret doors (the same gate);
	// door_package is the grantee's fetch — advertised to every agent, refused
	// server-side to anyone off the door's live roster.
	case "create_agent", "update_agent", "manage_agent", "provision_runner", "revoke_runner",
		"provision_mcp", "grant_capability", "revoke_capability",
		"fill_door", "door_package",
		"expose_app", "unexpose_app",
		"create_job", "list_jobs", "delete_job", "pause_job":
		return true
	}
	return false
}

// isRunnerTool reports whether a tool call goes to the pod's capability runner
// (only advertised when runner coords are present).
func isRunnerTool(name string) bool {
	switch name {
	case "exec", "list":
		return true
	}
	return false
}

// signedForward posts one JSON-RPC request to the agent-tools /mcp server with
// the shared signed-header scheme (the agent's nsec signs it) and returns the
// JSON-RPC response body.
func (b *mcpBridge) signedForward(raw []byte, audience string) ([]byte, error) {
	return b.postSignedTo(b.agentToolsURL+"/mcp", raw, audience)
}

// postSignedTo signs `raw` as this agent (BIP-340 over the SAME canonical
// string a runner/agent-tools server verifies: audience|ts|body) and POSTs it
// to an MCP endpoint. The audience binds the signature to the peer, closing
// cross-peer replay — it is the agent-tools pubkey for the CP toolset and the
// RUNNER pubkey for a capability runner.
func (b *mcpBridge) postSignedTo(endpoint string, raw []byte, audience string) ([]byte, error) {
	ts := time.Now().Unix()
	canonical := audience + "|" + strconv.FormatInt(ts, 10) + "|" + string(raw)
	digest := sha256.Sum256([]byte(canonical))
	sig, err := crypto.SignBIP340(b.secret[:], digest[:])
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequest(http.MethodPost, endpoint, bytes.NewReader(raw))
	if err != nil {
		return nil, err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set(agenttools.PubkeyHeader, b.callerPubkey)
	req.Header.Set(agenttools.SigHeader, hex.EncodeToString(sig))
	req.Header.Set(agenttools.TSHeader, strconv.FormatInt(ts, 10))
	resp, err := b.hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	return body, nil
}

// runnerCoords is one capability runner's pod-facing coords (the pod may hold
// several — one per capability its department's role grants it).
type runnerCoords struct {
	url, pub, target, secret string
}

// forwardRunner proxies an exec/list tools/call to the pod's capability
// runners (signed as this agent, audience = the runner pubkey). exec's target
// selects the runner — each runner is pinned to its OWN single target +
// credential, so the agent can never redirect a call at an unlisted target.
// The `list` tool is answered locally from this pod's config.
func (b *mcpBridge) forwardRunner(raw []byte) ([]byte, error) {
	var req struct {
		ID     json.RawMessage `json:"id"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	var call struct {
		Name      string                 `json:"name"`
		Arguments map[string]interface{} `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &call); err != nil {
		return nil, err
	}
	if call.Name == "list" {
		out, _ := json.Marshal(map[string]interface{}{
			"jsonrpc": "2.0", "id": json.RawMessage(orNull(req.ID)),
			"result": map[string]interface{}{
				"content": []map[string]interface{}{{"type": "text", "text": b.targetListText()}},
				"isError": false,
			},
		})
		return out, nil
	}
	rc, err := b.routeRunner(&call)
	if err != nil {
		return nil, err
	}
	out, err := runnerCallRequest(raw, rc)
	if err != nil {
		return nil, err
	}
	return b.postSignedTo(strings.TrimSuffix(rc.url, "/")+"/mcp", out, rc.pub)
}

// routeRunner resolves which capability runner serves an exec call: an
// explicit target must be one this pod holds; absent, a single-runner pod
// pins to it and a multi-runner pod fails closed (naming the options — and
// WHAT ARRIVED, so the agent's next attempt is a correction, not a guess:
// the error rides back into the agent's own context).
func (b *mcpBridge) routeRunner(call *struct {
	Name      string                 `json:"name"`
	Arguments map[string]interface{} `json:"arguments"`
}) (*runnerCoords, error) {
	requested, _ := call.Arguments["target"].(string)
	if requested != "" {
		rc, ok := b.byTarget[requested]
		if !ok {
			return nil, fmt.Errorf("unknown target %q — this pod can reach [%s]", requested, strings.Join(b.targetNames(), ", "))
		}
		return rc, nil
	}
	if len(b.runners) == 1 {
		return &b.runners[0], nil
	}
	keys := make([]string, 0, len(call.Arguments))
	for k := range call.Arguments {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	if len(keys) == 0 {
		keys = append(keys, "none")
	}
	return nil, fmt.Errorf("target required (the call arrived with arguments [%s] — target missing or empty; pass target: one of [%s]) — this pod can reach [%s]",
		strings.Join(keys, ", "), strings.Join(b.targetNames(), ", "), strings.Join(b.targetNames(), ", "))
}

// targetListText renders the list tool's answer from this pod's config.
func (b *mcpBridge) targetListText() string {
	return strings.Join(b.targetNames(), ", ")
}

func (b *mcpBridge) targetNames() []string {
	out := make([]string, 0, len(b.runners))
	for _, r := range b.runners {
		out = append(out, r.target)
	}
	return out
}

// gateFetch answers gate_fetch: the agent's own key signs a NIP-98 event for
// the URL and the bridge performs the request — the machine path through a
// member-gated app (the console's gate verifies the signature and runs the
// same channel check a member session passes). Status + a 64KB-capped body
// come back: 200 + the app's body proves the exposure serves through the
// edge; the gate's 403/401 name an out-of-group key / a gate problem
// verbatim, which is exactly the diagnostic the exposing agent needs.
func (b *mcpBridge) gateFetch(raw []byte) ([]byte, error) {
	var req struct {
		ID     json.RawMessage `json:"id"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	var call struct {
		Arguments map[string]interface{} `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &call); err != nil {
		return nil, err
	}
	rawURL, _ := call.Arguments["url"].(string)
	if rawURL == "" {
		return nil, fmt.Errorf("gate_fetch needs url")
	}
	method := "GET"
	if m, _ := call.Arguments["method"].(string); m != "" {
		method = strings.ToUpper(m)
	}
	body, _ := call.Arguments["body"].(string)
	insecure, _ := call.Arguments["insecure"].(bool)
	// NIP-98 signs the URL the gate reconstructs (https://host + uri) — a
	// pathless URL gets the "/" the edge will see (rebuilt through the parsed
	// URL so a query-only form lands it in the path, not the query), or the
	// u check 401s.
	if u, perr := url.Parse(rawURL); perr == nil && u.Path == "" {
		u.Path = "/"
		rawURL = u.String()
	}
	auth, err := wire.Nip98Auth(b.secret[:], method, rawURL, time.Now().Unix())
	if err != nil {
		return nil, err
	}
	hreq, err := http.NewRequest(method, rawURL, strings.NewReader(body))
	if err != nil {
		return nil, err
	}
	hreq.Header.Set("Authorization", auth)
	hc := b.hc
	if insecure {
		// ponytail: fresh client per insecure call — a private-CA world is
		// the exception, not a pool worth caching.
		hc = &http.Client{Timeout: 60 * time.Second, Transport: &http.Transport{TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}}
	}
	resp, err := hc.Do(hreq)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 64<<10))
	if len(respBody) == 64<<10 {
		respBody = append(respBody, []byte("\n…(truncated at 64KB)")...)
	}
	text := fmt.Sprintf("status: %d\ncontent-type: %s\n\n%s", resp.StatusCode, resp.Header.Get("Content-Type"), respBody)
	id := req.ID
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	out, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0", "id": id,
		"result": map[string]interface{}{
			"content": []map[string]interface{}{{"type": "text", "text": text}},
			"isError": false,
		},
	})
	return out, nil
}

// runnerCallRequest rewrites an exec tools/call for the runner: the target +
// credential NAME are injected from the pod env (the agent can never redirect
// the call or name other secrets), and the caller's JSON-RPC id is preserved
// (the harness matches replies by id). Pure + unit-tested.
func runnerCallRequest(raw []byte, rc *runnerCoords) ([]byte, error) {
	var req struct {
		ID     json.RawMessage `json:"id"`
		Params json.RawMessage `json:"params"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	var call struct {
		Name      string                 `json:"name"`
		Arguments map[string]interface{} `json:"arguments"`
	}
	if err := json.Unmarshal(req.Params, &call); err != nil {
		return nil, err
	}
	if call.Arguments == nil {
		call.Arguments = map[string]interface{}{}
	}
	// Drop the routing hint — the runner's exec schema has no target field,
	// and the runner would reject an unknown argument's extra name only via
	// its own target handling (it IS an arg: exec(target, ...)); the pin
	// REPLACES whatever the agent passed.
	call.Arguments["target"] = rc.target
	call.Arguments["secrets"] = []string{rc.secret}
	id := req.ID
	if len(id) == 0 {
		id = json.RawMessage("null")
	}
	return json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0", "id": id, "method": "tools/call",
		"params": map[string]interface{}{"name": call.Name, "arguments": call.Arguments},
	})
}

// orNull returns the id or a JSON null.
func orNull(id json.RawMessage) string {
	if len(id) == 0 {
		return "null"
	}
	return string(id)
}

type mcpBridge struct {
	devCmd        string
	devArgs       []string
	agentToolsURL string
	agentToolsPub string
	secret        [32]byte
	callerPubkey  string
	hc            *http.Client

	// Optional capability runners (a department's dedicated runners): when
	// set, exec/list are advertised; exec routes by target to the pinned
	// runner+credential. Empty = no runner access.
	runners  []runnerCoords
	byTarget map[string]*runnerCoords

	// upstream is the LiteLLM /mcp gateway the agent's MCP-only key grants the
	// capability tools through; nil = no MCP capabilities wired.
	upstream *litellmMCPClient

	dev            *exec.Cmd
	devIn          io.WriteCloser
	devOut         io.ReadCloser
	devReader      *bufio.Reader
	devInitialized bool
}

func (b *mcpBridge) startDev() error {
	if b.dev != nil {
		return nil
	}
	b.dev = exec.Command(b.devCmd, b.devArgs...)
	b.dev.Stderr = os.Stderr // buzz-dev-mcp diagnostics surface in the pod log
	in, err := b.dev.StdinPipe()
	if err != nil {
		return err
	}
	out, err := b.dev.StdoutPipe()
	if err != nil {
		return err
	}
	if err := b.dev.Start(); err != nil {
		return fmt.Errorf("spawn %s: %w", b.devCmd, err)
	}
	b.devIn, b.devOut = in, out
	b.devReader = bufio.NewReader(b.devOut)
	return nil
}

// forwardDev sends raw to buzz-dev-mcp stdin. If the request carries an id
// (expects a response), reads dev responses until the id-matching reply and
// returns it. Any unsolicited dev line is relayed to the harness through the
// SAME buffered writer runBridge owns (a second direct os.Stdout writer would
// interleave mid-line and desync the NDJSON stream). Merges freehold tools into
// a tools/list reply.
func (b *mcpBridge) forwardDev(raw []byte, out *bufio.Writer) ([]byte, error) {
	if err := b.startDev(); err != nil {
		return nil, err
	}
	var req struct {
		ID     json.RawMessage `json:"id"`
		Method string          `json:"method"`
	}
	if err := json.Unmarshal(raw, &req); err != nil {
		return nil, err
	}
	if _, err := b.devIn.Write(append(raw, '\n')); err != nil {
		return nil, err
	}
	if len(req.ID) == 0 {
		// notification — no response expected.
		return nil, nil
	}
	for {
		line, err := b.devReader.ReadString('\n')
		if err != nil {
			return nil, err
		}
		var resp struct {
			ID     json.RawMessage         `json:"id"`
			Result *json.RawMessage        `json:"result"`
			Error  *map[string]interface{} `json:"error"`
		}
		_ = json.Unmarshal([]byte(line), &resp)
		logBridge("dev", req.Method, firstMethod([]byte(line)))
		if resp.ID != nil && bytes.Equal(resp.ID, req.ID) {
			// The reply for our request: merge freehold tools into tools/list.
			if req.Method == "tools/list" {
				line = mergeToolsList(line, len(b.runners) > 0, b.targetNames())
			}
			return append([]byte(nil), line...), nil
		}
		// Unsolicited (e.g. a notification from dev-mcp) — relay as-is to the
		// harness through the shared writer and keep looking for our reply.
		out.WriteString(line)
		out.Flush()
	}
}

// mergeToolsList appends the freehold agent tools to a tools/list result,
// preserving every other top-level field the server replied with (jsonrpc, id,
// _meta …) — a struct-based re-marshal dropped `jsonrpc`, and rmcp rejects a
// response that lacks it with a parse error, which is what deadlocked the CPA.
func mergeToolsList(line string, hasRunner bool, targets []string) string {
	var env map[string]interface{}
	if err := json.Unmarshal([]byte(line), &env); err != nil {
		return line
	}
	result, ok := env["result"].(map[string]interface{})
	if !ok {
		return line
	}
	var tools []map[string]interface{}
	if raw, present := result["tools"]; present {
		b, _ := json.Marshal(raw)
		_ = json.Unmarshal(b, &tools)
	}
	tools = append(tools, freeholdToolDefs(hasRunner, targets)...)
	tools = append(tools, bridgeToolDefs()...)
	result["tools"] = tools
	out, _ := json.Marshal(env)
	return string(out)
}

// mergeUpstream appends the LiteLLM gateway's granted capability tools to a
// tools/list reply. Local tool names win on a collision (the bridge's own
// tools route first); a gateway outage is DEGRADED, not fatal — the local
// tools still list, and the upstream tools are simply absent this round.
func (b *mcpBridge) mergeUpstream(line []byte) []byte {
	if b.upstream == nil {
		return line
	}
	upTools, err := b.upstream.listTools()
	if err != nil {
		logBridge("upstream-list-error", err.Error())
		return line
	}
	var env map[string]interface{}
	if err := json.Unmarshal(line, &env); err != nil {
		return line
	}
	result, ok := env["result"].(map[string]interface{})
	if !ok {
		return line
	}
	var tools []map[string]interface{}
	if raw, present := result["tools"]; present {
		bb, _ := json.Marshal(raw)
		_ = json.Unmarshal(bb, &tools)
	}
	have := map[string]bool{}
	for _, t := range tools {
		if n, ok := t["name"].(string); ok {
			have[n] = true
		}
	}
	for _, t := range upTools {
		if n, ok := t["name"].(string); ok && n != "" && !have[n] {
			tools = append(tools, t)
			have[n] = true
		}
	}
	result["tools"] = tools
	out, _ := json.Marshal(env)
	return out
}

// runBridge is the NDJSON request/response loop, testable via injected fds.
func runBridge(in io.Reader, out io.Writer, b *mcpBridge) error {
	sc := bufio.NewScanner(in)
	sc.Buffer(make([]byte, 0, 1<<20), 4<<20)
	w := bufio.NewWriter(out)
	for sc.Scan() {
		raw := append([]byte(nil), sc.Bytes()...)
		if len(bytes.TrimSpace(raw)) == 0 {
			continue
		}
		var req struct {
			Method string          `json:"method"`
			Params json.RawMessage `json:"params"`
		}
		if err := json.Unmarshal(raw, &req); err != nil {
			return err
		}
		logBridge("req", req.Method, trunc(raw))
		// A freehold tool call is answered by agent-tools (signed), never
		// buzz-dev-mcp.
		if req.Method == "tools/call" {
			var call struct {
				Name string `json:"name"`
			}
			_ = json.Unmarshal(req.Params, &call)
			// A bridge-local tool is answered HERE, signed as this agent — it
			// never forwards (the identity is the pod's own, not the CP's).
			if call.Name == "gate_fetch" {
				resp, err := b.gateFetch(raw)
				if err != nil {
					logBridge("gate_fetch", err.Error())
					resp = rpcErrorWrapper(raw, err)
				}
				writeResp(w, resp)
				continue
			}
			// A freehold tool call is answered by agent-tools (signed), never
			// buzz-dev-mcp.
			if isFreeholdTool(call.Name) {
				resp, err := b.signedForward(raw, b.agentToolsPub)
				if err != nil {
					logBridge("forward", call.Name, err.Error())
					logBridge("forward-error", err.Error())
					resp = rpcErrorWrapper(raw, err)
				}
				writeResp(w, resp)
				continue
			}
			// A capability-runner tool (exec/list) is proxied to the pod's
			// runners, signed as this agent. Only present when runner coords are
			// wired, so the CPA/custom agents never reach here.
			if len(b.runners) > 0 && isRunnerTool(call.Name) {
				resp, err := b.forwardRunner(raw)
				if err != nil {
					logBridge("runner-forward", call.Name, err.Error())
					logBridge("runner-forward-raw", truncN(raw, 4096))
					resp = rpcErrorWrapper(raw, err)
				}
				writeResp(w, resp)
				continue
			}
			// A gateway capability tool (the agent's MCP-only key grants it)
			// routes to LiteLLM's /mcp — checked AFTER the local tools, so a
			// name the bridge owns never leaves. An unknown name still falls
			// through to buzz-dev-mcp (which fails loudly).
			if b.upstream != nil && b.upstream.has(call.Name) {
				resp, err := b.upstream.call(raw)
				if err != nil {
					logBridge("upstream-call-error", call.Name, err.Error())
					resp = rpcErrorWrapper(raw, err)
				}
				writeResp(w, resp)
				continue
			}
		}
		resp, err := b.forwardDev(raw, w)
		if err != nil {
			logBridge("forward-error", err.Error())
			resp = rpcErrorWrapper(raw, err)
		}
		if resp != nil {
			if req.Method == "tools/list" {
				resp = b.mergeUpstream(resp)
			}
			writeResp(w, resp)
		}
	}
	return sc.Err()
}

// writeResp emits exactly one NDJSON line per response. Responses may already
// end in a newline (ReadString keeps the delimiter; the agent-tools server's
// json.Encoder appends one) — trimming before the single delimiter prevents a
// blank line that could desync the harness's NDJSON reader.
func writeResp(w *bufio.Writer, resp []byte) {
	logBridge("reply", firstMethod(resp))
	resp = bytes.TrimRight(resp, "\r\n")
	w.Write(resp)
	w.WriteByte('\n')
	w.Flush()
}

// firstMethod extracts a JSON-RPC method name for diagnostics ("" absent).
func firstMethod(raw []byte) string {
	var v struct {
		Method string `json:"method"`
	}
	_ = json.Unmarshal(raw, &v)
	if v.Method != "" {
		return v.Method
	}
	var e struct {
		Error *struct {
			Message string `json:"message"`
		} `json:"error"`
	}
	if json.Unmarshal(raw, &e) == nil && e.Error != nil {
		return "err:" + e.Error.Message
	}
	return ""
}

// rpcErrorWrapper returns a JSON-RPC error envelope for a failed forward/sign,
// carrying the original request id when present.
func rpcErrorWrapper(raw []byte, err error) []byte {
	id := json.RawMessage("null")
	var req struct {
		ID json.RawMessage `json:"id"`
	}
	if json.Unmarshal(raw, &req) == nil && len(req.ID) > 0 {
		id = req.ID
	}
	b, _ := json.Marshal(map[string]interface{}{
		"jsonrpc": "2.0", "id": id,
		"error": map[string]interface{}{"code": -32000, "message": err.Error()},
	})
	return b
}

// litellmMCPClient is the bridge's LiteLLM /mcp upstream: the agent's MCP-only
// gateway key (mcptool-<pod>) grants the capability tools the bridge merges
// into tools/list and routes tools/call to. The gateway's /mcp is
// SESSION-STATEFUL (initialize once, keep the Mcp-Session-Id) and answers JSON
// OR SSE — both parsed here. The tool names are cached from tools/list so a
// tools/call can route without re-listing.
type litellmMCPClient struct {
	url string
	key string
	hc  *http.Client

	mu      sync.Mutex
	session string
	tools   map[string]bool
}

func newLitellmMCPClient(url, key string) *litellmMCPClient {
	return &litellmMCPClient{
		url:   strings.TrimSuffix(url, "/"),
		key:   key,
		hc:    &http.Client{Timeout: 30 * time.Second},
		tools: map[string]bool{},
	}
}

// post sends one JSON-RPC message and returns the parsed envelope (nil for a
// notification's empty 202), the response's session id, and the HTTP status.
// The body may be JSON or an SSE stream.
func (c *litellmMCPClient) post(session string, body any) ([]byte, string, int, error) {
	raw, err := json.Marshal(body)
	if err != nil {
		return nil, "", 0, err
	}
	req, err := http.NewRequest(http.MethodPost, c.url, bytes.NewReader(raw))
	if err != nil {
		return nil, "", 0, err
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("Accept", "application/json, text/event-stream")
	if session != "" {
		req.Header.Set("Mcp-Session-Id", session)
	}
	resp, err := c.hc.Do(req)
	if err != nil {
		return nil, "", 0, err
	}
	defer resp.Body.Close()
	out, _ := io.ReadAll(io.LimitReader(resp.Body, 4<<20))
	sid := resp.Header.Get("Mcp-Session-Id")
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusAccepted {
		return nil, sid, resp.StatusCode, fmt.Errorf("litellm /mcp HTTP %d: %s", resp.StatusCode, truncN(out, 300))
	}
	payload, perr := mcpPayload(out)
	if perr != nil {
		return nil, sid, resp.StatusCode, perr
	}
	return payload, sid, resp.StatusCode, nil
}

// mcpPayload extracts the JSON-RPC envelope from a JSON or SSE body (the MCP
// streamable-HTTP transport permits either). An empty body (a notification's
// 202) yields nil.
func mcpPayload(body []byte) ([]byte, error) {
	t := bytes.TrimSpace(body)
	if len(t) == 0 {
		return nil, nil
	}
	if t[0] == '{' {
		return t, nil
	}
	// SSE: the last `data:` payload is this request's response.
	var data []byte
	for _, line := range bytes.Split(t, []byte("\n")) {
		line = bytes.TrimSpace(line)
		if d, ok := bytes.CutPrefix(line, []byte("data:")); ok {
			data = bytes.TrimSpace(d)
		}
	}
	if len(data) == 0 {
		return nil, fmt.Errorf("no data payload in the SSE body")
	}
	return data, nil
}

// ensureSession initializes the gateway's MCP session once and returns its id.
func (c *litellmMCPClient) ensureSession() (string, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.session != "" {
		return c.session, nil
	}
	_, sid, _, err := c.post("", map[string]any{
		"jsonrpc": "2.0", "id": 1, "method": "initialize",
		"params": map[string]any{
			"protocolVersion": "2025-06-18",
			"capabilities":    map[string]any{},
			"clientInfo":      map[string]any{"name": "freehold-bridge", "version": "0"},
		},
	})
	if err != nil {
		return "", err
	}
	c.session = sid
	if _, _, _, err := c.post(c.session, map[string]any{"jsonrpc": "2.0", "method": "notifications/initialized"}); err != nil {
		c.session = ""
		return "", err
	}
	return c.session, nil
}

// resetSession drops a stale session id so the next call re-initializes.
func (c *litellmMCPClient) resetSession() {
	c.mu.Lock()
	c.session = ""
	c.mu.Unlock()
}

// send posts a request on the current session; when the gateway rejects the
// session (a restart or expiry — a 404/400), it clears the id, re-initializes
// ONCE, and retries, so the bridge self-heals instead of failing every round
// until the pod is re-applied. A retry's failure is returned as-is (degrade).
func (c *litellmMCPClient) send(body any) ([]byte, error) {
	sid, err := c.ensureSession()
	if err != nil {
		return nil, err
	}
	payload, _, status, err := c.post(sid, body)
	if err == nil {
		return payload, nil
	}
	if status != http.StatusNotFound && status != http.StatusBadRequest {
		return nil, err
	}
	c.resetSession()
	if sid, err = c.ensureSession(); err != nil {
		return nil, err
	}
	payload, _, _, err = c.post(sid, body)
	return payload, err
}

// listTools fetches the gateway's granted tools and caches their names.
func (c *litellmMCPClient) listTools() ([]map[string]any, error) {
	payload, err := c.send(map[string]any{"jsonrpc": "2.0", "id": 2, "method": "tools/list"})
	if err != nil {
		return nil, err
	}
	var env struct {
		Result struct {
			Tools []map[string]any `json:"tools"`
		} `json:"result"`
	}
	if err := json.Unmarshal(payload, &env); err != nil {
		return nil, err
	}
	c.mu.Lock()
	c.tools = map[string]bool{}
	for _, t := range env.Result.Tools {
		if name, ok := t["name"].(string); ok {
			c.tools[name] = true
		}
	}
	c.mu.Unlock()
	return env.Result.Tools, nil
}

// has reports whether name is one of the cached upstream tools.
func (c *litellmMCPClient) has(name string) bool {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.tools[name]
}

// call forwards one tools/call request (the raw NDJSON line) and returns the
// gateway's JSON-RPC response envelope (id-preserving: the request is sent
// verbatim).
func (c *litellmMCPClient) call(raw []byte) ([]byte, error) {
	return c.send(json.RawMessage(raw))
}

// mcpConf is the bridge's resolved config: the agent-tools endpoint plus the
// optional capability-runner coords (aligned comma lists — one entry per
// runner). env vars take precedence; the pod bootstrap's config file is the
// authoritative source (buzz-acp spawns the bridge and reads that file, so
// env alone is not reliable).
type mcpConf struct {
	URL, Pubkey string
	Runners     []runnerCoords
	// MCPURL + MCPKey wire the LiteLLM /mcp upstream (the agent's MCP-only
	// gateway key grants the capability tools). Empty = no upstream.
	MCPURL, MCPKey string
}

// readMCPConfig resolves the bridge config: env vars first, else the config
// file the pod bootstrap writes (space/newline-separated key=value). Runner
// keys are read the same way, so a department pod gets exec/list even when the
// harness does not forward the pod env. The old singular runner_* keys parse
// as a one-entry list.
func readMCPConfig() (mcpConf, error) {
	c := mcpConf{
		URL:    os.Getenv("FREEHOLD_AGENT_TOOLS_URL"),
		Pubkey: os.Getenv("FREEHOLD_AGENT_TOOLS_PUBKEY"),
		MCPURL: os.Getenv("FREEHOLD_MCP_URL"),
		MCPKey: os.Getenv("FREEHOLD_MCP_KEY"),
	}
	if urls := firstNonBlank(os.Getenv("FREEHOLD_RUNNER_URLS"), os.Getenv("FREEHOLD_RUNNER_URL")); urls != "" {
		c.Runners = parseRunnerLists(
			urls,
			firstNonBlank(os.Getenv("FREEHOLD_RUNNER_PUBKEYS"), os.Getenv("FREEHOLD_RUNNER_PUBKEY")),
			firstNonBlank(os.Getenv("FREEHOLD_RUNNER_TARGETS"), os.Getenv("FREEHOLD_RUNNER_TARGET")),
			firstNonBlank(os.Getenv("FREEHOLD_RUNNER_SECRETS"), os.Getenv("FREEHOLD_RUNNER_SECRET")),
		)
	}
	set := func(k, v string) {
		switch k {
		case "url":
			if c.URL == "" {
				c.URL = v
			}
		case "pubkey":
			if c.Pubkey == "" {
				c.Pubkey = v
			}
		case "mcp_url":
			if c.MCPURL == "" {
				c.MCPURL = v
			}
		case "mcp_key":
			if c.MCPKey == "" {
				c.MCPKey = v
			}
		case "runner_urls", "runner_url":
			// Seed (or reset) the runner list with the url column; the other
			// columns fill as their conf keys arrive.
			c.Runners = parseRunnerLists(v, "", "", "")
			c.Runners = fillRunnersFrom(c.Runners, nil, nil, nil)
		case "runner_pubkeys", "runner_pubkey":
			c.Runners = fillRunnersFrom(c.Runners, strings.Split(v, ","), nil, nil)
		case "runner_targets", "runner_target":
			c.Runners = fillRunnersFrom(c.Runners, nil, strings.Split(v, ","), nil)
		case "runner_secrets", "runner_secret":
			c.Runners = fillRunnersFrom(c.Runners, nil, nil, strings.Split(v, ","))
		}
	}
	paths := []string{os.Getenv("FREEHOLD_AGENT_TOOLS_CONF"), "/tmp/freehold-agent-tools.conf", "/usr/local/etc/freehold-agent-tools.conf"}
	for _, path := range paths {
		if path == "" {
			continue
		}
		raw, rerr := os.ReadFile(path)
		if rerr != nil {
			continue
		}
		for _, tok := range strings.Fields(string(raw)) {
			if k, v, ok := strings.Cut(tok, "="); ok {
				set(strings.TrimSpace(k), strings.TrimSpace(v))
			}
		}
	}
	if c.URL == "" || c.Pubkey == "" {
		return mcpConf{}, fmt.Errorf("freehold-agent-tools mcp needs FREEHOLD_AGENT_TOOLS_URL + PUBKEY (env or a config file)")
	}
	return c, nil
}

// parseRunnerLists renders aligned comma lists into runner coords. An empty
// secrets list defaults each entry's secret to its target name (the provision
// convention ties the two together). An entry survives on its URL alone so the
// conf file's sequential fill (urls first, then pubkeys/targets/secrets) can
// complete it — cmdMCP validates the full set before advertising exec.
func parseRunnerLists(urls, pubs, targets, secrets string) []runnerCoords {
	u := splitCSV(urls)
	p := splitCSV(pubs)
	t := splitCSV(targets)
	s := splitCSV(secrets)
	out := make([]runnerCoords, 0, len(u))
	for i := range u {
		if u[i] == "" {
			continue
		}
		rc := runnerCoords{url: u[i]}
		if i < len(p) {
			rc.pub = p[i]
		}
		if i < len(t) {
			rc.target = t[i]
		}
		rc.secret = firstNonBlank(listAt(s, i), rc.target)
		out = append(out, rc)
	}
	return out
}

// fillRunnersFrom backfills a coordinate column into a runner list (the conf
// file's keys arrive one at a time). A parsed singular url (no other columns
// yet) grows columns as they land.
func fillRunnersFrom(existing []runnerCoords, pubs, targets, secrets []string) []runnerCoords {
	n := len(existing)
	if len(pubs) > n {
		n = len(pubs)
	}
	if len(targets) > n {
		n = len(targets)
	}
	if len(secrets) > n {
		n = len(secrets)
	}
	out := make([]runnerCoords, n)
	copy(out, existing)
	for i := range out {
		if i < len(pubs) && pubs[i] != "" {
			out[i].pub = pubs[i]
		}
		if i < len(targets) && targets[i] != "" {
			out[i].target = targets[i]
		}
		if i < len(secrets) && secrets[i] != "" {
			out[i].secret = secrets[i]
		} else if out[i].secret == "" {
			out[i].secret = out[i].target
		}
	}
	return out
}

func splitCSV(s string) []string {
	if s == "" {
		return nil
	}
	parts := strings.Split(s, ",")
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	return parts
}

func listAt(list []string, i int) string {
	if i < len(list) {
		return list[i]
	}
	return ""
}

func firstNonBlank(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}

func cmdMCP(args []string) {
	// Bridge diagnostics land in a world-writable file inside the pod (stderr
	// from a buzz-acp-spawned MCP server isn't surfaced to the container log).
	logFile := "/tmp/freehold-agent-tools.log"
	if f, err := os.OpenFile(logFile, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o600); err == nil {
		defer f.Close()
		fmt.Fprintf(f, "%s mcp start args=%v\n", time.Now().Format(time.RFC3339), args)
		// tee errors into the file
		bridgeLog = f
	}
	devCmd := envOr("FREEHOLD_DEV_MCP", "/usr/local/bin/buzz-dev-mcp")
	conf, err := readMCPConfig()
	if err != nil {
		logNsec("mcp: " + err.Error())
		os.Exit(1)
	}
	// The pod-side half of the audience-drift diagnosis: what this bridge
	// signs as the agent-tools audience, next to the server's own boot log —
	// two different values here IS the "-32001 signature does not verify" bug.
	logBridge("mcp: agent-tools " + conf.URL + " (audience " + conf.Pubkey + ")")
	// buzz-acp injects the agent's nsec into the MCP server env as
	// BUZZ_PRIVATE_KEY (bech32 nsec1).
	nsec := os.Getenv("BUZZ_PRIVATE_KEY")
	if nsec == "" {
		logNsec("mcp: no BUZZ_PRIVATE_KEY env (buzz-acp must inject the agent nsec)")
		os.Exit(1)
	}
	secret, err := crypto.NsecToSecret(strings.TrimSpace(nsec))
	if err != nil {
		logNsec("mcp: bad BUZZ_PRIVATE_KEY: " + err.Error())
		os.Exit(1)
	}
	caller, err := crypto.PubkeyFromSecret(secret[:])
	if err != nil {
		logNsec("mcp: " + err.Error())
		os.Exit(1)
	}
	// A department pod carries its capability runners' coords (config file or
	// env); the CPA and custom pods carry none, so no exec is advertised.
	byTarget := map[string]*runnerCoords{}
	for i := range conf.Runners {
		byTarget[conf.Runners[i].target] = &conf.Runners[i]
	}
	b := &mcpBridge{
		devCmd:        devCmd,
		agentToolsURL: strings.TrimSuffix(conf.URL, "/"),
		agentToolsPub: conf.Pubkey,
		secret:        secret,
		callerPubkey:  caller,
		hc:            &http.Client{Timeout: 60 * time.Second},
		runners:       conf.Runners,
		byTarget:      byTarget,
	}
	if len(b.runners) > 0 {
		for _, r := range b.runners {
			if r.url == "" || r.pub == "" || r.target == "" {
				logNsec("mcp: runner coord missing url/pubkey/target — exec disabled")
				b.runners, b.byTarget = nil, map[string]*runnerCoords{}
				break
			}
		}
	}
	if len(b.runners) > 0 {
		logBridge("mcp: capability runners wired", strings.Join(b.targetNames(), ","))
	}
	// The LiteLLM /mcp upstream: the agent's MCP-only key grants the
	// capability tools (empty until a capability is granted — a valid,
	// default-deny state). Its absence degrades to local tools only.
	if conf.MCPURL != "" && conf.MCPKey != "" {
		b.upstream = newLitellmMCPClient(conf.MCPURL, conf.MCPKey)
		logBridge("mcp: litellm upstream " + conf.MCPURL)
	}
	if err := runBridge(os.Stdin, os.Stdout, b); err != nil {
		logBridge("runbridge: " + err.Error())
		logNsec("mcp: " + err.Error())
		os.Exit(1)
	}
	logBridge("mcp: clean exit")
}

// bridgeLog is an optional diagnostics sink inside the pod (nil = stderr only).
var bridgeLog *os.File

// logBridge writes a line to the pod-side bridge log (best-effort).
func logBridge(v ...interface{}) {
	if bridgeLog != nil {
		fmt.Fprintln(bridgeLog, append([]interface{}{time.Now().Format(time.RFC3339)}, v...)...)
	}
}

// trunc keeps a short diagnostic prefix of a line.
func trunc(b []byte) string { return truncN(b, 120) }

// truncN is trunc with an explicit cap (the route-failure path logs the full
// call shape so a dropped field is SEEN, not inferred).
func truncN(b []byte, cap int) string {
	s := strings.ReplaceAll(string(b), "\n", "\\n")
	if len(s) > cap {
		s = s[:cap] + "…"
	}
	return s
}

// logNsec mirrors log.Print but named to avoid a clash.
func logNsec(v ...interface{}) { fmt.Fprintln(os.Stderr, v...) }

func envOr(k, def string) string {
	if v := os.Getenv(k); v != "" {
		return v
	}
	return def
}

// firstNonEmpty returns the first non-blank of its arguments.
func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return strings.TrimSpace(v)
		}
	}
	return ""
}
