package cpbuild

import (
	"bytes"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"crypto/rand"

	cert "freehold/platform/services/certificates/letsencrypt"

	"freehold/contract/config"
	"freehold/contract/crypto"
	"freehold/contract/litellm"
	"freehold/contract/wire"
	"freehold/control-plane/api/agent"
	"freehold/control-plane/api/agenttools"
	"freehold/control-plane/secret-management"
	"freehold/control-plane/state"
	"freehold/platform/provisioning/stages"
)

// Capability runners: the unit of grant is the RUNNER — one runner per
// capability, named <target>-<protocol>-<identity> (target = the box/service
// it reaches, protocol = ssh|api|local matching the connector class,
// identity = the credential level). A department holds a grant = a roster
// membership on each runner its role needs; several departments share a
// runner only when the capability is identical (pve-ssh-root). Each runner is
// its own relay channel (the audit stream) and re-reads its relay-signed
// 39002 roster per call, so a grant/revoke lands live. A department's pod
// reaches its runners directly (signed as the agent's own nsec, audience =
// runner pubkey); the CPA and custom agents hold no runner coords and never
// see exec.
type capabilityRunner struct {
	// name is the runner/target/secret name (the provision convention ties
	// all three together) — capability-named, never consumer-named.
	name string
	// kind is the connector kind (TargetMeta.kind): ssh, or an api-class
	// kind (kubernetes/litellm/cloudflare) whose exec runs locally with the
	// credential + address injected as env, or local (the runner's own host).
	kind string
	// port is the runner's MCP bind port on the CP LXC (the pod dials
	// http://<cpIP>:<port>).
	port int
	// rosters are the departments granted onto this runner.
	rosters []string
	// orgWide marks a door EVERY agent holds (custom agents included): the
	// operator's policy for a shared, audited surface (the browser pool) —
	// the audit is the containment, not the roster. An org-wide door still
	// names its OWNING department in rosters (the pool's health is AI's);
	// the coords + channel grant reach every registered agent at stage and
	// every new agent at create.
	orgWide bool
	// kubernetes doors only: the SA-token Secret (declared in doors.tf) the
	// token is read back from, re-sealed every build (a k3s rebuild rotates
	// the CA, so a stale token would fail closed).
	tokenSecret string
	tokenNS     string
	// dns-provider doors only: the zone served + the stored provider env
	// (the credential fields seal as extra named secrets).
	dnsZone string
	dnsEnv  map[string]string
	// kube-slot doors only (dynamic, kind=kubernetes): the slot's namespace
	// + its optional ResourceQuota. The record IS the spec — the build
	// re-creates the slot from it every rebuild (the same role doors.tf plays
	// for the static kube doors; a k3s rebuild wipes the cluster).
	ns    string
	quota string
	// addr overrides the ssh target address (dynamic runners: the operator's
	// box, not the PVE host the co-located runner owns).
	addr string
	// dynamic marks an agent-provisioned runner (a state CapabilityRecord):
	// adopt-only on rebuild — its credential came from the operator, there is
	// no build-time source to re-seal from, and the ssh pubkey is installed on
	// the TARGET box (by the operator), never on the PVE host.
	dynamic bool
	// selfHosted marks a runner RESIDENT on its own target (the runner-client
	// enroll flow): the CP holds no identity, ships no package, and starts no
	// unit — the target runs its own process; the rebuild only re-syncs the
	// channel + rosters and records the coords.
	selfHosted bool
	// host is a self-hosted runner's LAN address — pod coords dial it instead
	// of the CP IP.
	host string
	// probe is the door's parameterized verify arm ("<METHOD> <path> [auth]
	// [want]") + optional literal body — shipped in the package's TargetMeta
	// so the runner's self-check is data, not code. Empty = legacy (the
	// runner's built-in kind match).
	probe     string
	probeBody string
}

// kubernetesVersion is the kubectl build installed on the CP LXC (the kube
// doors' exec target) — matches the k3s pin in terraform/scripts/k3s-bringup.sh.
const kubernetesVersion = "v1.36.4"

// cloudflareAPIBase is the cloudflare API v4 root (the door's address env).
const cloudflareAPIBase = "https://api.cloudflare.com/client/v4"

// kubernetesProbe is the kube doors' verify arm: a SelfSubjectReview — 201
// proves BOTH reachability and that the door's token survived a CA rotation.
// "insecure" composes curl -k: the k3s CA is not trusted on the CP guest.
const kubernetesProbe = "POST /apis/authentication.k8s.io/v1/selfsubjectreviews bearer 201 insecure"
const kubernetesProbeBody = `{"apiVersion":"authentication.k8s.io/v1","kind":"SelfSubjectReview"}`

// capabilityRunners is the static capability-runner table. Dynamic entries
// (one cloudflare-api-<domain> runner per stored DNS zone, and one runner per
// agent-provisioned CapabilityRecord) are appended from the CP's state at
// staging.
func capabilityRunners() []capabilityRunner {
	return []capabilityRunner{
		{name: "pve-ssh-root", kind: "ssh", port: 8791,
			rosters: []string{"network", "compute", "data"}},
		{name: "kube-api-root", kind: "kubernetes", port: 8792,
			rosters: []string{"compute"}, tokenSecret: "compute-door-token", tokenNS: "kube-system",
			probe: kubernetesProbe, probeBody: kubernetesProbeBody},
		{name: "kube-api-caddysa", kind: "kubernetes", port: 8793,
			rosters: []string{"network"}, tokenSecret: "caddy-door-token", tokenNS: "caddy",
			probe: kubernetesProbe, probeBody: kubernetesProbeBody},
		{name: "kube-api-litellmsa", kind: "kubernetes", port: 8794,
			rosters: []string{"ai"}, tokenSecret: "litellm-door-token", tokenNS: "litellm",
			probe: kubernetesProbe, probeBody: kubernetesProbeBody},
		{name: "litellm-api-admin", kind: "litellm", port: 8795,
			rosters: []string{"ai"}, probe: "GET /health/liveliness bearer"},
		{name: "browser-pool", kind: "browser", port: 8799,
			rosters: []string{"ai"}, orgWide: true, probe: "GET /meta bearer 200"},
		{name: "dnsmasq-local-root", kind: "local", port: 8796,
			rosters: []string{"network"}},
		// cp-local-root: local exec ON the cp guest as root, for the data
		// department's verbs (freehold snapshot/export run there — the verb
		// surface deploy-cp ships to /srv/data/cp/bin). Same kind as
		// dnsmasq-local-root: the door IS this guest.
		{name: "cp-local-root", kind: "local", port: 8797,
			rosters: []string{"data"}},
	}
}

// cloudflareRunnerPort is where the dynamic per-zone runners start, after the
// static table's highest port. Agent-provisioned capability records start
// above it (dynamicRunnerPortBase) so the two derivation paths never collide.
// The derivation also skips any occupied port (occupiedPorts), so the static
// table can grow past this base without a collision.
const cloudflareRunnerPort = 8798

// dynamicRunnerPortBase is where agent-provisioned capability records start
// (the per-zone DNS doors occupy at most the cp+relay slots above 8796).
const dynamicRunnerPortBase = 8800

// relayDialURL is the relay origin to DIAL from inside the CP guest: the
// community hostname on :3000 (the CP resolver maps it to the relay guest), so
// the request Host matches the community. Falls back to the recorded RelayURL.
func (s *Spec) relayDialURL() string {
	// The relay GUEST's raw IP when known: the runner dials it directly — no
	// DNS dependency. The NAME resolves (via the resolver's edge answer) to
	// the k3s node, whose :3000 refuses — the relay's raw port lives only on
	// the relay guest (the edge fronts it on 443). The canonical URL the
	// runner SIGNS rides --relay-auth-url regardless.
	if s.RelayIP != "" {
		return "http://" + s.RelayIP + ":3000"
	}
	if s.RelayHost != "" {
		return "http://" + s.RelayHost + ":3000"
	}
	return s.RelayURL
}

// relaySignURL is the relay's CANONICAL URL for NIP-98 signing (public https).
func (s *Spec) relaySignURL() string {
	if s.RelayAuthURL != "" {
		return s.RelayAuthURL
	}
	if s.RelayHost != "" {
		return "https://" + s.RelayHost
	}
	return s.RelayURL
}

// consoleStateDir is the CP's console state dir (the home of state.json, the
// runner records, and console/identity.json) — derived in either executor:
// agent-tools state `/srv/data/cp/agent-tools` and console state
// `/srv/data/cp/control-plane` both resolve to `/srv/data/cp/control-plane`.
func (s *Spec) consoleStateDir() string {
	_, dir := s.cpGuestDirs()
	return dir
}

// stageDepartmentRunners provisions/starts every capability runner and records
// the pod-facing coords per department. Idempotent + rebuild-safe: an existing
// runner package is adopted (identity preserved), ssh keys are re-authorized
// only when absent, rotating credentials (kube tokens, API keys) are re-sealed
// every build, and relay channels re-sync. A no-op without relay +
// co-located-runner wiring.
func (s *Spec) stageDepartmentRunners() error {
	if s.CpLxc == 0 || s.CpIP == "" || s.RelayHost == "" || s.RunnerTarget == "" {
		return nil
	}
	// The doors' roster reads filter the relay's kind-13534 list by its
	// signing pubkey — without it every grant query fails closed. A world
	// whose coords were rendered BEFORE the relay existed (every fresh
	// install: the key is captured at the build tail, but the console binds
	// its coords at serve start) carries an empty RelayPK here; resolve the
	// key in-guest now rather than silently staging nothing while the build
	// reports the runners reconciled.
	if s.RelayPK == "" {
		pk, perr := s.resolveRelaySigningPubkey()
		if perr != nil || pk == "" {
			return fmt.Errorf("department runners: the world coords carry no relay_pubkey and the relay's signing key is unreadable in-guest (%v) — ensure the relay is up and re-run the build (the in-guest read resolves it), or record relay_pubkey in the profile config and run `freehold update` (the console binds its coords at serve start)", perr)
		}
		s.RelayPK = pk
	}
	cpState := s.consoleStateDir()
	store, err := state.Open(cpState)
	if err != nil {
		return fmt.Errorf("open CP state: %w", err)
	}
	coloc, ok := store.GetSecret(s.RunnerTarget)
	if !ok || coloc.Address == "" {
		return fmt.Errorf("department runners: co-located runner %q address not recorded", s.RunnerTarget)
	}
	runners := capabilityRunners()
	runners = append(runners, s.cloudflareRunners(store)...)
	runners = append(runners, dynamicRunners(store)...)
	needKube := false
	for _, r := range runners {
		if r.kind == "kubernetes" {
			needKube = true
		}
	}
	if needKube {
		if err := s.ensureKubectl(); err != nil {
			return fmt.Errorf("kubectl for the kube doors: %w", err)
		}
	}
	for _, r := range runners {
		if err := s.ensureCapabilityRunner(store, cpState, r, coloc.Address); err != nil {
			// The shared host runner must never silently die (Data's live
			// grant rides it); every other door waits loudly for its source
			// (a DNS credential not yet handed off, the services phase not
			// yet up) — the next build lights it.
			if r.name == "pve-ssh-root" {
				return fmt.Errorf("capability runner %s: %w", r.name, err)
			}
			fmt.Fprintf(os.Stderr, "capability runners: %s not staged: %v (the door waits for its source)\n", r.name, err)
			continue
		}
	}
	// Retired runners (renames keep the capability name, drop the
	// consumer-named one) die here — after the replacement is staged, so a
	// department never loses exec across the build.
	s.retireRunner(store, "data-pve")
	return nil
}

// resolveRelaySigningPubkey reads the relay's signing secret IN the relay
// guest (through the co-located runner, the same transport every door stage
// rides) and derives its pubkey — the deterministic source the box's
// relaySigningPubkey uses at deploy-cp, run CP-side so a world whose coords
// predate the relay's key still stages its doors on the next build. The
// secret never leaves the relay guest; only the derived pubkey is returned.
func (s *Spec) resolveRelaySigningPubkey() (string, error) {
	if s.RelayLxc == 0 {
		return "", fmt.Errorf("no relay guest recorded")
	}
	out, err := s.runOut(fmt.Sprintf(
		`pct exec %d -- sh -c "sed -n 's/^BUZZ_RELAY_PRIVATE_KEY=//p' %s/.env 2>/dev/null"`,
		s.RelayLxc, stages.RelayComposeDir), 30)
	if err != nil {
		return "", err
	}
	secret := strings.TrimSpace(out)
	raw, derr := hex.DecodeString(secret)
	if derr != nil || len(raw) != 32 {
		return "", fmt.Errorf("the relay compose .env carries no 32-byte hex BUZZ_RELAY_PRIVATE_KEY")
	}
	pk, kerr := crypto.PubkeyFromSecret(raw)
	if kerr != nil {
		return "", kerr
	}
	return pk, nil
}

// cloudflareRunners derives one cloudflare-api-<domain> runner per DISTINCT
// DNS zone with a stored credential (the CP's own slots: cp, then relay).
// Skipped (loud, not fatal) when no credential has been handed off yet — the
// door waits for `freehold build` to hand it off. kind = the record's provider
// (a non-cloudflare provider probes red until its status arm exists). Ports
// skip anything an agent-provisioned capability record already holds.
func (s *Spec) cloudflareRunners(store *state.StateStore) []capabilityRunner {
	var out []capabilityRunner
	port := cloudflareRunnerPort
	occupied := occupiedPorts(store)
	seen := map[string]bool{}
	for _, slot := range []string{"cp", "relay"} {
		host := s.CpHost
		if slot == "relay" {
			host = s.RelayHost
		}
		zone := zoneOf(host)
		if zone == "" || seen[zone] {
			continue
		}
		provider, env, err := s.dnsCredFromStore(slot)
		if err != nil {
			fmt.Fprintf(os.Stderr, "capability runners: no %s DNS credential yet — the %s door waits for hand-off\n", slot, zone)
			continue
		}
		if provider == cert.ManualProviderName || len(env) == 0 {
			// Manual DNS has no API to put behind a door (and an empty env map
			// cannot open one): the zone's records are the operator's hands.
			continue
		}
		seen[zone] = true
		for occupied[port] {
			port++
		}
		r := capabilityRunner{
			name:    "cloudflare-api-" + strings.ReplaceAll(zone, ".", "-"),
			kind:    strings.ToLower(provider),
			port:    port,
			rosters: []string{"network"},
			dnsZone: zone,
			dnsEnv:  env,
		}
		if r.kind == "cloudflare" {
			r.probe = "GET /user/tokens/verify bearer"
		}
		out = append(out, r)
		port++
	}
	return out
}

// dynamicRunners maps the state store's capability records (the
// provision_runner flow's agent-provisioned runners) onto the staging table.
func dynamicRunners(store *state.StateStore) []capabilityRunner {
	var out []capabilityRunner
	for name, rec := range store.Capabilities() {
		rosters := append([]string(nil), rec.Rosters...)
		r := capabilityRunner{
			name: name, kind: rec.Kind, port: rec.Port,
			rosters: rosters, addr: rec.Address, dynamic: true,
			selfHosted: rec.SelfHosted(), host: rec.Host,
			ns: rec.NS, quota: rec.Quota,
		}
		if rec.Kind == "kubernetes" && rec.NS != "" {
			// A kube record that CARRIES a slot is a kube slot (the
			// agent-provisioned flow is the only writer of NS): its derived
			// coords match a static door's. An operator-provisioned
			// kubernetes door (console-filled token, no slot spec) keeps the
			// adopt-only path — its credential has no build-time source.
			r.tokenSecret = kubeDoorToken(rec.NS)
			r.tokenNS = rec.NS
			r.probe = kubernetesProbe
			r.probeBody = kubernetesProbeBody
		}
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].name < out[j].name })
	return out
}

// occupiedPorts collects every port the capability-runner table can bind: the
// static runners, the agent-provisioned records (fixed at creation), and the
// per-zone DNS doors' derivation base. A new record allocates above all of
// them so pod env coords stay stable across rebuilds.
func occupiedPorts(store *state.StateStore) map[int]bool {
	occupied := map[int]bool{}
	for _, r := range capabilityRunners() {
		occupied[r.port] = true
	}
	for _, rec := range store.Capabilities() {
		occupied[rec.Port] = true
	}
	return occupied
}

// NextCapabilityPort returns the first free MCP port above
// dynamicRunnerPortBase, skipping every port the capability-runner table can
// bind: the static runners, the recorded capabilities, and the per-zone DNS
// doors (derived — with enough zones their ports climb toward the dynamic
// base). Shared by the agent flow AND the console's rosters path, so both
// allocators always agree.
func (s *Spec) NextCapabilityPort(store *state.StateStore) int {
	occupied := occupiedPorts(store)
	for _, r := range s.cloudflareRunners(store) {
		occupied[r.port] = true
	}
	port := dynamicRunnerPortBase
	for occupied[port] {
		port++
	}
	return port
}

// OccupiedCapabilityPorts exposes the recorded+static port set for surfaces
// without a build Spec (the console's fallback allocator).
func OccupiedCapabilityPorts(store *state.StateStore) map[int]bool {
	return occupiedPorts(store)
}

// zoneOf returns a host's registrable zone: everything after the first label
// ("cp.example.com" -> "example.com"). "" for a bare host.
func zoneOf(host string) string {
	if i := strings.Index(host, "."); i >= 0 && i < len(host)-1 {
		return host[i+1:]
	}
	return ""
}

// ensureCapabilityRunner brings one capability runner up and records its coords
// for every rostered department. hostAddr is `root@<host>` — the same PVE box
// the co-located runner owns.
func (s *Spec) ensureCapabilityRunner(store *state.StateStore, cpState string, r capabilityRunner, hostAddr string) error {
	pkgDir := filepath.Join(cpState, "runner", r.name)
	rec, exists := store.GetRunner(r.name)
	if !exists {
		if r.dynamic {
			// An agent-provisioned runner whose record lost its runner row:
			// fail loudly. For a CP-guest door the credential came from the
			// operator and cannot be re-derived; for a self-hosted one the
			// identity lives on the target — re-enroll it there.
			if r.selfHosted {
				return fmt.Errorf("capability record %s is self-hosted but has no runner row — re-enroll it on the target (`runner enroll` + provision_runner hosted=self)", r.name)
			}
			return fmt.Errorf("capability record %s has no runner package — re-provision it (the credential is not re-derivable)", r.name)
		}
		c, err := s.runnerCredential(r, hostAddr)
		if err != nil {
			return err
		}
		res, err := provisioner.ProvisionRunner(store, &provisioner.ProvisionRequest{
			Name: r.name, Kind: r.kind, Address: c.addr, Secret: c.secret, RunnerDir: pkgDir,
			Probe: r.probe, ProbeBody: r.probeBody,
		})
		if err != nil {
			return fmt.Errorf("provision: %w", err)
		}
		rec = state.RunnerRecord{NostrPubkey: res.NostrPubkey, EncPubkey: res.EncPubkey, PackageDir: res.PackageDir}
		for _, name := range sortedNames(c.extras) {
			if _, err := provisioner.AddSecret(store, r.name, name, c.extras[name]); err != nil {
				return fmt.Errorf("seal extra %s: %w", name, err)
			}
		}
		// A dynamic ssh door's pubkey is installed on the TARGET box by the
		// operator (the provision flow hands the line back) — never appended to
		// the PVE host's authorized_keys.
		if r.kind == "ssh" && !r.dynamic {
			if err := s.authorizeHostKey(c.pubLine, r.name); err != nil {
				return err
			}
		}
	} else if r.dynamic {
		if r.kind == "kubernetes" && r.ns != "" {
			// A kube SLOT's record IS its build-time source: the build
			// re-creates the slot from the record (the same role doors.tf
			// plays for the static kube doors — a k3s rebuild wipes the
			// cluster AND rotates the CA) and re-seals the fresh token.
			// Adopt-only would strand the door on a dead CA. An operator-
			// provisioned kubernetes door (no ns) keeps the adopt-only path
			// below — its token has no build-time source to re-seal from.
			if err := s.applyKubeSlot(r.ns, r.quota); err != nil {
				return err
			}
			if err := s.reSealRotating(store, pkgDir, r, hostAddr); err != nil {
				return err
			}
		} else {
			// Adopt-only: the record is the spec, the package holds the
			// operator's credential, and no build-time source exists to
			// re-seal from. The channel sync + (re)start below are the
			// re-assert. A self-hosted runner has no package here at all —
			// its identity lives on the target; the sync below re-asserts its
			// rosters the same way.
		}
	} else {
		// ssh credentials are the runner's identity — stable; re-authorize the
		// SAME key if the host lost it. Everything else rotates (a k3s rebuild
		// rotates the CA; API keys are re-read from their source), so re-seal
		// every build — the runner restarts below and loads them. AddSecret
		// re-ships the whole package (targets + grants preserved).
		if r.kind == "ssh" {
			pubLine, err := departmentRunnerPubLine(pkgDir, r.name)
			if err != nil {
				return err
			}
			if err := s.authorizeHostKey(pubLine, r.name); err != nil {
				return err
			}
		} else {
			if err := s.reSealRotating(store, pkgDir, r, hostAddr); err != nil {
				return err
			}
		}
	}
	// The runner is a private NIP-29 channel; membership is the live grant.
	if err := provisioner.SyncRunnerChannel(store, s.relayDialURL(), s.relaySignURL(), r.name, cpState); err != nil {
		return fmt.Errorf("sync relay channel: %w", err)
	}
	// A relay-mode runner must be a relay COMMUNITY member to read its roster
	// (else the grant query 403s relay_membership_required and fails closed).
	if err := s.addRelayCommunityMember(rec.NostrPubkey); err != nil {
		return fmt.Errorf("relay community membership: %w", err)
	}
	// A SELF-HOSTED runner runs its own unit on its own target — the CP
	// starts nothing (the enroll flow / the owning agent did); the rebuild
	// only re-asserted its channel + rosters above.
	if !r.selfHosted {
		if err := s.startCapabilityRunner(r, pkgDir); err != nil {
			return fmt.Errorf("start runner: %w", err)
		}
	}
	if s.DepartmentRunners == nil {
		s.DepartmentRunners = map[string][]agent.RunnerCoords{}
	}
	// A self-hosted runner's pods dial the TARGET's LAN address, not the CP
	// IP (the record carries the host) — gated on the mode, never on the
	// field being merely non-empty.
	dialHost := s.CpIP
	if r.selfHosted && r.host != "" {
		dialHost = r.host
	}
	coords := agent.RunnerCoords{
		URL:    fmt.Sprintf("http://%s:%d", dialHost, r.port),
		Pubkey: rec.NostrPubkey,
		Target: r.name,
		Secret: r.name,
	}
	for _, dept := range r.rosters {
		s.DepartmentRunners[dept] = append(s.DepartmentRunners[dept], coords)
	}
	if r.orgWide {
		// Every registered agent holds an org-wide door (the coords the pod
		// re-apply consumes + the channel grant the reconcile's per-agent
		// grantDepartmentRunner makes live).
		reg, err := agenttools.OpenRegistry(filepath.Join(s.agentToolsRoot(), "registry.json"))
		if err != nil {
			return fmt.Errorf("org-wide %s: open agent registry: %w", r.name, err)
		}
		rows, err := reg.Agents()
		if err != nil {
			return fmt.Errorf("org-wide %s: list agents: %w", r.name, err)
		}
		for _, a := range rows {
			if a.Name == "" {
				continue
			}
			if !containsCoords(s.DepartmentRunners[a.Name], coords) {
				s.DepartmentRunners[a.Name] = append(s.DepartmentRunners[a.Name], coords)
			}
		}
	}
	return nil
}

// containsCoords reports whether coords already holds a matching runner entry
// (same target + pubkey) — the dedupe for a runner reaching one agent through
// TWO paths (its department roster AND org-wide).
func containsCoords(coords []agent.RunnerCoords, c agent.RunnerCoords) bool {
	for _, x := range coords {
		if x.Target == c.Target && x.Pubkey == c.Pubkey {
			return true
		}
	}
	return false
}

// reSealRotating is the build-time re-seal for every rotating-credential door
// (non-ssh): the credential is sourced fresh (kube tokens from the cluster,
// API keys from their source) and sealed again — the runner restarts below
// and loads it. Extracted so the static table and dynamic kube slots share
// the exact path.
func (s *Spec) reSealRotating(store *state.StateStore, pkgDir string, r capabilityRunner, hostAddr string) error {
	c, err := s.runnerCredential(r, hostAddr)
	if err != nil {
		return err
	}
	// Preserve the primary record's kind/address (AddSecret stamps
	// "extra"); the package is the truth, the record mirrors it.
	before, _ := store.GetSecret(r.name)
	if _, err := provisioner.AddSecret(store, r.name, r.name, c.secret); err != nil {
		return fmt.Errorf("re-seal credential: %w", err)
	}
	if rec, ok := store.GetSecret(r.name); ok {
		rec.Kind = before.Kind
		rec.Address = c.addr
		if r.probe != "" && rec.Probe != r.probe {
			// The table is the operator's truth: a door predating the
			// parameterized probe (or a moved arm) re-stamps on build.
			rec.Probe = r.probe
			rec.ProbeBody = r.probeBody
			if err := setTargetProbe(store, r.name, r.probe, r.probeBody); err != nil {
				return fmt.Errorf("stage %s verify arm: %w", r.name, err)
			}
		}
		store.InsertSecret(r.name, rec)
		if err := store.Save(); err != nil {
			return err
		}
	}
	if c.addr != pkgTargetAddr(pkgDir, r.name) {
		if err := setTargetAddress(store, r.name, c.addr); err != nil {
			return fmt.Errorf("move target address: %w", err)
		}
	}
	for _, name := range sortedNames(c.extras) {
		if _, err := provisioner.AddSecret(store, r.name, name, c.extras[name]); err != nil {
			return fmt.Errorf("re-seal extra %s: %w", name, err)
		}
	}
	return nil
}

// runnerCred is a capability runner's resolved credential material.
type runnerCred struct {
	addr    string
	secret  []byte
	extras  map[string][]byte
	pubLine string // ssh only: the authorized_keys line for the fresh keypair
}

// runnerCredential resolves a runner's target address + credential + extra
// named secrets for its kind, SOURCING them fresh on every call (the kube
// tokens and API keys are re-read from where they live; only the ssh keypair
// is minted once and then stable).
func (s *Spec) runnerCredential(r capabilityRunner, hostAddr string) (runnerCred, error) {
	switch r.kind {
	case "ssh":
		addr := hostAddr
		if r.addr != "" {
			addr = r.addr
		}
		// The authorized_keys comment carries the world so keys from several
		// worlds on one host stay tell-apart-able (freehold-<name>-<runner>).
		comment := r.name
		if s.Name != "" {
			comment = "freehold-" + s.Name + "-" + r.name
		}
		priv, pub, err := crypto.GenerateSSHKeypair(comment)
		if err != nil {
			return runnerCred{}, fmt.Errorf("generate ssh keypair: %w", err)
		}
		return runnerCred{addr: addr, secret: priv, pubLine: pub}, nil
	case "kubernetes":
		token, err := s.doorToken(r.tokenSecret, r.tokenNS)
		if err != nil {
			return runnerCred{}, err
		}
		addr := "https://" + config.StripCIDR(s.ProxyIP) + ":6443"
		if r.addr != "" {
			// A dynamic kube slot's recorded address wins (a remote-cluster
			// door states its own endpoint; a same-cluster one derives the
			// gateway route).
			addr = r.addr
		}
		return runnerCred{addr: addr, secret: token}, nil
	case "litellm":
		master, provider, _, _, err := s.litellmDoorKeys()
		if err != nil {
			return runnerCred{}, err
		}
		return runnerCred{
			addr:   strings.TrimSuffix(s.LitellmBaseURL, "/v1"),
			secret: master,
			extras: map[string][]byte{"provider-key": provider},
		}, nil
	case "local":
		// The credential is a placeholder by convention (secret name = runner
		// name); the door IS the runner's own host.
		return runnerCred{secret: []byte("local")}, nil
	case "browser":
		// The browser pool: browserless's LAN NodePort on the k3s node (the
		// litellm 31400 pattern). The credential is the pool's shared token,
		// minted once into the CP's browser store — the deployment's TOKEN
		// env (via the tf secret mapping) and the door's credential read the
		// SAME value, so they never drift. The AUDIT is the door: every agent
		// exec names agent/session in the runner's audit log.
		token, err := s.browserToken()
		if err != nil {
			return runnerCred{}, err
		}
		return runnerCred{
			addr:   "http://" + config.StripCIDR(s.k3sIP()) + ":31401",
			secret: token,
		}, nil
	default:
		// A DNS-provider door (cloudflare today): the API token is the target
		// credential (the runner's own self-check verifies it), the remaining
		// provider env + the zone seal as extra named secrets whose names
		// round-trip back to the same env names.
		if r.dnsZone == "" || len(r.dnsEnv) == 0 {
			return runnerCred{}, fmt.Errorf("dns door %s has no zone/env", r.name)
		}
		tokenKey := dnsTokenKey(r.dnsEnv)
		extras := map[string][]byte{"zone": []byte(r.dnsZone)}
		for env, value := range r.dnsEnv {
			if env == tokenKey {
				continue
			}
			extras[envToLower(env)] = []byte(value)
		}
		return runnerCred{addr: cloudflareAPIBase, secret: []byte(r.dnsEnv[tokenKey]), extras: extras}, nil
	}
}

// dnsTokenKey picks the credential-bearing env var of a stored DNS-provider
// credential (the runner's verify probe uses it as the bearer). Preference:
// the lego DNS-token names, then any *TOKEN, then the first key sorted.
func dnsTokenKey(env map[string]string) string {
	for _, preferred := range []string{"CF_DNS_API_TOKEN", "CF_API_TOKEN"} {
		if _, ok := env[preferred]; ok {
			return preferred
		}
	}
	for _, k := range sortedStrings(env) {
		if strings.HasSuffix(k, "TOKEN") {
			return k
		}
	}
	return sortedStrings(env)[0]
}

func sortedStrings(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// envToLower maps an env var name to a secret name ("CF_DNS_API_TOKEN" ->
// "cf-dns-api-token") so the runner's env_name() re-derives the same env.
func envToLower(env string) string {
	return strings.ToLower(strings.ReplaceAll(env, "_", "-"))
}

// sortedNames keeps the extra-seal order deterministic (tests + logs).
func sortedNames(m map[string][]byte) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	sort.Strings(out)
	return out
}

// pkgTargetAddr reads a runner's shipped target address from its PACKAGE (the
// source of truth for target metadata; the state record mirrors it).
func pkgTargetAddr(pkgDir, name string) string {
	pkg, err := wire.Load(pkgDir)
	if err != nil {
		return ""
	}
	return pkg.Targets[name].Address
}

// setTargetAddress updates a runner's shipped TargetMeta address + its state
// record when the endpoint moved (e.g. a re-IPed k3s node). AddSecret cannot
// do this (it touches only secrets); a full rotate would drop the extras.
func setTargetAddress(store *state.StateStore, name, addr string) error {
	rec, ok := store.GetRunner(name)
	if !ok {
		return fmt.Errorf("runner %s not found", name)
	}
	pkg, err := wire.Load(rec.PackageDir)
	if err != nil {
		return err
	}
	meta, ok := pkg.Targets[name]
	if !ok {
		return fmt.Errorf("runner %s has no target metadata", name)
	}
	meta.Address = addr
	pkg.Targets[name] = meta
	if err := pkg.WriteToDir(rec.PackageDir); err != nil {
		return err
	}
	secretRec, _ := store.GetSecret(name)
	secretRec.Address = addr
	store.InsertSecret(name, secretRec)
	return store.Save()
}

// setTargetProbe updates a runner's shipped TargetMeta verify arm + its state
// record — the same update-and-ship shape as setTargetAddress (AddSecret
// touches only secrets; a full rotate would drop the extras). Callers
// validate the probe (secret-management::ValidateProbe) before this ships it.
func setTargetProbe(store *state.StateStore, name, probe, probeBody string) error {
	rec, ok := store.GetRunner(name)
	if !ok {
		return fmt.Errorf("runner %s not found", name)
	}
	pkg, err := wire.Load(rec.PackageDir)
	if err != nil {
		return err
	}
	meta, ok := pkg.Targets[name]
	if !ok {
		return fmt.Errorf("runner %s has no target metadata", name)
	}
	meta.Probe = probe
	meta.ProbeBody = probeBody
	pkg.Targets[name] = meta
	if err := pkg.WriteToDir(rec.PackageDir); err != nil {
		return err
	}
	secretRec, _ := store.GetSecret(name)
	secretRec.Probe = probe
	secretRec.ProbeBody = probeBody
	store.InsertSecret(name, secretRec)
	return store.Save()
}

// doorToken reads a door's SA token back from the k3s guest (kubectl on the
// guest through the co-located runner) and decodes it. The token passes
// through CP memory only — it is sealed into the runner's package, never
// stored or logged.
func (s *Spec) doorToken(secret, ns string) ([]byte, error) {
	out, err := s.execOut(fmt.Sprintf(
		`pct exec %d -- /usr/local/bin/kubectl --kubeconfig /etc/rancher/k3s/k3s.yaml get secret %s -n %s -o jsonpath='{.data.token}'`,
		s.K3sVmid, secret, ns), 60)
	if err != nil {
		return nil, fmt.Errorf("read door token %s/%s: %w", ns, secret, err)
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(out))
	if err != nil {
		return nil, fmt.Errorf("decode door token %s/%s: %w", ns, secret, err)
	}
	return raw, nil
}

// litellmStorePath is the CP litellm store's ONE home: the CONSOLE's
// world-secrets (the build's PutSecret lands there), never the Spec's own
// StateDir — the two differ on the agent-tools server, whose litellm readers
// (the per-agent key mint on every create/pod re-apply, the litellm door
// keys, the rename re-key) must find the same store the build seeded — and
// whose writes must not mint a second store under the agent-tools root. The
// same invariant as sealedOwnerPath.
func (s *Spec) litellmStorePath() (root, path string) {
	root = s.consoleStateRoot()
	return root, filepath.Join(root, "world-secrets", "litellm.json")
}

// litellmDoorKeys opens the CP's durable litellm store in memory and returns
// the gateway master key, the provider key, and the operator's first-build
// provider choice (prefix + model — the build's picker recorded them as
// provider-prefix/provider-model). Plaintext lives in memory only long enough
// to seal into the door runner's package / register on the gateway. A store
// that predates the choice rode the freehold default (fireworks glm), which
// the curated table recovers.
func (s *Spec) litellmDoorKeys() (master, provider []byte, prefix, model string, err error) {
	root, path := s.litellmStorePath()
	if !cert.CredExists(path) {
		return nil, nil, "", "", fmt.Errorf("no CP litellm store at %s yet — the litellm-api-admin door waits for the services phase", path)
	}
	secret, err := s.consoleEncSecretAt(root)
	if err != nil {
		return nil, nil, "", "", err
	}
	open := func(sec, aad, blob []byte) ([]byte, error) { return crypto.Open(sec, aad, blob) }
	_, env, err := cert.LoadCreds(path, open, secret)
	if err != nil {
		return nil, nil, "", "", fmt.Errorf("open CP litellm store: %w", err)
	}
	m, ok := env["master"]
	if !ok || m == "" {
		return nil, nil, "", "", fmt.Errorf("CP litellm store is missing the master key")
	}
	p, ok := env["provider"]
	if !ok || p == "" {
		return nil, nil, "", "", fmt.Errorf("CP litellm store is missing the provider key")
	}
	prefix, model = env["provider-prefix"], env["provider-model"]
	if prefix == "" || model == "" {
		if d := litellm.Get("fireworks_ai"); d != nil {
			prefix, model = d.Prefix, d.DefaultModel
		}
	}
	return []byte(m), []byte(p), prefix, model, nil
}

// freshGatewayNoModels is the error litellm's /model/info answers with when
// the gateway has no models registered at all — the fresh-world shape this
// stage exists to fill.
const freshGatewayNoModels = "LLM Model List not loaded"

// isFreshGatewayNoModels reports whether err is litellm's empty-model 500
// (the body rides litellmGet's error text).
func isFreshGatewayNoModels(err error) bool {
	return err != nil && strings.Contains(err.Error(), freshGatewayNoModels)
}

// litellmModel is one registration on the gateway: its name and the
// underlying model litellm_params points at.
type litellmModel struct {
	ModelName     string `json:"model_name"`
	LitellmParams struct {
		Model string `json:"model"`
	} `json:"litellm_params"`
}

// parseLitellmModels decodes /model/info's body: a bare list on older
// litellm, {"data": [...]} on newer ones (the main-stable tag floats —
// litellm.tf). Neither shape fails loudly (the build retries next run).
func parseLitellmModels(body []byte) ([]litellmModel, error) {
	var models []litellmModel
	if err := json.Unmarshal(body, &models); err == nil {
		return models, nil
	}
	var wrapped struct {
		Data *[]litellmModel `json:"data"`
	}
	if err := json.Unmarshal(body, &wrapped); err != nil || wrapped.Data == nil {
		return nil, fmt.Errorf("unrecognized /model/info shape: neither a list nor {\"data\": [...]}")
	}
	return *wrapped.Data, nil
}

// stageLitellmAliases ensures the gateway carries the default alias set
// (agent.LiteLLMAliases — Code/General/Freehold/ExtraThinking), ALL pointing
// at the operator's first-build provider choice: the litellm store's
// provider-prefix/provider-model with the provider key. This is the only
// registration path (litellm.tf deploys the gateway but registers no model).
// Every pod's OPENAI_COMPAT_MODEL names one of the aliases, so this runs
// BEFORE the pods (re)apply (an unregistered alias is a 400ing agent) and is
// idempotent: a name already on the gateway is never re-POSTed, so a
// deliberate retarget is the AI department's litellm-api-admin work, not a
// build side effect. A bounded readiness wait covers a freshly-rolled
// gateway's first boot (image pull + DB migration — up to minutes). A failure
// fails the build loudly and retries next run.
func (s *Spec) stageLitellmAliases() error {
	if s.LitellmBaseURL == "" {
		return nil
	}
	master, provider, prefix, model, err := s.litellmDoorKeys()
	if err != nil {
		return err
	}
	under := prefix + "/" + model
	// The admin API lives at the origin (the OpenAI-compat /v1 form is the
	// recorded base URL).
	origin := strings.TrimSuffix(s.LitellmBaseURL, "/v1")
	client := &http.Client{Timeout: 30 * time.Second}

	// Wait for the gateway to listen: the litellm Deployment gates only on its
	// own readiness probe, and a first boot pulls the image + runs DB
	// migration — up to minutes — before the NodePort answers.
	deadline := time.Now().Add(5 * time.Minute)
	for {
		resp, rerr := client.Get(origin + "/health/liveliness")
		if rerr == nil {
			resp.Body.Close()
			if resp.StatusCode == http.StatusOK {
				break
			}
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("litellm gateway never answered /health/liveliness at %s", origin)
		}
		time.Sleep(3 * time.Second)
	}

	// Registered names: /model/info returns a bare list on older litellm and
	// {"data": [...]} on newer ones (the main-stable tag floats); parse both.
	// A FRESH gateway has zero models and answers 500 with the "LLM Model
	// List not loaded" error — that is an empty registry, not a failure: this
	// stage is the only registration path, so the first build rides through
	// it. Any other /model/info failure stays loud.
	var raw json.RawMessage
	if err := s.litellmGet(client, origin, master, "/model/info", &raw); err != nil {
		if !isFreshGatewayNoModels(err) {
			return fmt.Errorf("list gateway models: %w", err)
		}
		// The 500 means zero registered: parse an empty list, not the nil
		// body (litellmGet returned before decoding).
		raw = json.RawMessage("[]")
	}
	models, err := parseLitellmModels(raw)
	if err != nil {
		return fmt.Errorf("list gateway models: %w", err)
	}
	registered := map[string]bool{}
	for _, m := range models {
		registered[m.ModelName] = true
	}
	for _, alias := range agent.LiteLLMAliases {
		if registered[alias] {
			continue
		}
		body, aerr := json.Marshal(map[string]interface{}{
			"model_name": alias,
			"litellm_params": map[string]string{
				"model":   under,
				"api_key": string(provider),
			},
		})
		if aerr != nil {
			return aerr
		}
		req, rerr := http.NewRequest(http.MethodPost, origin+"/model/new", bytes.NewReader(body))
		if rerr != nil {
			return rerr
		}
		req.Header.Set("Authorization", "Bearer "+string(master))
		req.Header.Set("Content-Type", "application/json")
		resp, rerr := client.Do(req)
		if rerr != nil {
			return fmt.Errorf("register alias %s: %w", alias, rerr)
		}
		respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
		resp.Body.Close()
		if resp.StatusCode != http.StatusOK {
			return fmt.Errorf("register alias %s: HTTP %d: %s", alias, resp.StatusCode, strings.TrimSpace(string(respBody)))
		}
	}
	return nil
}

// litellmAgentKeyEnvKey is the CP litellm store's env key holding one agent's
// minted virtual key, keyed by the agent's sanitized pod name — the same
// derived name the agent's k8s Secret and the gateway's key_alias use.
func litellmAgentKeyEnvKey(pod string) string {
	return "agentkey-" + pod
}

// litellmStoreEnv opens the CP's durable litellm store in memory and returns
// its path (console-rooted — litellmStorePath), the console sealing secret,
// and the env map, so callers can add entries (per-agent keys) and re-seal.
// Plaintext lives in memory only.
func (s *Spec) litellmStoreEnv() (path string, secret []byte, env map[string]string, err error) {
	root, storePath := s.litellmStorePath()
	path = storePath
	if !cert.CredExists(path) {
		return "", nil, nil, fmt.Errorf("no CP litellm store at %s yet", path)
	}
	if secret, err = s.consoleEncSecretAt(root); err != nil {
		return "", nil, nil, err
	}
	open := func(sec, aad, blob []byte) ([]byte, error) { return crypto.Open(sec, aad, blob) }
	if _, env, err = cert.LoadCreds(path, open, secret); err != nil {
		return "", nil, nil, fmt.Errorf("open CP litellm store: %w", err)
	}
	return path, secret, env, nil
}

// litellmStoreEnvWithSalt opens the CP litellm store and guarantees the
// gateway's permanent at-rest salt key is recorded. Stores predating the salt
// encrypted with the master key as their salt, so the legacy salt materializes
// as the current master (never a fresh random — that would strand every stored
// model/provider row) and is persisted once; later master-key changes leave it
// untouched.
func (s *Spec) litellmStoreEnvWithSalt() (string, []byte, map[string]string, error) {
	path, secret, env, err := s.litellmStoreEnv()
	if err != nil {
		return "", nil, nil, err
	}
	if env["salt"] != "" {
		return path, secret, env, nil
	}
	master := env["master"]
	if master == "" {
		return "", nil, nil, fmt.Errorf("CP litellm store is missing the master key")
	}
	env["salt"] = master
	if err := s.saveLitellmStoreEnv(path, secret, env); err != nil {
		return "", nil, nil, fmt.Errorf("persist CP litellm salt: %w", err)
	}
	return path, secret, env, nil
}

// saveLitellmStoreEnv re-seals the store's env map to the console identity
// (the mirror of litellmStoreEnv — the CP is the durable owner; only
// ciphertext lands on disk). The read-modify-write is not cross-process
// locked, matching state.json's own last-write-wins: a concurrent writer can
// orphan at worst one mint, and the seed's ensure-matches-store-key
// semantics rotate the pod onto the store's key on the next reconcile.
func (s *Spec) saveLitellmStoreEnv(path string, secret []byte, env map[string]string) error {
	pub, err := crypto.X25519PublicKey(secret)
	if err != nil {
		return err
	}
	return cert.SaveCreds(path, "litellm", env, crypto.Seal, pub, "litellm")
}

// browserStorePath is the CP browser store's ONE home: the CONSOLE's
// world-secrets — the same invariant as litellmStorePath (the agent-tools
// root must never mint a second store).
func (s *Spec) browserStorePath() (root, path string) {
	root = s.consoleStateRoot()
	return root, filepath.Join(root, "world-secrets", "browser.json")
}

// browserToken returns the browser pool's shared access token, minting the
// store on first use. ONE token — the deployment's TOKEN env (the tf secret
// mapping) and the browser door's credential both read it, so they never
// drift. Plaintext lives in memory only; the store seals to the console
// identity.
func (s *Spec) browserToken() ([]byte, error) {
	root, path := s.browserStorePath()
	if cert.CredExists(path) {
		secret, err := s.consoleEncSecretAt(root)
		if err != nil {
			return nil, err
		}
		open := func(sec, aad, blob []byte) ([]byte, error) { return crypto.Open(sec, aad, blob) }
		_, env, err := cert.LoadCreds(path, open, secret)
		if err != nil {
			return nil, fmt.Errorf("open CP browser store: %w", err)
		}
		if t := env["token"]; t != "" {
			return []byte(t), nil
		}
	}
	token := make([]byte, 24)
	if _, err := rand.Read(token); err != nil {
		return nil, err
	}
	hexed := hex.EncodeToString(token)
	secret, err := s.consoleEncSecretAt(root)
	if err != nil {
		return nil, err
	}
	pub, err := crypto.X25519PublicKey(secret)
	if err != nil {
		return nil, err
	}
	if err := cert.SaveCreds(path, "browser", map[string]string{"token": hexed}, crypto.Seal, pub, "browser"); err != nil {
		return nil, fmt.Errorf("seal CP browser store: %w", err)
	}
	return []byte(hexed), nil
}

// ensureAgentLitellmKey returns the agent's own gateway virtual key: the
// minted, pod-aliased credential its pod's OPENAI_COMPAT_API_KEY Secret
// holds, minted on first use (POST /key/generate with key_alias = the pod
// name and models restricted to the alias set — a compromised pod cannot
// call the raw upstream, and an update_agent model switch stays inside the
// set) and persisted in the CP's litellm store so a rebuild re-seeds the SAME
// key instead of minting orphans. The gateway returns the raw token only
// once, so the store is the single source: an entry present is returned
// verbatim, never re-minted. A world without a litellm base URL returns ""
// (the caller skips the seed); a gateway refusal fails the create loudly —
// a pod referencing a missing Secret never comes Ready.
func (s *Spec) ensureAgentLitellmKey(name string) (string, error) {
	if s.LitellmBaseURL == "" {
		return "", nil
	}
	pod := agent.PodName(name)
	path, secret, env, err := s.litellmStoreEnv()
	if err != nil {
		return "", err
	}
	master := env["master"]
	if master == "" {
		return "", fmt.Errorf("CP litellm store is missing the master key")
	}
	origin := strings.TrimSuffix(s.LitellmBaseURL, "/v1")
	envKey := litellmAgentKeyEnvKey(pod)
	if k := env[envKey]; k != "" {
		// The store's key is trusted only when the GATEWAY still knows it: a
		// wiped gateway DB (a k3s rebuild) invalidates minted keys, and a
		// store-trusted dead key would lock the pod out FOREVER — the re-mint
		// below is the heal, so the verification must actually run.
		if s.litellmKeyLive(origin, master, k) {
			return k, nil
		}
	}
	body, err := json.Marshal(map[string]interface{}{
		"key_alias": pod,
		"models":    agent.LiteLLMAliases,
		"metadata":  map[string]string{"agent": name},
	})
	if err != nil {
		return "", err
	}
	req, err := http.NewRequest(http.MethodPost, origin+"/key/generate", bytes.NewReader(body))
	if err != nil {
		return "", err
	}
	req.Header.Set("Authorization", "Bearer "+master)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return "", fmt.Errorf("mint litellm key for %s: %w", name, err)
	}
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("mint litellm key for %s: HTTP %d: %s", name, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	key, err := parseLitellmKey(respBody)
	if err != nil {
		return "", fmt.Errorf("mint litellm key for %s: %w", name, err)
	}
	env[envKey] = key
	if err := s.saveLitellmStoreEnv(path, secret, env); err != nil {
		return "", fmt.Errorf("persist %s litellm key: %w", pod, err)
	}
	return key, nil
}

// revokeAgentLitellmKey deletes the agent's gateway virtual key — by its
// stored TOKEN (the record holds the raw sk- value; the gateway's key_alias
// drifts stale after a rename, so the alias is not a reliable delete
// handle) — and drops the store record. Treated as ensure-revoked: 200 or
// 404 both clear the record, so a gateway that lost its DB cannot wedge a
// remove. A world without litellm, or a key never minted, is a no-op.
func (s *Spec) revokeAgentLitellmKey(name string) error {
	if s.LitellmBaseURL == "" {
		return nil
	}
	pod := agent.PodName(name)
	path, secret, env, err := s.litellmStoreEnv()
	if err != nil {
		return err
	}
	envKey := litellmAgentKeyEnvKey(pod)
	token := env[envKey]
	if token == "" {
		return nil
	}
	master := env["master"]
	if master == "" {
		return fmt.Errorf("CP litellm store is missing the master key")
	}
	body, err := json.Marshal(map[string]interface{}{"keys": []string{token}})
	if err != nil {
		return err
	}
	origin := strings.TrimSuffix(s.LitellmBaseURL, "/v1")
	req, err := http.NewRequest(http.MethodPost, origin+"/key/delete", bytes.NewReader(body))
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+master)
	req.Header.Set("Content-Type", "application/json")
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return fmt.Errorf("revoke litellm key for %s: %w", name, err)
	}
	respBody, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK && resp.StatusCode != http.StatusNotFound {
		return fmt.Errorf("revoke litellm key for %s: HTTP %d: %s", name, resp.StatusCode, strings.TrimSpace(string(respBody)))
	}
	delete(env, envKey)
	return s.saveLitellmStoreEnv(path, secret, env)
}

// moveLitellmKeyRecord re-keys a renamed agent's minted-key record to the new
// pod's derived name — the same key (and its spend history) follows the
// rename, since the identity (pubkey) does. The gateway-side key_alias keeps
// the OLD pod name (a cosmetic /key/update the AI department can run; spend
// follows the token, and revoke deletes by the stored token, so nothing
// functional drifts). A world without a store, or a key never minted, is a
// no-op (the create under the new name mints fresh).
func (s *Spec) moveLitellmKeyRecord(oldPod, newPod string) error {
	_, path := s.litellmStorePath()
	if !cert.CredExists(path) {
		return nil
	}
	_, secret, env, err := s.litellmStoreEnv()
	if err != nil {
		return err
	}
	oldKey, newKey := litellmAgentKeyEnvKey(oldPod), litellmAgentKeyEnvKey(newPod)
	movedModel := false
	if v, ok := env[oldKey]; ok && v != "" {
		delete(env, oldKey)
		env[newKey] = v
		movedModel = true
	}
	movedMCP := false
	// The agent's MCP-only key follows the same rename (the record rides the
	// agent, not the pod name) — AND the gateway-side alias is rewritten:
	// the MCP fleet sweep classifies keys by alias, so a stale alias reads
	// as an orphaned key and would strip the renamed agent's MCP grants on
	// every build. The alias rewrite fires whenever the token sits under the
	// NEW pod — not only when this call just moved it — so a rename that
	// failed at the gateway after the store save CONVERGES on re-run (the
	// update is idempotent); renameMCPKeyAlias fails loudly instead of
	// leaving a stale alias for the sweep to keep "fixing" forever.
	if mv := mcptoolKeyEnvKey(oldPod); env[mv] != "" {
		env[mcptoolKeyEnvKey(newPod)] = env[mv]
		delete(env, mv)
		movedMCP = true
	}
	if movedMCP || movedModel {
		if err := s.saveLitellmStoreEnv(path, secret, env); err != nil {
			return err
		}
	}
	if env[mcptoolKeyEnvKey(newPod)] != "" {
		return s.renameMCPKeyAlias(newPod)
	}
	return nil
}

// litellmKeyLive reports whether the GATEWAY still accepts a stored virtual
// key (GET /key/info with the master bearer): 200 = live, anything else
// (404/401 on a wiped or swapped DB) = dead — the caller re-mints. A network
// error is ALSO read dead (the mint path re-runs harmlessly; the store's
// record is only replaced after a successful mint), never trusted.
func (s *Spec) litellmKeyLive(origin, master, key string) bool {
	req, err := http.NewRequest(http.MethodGet, origin+"/key/info?key="+url.QueryEscape(key), nil)
	if err != nil {
		return false
	}
	req.Header.Set("Authorization", "Bearer "+master)
	resp, err := (&http.Client{Timeout: 30 * time.Second}).Do(req)
	if err != nil {
		return false
	}
	defer resp.Body.Close()
	_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20))
	return resp.StatusCode == http.StatusOK
}

// parseLitellmKey decodes /key/generate's body: {"key": "sk-…"} on all
// current shapes, with {"data": {"key": …}} accepted for the floating
// main-stable tag (the same both-shapes tolerance parseLitellmModels applies
// to /model/info).
func parseLitellmKey(body []byte) (string, error) {
	var direct struct {
		Key string `json:"key"`
	}
	if err := json.Unmarshal(body, &direct); err == nil && direct.Key != "" {
		return direct.Key, nil
	}
	var wrapped struct {
		Data struct {
			Key string `json:"key"`
		} `json:"data"`
	}
	if err := json.Unmarshal(body, &wrapped); err == nil && wrapped.Data.Key != "" {
		return wrapped.Data.Key, nil
	}
	return "", fmt.Errorf("unrecognized /key/generate shape: neither {\"key\": …} nor {\"data\": {\"key\": …}}")
}

// litellmGet issues an authenticated GET against the gateway's admin origin
// and decodes the body into out.
func (s *Spec) litellmGet(client *http.Client, origin string, master []byte, path string, out interface{}) error {
	req, err := http.NewRequest(http.MethodGet, origin+path, nil)
	if err != nil {
		return err
	}
	req.Header.Set("Authorization", "Bearer "+string(master))
	resp, err := client.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("GET %s: HTTP %d: %s", path, resp.StatusCode, strings.TrimSpace(string(body)))
	}
	return json.Unmarshal(body, out)
}

// ensureKubectl installs kubectl on the CP LXC (the kube doors' exec target)
// when absent — arch-aware, pinned to the k3s version. Runs locally: the build
// executor is this guest.
func (s *Spec) ensureKubectl() error {
	if _, err := exec.Command("sh", "-c", "command -v kubectl").Output(); err == nil {
		return nil
	}
	arch := "amd64"
	if out, err := exec.Command("uname", "-m").Output(); err == nil && strings.TrimSpace(string(out)) == "aarch64" {
		arch = "arm64"
	}
	script := fmt.Sprintf(
		"curl -fsSL --max-time 120 https://dl.k8s.io/release/%s/bin/linux/%s/kubectl -o /usr/local/bin/kubectl && chmod +x /usr/local/bin/kubectl",
		kubernetesVersion, arch)
	if out, err := exec.Command("sh", "-c", script).CombinedOutput(); err != nil {
		return fmt.Errorf("install kubectl: %v: %s", err, strings.TrimSpace(string(out)))
	}
	return nil
}

// grantDepartmentRunner adds a department agent's pubkey to every capability
// runner its role holds (kind-9000 put-user, signed by the console owner).
// Called after the department pod's identity exists so a rebuild re-asserts
// the grants.
func (s *Spec) grantDepartmentRunner(dept, pubkey string) error {
	if pubkey == "" {
		return nil
	}
	// The stage is the source of truth for whether a runner was stood up:
	// when its guard short-circuits (no relay / co-located runner / CP IP) the
	// coords are absent and there is nothing to grant. Skip rather than fail
	// the whole build with a "runner not found" from a path we deliberately
	// no-oped.
	if len(s.DepartmentRunners[dept]) == 0 {
		return nil
	}
	store, err := state.Open(s.consoleStateDir())
	if err != nil {
		return err
	}
	for _, rc := range s.DepartmentRunners[dept] {
		if rc.Pubkey == "" || rc.Target == "" {
			continue
		}
		if err := provisioner.PutUserMembership(store, s.relayDialURL(), s.relaySignURL(), rc.Target, pubkey, s.consoleStateDir()); err != nil {
			return err
		}
	}
	return nil
}

// retireRunner removes a runner retired by a rename (data-pve -> pve-ssh-root):
// retire its unit, revoke it (the state record flips + the shipped ciphertext is
// removed), and drop its authorized_keys line from the host. Idempotent; runs
// AFTER the replacement is staged so a department never loses exec across the
// build. Best-effort: a half-completed earlier retire (revoked, key line still
// on the host) cannot re-derive the key blob once the package is gone — the
// dead line is then a hygiene issue, not access (the identity is revoked).
func (s *Spec) retireRunner(store *state.StateStore, name string) {
	rec, ok := store.GetRunner(name)
	if !ok {
		return
	}
	// The old department-runner convention named the unit after the DEPARTMENT
	// ("freehold-runner-data"); the new one after the RUNNER. Retire both.
	_, _ = exec.Command("sh", "-c", retireUnitsScript(name)).CombinedOutput()
	if rec.Status != state.RunnerRevoked {
		pubLine, perr := departmentRunnerPubLine(rec.PackageDir, name)
		if _, rerr := provisioner.RevokeRunner(store, name); rerr != nil {
			fmt.Fprintf(os.Stderr, "retire %s: revoke failed: %v\n", name, rerr)
			return
		}
		if perr == nil {
			s.deauthorizeHostKey(pubLine, name)
		}
	}
}

// retireUnitsScript is the close-out for the units a build's rename-retire
// retires (above): the staged units are REAL FILES now (Restart=on-failure,
// enabled — see startCapabilityRunner), so a bare stop would leave the unit
// enabled and the next CP-guest boot would resurrect a runner the build just
// retired. disable --now, remove the file, reload — the same close-out
// unitOutcomes runs. The rm is a no-op for the legacy department-named unit,
// which only ever existed as a --collect transient.
func retireUnitsScript(name string) string {
	unit := "freehold-runner-" + name
	return fmt.Sprintf(
		"systemctl disable --now %s freehold-runner-data 2>/dev/null; "+
			"rm -f /etc/systemd/system/%s.service /etc/systemd/system/freehold-runner-data.service; "+
			"systemctl daemon-reload; "+
			"systemctl reset-failed %s freehold-runner-data 2>/dev/null; true",
		unit, unit, unit)
}

// deauthorizeHostKey removes a retired runner's key line from the PVE host's
// root authorized_keys (idempotent). Runs on the host through the co-located
// runner; the key blob is base64 — it can never contain the '|' delimiter.
func (s *Spec) deauthorizeHostKey(pubLine, comment string) {
	fields := strings.Fields(pubLine)
	if len(fields) < 2 {
		return
	}
	cmd := fmt.Sprintf(`touch /root/.ssh/authorized_keys; sed -i '\|%s|d' /root/.ssh/authorized_keys`, fields[1])
	if _, err := s.execOut(cmd, 60); err != nil {
		fmt.Fprintf(os.Stderr, "retire %s: deauthorize on host: %v\n", comment, err)
	}
}

// departmentRunnerPubLine opens a runner package's sealed SSH credential with
// the runner's own encryption key and derives its authorized_keys line — so a
// rebuild re-authorizes the SAME key instead of minting a new identity.
func departmentRunnerPubLine(pkgDir, name string) (string, error) {
	var id struct {
		EncSecretHex string `json:"enc_secret_hex"`
	}
	raw, err := os.ReadFile(filepath.Join(pkgDir, "identity.json"))
	if err != nil {
		return "", fmt.Errorf("read runner identity: %w", err)
	}
	if err := json.Unmarshal(raw, &id); err != nil {
		return "", fmt.Errorf("parse runner identity: %w", err)
	}
	enc, err := hex.DecodeString(id.EncSecretHex)
	if err != nil {
		return "", err
	}
	pkg, err := wire.Load(pkgDir)
	if err != nil {
		return "", fmt.Errorf("load runner package: %w", err)
	}
	blob, err := hex.DecodeString(pkg.Secrets[name])
	if err != nil {
		return "", err
	}
	pem, err := crypto.Open(enc, []byte(name), blob)
	if err != nil {
		return "", fmt.Errorf("open runner credential: %w", err)
	}
	return crypto.ExtractED25519PublicKeyLine(pem)
}

// authorizeHostKey appends a public key line to the PVE host's root
// authorized_keys if its key blob is not already present (idempotent). Runs on
// the host through the co-located runner.
func (s *Spec) authorizeHostKey(pubLine, comment string) error {
	fields := strings.Fields(pubLine)
	if len(fields) < 2 {
		return fmt.Errorf("malformed public key for %s", comment)
	}
	blob := fields[1]
	cmd := fmt.Sprintf(
		`mkdir -p /root/.ssh; chmod 700 /root/.ssh; touch /root/.ssh/authorized_keys; grep -qF '%s' /root/.ssh/authorized_keys || echo '%s' >> /root/.ssh/authorized_keys`,
		blob, pubLine)
	if _, err := s.execOut(cmd, 60); err != nil {
		return fmt.Errorf("authorize %s on host: %w", comment, err)
	}
	return nil
}

// addRelayCommunityMember adds a runner pubkey to the relay community so it can
// read its signed roster (buzz-admin runs inside the relay LXC).
func (s *Spec) addRelayCommunityMember(pubkey string) error {
	relayLxc := s.RelayLxc
	if relayLxc == 0 {
		if err := s.resolveGuestVmids(); err != nil {
			return err
		}
		relayLxc = s.RelayLxc
	}
	if relayLxc == 0 || s.RelayCompose == "" {
		return fmt.Errorf("relay lxc/compose not recorded")
	}
	cmdLine := fmt.Sprintf("cd %s && docker compose exec -T relay buzz-admin add-member --pubkey %s", s.RelayCompose, pubkey)
	return s.run(fmt.Sprintf("pct exec %d -- sh -c '%s'", relayLxc, cmdLine), 120)
}

// startCapabilityRunner (re)installs the runner's systemd UNIT FILE on the
// CP LXC and (re)starts it (systemctl runs LOCALLY — the CP executor is this
// guest). Reloads the binary + package on every build. A REAL unit file, not
// a transient: a crash or a guest reboot must never remove the unit itself
// (Restart=on-failure + enabled = the crash and the boot paths both return).
// The deploy's side (cpdeploy) renders the co-located runner's unit the same
// way — the module direction forbids a shared helper.
// doorUnitText renders a capability door's systemd unit file — a REAL file
// (Restart=on-failure, enabled): a crash or a guest reboot returns; a
// --collect transient removed the unit on the first crash. sandbox carries
// the unit's privilege lines (provisioner.DoorSandbox): an ssh/api door runs
// as its own unprivileged user with a read-only-except-package filesystem —
// an api door's exec is curl, never root; a local door passes "" and runs as
// root (the documented contract: a local door IS root on its host).
func doorUnitText(description, name, bin, flags, sandbox string) string {
	if sandbox != "" {
		sandbox += "\n"
	}
	return fmt.Sprintf(`[Unit]
Description=%s
After=network-online.target

[Service]
%sExecStart=%s serve %s
Restart=on-failure
RestartSec=5

[Install]
WantedBy=multi-user.target
`, description, sandbox, bin, flags)
}

func (s *Spec) startCapabilityRunner(r capabilityRunner, pkgDir string) error {
	binDir, _ := s.cpGuestDirs()
	bin := binDir + "/freehold-runner"
	// Always pass --relay-auth-url: the runner signs the CANONICAL URL while
	// dialing the LAN origin. relaySignURL() falls back to the dial URL when no
	// public origin is known (a no-op), but if it resolves to https://<host>
	// while the dial is http://<host>:3000, omitting it would make the runner
	// sign the LAN URL and the relay would reject it "URL mismatch". Always
	// threading it keeps the dial/auth split intact.
	flags := fmt.Sprintf("--state-dir %s --addr 0.0.0.0:%d --relay-url %s --relay-pubkey %s --relay-auth-url %s --allow-remote",
		pkgDir, r.port, s.relayDialURL(), s.RelayPK, s.relaySignURL())
	unit := "freehold-runner-" + r.name
	// The unit's privilege level is the door's kind: ssh/api doors run as a
	// per-door unprivileged user (their exec is ssh into the target or a
	// local curl — root buys nothing) with the package dir as their only
	// writable ground. EnsureRunnerUser creates the user + asserts the
	// initial ownership; the unit's ExecStartPre re-asserts ownership at
	// EVERY start, so any later root-owned re-ship (rotate, fill, grant,
	// add-secret, re-address) self-heals at the next restart or reboot. A
	// local door runs as root — root IS the job on its own host.
	user, err := provisioner.EnsureRunnerUser(r.kind, r.name, pkgDir)
	if err != nil {
		return fmt.Errorf("stage %s door user: %w", r.name, err)
	}
	unitFile := doorUnitText("freehold capability runner "+r.name, r.name, bin, flags, provisioner.DoorSandbox(user, pkgDir))
	script := fmt.Sprintf(
		"echo %s | base64 -d > /etc/systemd/system/%s.service && systemctl daemon-reload && systemctl stop %s 2>/dev/null; systemctl enable --now %s",
		base64.StdEncoding.EncodeToString([]byte(unitFile)), unit, unit, unit)
	if out, err := exec.Command("sh", "-c", script).CombinedOutput(); err != nil {
		return fmt.Errorf("install unit %s: %v: %s", unit, err, strings.TrimSpace(string(out)))
	}
	// Wait for the port to listen so the next step never races a refused dial.
	addr := fmt.Sprintf("127.0.0.1:%d", r.port)
	deadline := time.Now().Add(30 * time.Second)
	for {
		c, derr := net.DialTimeout("tcp", addr, 2*time.Second)
		if derr == nil {
			_ = c.Close()
			return nil
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("capability runner %s did not listen on %s: %v", r.name, addr, derr)
		}
		time.Sleep(500 * time.Millisecond)
	}
}
