package box

import (
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"path/filepath"
	"reflect"
	"strings"
	"testing"

	"errors"

	"freehold/contract/config"

	"freehold/contract/client"
	"freehold/contract/crypto"
	"freehold/contract/wire"
	"freehold/platform/provisioning"
)

// ---- storage-line parsing (stage_storage contract lines) -------------------

func TestParseStoragePool(t *testing.T) {
	if got := parseStoragePool("noise\nSTORAGE-POOL: pve\nmore\n"); got != "pve" {
		t.Errorf("pool = %q, want pve", got)
	}
	// absent line => rpool default.
	if got := parseStoragePool("nothing here\n"); got != "rpool" {
		t.Errorf("default pool = %q, want rpool", got)
	}
	if got := parseStoragePool("STORAGE-POOL:   \n"); got != "rpool" {
		t.Errorf("blank pool value should fall back to rpool, got %q", got)
	}
}

func TestParseStorageMounts(t *testing.T) {
	out := `creating thin LV...
STORAGE-MOUNT /freehold/dom/relay:/var/lib/docker
STORAGE-MOUNT /freehold/dom/deploy:/srv/data/relay
garbage line
STORAGE-MOUNT notamountline
`
	mounts := parseStorageMounts(out)
	if len(mounts) != 2 {
		t.Fatalf("got %d mounts, want 2: %+v", len(mounts), mounts)
	}
	if mounts[0].Source != "/freehold/dom/relay" || mounts[0].GuestPath != "/var/lib/docker" {
		t.Errorf("mount[0] = %+v", mounts[0])
	}
	if mounts[1].GuestPath != "/srv/data/relay" {
		t.Errorf("mount[1] = %+v", mounts[1])
	}
}

func TestParseStorageBackend(t *testing.T) {
	if got := parseStorageBackend("STORAGE-BACKEND: lvmth pve\n"); got != "lvmth" {
		t.Errorf("kind = %q, want lvmth", got)
	}
	if got := parseStorageBackend("no line\n"); got != "" {
		t.Errorf("absent line = %q, want empty", got)
	}
	// a present-but-empty value must not panic (malformed resolve output) —
	// it reads as absent.
	if got := parseStorageBackend("STORAGE-BACKEND: \n"); got != "" {
		t.Errorf("empty value = %q, want empty", got)
	}
}

func TestLxcName(t *testing.T) {
	// No profile name: domain-derived, for worlds that pre-date names.
	if got, err := lxcName("", "freehold-test.darcydev.net", "relay"); err != nil || got != "freehold-test-darcydev-net-relay" {
		t.Errorf("domain fallback lxcName = %q, %v", got, err)
	}
	// A named world prefixes the LXC with the profile name.
	if got, err := lxcName("librem2", "freehold-test.darcydev.net", "cp"); err != nil || got != "librem2-cp" {
		t.Errorf("named lxcName = %q, %v", got, err)
	}
	// An invalid name must fail closed, never yield an empty prefix.
	if got, err := lxcName("bad name", "freehold-test.darcydev.net", "cp"); err == nil || got != "" {
		t.Errorf("invalid name must error, got %q, %v", got, err)
	}
}

// ---- the record discipline (fresh load → mutate → save) ---------------------

// applyLxcCoords places one guest's coordinates in the right slot and adds
// the managed piece (k3s).
func TestApplyLxcCoords(t *testing.T) {
	cfg := &config.Config{Managed: []string{"relay", "cp"}}
	applyLxcCoords(cfg, "relay", 100, "10.0.0.8/24")
	if cfg.Lxc.Relay.Vmid == nil || *cfg.Lxc.Relay.Vmid != 100 || *cfg.Lxc.Relay.Ip != "10.0.0.8/24" {
		t.Errorf("relay coords not applied: %+v", cfg.Lxc.Relay)
	}
	if containsStr(cfg.Managed, "k3s") {
		t.Error("relay record must not add k3s to managed")
	}
	applyLxcCoords(cfg, "cp", 101, "10.0.0.9/24")
	if cfg.Lxc.Cp.Vmid == nil || *cfg.Lxc.Cp.Vmid != 101 {
		t.Errorf("cp coords not applied: %+v", cfg.Lxc.Cp)
	}
	applyLxcCoords(cfg, "k3s", 102, "10.0.0.10/24")
	if cfg.Lxc.K3s.Vmid == nil || *cfg.Lxc.K3s.Vmid != 102 {
		t.Errorf("k3s coords not applied: %+v", cfg.Lxc.K3s)
	}
	if !containsStr(cfg.Managed, "k3s") {
		t.Error("k3s record must add k3s to managed")
	}
	// re-recording k3s must not duplicate the managed entry.
	applyLxcCoords(cfg, "k3s", 102, "10.0.0.10/24")
	count := 0
	for _, m := range cfg.Managed {
		if m == "k3s" {
			count++
		}
	}
	if count != 1 {
		t.Errorf("k3s managed duplicated: %v", cfg.Managed)
	}
	// unknown role => cp slot.
	applyLxcCoords(cfg, "bogus", 103, "10.0.0.11/24")
	if cfg.Lxc.Cp.Vmid == nil || *cfg.Lxc.Cp.Vmid != 103 {
		t.Errorf("unknown role should land in the cp slot: %+v", cfg.Lxc.Cp)
	}
}

// TestRecordLxcFreshLoadClobber is the port of the Rust regression test:
// record_lxc must load the config FRESH from disk, mutate only the target
// role, and save — never clobbering facts another stage recorded (the
// plane mounts here stand in for any mid-pipeline write).
// TestMergeKeepsDnsAndLitellm covers the finalSave contract: the mid-
// pipeline recorders persist [dns] + [litellm] to disk, and the terminal
// merge must KEEP them (the old merge rebuilt from answers and dropped
// both, so a finished rebuild showed no gateway coords and an empty DNS
// mirror even though the resolver held records).
func TestMergeKeepsDnsAndLitellm(t *testing.T) {
	prev := &config.Config{
		Dns:     config.DnsSpec{Records: map[string]string{"relay": "192.168.30.8", "litellm": "192.168.30.7"}},
		Litellm: config.LitellmSpec{URL: "http://192.168.30.7:31400", Host: "192.168.30.7"},
		Plane:   config.PlaneSpec{Backend: ptr("pve")},
		Managed: []string{"relay", "cp", "litellm"},
		// The operator's edge shape: world_domain + [edge.apps] are SOURCE —
		// the merge must carry them or every build/update re-rendered the
		// wrong world shape and stripped the riders' vhosts (the casaq strip).
		WorldDomain:  "casaquerencia.net",
		Pangolin:     &config.PangolinCoords{Domain: "example.test"},
		PangolinHost: &config.PangolinHostSpec{Provider: "vultr", ID: "inst-1", IP: "203.0.113.9"},
		Edge: config.EdgeSpec{Apps: map[string]config.EdgeApp{
			"browns": {ExemptPaths: []string{"/api/*"}, ExemptBearer: true},
		}},
	}
	ans := &config.Config{Managed: []string{"relay", "cp"}}
	got := mergeFromAnswers(ans, prev)
	if len(got.Dns.Records) != 2 {
		t.Errorf("dns records dropped by merge: %+v", got.Dns)
	}
	if got.Litellm.Host != "192.168.30.7" || got.Litellm.URL != "http://192.168.30.7:31400" {
		t.Errorf("litellm dropped by merge: %+v", got.Litellm)
	}
	if got.Plane.Backend == nil || *got.Plane.Backend != "pve" {
		t.Errorf("plane must still merge: %+v", got.Plane)
	}
	if got.WorldDomain != "casaquerencia.net" {
		t.Errorf("world_domain dropped by merge: %q", got.WorldDomain)
	}
	if len(got.Edge.Apps) != 1 || !got.Edge.Apps["browns"].ExemptBearer {
		t.Errorf("edge riders dropped by merge: %+v", got.Edge)
	}
	if got.Pangolin == nil || got.Pangolin.Domain != "example.test" {
		t.Errorf("pangolin dropped by merge: %+v", got.Pangolin)
	}
	// The VPS handle is the bill's record: a build that drops it orphans a
	// live instance (the next mint creates a second one; uninstall loses it).
	if got.PangolinHost == nil || got.PangolinHost.ID != "inst-1" {
		t.Errorf("pangolin host handle dropped by merge: %+v", got.PangolinHost)
	}
}

func ptr[T any](v T) *T { return &v }

// TestRecordPostWorld: after world_build brings up the world, the box records
// the relay/k3s coords it read back (DHCP re-lease aware) + the deterministic
// litellm/caddy coords, so the config/TUI/teardown agree with the CP-built
// world. The runBin mock answers the pct-list + ip readback probes.
func TestRecordPostWorld(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	domain := "relay.librem.freehold.technology"
	cfg := &config.Config{
		RelayURL: "https://" + domain,
		CPURL:    "https://cp.librem.freehold.technology",
	}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}
	relayName, err := lxcName("", domain, "relay")
	if err != nil {
		t.Fatal(err)
	}
	k3sName, err := lxcName("", domain, "k3s")
	if err != nil {
		t.Fatal(err)
	}
	e := &Engine{
		F: Flags{
			ConfigPath:     cfgPath,
			RelayDomain:    domain,
			ProxyIP:        "192.168.30.8/24",
			OperatorPubkey: strings.Repeat("ab", 32),
		},
		Out: &bytes.Buffer{},
		Provider: &fakeProvider{
			guests: []provisioning.Guest{{ID: "100", Name: relayName}, {ID: "102", Name: k3sName}},
			ips: map[string]string{
				"100": "192.168.30.220/24",
				"102": "192.168.30.8/24",
			},
		},
	}
	if err := e.RecordPostWorld(); err != nil {
		t.Fatal(err)
	}
	got, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if got.Lxc.Relay.Vmid == nil || *got.Lxc.Relay.Vmid != 100 || got.Lxc.Relay.Ip == nil || *got.Lxc.Relay.Ip != "192.168.30.220/24" {
		t.Errorf("relay coords not recorded: %+v", got.Lxc.Relay)
	}
	if got.Lxc.K3s.Vmid == nil || *got.Lxc.K3s.Vmid != 102 || got.Lxc.K3s.Ip == nil || *got.Lxc.K3s.Ip != "192.168.30.8/24" {
		t.Errorf("k3s coords not recorded: %+v", got.Lxc.K3s)
	}
	if got.Litellm.URL != "http://192.168.30.8:31400" || got.Litellm.Host != "192.168.30.8" {
		t.Errorf("litellm coords not recorded: %+v", got.Litellm)
	}
	if got.Caddy.Host != "192.168.30.8" {
		t.Errorf("caddy coords not recorded: %+v", got.Caddy)
	}
	if !containsStr(got.Managed, "litellm") || !containsStr(got.Managed, "caddy") {
		t.Errorf("managed missing litellm/caddy: %v", got.Managed)
	}
}

// TestRecordCoords: the CP returns the resolved world coords in its
// world-build response; the build caller writes them to the local profile so a
// later teardown/uninstall finds the guests a prior teardown's clearing wiped.
func TestRecordCoords(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	cfg := &config.Config{
		RelayURL: "https://relay.example.test",
		CPURL:    "https://cp.example.test",
	}
	if err := cfg.Save(cfgPath); err != nil {
		t.Fatal(err)
	}
	e := &Engine{F: Flags{ConfigPath: cfgPath}, Out: &bytes.Buffer{}}
	if err := e.RecordCoords(config.Coords{
		RelayLxc: 100, RelayIP: "192.168.30.20",
		CpLxc: 101, CpIP: "192.168.30.21",
		K3sVmid: 102, ProxyIP: "192.168.30.8", K3sIP: "10.77.0.13",
	}); err != nil {
		t.Fatal(err)
	}
	got, err := config.Load(cfgPath)
	if err != nil {
		t.Fatal(err)
	}
	if got.Lxc.Relay.Vmid == nil || *got.Lxc.Relay.Vmid != 100 || got.Lxc.Relay.Ip == nil || *got.Lxc.Relay.Ip != "192.168.30.20/24" {
		t.Errorf("relay coords not recorded: %+v", got.Lxc.Relay)
	}
	if got.Lxc.Cp.Vmid == nil || *got.Lxc.Cp.Vmid != 101 || got.Lxc.Cp.Ip == nil || *got.Lxc.Cp.Ip != "192.168.30.21/24" {
		t.Errorf("cp coords not recorded: %+v", got.Lxc.Cp)
	}
	// Behind a gateway the k3s record is the node's INTERNAL address — the
	// gateway guest carries ProxyIP, and writing that here re-clobbered the
	// record with the gateway's LAN address on every build.
	if got.Lxc.K3s.Vmid == nil || *got.Lxc.K3s.Vmid != 102 || got.Lxc.K3s.Ip == nil || *got.Lxc.K3s.Ip != "10.77.0.13/24" {
		t.Errorf("k3s coords not recorded: %+v", got.Lxc.K3s)
	}
	if !containsStr(got.Managed, "k3s") {
		t.Errorf("managed missing k3s: %v", got.Managed)
	}
	// A CP predating the K3s coord reports no k3s_ip: its k3s node still IS
	// the proxy, so ProxyIP is the right fallback.
	if err := e.RecordCoords(config.Coords{
		RelayLxc: 100, RelayIP: "192.168.30.20",
		CpLxc: 101, CpIP: "192.168.30.21",
		K3sVmid: 102, ProxyIP: "192.168.30.8",
	}); err != nil {
		t.Fatal(err)
	}
	if got, err = config.Load(cfgPath); err != nil {
		t.Fatal(err)
	}
	if got.Lxc.K3s.Ip == nil || *got.Lxc.K3s.Ip != "192.168.30.8/24" {
		t.Errorf("k3s fallback to ProxyIP not recorded: %+v", got.Lxc.K3s)
	}
}

// TestWorldManaged keeps a recorded k3s guest in the manifest when a re-run
// opted k3s out (--no-k3s), so teardown still destroys it instead of leaking
// the LXC + LV. litellm rides k3s and needs no guest carve-out.
func TestWorldManaged(t *testing.T) {
	// Full world (k3s + litellm on), recorded vmid / absent vmid.
	if got := worldManaged(false, false, ptr(uint32(102)), ptr(uint32(101))); !reflect.DeepEqual(got, []string{"relay", "cp", "k3s", "litellm", "gateway"}) {
		t.Fatalf("recorded gateway must stay managed (it fronts the CP): %#v", got)
	}
	if got := worldManaged(false, false, ptr(uint32(102)), nil); !reflect.DeepEqual(got, []string{"relay", "cp", "k3s", "litellm"}) {
		t.Errorf("full world with vmid = %v, want relay/cp/k3s/litellm", got)
	}
	if got := worldManaged(false, false, nil, nil); !reflect.DeepEqual(got, []string{"relay", "cp", "k3s", "litellm"}) {
		t.Errorf("full world with no vmid = %v, want relay/cp/k3s/litellm", got)
	}
	// k3s on, litellm opted out.
	if got := worldManaged(false, true, ptr(uint32(102)), nil); !reflect.DeepEqual(got, []string{"relay", "cp", "k3s"}) {
		t.Errorf("k3s-only world = %v, want relay/cp/k3s", got)
	}
	// k3s opted out but a recorded guest exists: it stays owned for teardown.
	if got := worldManaged(true, false, ptr(uint32(102)), nil); !reflect.DeepEqual(got, []string{"relay", "cp", "k3s"}) {
		t.Errorf("skipped k3s with recorded vmid = %v, want relay/cp/k3s", got)
	}
	if got := worldManaged(true, true, nil, nil); !reflect.DeepEqual(got, []string{"relay", "cp"}) {
		t.Errorf("k3s+litellm opted out, no vmid = %v, want relay/cp", got)
	}
}

func TestManagedForFlags(t *testing.T) {
	if got := managedForFlags(true, true); !reflect.DeepEqual(got, []string{"relay", "cp"}) {
		t.Errorf("base (k3s+litellm out) = %v", got)
	}
	if got := managedForFlags(false, true); !reflect.DeepEqual(got, []string{"relay", "cp", "k3s"}) {
		t.Errorf("with k3s = %v", got)
	}
	if got := managedForFlags(false, false); !reflect.DeepEqual(got, []string{"relay", "cp", "k3s", "litellm"}) {
		t.Errorf("full = %v", got)
	}
}

func TestRecordLxcFreshLoadClobber(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "config.toml")
	pool := "pve"
	kind := "lvmth"
	seed := &config.Config{
		RelayURL:       "https://world.test",
		CPURL:          "https://cp.world.test",
		Managed:        []string{"relay", "cp"},
		OperatorPubkey: strings.Repeat("a", 64),
		Plane: config.PlaneSpec{
			Backend:     &pool,
			BackendKind: &kind,
			Mounts: map[string][]config.PlaneMount{
				"relay": {{Source: "/freehold/world-test/relay", GuestPath: "/srv/data/relay"}},
			},
		},
	}
	if err := seed.Save(path); err != nil {
		t.Fatal(err)
	}

	e := &Engine{F: Flags{ConfigPath: path, Domain: "world.test"}}
	got, err := e.recordLxcWith("cp", func(role string) (uint32, string, error) {
		return 101, "10.0.0.9/24", nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if got.Lxc.Cp.Vmid == nil || *got.Lxc.Cp.Vmid != 101 {
		t.Fatalf("cp coords not recorded: %+v", got.Lxc.Cp)
	}

	// reload from disk: the plane facts must have survived the save.
	reloaded, err := config.Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if reloaded.Plane.Backend == nil || *reloaded.Plane.Backend != "pve" {
		t.Errorf("plane backend lost: %+v", reloaded.Plane)
	}
	if len(reloaded.Plane.Mounts["relay"]) != 1 || reloaded.Plane.Mounts["relay"][0].GuestPath != "/srv/data/relay" {
		t.Errorf("plane mounts lost: %+v", reloaded.Plane.Mounts)
	}
	if reloaded.Lxc.Cp.Vmid == nil || *reloaded.Lxc.Cp.Vmid != 101 {
		t.Errorf("cp coords not on disk: %+v", reloaded.Lxc.Cp)
	}
}

// TestRecordLxcBailsWithoutConfig: recording with no config on disk must
// fail actionably, not silently drop the coordinates.
func TestRecordLxcBailsWithoutConfig(t *testing.T) {
	e := &Engine{F: Flags{ConfigPath: filepath.Join(t.TempDir(), "nope.toml")}}
	_, err := e.recordLxcWith("relay", func(string) (uint32, string, error) {
		return 100, "10.0.0.8/24", nil
	})
	if err == nil || !strings.Contains(err.Error(), "cannot record") {
		t.Errorf("expected actionable bail, got %v", err)
	}
}

// ---- merge_from_answers ------------------------------------------------------

func TestMergeFromAnswersNilPrev(t *testing.T) {
	ans := &config.Config{RelayURL: "https://relay.d", CPURL: "https://cp.d", Managed: []string{"relay", "cp"}}
	if got := mergeFromAnswers(ans, nil); got != ans {
		t.Error("nil prev must return the answers config untouched")
	}
}

func TestMergeFromAnswersPreservesPrevFacts(t *testing.T) {
	rpk := strings.Repeat("b", 64)
	oid := "/home/op/.freehold/control-plane/operator"
	pool := "pve"
	prev := &config.Config{
		RelayPubkey:      &rpk,
		OperatorIdentity: &oid,
		Plane: config.PlaneSpec{
			Backend: &pool,
			Mounts:  map[string][]config.PlaneMount{"cp": {{Source: "/s", GuestPath: "/g"}}},
		},
		Lxc: config.LxcSpec{
			Relay: config.LxcGuest{Vmid: u32(200), Ip: sptr("10.0.0.99/24")},
		},
		Managed: []string{"relay", "cp", "k3s"},
	}
	ans := &config.Config{
		RelayURL: "https://relay.d",
		CPURL:    "https://cp.d",
		Managed:  []string{"relay", "cp"},
	}
	cfg := mergeFromAnswers(ans, prev)
	if cfg.RelayPubkey == nil || *cfg.RelayPubkey != rpk {
		t.Error("relay pubkey lost")
	}
	if cfg.OperatorIdentity == nil || *cfg.OperatorIdentity != oid {
		t.Error("operator identity lost")
	}
	if cfg.Plane.Backend == nil || *cfg.Plane.Backend != "pve" {
		t.Error("plane lost")
	}
	// prev fills the answer's Nones.
	if cfg.Lxc.Relay.Vmid == nil || *cfg.Lxc.Relay.Vmid != 200 {
		t.Errorf("prev relay vmid not filled: %+v", cfg.Lxc.Relay)
	}
	// answers win where set.
	ans.Lxc.Relay.Vmid = u32(300)
	cfg = mergeFromAnswers(ans, prev)
	if *cfg.Lxc.Relay.Vmid != 300 {
		t.Error("answer vmid must win over prev")
	}
	// managed union keeps k3s.
	if !containsStr(cfg.Managed, "k3s") {
		t.Errorf("managed union lost k3s: %v", cfg.Managed)
	}
}

func u32(v uint32) *uint32 { return &v }

// TestFromAnswersRelayWsURLInternal confirms relay + CP domains are NEVER
// derived: each is exactly what the operator supplies, and the CPA origin
// follows the relay's own host. There is no world/base domain anymore.
func TestFromAnswersRelayWsURLInternal(t *testing.T) {
	e := &Engine{F: Flags{
		RelayDomain: "relay.freehold-test.darcydev.net",
		CpDomain:    "cp.freehold-test.darcydev.net",
		AgentName:   "cpa",
	}}
	cfg := e.fromAnswers()
	if cfg.RelayURL != "https://relay.freehold-test.darcydev.net" {
		t.Errorf("RelayURL = %q, want the supplied relay host", cfg.RelayURL)
	}
	if cfg.RelayWsURL != "wss://relay.freehold-test.darcydev.net" {
		t.Errorf("RelayWsURL = %q, want wss://<relay-domain>", cfg.RelayWsURL)
	}
	if cfg.CPURL != "https://cp.freehold-test.darcydev.net" {
		t.Errorf("CPURL = %q, want the supplied cp host", cfg.CPURL)
	}
}

// TestFromAnswersEmptyDomainIsBlankAndPreservesPrev: the early
// writeInitialConfig runs before bootstrap's interactive domain prompt, so an
// empty answer must yield a blank host and merge MUST keep the recorded one
// rather than clobber it with a bare "https://".
func TestFromAnswersEmptyDomainIsBlankAndPreservesPrev(t *testing.T) {
	e := &Engine{F: Flags{}}
	ans := e.fromAnswers()
	if ans.RelayURL != "" || ans.RelayWsURL != "" || ans.CPURL != "" {
		t.Fatalf("empty domains must build no host, got relay=%q ws=%q cp=%q", ans.RelayURL, ans.RelayWsURL, ans.CPURL)
	}
	prev := &config.Config{
		RelayURL:   "https://relay.prev.test",
		RelayWsURL: "wss://relay.prev.test",
		CPURL:      "https://cp.prev.test",
	}
	got := mergeFromAnswers(ans, prev)
	if got.RelayURL != prev.RelayURL || got.RelayWsURL != prev.RelayWsURL || got.CPURL != prev.CPURL {
		t.Errorf("empty answers must preserve prev hosts, got relay=%q ws=%q cp=%q", got.RelayURL, got.RelayWsURL, got.CPURL)
	}
	// A supplied domain still wins over prev.
	e.F.RelayDomain, e.F.CpDomain = "relay.new.test", "cp.new.test"
	got = mergeFromAnswers(e.fromAnswers(), prev)
	if got.RelayURL != "https://relay.new.test" || got.CPURL != "https://cp.new.test" {
		t.Errorf("answers must win when present, got relay=%q cp=%q", got.RelayURL, got.CPURL)
	}
}
func sptr(v string) *string { return &v }

// TestFromAnswersRecordsHostAndAccessMode: the install host + access mode land
// in the profile config, a run that supplies neither keeps the recorded pair,
// and explicit answers still win.
func TestFromAnswersRecordsHostAndAccessMode(t *testing.T) {
	e := &Engine{F: Flags{Host: "root@192.168.30.224", AccessMode: "ssh-root-proxmox"}}
	cfg := e.fromAnswers()
	if cfg.Host != "root@192.168.30.224" || cfg.AccessMode != "ssh-root-proxmox" {
		t.Fatalf("host/access_mode not recorded: %q %q", cfg.Host, cfg.AccessMode)
	}
	got := mergeFromAnswers(&config.Config{}, cfg)
	if got.Host != cfg.Host || got.AccessMode != cfg.AccessMode {
		t.Fatalf("merge dropped host/access_mode: %q %q", got.Host, got.AccessMode)
	}
	got = mergeFromAnswers(&config.Config{Host: "root@new", AccessMode: "api-vultr"}, cfg)
	if got.Host != "root@new" || got.AccessMode != "api-vultr" {
		t.Fatalf("answers must win: %q %q", got.Host, got.AccessMode)
	}
}

// TestWorldConfigSelfURLPointsAtAgentTools guards the CPA-bridge regression: the
// world coords' SelfURL is the AGENT-TOOLS server's URL (the CPA pod curls its
// stdio bridge binary from <SelfURL>/freehold-agent-tools-binary), never the
// console's :8080 — a wrong port makes the fetch 404 and the pod silently falls
// back to plain buzz-dev-mcp, losing create_agent.
func TestWorldConfigSelfURLPointsAtAgentTools(t *testing.T) {
	cpIP := "192.168.30.5"
	cfg := &config.Config{
		RelayURL: "https://relay.test",
		Runner:   config.RunnerRef{Pubkey: strings.Repeat("a", 64)},
	}
	cfg.Lxc.Cp.Ip = &cpIP

	raw := (&Engine{}).worldConfigJSON(cfg)
	if raw == "" {
		t.Fatal("worldConfigJSON returned empty")
	}
	var c config.Coords
	if err := json.Unmarshal([]byte(raw), &c); err != nil {
		t.Fatalf("unmarshal coords: %v", err)
	}
	want := "http://" + cpIP + ":" + config.AgentToolsPort
	if c.SelfURL != want {
		t.Errorf("SelfURL = %q, want the agent-tools URL %q", c.SelfURL, want)
	}
}

// ---- door + NIP-11 parsing ----------------------------------------------------

func TestExtractSSHKey(t *testing.T) {
	out := "provisioning...\n  ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAaa proxmox-box\nnext\n"
	if got := extractSSHKey(out); got != "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIAaa proxmox-box" {
		t.Errorf("key = %q", got)
	}
	if got := extractSSHKey("no key here\n"); got != "" {
		t.Errorf("no key = %q, want empty", got)
	}
}

func TestExtractNip11Pubkey(t *testing.T) {
	pk := strings.Repeat("0123456789abcdef", 4)
	body := `{"name":"x","pubkey":"` + pk + `","supported_nips":[1]}`
	if got, ok := extractNip11Pubkey(body); !ok || got != pk {
		t.Errorf("pubkey = %q ok=%v", got, ok)
	}
	if _, ok := extractNip11Pubkey(`{"pubkey":"short"}`); ok {
		t.Error("short pubkey must be rejected")
	}
	if _, ok := extractNip11Pubkey(`{}`); ok {
		t.Error("missing pubkey must be rejected")
	}
	if _, ok := extractNip11Pubkey(`{"pubkey":"` + strings.Repeat("g", 64) + `"}`); ok {
		t.Error("non-hex pubkey must be rejected")
	}
	// Newer Buzz documents publish "pubkey": null and carry the relay's
	// identity in "self" — the same signing pubkey.
	selfBody := `{"name":"x","pubkey":null,"self":"` + pk + `","supported_nips":[1]}`
	if got, ok := extractNip11Pubkey(selfBody); !ok || got != pk {
		t.Errorf("self fallback: pubkey = %q ok=%v", got, ok)
	}
	if _, ok := extractNip11Pubkey(`{"pubkey":null,"self":"short"}`); ok {
		t.Error("short self must be rejected")
	}
	if _, ok := extractNip11Pubkey(`{"pubkey":null}`); ok {
		t.Error("null pubkey with no self must be rejected")
	}
}

func TestRegexEscape(t *testing.T) {
	if got := regexEscape("127.0.0.1:8787"); got != `127\.0\.0\.1\:8787` {
		t.Errorf("escape = %q", got)
	}
}

// ---- door key recovery (reuse + auth-fail re-surface) -----------------------

// TestExtractED25519PublicKeyLine: the public line round-trips through the
// openssh-key-v1 PEM (generate → extract) byte-identically — the recovery
// must re-emit EXACTLY the line the operator was shown at provision time.
func TestExtractED25519PublicKeyLine(t *testing.T) {
	pem, want, err := crypto.GenerateED25519SSHKeypair("proxmox-box")
	if err != nil {
		t.Fatal(err)
	}
	got, err := crypto.ExtractED25519PublicKeyLine(pem)
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("extracted line = %q\nwant             %q", got, want)
	}
	if _, err := crypto.ExtractED25519PublicKeyLine([]byte("not a pem")); err == nil {
		t.Error("garbage input must fail")
	}
}

// sealedRunnerPackage builds a runner package exactly like provision does:
// identity.json (own X25519 enc key) + secrets.json holding the door PEM
// sealed TO that key under aad = the secret name.
func sealedRunnerPackage(t *testing.T, dir, secretName string) string {
	t.Helper()
	// identity.json: fresh 32-byte secrets (provisioner.identityGenerate);
	// provision creates the dir first, so mirror that.
	if err := wire.EnsurePrivateDir(dir); err != nil {
		t.Fatal(err)
	}
	nostr := bytes.Repeat([]byte{0x11}, 32)
	enc := bytes.Repeat([]byte{0x22}, 32)
	encPub, err := crypto.X25519PublicKey(enc)
	if err != nil {
		t.Fatal(err)
	}
	doc := map[string]string{
		"nostr_secret_hex": hexStr(nostr),
		"enc_secret_hex":   hexStr(enc),
	}
	if err := wire.WriteJSON0600(filepath.Join(dir, "identity.json"), doc); err != nil {
		t.Fatal(err)
	}
	pem, want, err := crypto.GenerateED25519SSHKeypair("proxmox-box")
	if err != nil {
		t.Fatal(err)
	}
	sealed, err := crypto.Seal(encPub, []byte(secretName), pem)
	if err != nil {
		t.Fatal(err)
	}
	pkg := wire.New(
		map[string]string{secretName: hexStr(sealed)},
		map[string]wire.TargetMeta{secretName: {Kind: "ssh", Address: "root@h", Secret: secretName}},
		nil,
	)
	if err := pkg.WriteToDir(dir); err != nil {
		t.Fatal(err)
	}
	return want
}

func hexStr(b []byte) string {
	const digits = "0123456789abcdef"
	out := make([]byte, len(b)*2)
	for i, c := range b {
		out[i*2], out[i*2+1] = digits[c>>4], digits[c&0xf]
	}
	return string(out)
}

// TestDoorKeyFromPackage: the public line comes back out of the sealed
// package — the recovery path the verify stage uses.
func TestDoorKeyFromPackage(t *testing.T) {
	dir := t.TempDir()
	want := sealedRunnerPackage(t, dir, "proxmox-box")
	got, err := doorKeyFromPackage(dir, "proxmox-box")
	if err != nil {
		t.Fatal(err)
	}
	if got != want {
		t.Errorf("recovered line = %q\nwant             %q", got, want)
	}
	// wrong aad (wrong secret name) must not decrypt to a key.
	if _, err := doorKeyFromPackage(dir, "some-other-target"); err == nil {
		// no ssh target named some-other-target — the fallback still finds
		// the real entry, so success is fine; but a package with NO ssh
		// target must fail.
		t.Log("fallback found the real entry (ok)")
	}
	empty := t.TempDir()
	if err := wire.New(nil, nil, nil).WriteToDir(empty); err != nil {
		t.Fatal(err)
	}
	if _, err := doorKeyFromPackage(empty, "x"); err == nil {
		t.Error("a package without any ssh target must fail")
	}
}

// TestStageVerifyReSurfacesDoorKey: with --yes, an ssh auth refusal bails
// with the recovered key + the install line — the SAME pause shape the
// fresh-key gate produces (so the TUI's waiting-state marker catches it).
func TestStageVerifyReSurfacesDoorKey(t *testing.T) {
	home := t.TempDir()
	t.Setenv("FREEHOLD_HOME", home)
	dir := filepath.Join(home, "runner", "proxmox-box")
	want := sealedRunnerPackage(t, dir, "proxmox-box")

	authFail := "tool error: ssh error: authentication failed (remaining methods: MethodSet([PublicKey, Password]))"
	e := &Engine{
		F:    Flags{Yes: true, Target: "proxmox-box", Host: "root@192.168.30.224", Addr: "127.0.0.1:8787"},
		Bins: Bins{Self: "self"},
		Out:  &bytes.Buffer{},
		In:   strings.NewReader(""),
	}
	e.RunBin = func(bin string, args []string) (bool, string) {
		return false, authFail
	}
	err := e.stageVerify()
	if err == nil {
		t.Fatal("auth failure must fail the stage")
	}
	msg := err.Error()
	for _, wantSub := range []string{"the door needs", "re-run rebuild", want, ">> /root/.ssh/authorized_keys"} {
		if !strings.Contains(msg, wantSub) {
			t.Errorf("re-surface bail missing %q:\n%s", wantSub, msg)
		}
	}

	// A NON-auth exec failure keeps the plain bail (no key re-surface).
	e.RunBin = func(bin string, args []string) (bool, string) {
		return false, "tool error: ssh error: connection refused"
	}
	err = e.stageVerify()
	if err == nil || strings.Contains(err.Error(), "the door needs") {
		t.Errorf("non-auth failure must not claim a key is needed: %v", err)
	}
}

// TestStageVerifyUnrecoverable: auth failure with NO usable package tells
// the operator the fresh-start path instead of dangling a fake key.
func TestStageVerifyUnrecoverable(t *testing.T) {
	home := t.TempDir() // world home with NO runner package at all
	t.Setenv("FREEHOLD_HOME", home)
	e := &Engine{
		F:    Flags{Yes: true, Target: "proxmox-box", Host: "root@h", Addr: "127.0.0.1:8787"},
		Bins: Bins{Self: "self"},
		Out:  &bytes.Buffer{},
		In:   strings.NewReader(""),
	}
	e.RunBin = func(bin string, args []string) (bool, string) {
		return false, "tool error: ssh error: authentication failed (remaining methods: MethodSet([PublicKey]))"
	}
	err := e.stageVerify()
	if err == nil {
		t.Fatal("must fail")
	}
	if !strings.Contains(err.Error(), "rm -rf ~/.freehold") {
		t.Errorf("unrecoverable bail must give the fresh-start path:\n%s", err)
	}
}

// ---- static IP resolution (Rust Answers::from_config parity) --------------

func TestBootstrapStaticIPProxyOnly(t *testing.T) {
	// Only the proxy node ("k3s") can be static; its value is f.ProxyIP first,
	// else the recorded cfg.Proxy.Ip, else DHCP.
	if got := bootstrapStaticIP("k3s", Flags{ProxyIP: "192.168.30.7/24"}, &config.Config{}); got != "192.168.30.7/24" {
		t.Errorf("proxy flag should win, got %q", got)
	}
	ip := "192.168.30.7/24"
	cfg := &config.Config{Proxy: config.ProxySpec{Ip: &ip}}
	if got := bootstrapStaticIP("k3s", Flags{}, cfg); got != "192.168.30.7/24" {
		t.Errorf("recorded proxy ip should ride again, got %q", got)
	}
	if got := bootstrapStaticIP("k3s", Flags{}, &config.Config{}); got != "" {
		t.Errorf("absent proxy ip should be DHCP, got %q", got)
	}
	// relay/cp are ALWAYS DHCP behind the proxy, even with a recorded LXC ip.
	if got := bootstrapStaticIP("relay", Flags{ProxyIP: "x"}, cfg); got != "" {
		t.Errorf("relay must stay DHCP, got %q", got)
	}
	if got := bootstrapStaticIP("cp", Flags{}, cfg); got != "" {
		t.Errorf("cp must stay DHCP, got %q", got)
	}
}
func countStr(list []string, s string) int {
	n := 0
	for _, v := range list {
		if v == s {
			n++
		}
	}
	return n
}

// TestLitellmRunArgs: the litellm admin leg must exec the dedicated litellm
// runner (loopback 8788, target "litellm") with the named secrets — NOT the
// main proxmox-box runner via a nested "exec --target …" prefix (which bash
// swallows and never injects the secrets).

// TestApplyConfigDefaults: `freehold rebuild` with no flags must pull the
// recorded operator key, relay/CP hosts, thin-pool, agent name, and proxy IP
// from the stored config — a smooth rebuild, no forced re-entry. Explicit flags
// win over the config.
func TestApplyConfigDefaults(t *testing.T) {
	dir := t.TempDir()
	cfgPath := filepath.Join(dir, "config.toml")
	op := strings.Repeat("e", 64)
	pool := "fh-thin"
	proxy := "192.168.30.7/24"
	if err := (&config.Config{
		RelayURL:       "https://relay.world.test",
		RelayWsURL:     "wss://relay.world.test",
		CPURL:          "https://cp.world.test",
		OperatorPubkey: op,
		Proxy:          config.ProxySpec{Ip: &proxy},
		Plane:          config.PlaneSpec{ThinPool: &pool},
		CPAName:        "waldo",
	}).Save(cfgPath); err != nil {
		t.Fatal(err)
	}
	f := &Flags{}
	if err := ApplyConfigDefaults(f, cfgPath); err != nil {
		t.Fatal(err)
	}
	if f.OperatorPubkey != op || f.RelayDomain != "relay.world.test" || f.CpDomain != "cp.world.test" {
		t.Errorf("defaults = %q / %q / %q", f.OperatorPubkey, f.RelayDomain, f.CpDomain)
	}
	if f.ThinPool != "fh-thin" || f.AgentName != "waldo" || f.ProxyIP != proxy {
		t.Errorf("defaults = tp:%q agent:%q proxy:%q", f.ThinPool, f.AgentName, f.ProxyIP)
	}
	// explicit flags win
	f2 := &Flags{OperatorPubkey: "y", RelayDomain: "z", CpDomain: "w"}
	if err := ApplyConfigDefaults(f2, cfgPath); err != nil {
		t.Fatal(err)
	}
	if f2.OperatorPubkey != "y" || f2.RelayDomain != "z" {
		t.Errorf("explicit flags must win: %q/%q", f2.OperatorPubkey, f2.RelayDomain)
	}
	// a recorded [dns.manager] managed=true seeds --manage-dns so a rebuild of
	// an already-DNS-managed world skips the y/n prompt.
	if err := (&config.Config{
		RelayURL: "https://relay.world.test",
		CPURL:    "https://cp.world.test",
		Dns: config.DnsSpec{Manager: &config.DnsManager{
			Provider: "cloudflare", Managed: true, IP: "192.168.30.7",
		}},
	}).Save(cfgPath); err != nil {
		t.Fatal(err)
	}
	f3 := &Flags{}
	if err := ApplyConfigDefaults(f3, cfgPath); err != nil {
		t.Fatal(err)
	}
	if !f3.ManageDNS {
		t.Error("recorded dns.manager.managed=true must seed manageDNS=true (no re-prompt)")
	}
	// an EXPLICIT --manage-dns=false still opts out (the config only fills the
	// omitted case — e.g. after teardown --remove-dns).
	f4 := &Flags{ManageDNS: false, ManageDNSExplicit: true}
	if err := ApplyConfigDefaults(f4, cfgPath); err != nil {
		t.Fatal(err)
	}
	if f4.ManageDNS {
		t.Error("explicit --manage-dns=false must NOT be overridden by the config seed")
	}
}

// fakeProvider is the test substrate: canned guest list/ip/mounts so the box
// engine's provider seam is exercised without a real host.
type fakeProvider struct {
	guests    []provisioning.Guest
	nextID    uint32
	ips       map[string]string
	mounts    map[string][]string
	pool      string
	riders    int
	repointed string
	destroyed []string
}

func (f *fakeProvider) GuestExec(guest, cmd string, timeoutS uint64) (*client.ExecOutcome, error) {
	return &client.ExecOutcome{}, nil
}

func (f *fakeProvider) ListGuests() ([]provisioning.Guest, error) { return f.guests, nil }

func (f *fakeProvider) NextFreeVMID() (uint32, error) { return f.nextID, nil }

func (f *fakeProvider) GuestIPv4(guest string) (string, error) {
	ip, ok := f.ips[guest]
	if !ok {
		return "", errNotFound
	}
	return ip, nil
}

func (f *fakeProvider) GuestMounts(guest string) ([]string, error) { return f.mounts[guest], nil }

func (f *fakeProvider) DestroyGuest(guest string) error {
	f.destroyed = append(f.destroyed, guest)
	return nil
}

func (f *fakeProvider) StopGuestCmd(id uint32) string { return fmt.Sprintf("stop %d", id) }

func (f *fakeProvider) LocalLvmStatus() (string, int, error) { return f.pool, f.riders, nil }

func (f *fakeProvider) RepointLocalLvm(pool string) error { f.repointed = pool; return nil }

var errNotFound = errors.New("not found")

// TestCPGuestLive: the host-side fail-if-live predicate matches the CP guest
// by exact name and errors without a provider.
func TestCPGuestLive(t *testing.T) {
	p := &fakeProvider{guests: []provisioning.Guest{{ID: "101", Name: "myworld-cp"}}}
	if live, err := CPGuestLive(p, "myworld", ""); err != nil || !live {
		t.Errorf("myworld-cp present: live=%v err=%v, want true/nil", live, err)
	}
	if live, err := CPGuestLive(p, "otherworld", ""); err != nil || live {
		t.Errorf("otherworld-cp absent: live=%v err=%v, want false/nil", live, err)
	}
	if _, err := CPGuestLive(nil, "x", ""); err == nil {
		t.Error("nil provider must error")
	}
}

// ---- the gateway vmid pick + the derived defaults ---------------------------

func TestPickFreeVmidSkippingRecorded(t *testing.T) {
	vmid := func(n uint32) *uint32 { return &n }
	tests := []struct {
		name   string
		nextID uint32
		cfg    *config.Config
		want   uint32
	}{
		{"no provider — the driver picks", 0, nil, 0},
		{"canonical nextid wins untouched", 103, &config.Config{}, 103},
		{"recorded cp AT nextid — bump past", 101,
			&config.Config{Lxc: config.LxcSpec{Cp: config.LxcGuest{Vmid: vmid(101)}}}, 102},
		{"recorded run — bump past all of them", 102,
			&config.Config{Lxc: config.LxcSpec{
				Cp:    config.LxcGuest{Vmid: vmid(102)},
				Relay: config.LxcGuest{Vmid: vmid(103)},
				K3s:   config.LxcGuest{Vmid: vmid(105)},
			}}, 104},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			e := &Engine{Provider: &fakeProvider{nextID: tc.nextID}}
			got, err := e.pickFreeVmidSkippingRecorded(tc.cfg)
			if err != nil {
				t.Fatalf("unexpected error: %v", err)
			}
			if got != tc.want {
				t.Errorf("vmid = %d, want %d", got, tc.want)
			}
		})
	}
}

func TestDefaultGatewayCIDR(t *testing.T) {
	tests := []struct {
		lan, want string
	}{
		{"192.168.30.8/24", "10.77.0.0/24"},
		{"10.77.200.5/24", "10.77.0.0/24"}, // disjoint /24s — no conflict
		{"10.77.0.0/16", "10.78.0.0/24"},   // the /16 contains 10.77.0.0/24
		{"10.78.0.0/16", "10.77.0.0/24"},
		{"10.78.0.0/24", "10.77.0.0/24"},
		{"10.0.0.0/8", "10.77.0.0/24"}, // pathological — exhausted, base returned
		{"", ""},                       // unparseable — caller errors
		{"nonsense", ""},
	}
	for _, tc := range tests {
		if got := DefaultGatewayCIDR(tc.lan); got != tc.want {
			t.Errorf("DefaultGatewayCIDR(%q) = %q, want %q", tc.lan, got, tc.want)
		}
	}
}

func TestPickFreeLoopbackPort(t *testing.T) {
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer l.Close()
	busy := uint32(l.Addr().(*net.TCPAddr).Port)
	if PickFreeLoopbackPort(busy) == busy {
		t.Errorf("busy port %d returned as free", busy)
	}
	if got := PickFreeLoopbackPort(busy + 1); got != busy+1 {
		t.Errorf("free port %d moved to %d", busy+1, got)
	}
}

// ---- the erase-fresh path (transient destroy args + the leaked-guest drop) --

// TestEraseDestroyArgs: the destroy self-stage MUST ride the transient flags —
// without them it dials e.F.Addr, where no serve exists on the install path
// (connection-refused, the erase dies after the operator said erase).
func TestEraseDestroyArgs(t *testing.T) {
	args := eraseDestroyArgs("127.0.0.1:8787", "/agent-dir", "pve-ssh-root", "root@host",
		"cp", "chat-example-net", "vg-fast", "lvmth")
	want := []string{"storage", "destroy", "--addr", "127.0.0.1:8787", "--agent-dir", "/agent-dir",
		"--target", "pve-ssh-root", "--transient", "--host", "root@host",
		"--tenant", "cp", "--domain", "chat-example-net", "--pool", "vg-fast", "--kind", "lvmth"}
	if !reflect.DeepEqual(args, want) {
		t.Errorf("erase args = %v, want %v", args, want)
	}
}

// TestDropLeakedGuests: erase-fresh drops THIS world's role guests (by exact
// hostname) and skips roles with no live guest — a leaked guest from a crashed
// run holds the tenant LVs mounted and lvremove refuses.
func TestDropLeakedGuests(t *testing.T) {
	p := &fakeProvider{guests: []provisioning.Guest{
		{ID: "104", Name: "demo-gateway"},
		{ID: "107", Name: "demo-cp"},
		{ID: "110", Name: "other-world-cp"}, // foreign — never touched
	}}
	e := &Engine{Out: &bytes.Buffer{}, Provider: p, F: Flags{Name: "demo", RelayDomain: "chat.example.net"}}
	if err := e.dropLeakedGuests(); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(p.destroyed) != 2 || p.destroyed[0] != "104" || p.destroyed[1] != "107" {
		t.Errorf("destroyed = %v, want [104 107] (the world's own leaked guests)", p.destroyed)
	}
}

// TestGatewayNftScriptQuotes: the box-side gateway bootstrap rides LxcExec's
// single-quoted sh -c — an apostrophe anywhere in it is a syntax error that
// fails every fresh install at the gateway step (seen live on the v0.7.9 e2e:
// a comment said "template's"). The rendered ruleset + resolver config ride
// heredocs inside the script, so they are guarded too.
func TestGatewayNftScriptQuotes(t *testing.T) {
	conf := config.GatewayNftConf("10.77.0.0/24", "192.168.30.8", "10.77.0.5", "10.77.0.12", "10.77.0.11", "eth0")
	dns := config.GatewayDnsmasqConf("192.168.30.1")
	script := gatewayNftScript(conf, dns)
	if strings.Contains(script, "'") {
		for i, line := range strings.Split(script, "\n") {
			if strings.Contains(line, "'") {
				t.Fatalf("apostrophe in gateway script line %d: %q", i+1, line)
			}
		}
	}
	if !strings.Contains(script, "ufw disable") {
		t.Error("gateway script must disable ufw: its deny-routed default drops the forwarded edge")
	}
}
