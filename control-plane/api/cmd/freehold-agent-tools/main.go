// Command freehold-agent-tools is the CP's dedicated agent-management MCP
// server. It runs on the control plane as its own privileged process and
// exposes create_agent / grant_agent / manage_agent to agents — a DISTINCT
// semantic surface from the runner's generic exec funnel. Each tool handler
// calls internal/agent/tools.go in-process (direct, not a proxy, not an HTTP
// API hop), and callers authenticate with the same shared signed-header scheme
// the runner uses (core/src/auth.rs): granted pubkey + BIP-340 over
// `audience|ts|raw_body`, 60s window.
//
// The WHITELIST is the server's own relay roster, not a static list: the
// server is a private NIP-29 channel (9007), grants are channel membership
// (9000 put-user / 9001 remove-user), and the live whitelist is the relay's
// signed 39002 roster, read fresh for every call and fail-closed on relay
// outage — the exact model a runner's grants follow. Seeded at bootstrap with
// the operator/build identity; revocation is a roster change, no restart.
//
// Subcommands:
//
//	identity --state-dir DIR      mint (or reuse) the server's identity, print its pubkey
//	serve    ...                  MCP JSON-RPC over HTTP on the CP
//	mcp      ...                  stdio MCP facade the CPA pod's harness spawns,
//	                               forwarding to serve with the agent's signed auth
//	registry <verb> ...           verify/import-console-managed registry ops the
//	                               versioned migration scripts drive
package main

import (
	"context"
	"encoding/hex"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"
	"path/filepath"
	"strings"

	"github.com/charmbracelet/x/term"

	"freehold/agents"
	"freehold/contract/config"
	"freehold/contract/crypto"
	"freehold/contract/delegate"
	"freehold/contract/identity"
	"freehold/contract/relay"
	"freehold/control-plane/api/agent"
	"freehold/control-plane/api/agenttools"
	"freehold/control-plane/api/cpbuild"
	"freehold/control-plane/api/cpstate"
)

const relayFreeholdChannel = "00000000-0000-4000-8000-00000000f0ef"

// bridgeByDefault reports whether a bare invocation (NO subcommand) should run
// as the mcp stdio Bridge: the harness drives it over a stdin PIPE with empty
// args, whereas an operator sitting at a real terminal meant to use a
// subcommand and should see usage instead. Any explicit subcommand always wins.
func bridgeByDefault(argc int, stdinTTY bool) bool { return argc == 0 && !stdinTTY }

func main() {
	log.SetFlags(0)
	if bridgeByDefault(len(os.Args)-1, term.IsTerminal(os.Stdin.Fd())) {
		cmdMCP(nil)
		return
	}
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	switch os.Args[1] {
	case "identity":
		cmdIdentity(os.Args[2:])
	case "seed":
		cmdSeed(os.Args[2:])
	case "mcp":
		cmdMCP(os.Args[2:])
	case "serve":
		cmdServe(os.Args[2:])
	case "registry":
		cmdRegistry(os.Args[2:])
	case "channel":
		cmdChannel(os.Args[2:])
	default:
		usage()
		os.Exit(2)
	}
}

func usage() {
	fmt.Fprintf(os.Stderr, `freehold-agent-tools — the CP's agent-management MCP server

usage:
  freehold-agent-tools identity --state-dir DIR          mint (or reuse) this server's identity, print its pubkey
  freehold-agent-tools seed --state-dir DIR --relay-url URL [--granted PK1,PK2]
                                                          create the server's private channel + member the granted
                                                          bootstrap identities into its roster (one-time bootstrap seed)
  freehold-agent-tools serve FLAGS                       serve create/grant/manage-agent over MCP (signed-header auth)
  freehold-agent-tools registry verify --registry PATH   migration 001: registry is a loadable store
  freehold-agent-tools registry import-console --registry PATH --console-state DIR
                                                          migration 002: fold console agents into the registry additively
  freehold-agent-tools channel edit --state-dir DIR --relay-url URL --as NAME --channel '#x'
                                    [--rename '#y'] [--visibility open|private]
                                                          true up an EXISTING channel's name/visibility as its owner
                                                          (migration surface; no-op when the identity/channel is absent)

serve FLAGS:
  --state-dir       DIR          durable identity + created-agent identity dirs (/srv/data/cp on the CP)
  --addr            HOST:PORT    HTTP MCP bind address (the CP's LAN address, e.g. 192.168.30.214:8089)
  --secret          HEX          this server's own Nostr secret (audience + roster-query + deploy identity)
  --relay-url       URL          the community relay HTTP origin
  --relay-ws        URL          the wss:// origin agent pods dial (defaults to relay-url https->wss)
  --relay-pubkey    HEX          the relay's signing pubkey (the 39002 roster trust anchor)
  --relay-lxc       VMID         the relay LXC's vmid (relay membership runs through the runner's pct exec)
  --relay-compose   DIR          relay compose dir inside the relay LXC (buzz-admin runs there)
  --k3s-vmid        VMID         the k3s LXC's vmid (agent pods apply here)
  --relay-host      HOST         relay's public host (Caddy edge front)
  --relay-ip        IP           relay LXC LAN IP (Caddy upstream), CIDR ok
  --cp-host         HOST         control plane's public host (Caddy edge front)
  --cp-ip           IP           cp LXC LAN IP (Caddy upstream), CIDR ok
  --cp-lxc          VMID         the cp LXC's vmid (the dnsmasq resolver lives here)
  --proxy-ip        IP           proxy/k3s node static IP (CIDR ok) the public hosts resolve to
  --litellm-ip      IP           litellm gateway node IP (k3s node), CIDR ok
  --plane-pool      POOL         durable-plane backend pool (VG or zpool), e.g. pve
  --plane-kind      KIND         recorded backend kind (zfs|lvmth); detect when empty
  --thin-pool       POOL         the freehold-CREATED thin pool (LVM-thin backend)
  --size-gb         GB           per-tenant LV size GB (LVM-thin)
  --pool-size-gb    GB           thin-pool size GB when carved
  --rootfs-gb       GB           LXC rootfs size GB (relay/k3s boots)
  --memory-mb       MB           LXC memory MB (relay/k3s boots)
  --storage         NAME         PVE LXC storage (relay/k3s boots)
  --relay-gw        IP           gateway for the k3s STATIC guest IP
  --bridge          NAME         PVE LXC bridge (relay/k3s boots)
  --runner-addr     ADDR         the CP's co-located runner MCP addr (127.0.0.1:8787) deploys run through
  --runner-pubkey   HEX          the runner's pubkey (audience for the deploy exec)
  --runner-target   TGT          the runner target whose door reaches the box (e.g. proxmox-box)
  --console-url     URL          the CP console base URL (create-agent registry)
  --cpa-name        NAME         the CPA display name (a create of this name deploys as the CPA)
  --owner-pubkey    HEX          the agent identity secret's owner (operator pubkey)
  --litellm-base    URL          litellm gateway base URL for agent pods (CPA uses it to reason)
`)
}

func cmdIdentity(args []string) {
	fs := flag.NewFlagSet("identity", flag.ExitOnError)
	stateDir := fs.String("state-dir", "", "durable state dir")
	encPubkey := fs.Bool("enc-pubkey", false, "print the ENCRYPTION pubkey (X25519 of the enc secret) instead of the nostr pubkey")
	fs.Parse(args)
	if *stateDir == "" {
		log.Fatal("identity needs --state-dir")
	}
	id, _, err := serverIdentity(*stateDir)
	if err != nil {
		log.Fatalf("identity: %v", err)
	}
	if *encPubkey {
		secret, err := hex.DecodeString(id.EncSecretHex)
		if err != nil {
			log.Fatalf("identity enc secret: %v", err)
		}
		pk, err := crypto.X25519PublicKey(secret)
		if err != nil {
			log.Fatalf("identity enc pubkey: %v", err)
		}
		fmt.Println(hex.EncodeToString(pk))
		return
	}
	pk, err := id.NostrPubkeyHex()
	if err != nil {
		log.Fatalf("identity: %v", err)
	}
	fmt.Println(pk)
}

// serverIdentity loads the durable identity in dir, minting it on first use.
func serverIdentity(dir string) (*identity.Identity, string, error) {
	if _, err := agent.EnsureIdentity(dir); err != nil {
		return nil, "", err
	}
	id, err := identity.Load(dir)
	if err != nil {
		return nil, "", err
	}
	pk, err := id.NostrPubkeyHex()
	if err != nil {
		return nil, "", err
	}
	return id, pk, nil
}

// cmdSeed creates this server's private channel (9007) — the one-time seed
// that establishes the CP-side roster as the durable source of truth for the
// AGENT surface (structurally the same as how --operator-pubkey seeds the
// console admin whitelist). The server is the channel owner, so it may
// member/revoke members itself going forward. The operator is NOT a member:
// it authenticates as the serve's local peer (--owner-pubkey); any prior
// membership is revoked here (put-user is additive — only --revoke heals).
func cmdSeed(args []string) {
	fs := flag.NewFlagSet("seed", flag.ExitOnError)
	stateDir := fs.String("state-dir", "", "durable state dir")
	relayURL := fs.String("relay-url", "", "relay HTTP origin (dial URL; LAN http://<domain>:3000 pre-Caddy)")
	relayAuthURL := fs.String("relay-auth-url", "", "relay CANONICAL URL for NIP-98 signing (public https://<domain>); defaults to relay-url")
	granted := fs.String("granted", "", "comma-separated bootstrap grant pubkeys to member")
	revoke := fs.String("revoke", "", "comma-separated pubkeys to REMOVE from the roster (idempotent cleanup)")
	name := fs.String("name", "agent-tools", "channel/identity display name")
	fs.Parse(args)
	if *stateDir == "" || *relayURL == "" {
		log.Fatal("seed needs --state-dir --relay-url")
	}
	id, pk, err := serverIdentity(*stateDir)
	if err != nil {
		log.Fatalf("seed identity: %v", err)
	}
	sec, err := hex.DecodeString(id.NostrSecretHex)
	if err != nil {
		log.Fatal(err)
	}
	authURL := *relayAuthURL
	if authURL == "" {
		authURL = *relayURL
	}
	if err := relay.CreateRunnerChannelAuth(*relayURL, authURL, sec, pk, *name); err != nil {
		log.Fatalf("seed channel: %v", err)
	}
	for _, g := range strings.Split(*granted, ",") {
		g = strings.TrimSpace(g)
		if g == "" {
			continue
		}
		if err := relay.PutUserAuth(*relayURL, authURL, sec, pk, g); err != nil {
			log.Fatalf("seed member %s: %v", g, err)
		}
	}
	for _, g := range strings.Split(*revoke, ",") {
		g = strings.TrimSpace(g)
		if g == "" {
			continue
		}
		// Best-effort: a world where the identity was never membered (a fresh
		// build) may have a relay that errors on removing a non-member. Never
		// abort the seed over cleanup — the roster just keeps a stale member.
		if err := relay.RemoveUserAuth(*relayURL, authURL, sec, pk, g); err != nil {
			log.Printf("seed revoke %s: %v (continuing)", g, err)
		}
	}
	fmt.Println(pk)
}

// cmdRegistry exposes the versioned-migration registry ops the migration
// scripts drive: `verify` (the registry is a loadable store) and
// `import-console` (fold the console state.json agents in additively). The
// script passes paths via argv (they are non-secret durable-plane paths); this
// keeps the Omarchy `<epoch>.sh` migration content deterministic and Go-tested.
func cmdRegistry(args []string) {
	if len(args) < 1 {
		log.Fatal("registry needs a verb: verify|import-console")
	}
	switch args[0] {
	case "verify":
		fs := flag.NewFlagSet("registry verify", flag.ExitOnError)
		path := fs.String("registry", "", "path to registry.json")
		fs.Parse(args[1:])
		if *path == "" {
			log.Fatal("registry verify needs --registry")
		}
		if err := agenttools.CheckRegistry(*path); err != nil {
			log.Fatalf("registry verify: %v", err)
		}
		fmt.Println("registry verified")
	case "import-console":
		fs := flag.NewFlagSet("registry import-console", flag.ExitOnError)
		path := fs.String("registry", "", "path to registry.json (authoritative)")
		console := fs.String("console-state", "", "console state dir (its state.json agents)")
		fs.Parse(args[1:])
		if *path == "" || *console == "" {
			log.Fatal("registry import-console needs --registry --console-state")
		}
		reg, err := agenttools.OpenRegistry(*path)
		if err != nil {
			log.Fatalf("registry open: %v", err)
		}
		if err := agenttools.ImportConsoleAgents(reg, *console); err != nil {
			log.Fatalf("registry import-console: %v", err)
		}
		fmt.Println("registry import-console converged")
	default:
		log.Fatalf("registry: unknown verb %q (verify|import-console)", args[0])
	}
}

// cmdChannel edits an EXISTING relay channel's metadata (kind 9002) as the
// channel's OWNER identity, so a versioned migration can true up channels a
// world already has (make #freehold private; archive a retired channel). It is
// a no-op (exit 0) when the identity or the channel is absent, so it runs
// safely on worlds that predate either.
func cmdChannel(args []string) {
	if len(args) < 1 {
		log.Fatal("channel needs a verb: edit")
	}
	switch args[0] {
	case "edit":
		fs := flag.NewFlagSet("channel edit", flag.ExitOnError)
		stateDir := fs.String("state-dir", "", "agent identity root (the agent-tools state dir)")
		relayURL := fs.String("relay-url", "", "relay HTTP origin (dial URL)")
		relayAuthURL := fs.String("relay-auth-url", "", "relay CANONICAL URL for NIP-98 signing; defaults to relay-url")
		as := fs.String("as", "", "agent name whose identity signs (the channel owner)")
		channel := fs.String("channel", "", "existing channel display name to edit (e.g. '#freehold-ai')")
		rename := fs.String("rename", "", "new display name (name tag)")
		visibility := fs.String("visibility", "", "new visibility: open|private")
		archived := fs.String("archived", "", "new archived state: true|false")
		fs.Parse(args[1:])
		if *stateDir == "" || *relayURL == "" || *as == "" || *channel == "" {
			log.Fatal("channel edit needs --state-dir --relay-url --as --channel")
		}
		if *rename == "" && *visibility == "" && *archived == "" {
			log.Fatal("channel edit needs --rename, --visibility, and/or --archived")
		}
		if *visibility != "" && *visibility != "open" && *visibility != "private" {
			log.Fatalf("channel edit: --visibility must be open or private, got %q", *visibility)
		}
		if *archived != "" && *archived != "true" && *archived != "false" {
			log.Fatalf("channel edit: --archived must be true or false, got %q", *archived)
		}
		authURL := *relayAuthURL
		if authURL == "" {
			authURL = *relayURL
		}

		id, err := identity.Load(cpbuild.AgentIdentityPath(*stateDir, *as))
		if err != nil {
			fmt.Printf("channel %s: no identity for %q under %s — skipping\n", *channel, *as, *stateDir)
			return
		}
		sec, err := hex.DecodeString(id.NostrSecretHex)
		if err != nil {
			log.Fatalf("channel edit: %s identity secret: %v", *as, err)
		}
		chID, _, ok, err := relay.FindChannelAuth(*relayURL, authURL, sec, *channel)
		if err != nil {
			log.Fatalf("channel edit: look up %s: %v", *channel, err)
		}
		if !ok {
			fmt.Printf("channel %s: not found — skipping\n", *channel)
			return
		}
		var tags [][]string
		if *rename != "" {
			// A channel already carrying the target name means this world is
			// already trued up (or a rebuild created it first): do NOT rename
			// into a duplicate — leave the old channel alone.
			other, _, dup, derr := relay.FindChannelAuth(*relayURL, authURL, sec, *rename)
			if derr == nil && dup && other != chID {
				fmt.Printf("channel %s: %q already exists — skipping rename\n", *channel, *rename)
			} else {
				tags = append(tags, []string{"name", *rename})
			}
		}
		if *visibility != "" {
			tags = append(tags, []string{"visibility", *visibility})
		}
		if *archived != "" {
			tags = append(tags, []string{"archived", *archived})
		}
		if len(tags) == 0 {
			fmt.Printf("channel %s: no change needed\n", *channel)
			return
		}
		if err := delegate.EditChannelAuth(*relayURL, authURL, sec, chID, tags...); err != nil {
			// The relay rejects EVERY mutation on an archived channel except an
			// archived=false edit — so archiving an already-archived channel is
			// the desired end state, not a failure (a retried migration run
			// lands here). Unarchive (archived=false) still fails loudly, and a
			// COMBINED edit (rename/visibility alongside archive) fails too: the
			// relay would drop the non-archive tags, so reporting success would
			// hide a partially-applied edit.
			if strings.Contains(err.Error(), "channel is archived") && *archived == "true" && *rename == "" && *visibility == "" {
				fmt.Printf("channel %s: already archived\n", *channel)
				return
			}
			// An authoritative refusal (the signer is not the channel
			// owner/admin) FAILS the command: the channel exists and needs its
			// edit, so a skip would report a hollow success — the librem
			// archive migration ran "ok" for days while archiving nothing.
			// Failing keeps the migration queue unmarked and the build report
			// loud until ownership is fixed.
			if authzRefused(err.Error()) {
				log.Fatalf("channel edit %s: relay refused (signer is not owner/admin): %v", *channel, err)
			}
			log.Fatalf("channel edit %s: %v", *channel, err)
		}
		fmt.Printf("channel %s updated\n", *channel)
	default:
		log.Fatalf("channel: unknown verb %q (edit)", args[0])
	}
}

// authzRefused reports whether a relay publish error is an authoritative
// refusal (the caller is not the channel owner/admin) rather than a transient
// failure. Matches the pinned buzz relay's wording + a 403 status.
func authzRefused(msg string) bool {
	for _, s := range []string{"not authorized", "not the channel owner", "owner/admin", "HTTP 403"} {
		if strings.Contains(msg, s) {
			return true
		}
	}
	return false
}

func cmdServe(args []string) {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	stateDir := fs.String("state-dir", "", "durable state dir")
	consoleStateDir := fs.String("console-state-dir", "/srv/data/cp/control-plane", "the CONSOLE's durable state dir (its state.json + console identity — the roster owner this server fronts)")
	addr := fs.String("addr", "127.0.0.1:8089", "HTTP MCP bind address")
	secret := fs.String("secret", "", "this server's Nostr secret hex (audience)")
	relayURL := fs.String("relay-url", "", "relay HTTP origin (dial URL; LAN http://<domain>:3000 pre-Caddy)")
	relayAuthURL := fs.String("relay-auth-url", "", "relay CANONICAL URL for NIP-98 signing (public https://<domain>); defaults to relay-url")
	relayWS := fs.String("relay-ws", "", "relay wss:// origin for agent pods")
	relayPK := fs.String("relay-pubkey", "", "relay signing pubkey (roster trust anchor)")
	var relayLxc, k3sVmid uint
	fs.UintVar(&relayLxc, "relay-lxc", 0, "relay LXC vmid")
	relayCompose := fs.String("relay-compose", "/srv/data/relay/deploy/compose", "relay compose dir")
	fs.UintVar(&k3sVmid, "k3s-vmid", 0, "k3s LXC vmid")
	relayHost := fs.String("relay-host", "", "relay's public host (Caddy edge front)")
	relayIP := fs.String("relay-ip", "", "relay LXC LAN IP (Caddy upstream), CIDR ok")
	cpHost := fs.String("cp-host", "", "control plane's public host (Caddy edge front)")
	cpIP := fs.String("cp-ip", "", "cp LXC LAN IP (Caddy upstream), CIDR ok")
	var cpLxc uint
	fs.UintVar(&cpLxc, "cp-lxc", 0, "cp LXC vmid (the dnsmasq resolver lives here)")
	proxyIP := fs.String("proxy-ip", "", "the EDGE the public hosts resolve to (gateway LAN IP behind a gateway; the k3s node otherwise)")
	k3sIP := fs.String("k3s-ip", "", "k3s node address (the internal one behind a gateway)")
	gatewayCIDR := fs.String("gateway-cidr", "", "internal subnet CIDR when the world rides a gateway (e.g. 10.77.0.0/24)")
	var gatewayVlan uint
	fs.UintVar(&gatewayVlan, "gateway-vlan", 0, "in-host bridge VLAN tag for the internal subnet (0 = untagged)")
	var gatewayLxc uint
	fs.UintVar(&gatewayLxc, "gateway-lxc", 0, "gateway guest vmid")
	litellmIP := fs.String("litellm-ip", "", "litellm gateway node IP (k3s node), CIDR ok")
	planePool := fs.String("plane-pool", "", "durable-plane backend pool (VG or zpool), e.g. pve")
	planeKind := fs.String("plane-kind", "", "recorded backend kind (zfs|lvmth); detect when empty")
	thinPool := fs.String("thin-pool", "", "the freehold-CREATED thin pool (LVM-thin backend)")
	var sizeGB, poolSizeGB uint
	fs.UintVar(&sizeGB, "size-gb", 10, "per-tenant LV size GB (LVM-thin)")
	fs.UintVar(&poolSizeGB, "pool-size-gb", 40, "thin-pool size GB when carved")
	rootfsGB := fs.Uint("rootfs-gb", 16, "LXC rootfs size GB (relay/k3s boots)")
	memoryMB := fs.Uint("memory-mb", 4096, "LXC memory MB (relay/k3s boots)")
	storageName := fs.String("storage", "local-lvm", "PVE LXC storage (relay/k3s boots)")
	relayGW := fs.String("relay-gw", "192.168.30.1", "gateway for the k3s STATIC guest IP")
	bridge := fs.String("bridge", "vmbr0", "PVE LXC bridge (relay/k3s boots)")
	runnerAddr := fs.String("runner-addr", "127.0.0.1:8787", "CP co-located runner MCP addr")
	runnerPK := fs.String("runner-pubkey", "", "runner pubkey (deploy exec audience)")
	runnerTarget := fs.String("runner-target", "", "runner target that reaches the box")
	cpaName := fs.String("cpa-name", agent.DefaultCPAName, "CPA display name")
	worldDomain := fs.String("world-domain", "", "the explicit world-root override (the profile's world_domain) — appFQDN/appWildcard/portalHost derive from it; empty = the CP host's derived shape")
	// The operator display name rides B64 (operatorNameArg) — free-form text
	// on a root-executed argv must never carry shell/flag metacharacters.
	operatorNameB64 := fs.String("operator-name-b64", "", "operator display name in Buzz, base64 (the kind:0 profile the build publishes; default \"Operator\")")
	pangolinB64 := fs.String("pangolin-b64", "", "the pangolin public-path coords (org/site/domain/dns_ip) as base64 JSON — the non-secret shape; the instance address + root key stay sealed CP-side")
	edgeAppsB64 := fs.String("edge-apps-b64", "", "the operator's edge riders ([edge.apps]: gate exemptions + gate-less rider vhosts) as base64 JSON — the render's third input beside the world coords and the apps registry")
	ownerPub := fs.String("owner-pubkey", "", "operator pubkey (agent identity secret owner)")
	litellmBase := fs.String("litellm-base", "", "litellm gateway base URL for agent pods")
	selfURL := fs.String("self-url", "", "this server's reachable HTTP base URL (e.g. http://<cpIP>:8089) the CPA pod bootstraps its mcp bridge from")
	repoURL := fs.String("repo-url", envOr("FREEHOLD_REPO_URL", agents.UpstreamRepoURL), "source repository the shared agent system-orientation block points at (fork/mirror override)")
	fs.Parse(args)

	if *stateDir == "" || *relayURL == "" {
		log.Fatal("serve needs --state-dir --relay-url")
	}
	if *runnerPK == "" || *runnerTarget == "" {
		log.Fatal("serve needs --runner-pubkey --runner-target (the CP's co-located runner the deploy runs through)")
	}
	if *ownerPub == "" {
		log.Fatal("serve needs --owner-pubkey (the operator identity that owns agent identity secrets)")
	}
	if *selfURL == "" {
		log.Fatal("serve needs --self-url (the reachable URL the CPA pod bootstraps its mcp bridge from)")
	}
	// The relay/k3s vmids are OPTIONAL: a fresh world (coords cleared at
	// teardown) has none recorded yet — world_build discovers + boots them and
	// the create-agent relay membership resolves the relay vmid by hostname.
	if relayLxc == 0 && k3sVmid == 0 {
		log.Print("serve: no relay/k3s vmids recorded — world_build will discover them (fresh world)")
	}
	// The secret is this server's durable identity (minted by `identity`/
	// `seed` in --state-dir); load it when not passed explicitly so the launch
	// argv never carries the nsec.
	if *secret == "" {
		id, _, err := serverIdentity(*stateDir)
		if err != nil {
			log.Fatalf("serve identity unreadable at %s: %v", *stateDir, err)
		}
		*secret = id.NostrSecretHex
	}
	secBytes, err := hex.DecodeString(*secret)
	if err != nil || len(secBytes) != 32 {
		log.Fatalf("--secret must be 32-byte hex: %v", err)
	}
	audience, err := crypto.PubkeyFromSecret(secBytes)
	if err != nil {
		log.Fatal(err)
	}
	relayWSURL := *relayWS
	if relayWSURL == "" {
		relayWSURL = strings.Replace(*relayURL, "https://", "wss://", 1)
	}
	litellmBaseURL := strings.TrimSpace(*litellmBase)
	if litellmBaseURL != "" {
		litellmBaseURL = strings.TrimSuffix(litellmBaseURL, "/") + "/v1"
	}
	operatorName := ""
	if arg := strings.TrimSpace(*operatorNameB64); arg != "" {
		var derr error
		if operatorName, derr = cpbuild.OperatorNameFromArg(arg); derr != nil {
			log.Fatalf("--operator-name-b64 is not valid base64: %v", derr)
		}
	}
	pangolinCoords, err := cpbuild.PangolinFromArg(*pangolinB64)
	if err != nil {
		log.Fatalf("--pangolin-b64 is not valid base64 JSON: %v", err)
	}
	edgeApps, err := cpbuild.EdgeAppsFromArg(*edgeAppsB64)
	if err != nil {
		log.Fatalf("--edge-apps-b64 is not valid base64 JSON: %v", err)
	}

	spec := &cpbuild.Spec{
		StateDir:            *stateDir,
		RelayURL:            *relayURL,
		RelayAuthURL:        *relayAuthURL,
		RelayWS:             relayWSURL,
		RelayPK:             *relayPK,
		RelayHost:           *relayHost,
		RelayIP:             strings.TrimSpace(config.StripCIDR(*relayIP)),
		CpHost:              *cpHost,
		CpIP:                strings.TrimSpace(config.StripCIDR(*cpIP)),
		CpLxc:               uint32(cpLxc),
		ProxyIP:             strings.TrimSpace(config.StripCIDR(*proxyIP)),
		LitellmIP:           strings.TrimSpace(config.StripCIDR(*litellmIP)),
		PlanePool:           *planePool,
		PlaneKind:           *planeKind,
		ThinPool:            *thinPool,
		SizeGB:              uint64(sizeGB),
		PoolSizeGB:          uint64(poolSizeGB),
		RootfsGB:            uint32(*rootfsGB),
		MemoryMB:            uint32(*memoryMB),
		StorageName:         *storageName,
		RelayGW:             *relayGW,
		Bridge:              *bridge,
		RelayLxc:            uint32(relayLxc),
		RelayCompose:        *relayCompose,
		K3sVmid:             uint32(k3sVmid),
		GatewayCIDR:         strings.TrimSpace(*gatewayCIDR),
		GatewayVlan:         int(gatewayVlan),
		GatewayLxc:          uint32(gatewayLxc),
		K3sIP:               strings.TrimSpace(config.StripCIDR(*k3sIP)),
		RunnerAddr:          *runnerAddr,
		RunnerPK:            *runnerPK,
		RunnerTarget:        *runnerTarget,
		CpaName:             *cpaName,
		OwnerPub:            *ownerPub,
		OperatorName:        operatorName,
		WorldDomainOverride: strings.TrimSpace(*worldDomain),
		Pangolin:            pangolinCoords,
		EdgeApps:            edgeApps,
		LitellmBaseURL:      litellmBaseURL,
		Sec:                 secBytes,
		Audience:            audience,
		SelfURL:             strings.TrimSuffix(*selfURL, "/"),
		RepoURL:             strings.TrimSpace(*repoURL),
	}
	// Derive the litellm gateway IP/base from the proxy IP when the deploy-time
	// spec predates litellm, so agent manifests get a real base URL.
	spec.FillEdgeURLs()

	// Roster-fresh whitelist, fail-closed: a relay read error yields empty
	// grants => VerifyRequest denies every request. The roster is the relay's
	// signed 39002 for this server's channel (self-consistent; relayPubkey is
	// an optional additional author pin).
	grants := func() ([]string, error) {
		// The recorded relay_pubkey is the relay's NIP-11 key, not the GROUP
		// key that signs 39002 rosters on buzz (they differ) — QueryRoster pins
		// to it when it matches the roster author and falls back to
		// self-consistent verification when it doesn't (the relay is the sole
		// 39002 publisher, so a present-and-valid roster IS the relay's).
		m, err := agenttools.QueryRosterAuth(*relayURL, *relayAuthURL, *relayPK, audience, secBytes)
		if err != nil {
			log.Printf("freehold-agent-tools: roster unreadable — failing closed: %v", err)
			return nil, nil
		}
		return m, nil
	}

	reg, err := agenttools.OpenRegistry(filepath.Join(*stateDir, "registry.json"))
	if err != nil {
		log.Fatalf("open registry: %v", err)
	}
	// The apps registry (the exposure verbs' source of truth) — the same
	// durable dir, re-ensured by every build from these rows.
	apps, aerr := agenttools.OpenApps(filepath.Join(*stateDir, "apps.json"))
	if aerr != nil {
		log.Fatalf("open apps: %v", aerr)
	}
	spec.Apps = apps
	// The console-owner credential for roster writes (grant_agent): the
	// console's OWN identity, read from ITS state dir (0600 durable plane),
	// used in-process to sign put-user publishes. Missing = grants refuse
	// loudly (fail-closed), never silently succeed.
	consoleSecret, cerr := cpstate.ConsoleSecret(*consoleStateDir)
	if cerr != nil {
		log.Printf("serve: console-owner credential unreadable at %s — grant_agent will fail closed: %v", *consoleStateDir, cerr)
	}
	// The console is also the local admin PEER: the operator's session-authed
	// surface proxies world_migrate here (the registry lock lives in this
	// process). Its pubkey derives from the same credential; a missing
	// credential leaves the peer off (the route 503s at the console instead).
	var consolePeer string
	if cerr == nil {
		if pk, perr := crypto.PubkeyFromSecret(consoleSecret); perr == nil {
			consolePeer = pk
		}
	}
	// The operator is the other local peer (--owner-pubkey): the seed's
	// break-glass caller with full operator scope, no roster membership. This
	// is also what keeps a stale CLI's operator-signed migration sweep working
	// across a version jump — the seed revokes the operator's channel
	// membership, but the peer rule authorizes the signature regardless.
	var operatorPeer string
	if len(*ownerPub) == 64 {
		operatorPeer = *ownerPub
	}
	reg.RelayURL = *relayURL
	reg.RelayAuthURL = *relayAuthURL
	if reg.RelayAuthURL == "" {
		reg.RelayAuthURL = *relayURL
	}
	reg.ConsoleSecret = consoleSecret
	reg.ConsoleStateDir = *consoleStateDir

	facts, err := agenttools.OpenFacts(filepath.Join(*stateDir, "facts.json"))
	if err != nil {
		log.Fatalf("open world facts: %v", err)
	}
	// When world_build runs in THIS process, the agent org + facts reconcile
	// writes these in-process stores directly rather than opening a second
	// file handle and restarting the serve process.
	spec.AgentRegistry = reg
	spec.FactsStore = facts

	// The scheduled-jobs store (this process's own durable file) + its
	// scheduler: fires due jobs as kind-9 mentions from the CONSOLE identity
	// (the pods wake through their ordinary @mention path; the console
	// credential is the same one grant writes sign with). Disabled — loudly —
	// when the console credential is unreadable, like grant_agent.
	jobs, jerr := agenttools.OpenJobs(filepath.Join(*stateDir, agenttools.JobsFile))
	if jerr != nil {
		log.Fatalf("open jobs: %v", jerr)
	}
	authURL := *relayAuthURL
	if authURL == "" {
		authURL = *relayURL
	}
	// The jobs channel is console-owned; seat members there (the console signs).
	loadAgentSecret := func(name string) []byte {
		id, ierr := identity.Load(cpbuild.AgentIdentityPath(*stateDir, name))
		if ierr != nil {
			return nil
		}
		sec, derr := hex.DecodeString(id.NostrSecretHex)
		if derr != nil || len(sec) != 32 {
			return nil
		}
		return sec
	}
	// isChannelMember reads the target agent's OWN membership on a human
	// channel — a read, never an owner-signed write (the CP's key custody must
	// not seat an agent into a channel its owner did not admit it to). An
	// unreadable identity or a relay read error is a non-member.
	isChannelMember := func(channelID, pub string) (bool, error) {
		agents, aerr := reg.Agents()
		if aerr != nil {
			return false, aerr
		}
		name := ""
		for _, a := range agents {
			if a.Pubkey == pub {
				name = a.Name
				break
			}
		}
		if name == "" {
			return false, nil
		}
		sec := loadAgentSecret(name)
		if len(sec) != 32 {
			return false, fmt.Errorf("no identity for %s", name)
		}
		return relay.IsMemberAuth(*relayURL, authURL, sec, channelID, pub)
	}
	// Idempotent membership writes — the relay renders each put-user, so an
	// existing seat is skipped. The jobs channel is console-owned, so the
	// console signs.
	ensureChannelMember := func(channelID, pub string) error {
		if member, merr := relay.IsMemberAuth(*relayURL, authURL, consoleSecret, channelID, pub); merr == nil && member {
			return nil
		}
		return relay.PutUserChannelAuth(*relayURL, authURL, consoleSecret, channelID, pub)
	}
	ensureJobsMember := func(pub string) error {
		if _, _, ok, err := relay.FindChannelAuth(*relayURL, authURL, consoleSecret, "#"+agenttools.ScheduledJobsChannelName); err != nil {
			return err
		} else if !ok {
			if err := delegate.EnsureChannelAuth(*relayURL, authURL, consoleSecret,
				agenttools.ScheduledJobsChannelID, "#"+agenttools.ScheduledJobsChannelName); err != nil {
				return err
			}
		}
		return ensureChannelMember(agenttools.ScheduledJobsChannelID, pub)
	}
	sched := &agenttools.Scheduler{
		Jobs:           jobs,
		Agents:         reg.Agents,
		DialURL:        *relayURL,
		AuthURL:        authURL,
		Secret:         consoleSecret,
		JobsChannel:    agenttools.ScheduledJobsChannelID,
		OperatorPub:    operatorPeer,
		HeartbeatAgent: *cpaName,
		EnsureChannel: func() error {
			if _, _, ok, err := relay.FindChannelAuth(*relayURL, authURL, consoleSecret, "#"+agenttools.ScheduledJobsChannelName); err != nil {
				return err
			} else if !ok {
				if err := delegate.EnsureChannelAuth(*relayURL, authURL, consoleSecret,
					agenttools.ScheduledJobsChannelID, "#"+agenttools.ScheduledJobsChannelName); err != nil {
					return err
				}
			}
			if operatorPeer == "" {
				return nil
			}
			return ensureChannelMember(agenttools.ScheduledJobsChannelID, operatorPeer)
		},
	}
	go sched.Run(context.Background())

	// The mention watcher: the channel-less mention path. A task comment or
	// assignment (a kind-1/1621 note with the agent's p tag and NO channel)
	// can never wake a pod — buzz-acp subscribes per-channel — so this polls
	// for exactly that shape, records it in mentions.json, and kicks the
	// agent directly (buzz-acp run --task in its pod; the agent replies ON
	// the task via the bridge's task_comment). The console identity signs
	// the poll and the fallback wake, like the scheduler above.
	mentions, merr := agenttools.OpenMentions(filepath.Join(*stateDir, agenttools.MentionsFile))
	if merr != nil {
		log.Fatalf("open mentions: %v", merr)
	}
	watcher := &agenttools.MentionWatcher{
		Mentions:    mentions,
		Agents:      reg.Agents,
		DialURL:     *relayURL,
		AuthURL:     authURL,
		Secret:      consoleSecret,
		WakeChannel: cpbuild.FreeholdChannelID,
		Kick:        cpbuild.BuildMentionKicker(spec),
	}
	go watcher.Run(context.Background())

	tools := &agent.Tools{
		Console:         reg,
		Create:          cpbuild.BuildCreateAgentFn(spec),
		WorldTeardownFn: cpbuild.BuildWorldTeardownApply(spec),
	}
	tools.Migrate = cpbuild.BuildMigrator(spec, *consoleStateDir)
	tools.World = cpbuild.BuildWorldApply(spec)
	tools.Exec = cpbuild.BuildWorldExec(spec)
	tools.Status = cpbuild.BuildWorldStatus(spec, reg, *consoleStateDir, facts)
	tools.Provision = cpbuild.BuildProvisionRunner(spec, reg)
	// The take-away half of the same carve-out: bound to the same spec + registry
	// so the two flows share their ownership guards by construction (they read the
	// same capability table through the same registry handle).
	tools.Revoke = cpbuild.BuildRevokeRunner(spec, reg)
	// The MCP capability plane's grant surface: register + grant/take-away,
	// bound to the same spec + registry so every plane's flows read the same
	// capability table through the same handles; the take-away's runner case
	// delegates to the Revoke fn bound above.
	tools.MCPProvision = cpbuild.BuildProvisionMCP(spec, reg)
	tools.MCPGrant = cpbuild.BuildGrantCapability(spec, reg)
	tools.MCPRevoke = cpbuild.BuildRevokeCapability(spec, reg, tools.Revoke)
	// The no-secret seal leg (fill_door) and the self-hosted package fetch
	// (door_package) — bound to the same spec so they read the same capability
	// table the give/take flows wrote.
	tools.Fill = cpbuild.BuildFillDoor(spec)
	tools.DoorPackage = cpbuild.BuildDoorPackage(spec)
	// The edit surface for the agents create made: purpose/model/channels/rename
	// (update_agent), and the pod-retire half of manage_agent remove. Same spec +
	// registry handle; the core identities are refused by the flows themselves.
	tools.Update = cpbuild.BuildUpdateAgentFn(spec, reg)
	tools.Remove = cpbuild.BuildRemoveAgentFn(spec)
	doorAuth, doorRevoke := cpbuild.BuildWorldDoor(spec)
	tools.DoorAuthorize = doorAuth
	tools.DoorRevoke = doorRevoke
	// Exposure: Network's capability (the dispatch refuses every other agent
	// caller), bound to the same spec + registry handles. The membership/
	// channel reads sign as the console identity — the credential that owns
	// the relay community.
	tools.Expose = cpbuild.BuildExposeAppFn(spec, apps, consoleSecret)
	tools.Unexpose = cpbuild.BuildUnexposeAppFn(spec, apps)
	srv := &agenttools.Server{
		Facts:        facts,
		Audience:     audience,
		Grants:       grants,
		Tools:        tools,
		ConsolePeer:  consolePeer,
		OperatorPeer: operatorPeer,
		Jobs:         jobs,
		// Every job has an owner; both the owner and the target agent join the
		// jobs channel at creation (the timeout notice pings the owner there).
		EnsureJobsMember: ensureJobsMember,
		// The target agent must already be on the human channel's live roster;
		// this is a read, never an owner-signed seat.
		IsChannelMember: isChannelMember,
		// Channel resolution signs as the console identity — the credential
		// the fire will use — so what resolves here is exactly what can post.
		ResolveChannel: func(name string) (string, error) {
			chID, _, ok, err := relay.FindChannelAuth(*relayURL, authURL, consoleSecret, name)
			if err != nil {
				return "", err
			}
			if !ok {
				return "", fmt.Errorf("channel %q not found", name)
			}
			return chID, nil
		},
		// The agent-grant kill switch, read fresh per call (the operator flips
		// it through the console; the next provision_runner call sees it).
		AgentGrants: func() string { return cpstate.AgentGrantsMode(*consoleStateDir) },
		// The grant surface's scope check (provision_runner/revoke_runner):
		// the CPA's identity or an operator — with the whole agent surface
		// membered, the caller name is what keeps a created agent from
		// staging doors or retiring the CPA's.
		CpaName: *cpaName,
		IsAgent: func(caller string) bool {
			agents, err := reg.Agents()
			if err != nil {
				// Fail CLOSED on a registry-read error: if we cannot prove the
				// caller is an operator (not in the registry), treat it as an
				// agent and deny the operator-scoped tools.
				return true
			}
			for _, a := range agents {
				if a.Pubkey == caller {
					return true
				}
			}
			return false
		},
		AgentName: func(caller string) (string, bool) {
			agents, err := reg.Agents()
			if err != nil {
				return "", false // fail closed: no name, no exposure scope
			}
			for _, a := range agents {
				if a.Pubkey == caller {
					return a.Name, true
				}
			}
			return "", false
		},
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/mcp", srv.ServeHTTP)
	// Serve this binary so the CPA pod can fetch the `mcp` stdio bridge at
	// bootstrap (the image doesn't ship freehold-agent-tools).
	mux.HandleFunc("/freehold-agent-tools-binary", func(w http.ResponseWriter, r *http.Request) {
		self, err := os.Executable()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.ServeFile(w, r, self)
	})
	// Serve the MCP plane's sheets service binary — the capability pods
	// fetch it at bootstrap (the same pattern; the sibling ships beside this
	// binary on the CP guest).
	mux.HandleFunc("/mcp-sheets-binary", func(w http.ResponseWriter, r *http.Request) {
		self, err := os.Executable()
		if err != nil {
			http.Error(w, err.Error(), http.StatusInternalServerError)
			return
		}
		http.ServeFile(w, r, filepath.Join(filepath.Dir(self), "freehold-mcp-sheets"))
	})
	log.Printf("freehold-agent-tools serving on %s (audience %s, self-url %s)", *addr, audience, *selfURL)
	s := &http.Server{Addr: *addr, Handler: mux}
	if err := s.ListenAndServe(); err != nil && err != http.ErrServerClosed {
		log.Fatal(err)
	}
	_ = context.Background
}
