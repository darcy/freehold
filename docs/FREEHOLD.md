# freehold — the core platform: gaps, plans, and product direction

Everything that isn't a department: the control plane, runners, grants and secrets, the
relay, the console/CLI/TUI, install/update/migrations, skills, and the product itself. The
**current architecture** is `docs/ARCHITECTURE.md`; this is its forward-looking half.
Departments have the same shape in `docs/AI.md`, `NETWORK.md`, `DATA.md`, `COMPUTE.md`;
the ordering across all of them is `docs/ROADMAP.md`.

## Known gaps

**Runners, grants, secrets**
*   Revocation is a feed-cut: a credential someone already holds still opens, and a
    self-hosted runner keeps running until the box-side stop.
*   Rotate doesn't reach a live runner until it restarts (except the console's fill flow).
*   A live-issued grant didn't reach a running door's relay roster in one live test —
    the relay never re-signed the 39002 roster on the put-user. (The console's
    `/api/revoke-grant` does remove a relay membership; the put-user → re-sign chain is
    the part that flaked.)
*   Replay within a call's 60 s window; `timeout_s` leaves orphans; abandoned streaming
    sessions are never reaped; the SSH and API connectors have a handful of edge cases;
    the state store is single-process.
*   On-the-fly grants are new-door-only and confirm-mode; the confirmation discipline is a
    prompt rule the server can't see. Doors are intent-and-audit boundaries, not hard
    containment on a shared host.
*   The department check-in hook ("back this up?", "reachable outside?") has no trigger —
    the provision path it hangs on is unbuilt.

**Agent surfaces**
*   The marketplace publishes a starter showcase only (`freehold` + `product`,
    short prompts). Full cards for the four departments would publish the
    appliance's repo prompts and remain an explicit operator decision.

**MCP capabilities**
*   The console's named-secret form for a capability's own credential (the Google
    service-account key) is not built: the SA fill is CLI-only
    (`freehold-console mcp-sa`), and the operator must reach the CP guest to run it.
*   An operator-provisioned MCP capability cannot be re-provisioned through any
    operator surface — `provision_mcp` is an agent tool, and it refuses a non-operator
    caller for an operator-origin record — so re-pinning a slotted capability (a new
    spreadsheet, a new scope) today is a direct CP-record edit. A fresh capability
    name, provisioned by the CPA, is the clean path; the operator's own re-provision
    has no verb.
*   A slotted service's SA-key rotation does not roll its pod: the Secret updates but
    the Deployment template is unchanged (only the first fill adds the
    `GOOGLE_SA_JSON` env), so a rotation needs a manual `rollout restart` on the k3s
    guest until the build carries a key-checksum annotation.
*   `freehold-mcp-sheets` is Google Sheets-only; the bridge is generic, but a new MCP
    service (a different upstream API) is a new server binary — there is no generic
    "wrap this API as MCP" path yet.

**Migrations and update**
*   No reverse migrations or downgrade verb.
*   Unshipped migration scripts look like a converged world (only the report line shows it).
*   Agent-tools audience drift is detected, not repaired.

**The relay (Buzz)**
*   Non-department relay runners need a manual community-membership step.
*   Exec receipts as channel messages are designed, not built; no relay-down drill;
    no relay-contract verification skill.

**Console, CLI, TUI**
*   The console, co-located runner, capability doors and agent-tools are real enabled
    `Restart=on-failure` units — a guest reboot or a crash returns the whole CP.
*   A box's local runner binds 8787 — or the next free loopback port when that is taken
    (`--local-port` pins it; a re-adopt keeps its recorded addr and reclaims the port) — so
    multi-profile mints no longer collide on 8787; `exec` resolves the profile's recorded
    `[runner] addr` when `--addr` is not given.
*   Go-console port gaps: no `rebuild` verb, a few missing CLI verbs, no request-body cap,
    dropped env-var flag bindings; secrets in `/api/provision` live briefly in memory.
*   Scheduled jobs are **read-only in the console**: pause/delete run through agents
    (jobs.json is the agent-tools process's own store; the console folds it read-only),
    and a member session reaches exactly one route (`GET /api/jobs`). A member login
    needs the relay reachable — the membership check fails closed when it is not.
*   Scheduled-job fires land in the world-level **`freehold-scheduled-jobs`** channel
    (console-owned, open/joinable, agents + operator + job owners) rather than in visible
    agent channels; the agent cross-posts its visible update into the job's human channel
    as itself. The console identity no longer holds seats in visible agent channels, so a
    rebuilt world's orphaned system keys are swept by the operator-authorized
    `freehold prune-channels` verb (preview by default, `--apply` to remove; the jobs
    channel is exempt). `create_job` seats the target agent in the jobs channel and checks
    the human channel's live roster — it never seats the agent there (the owner's
    create/update flow establishes that membership). An unresolvable name is refused with a
    pass-the-id remedy; a non-member target does not fail the job, and the agent reports a
    cross-post failure in its delivery.

**Verification and CI**
*   No bot-review injection pre-vet; no single real-relay acceptance run.
*   Grants on the fly — live legs awaiting a release test run (tick as they pass):
    *   [ ] The CPA revokes a door it provisioned: the roster re-reads empty from the
        relay, the unit is verified down, its port unanswered, the grantees' pods
        re-applied without it.
    *   [ ] The CPA provisions an empty ssh door (for AI) and an empty unifi door (for
        Network) on a real box; the operator fills both via the door pages; the agents
        verify by exec.
    *   [ ] The CPA provisions a kube slot for a custom agent (Compute carves through
        `kube-api-root`, the CP seals the token); the agent execs kubectl against its
        namespace and is refused cluster scope; a rebuild re-seals the door.

## Plans

*   **Skill framework growth:** `target: lxc|pod|either` as a hint (never authority),
    postcondition-gated readiness, budgets as escalation — skills identical on LXC and k8s.
*   **The department check-in hook** and the **provision path** it needs.
*   **A guest inventory** in the console and TUI, tagged core / adopted / foreign.
*   **Security hardening:** target-scoped grants, approval gates, opt-in on-demand
    decryption, remote revocation, dynamic secrets.
*   Vultr and Backblaze carrying real onboarded services through the CPA loop.
*   DM mirroring between the CP and the relay while the relay is down.

## UI/UX

*   The minimal console is readiness + agent chat (Buzz) + services + skill install; the
    console is admin/ops + the appliance's identity surface (the member gate —
    `docs/NETWORK.md`, the launch surface) — **no chat surface rebuilds**.
*   Later: a unified resource/activity view, deep monitoring, AI-box telemetry, TUI tabs for
    Certs and Guests, a mobile client, a Proxmox-ISO install guide.

## Product direction

Pre-installed box; a local CP that provisions other boxes; base presets (personal / family /
business); a skill marketplace; multi-tenant (relay-as-scope makes it natural); open-core
cloud offering. The release flow stays as in `AGENTS.md`.
