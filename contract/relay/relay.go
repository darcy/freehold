// Package relay reproduces the freehold-core relay HTTP bridge client
// (core/src/relay_http.rs) — channels (NIP-29), roster, runner meta, memory.
//
// Trust + dedupe cores are ported exactly: per-channel NEWEST trusted event
// wins, sorted for determinism, a malformed winner fails closed, a malformed
// non-winner warns and skips. Every query/publish is NIP-98-authed, status
// checked, and time-bounded (a wedged relay fails closed, never hangs).
package relay

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"time"

	"freehold/contract/agentsurface"
	"freehold/contract/nipoa"
	"freehold/contract/wire"
)

const (
	profileMessageTag = "fh-profile"
	httpTimeoutSec    = 30
)

// ProfileMessageTag is the runner-profile kind-9 message tag (t=fh-profile).
func ProfileMessageTag() string { return profileMessageTag }

// RunnerProfile mirrors core::relay_http::RunnerProfile.
type RunnerProfile struct {
	Name        string  `json:"name"`
	Kind        string  `json:"kind"`
	Address     string  `json:"address"`
	Status      string  `json:"status"`
	NostrPubkey string  `json:"nostr_pubkey"`
	EncPubkey   string  `json:"enc_pubkey"`
	Secret      string  `json:"secret"`
	CreatedAt   uint64  `json:"created_at"`
	RotatedAt   *uint64 `json:"rotated_at,omitempty"`
	Risk        *string `json:"risk,omitempty"`
}

// RunnerChannelID returns the dashed UUID channel id for a runner:
// sha256(nostr pubkey)[0..16] formatted xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx.
func RunnerChannelID(runnerNostrPubkey string) string {
	h := sha256.Sum256([]byte(runnerNostrPubkey))
	hexs := hex.EncodeToString(h[:16])
	return fmt.Sprintf("%s-%s-%s-%s-%s", hexs[0:8], hexs[8:12], hexs[12:16], hexs[16:20], hexs[20:32])
}

// ChannelIDFromName derives a stable dashed-UUID channel id for a
// freehold-CREATED channel named `name`, so a re-run targets the same channel
// (the relay's own channels use random ids; this is only for ones we create).
// Leading '#' and case are ignored.
func ChannelIDFromName(name string) string {
	n := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(name), "#"))
	h := sha256.Sum256([]byte("freehold-channel:" + n))
	hexs := hex.EncodeToString(h[:16])
	return fmt.Sprintf("%s-%s-%s-%s-%s", hexs[0:8], hexs[8:12], hexs[12:16], hexs[16:20], hexs[20:32])
}

// FreeholdChannelID is the fixed id of the shared #freehold channel (every
// agent's workroom). Unlike name-derived channels it is a constant, so every
// process agrees without a relay lookup.
const FreeholdChannelID = "00000000-0000-4000-8000-00000000f0ef"

// ChannelOwnerAuth returns the author of the newest valid kind-9007 channel
// create event for channelID — the channel's creator/owner. The read signs as
// authSecret, which must be able to see the channel (a member or the relay
// admin). Empty when no create event is visible.
func ChannelOwnerAuth(dialURL, authURL, channelID string, authSecret []byte) (string, error) {
	filters := []interface{}{map[string]interface{}{
		"kinds": []interface{}{wire.ChannelCreate},
		"#h":    []interface{}{channelID},
		"limit": 100,
	}}
	events, err := QueryEventsAuth(dialURL, authURL, authSecret, filters)
	if err != nil {
		return "", err
	}
	newest := int64(-1)
	owner := ""
	for _, ev := range events {
		author, _ := ev["pubkey"].(string)
		createdAt := intOr(ev["created_at"])
		tags, _ := parseTags(ev)
		content, _ := ev["content"].(string)
		sig, _ := ev["sig"].(string)
		if _, err := wire.VerifyEvent(author, createdAt, wire.ChannelCreate, tags, content, sig); err != nil {
			continue
		}
		if createdAt >= newest {
			newest, owner = createdAt, author
		}
	}
	return owner, nil
}

// GroupMeta is a NIP-29 channel's id + display name (kind 39000 group meta).
type GroupMeta struct {
	ID   string
	Name string
}

// QueryGroups returns the relay's published channels (kind 39000), newest name
// per channel id. Read-only; any relay member identity can query.
func QueryGroups(relayURL string, authSecret []byte) ([]GroupMeta, error) {
	return QueryGroupsAuth(relayURL, relayURL, authSecret)
}

// QueryGroupsAuth is QueryGroups with a separate NIP-98 auth URL (the
// pre-Caddy LAN-dial case: dial http://<host>:3000, sign the canonical https).
//
// The query PAGINATES: the relay clamps every query page at 1000 events
// (newest-first), and kind-39000 is parameterized-replaceable — the relay
// re-emits a channel's whole discovery event on every roster/metadata change,
// so a busy relay holds many emissions per channel (a world's runner channels
// re-stage on every build). A single page's window slides past quiet channels'
// newest metadata as the event count grows, so page through with the relay's
// until+before_id cursor until a short page and dedupe newest-wins by `d`.
func QueryGroupsAuth(dialURL, authURL string, authSecret []byte) ([]GroupMeta, error) {
	const pageLimit = 1000
	var events []map[string]interface{}
	until := int64(0)
	var beforeID string
	for {
		filter := map[string]interface{}{
			"kinds": []interface{}{wire.GroupMeta},
			"limit": pageLimit,
		}
		if until > 0 {
			filter["until"] = until
			filter["before_id"] = beforeID
		}
		page, err := QueryEventsAuth(dialURL, authURL, authSecret, []interface{}{filter})
		if err != nil {
			return nil, err
		}
		events = append(events, page...)
		if len(page) < pageLimit {
			break
		}
		// The page is newest-first; its LAST event is the oldest — the next
		// cursor (a same-second tie needs the id, not just the timestamp).
		oldest := page[len(page)-1]
		ca := intOr(oldest["created_at"])
		id, _ := oldest["id"].(string)
		if ca == 0 || id == "" || (ca == until && id == beforeID) {
			break // malformed or no forward progress — keep what we have
		}
		until, beforeID = ca, id
	}
	newest := map[string]int64{}
	name := map[string]string{}
	var order []string
	for _, ev := range events {
		tags, _ := parseTags(ev)
		id := tagValue(tags, "d")
		if id == "" {
			continue
		}
		if _, seen := name[id]; !seen {
			order = append(order, id)
		}
		ca := intOr(ev["created_at"])
		if prev, ok := newest[id]; ok && prev >= ca {
			continue
		}
		newest[id] = ca
		name[id] = tagValue(tags, "name")
	}
	out := make([]GroupMeta, 0, len(order))
	for _, id := range order {
		out = append(out, GroupMeta{ID: id, Name: name[id]})
	}
	return out, nil
}

// FindChannel resolves a channel by display name (leading '#' ignored,
// case-insensitive). The first match wins.
func FindChannel(relayURL string, authSecret []byte, name string) (id, displayName string, ok bool, err error) {
	return FindChannelAuth(relayURL, relayURL, authSecret, name)
}

// FindChannelAuth is FindChannel with a separate NIP-98 auth URL.
func FindChannelAuth(dialURL, authURL string, authSecret []byte, name string) (id, displayName string, ok bool, err error) {
	want := strings.ToLower(strings.TrimPrefix(strings.TrimSpace(name), "#"))
	groups, err := QueryGroupsAuth(dialURL, authURL, authSecret)
	if err != nil {
		return "", "", false, err
	}
	for _, g := range groups {
		if strings.ToLower(strings.TrimPrefix(g.Name, "#")) == want {
			return g.ID, g.Name, true, nil
		}
	}
	return "", "", false, nil
}

// ParseProfileContent parses a stored runner-metadata content string.
func ParseProfileContent(content string) (*RunnerProfile, error) {
	var p RunnerProfile
	if err := json.Unmarshal([]byte(content), &p); err != nil {
		return nil, fmt.Errorf("profile content: %v", err)
	}
	if p.Status != "active" && p.Status != "revoked" {
		return nil, fmt.Errorf("profile bad status %q", p.Status)
	}
	if len(p.NostrPubkey) != 64 || len(p.EncPubkey) != 64 {
		return nil, fmt.Errorf("profile pubkey not 64-hex")
	}
	if p.Name == "" {
		return nil, fmt.Errorf("profile empty name")
	}
	return &p, nil
}

// agent is the bounded HTTP client (time-bounded so a wedged relay fails
// closed, never hangs).
func agent() *http.Client {
	return &http.Client{Timeout: httpTimeoutSec * time.Second}
}

func nip98Authorization(secret []byte, method, url string) (string, error) {
	return wire.Nip98Auth(secret, method, url, time.Now().Unix())
}

// QueryEvents POSTs /query with a filters ARRAY (NIP-98 auth), status
// checked, body parsed as an event array.
func QueryEvents(relayURL string, authSecret []byte, filters interface{}) ([]map[string]interface{}, error) {
	return QueryEventsAuth(relayURL, relayURL, authSecret, filters)
}

// QueryEventsAuth is QueryEvents with a separate NIP-98 auth URL (the
// pre-Caddy LAN-dial case: the dial reaches the relay directly, the auth is
// signed against the canonical public URL).
func QueryEventsAuth(dialURL, authURL string, authSecret []byte, filters interface{}) ([]map[string]interface{}, error) {
	url := strings.TrimSuffix(dialURL, "/") + "/query"
	auth, err := nip98Authorization(authSecret, "POST", strings.TrimSuffix(authURL, "/")+"/query")
	if err != nil {
		return nil, fmt.Errorf("query auth: %w", err)
	}
	body, _ := json.Marshal(filters)
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(string(body)))
	if err != nil {
		return nil, fmt.Errorf("query request failed: %w", err)
	}
	// Buzz keys the community to the REQUEST HOST and does NOT strip a port.
	// The Host presented is the CANONICAL (auth) URL's bare host — the
	// community's own name — even when the DIAL goes elsewhere (the relay
	// guest's raw IP, escaping the resolver's edge answer that only serves
	// 443); a LAN dial (http://<domain>:3000, pre-Caddy) presents the same
	// bare domain either way.
	req.Host = hostFromAuthURL(authURL, req.URL.Hostname())
	req.Header.Set("Authorization", auth)
	req.Header.Set("Content-Type", "application/json")
	resp, err := agent().Do(req)
	if err != nil {
		return nil, fmt.Errorf("query request failed: %w", err)
	}
	defer resp.Body.Close()
	rb, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, fmt.Errorf("query read: %w", err)
	}
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return nil, fmt.Errorf("query returned HTTP %d: %s", resp.StatusCode, rb)
	}
	var evs []map[string]interface{}
	if err := json.Unmarshal(rb, &evs); err != nil {
		return nil, fmt.Errorf("query parse: %v: %s", err, rb)
	}
	return evs, nil
}

// PublishEventJSON POSTs an already-signed Nostr event JSON to /events
// (NIP-98 auth). Status checked.
func PublishEventJSON(relayURL string, authSecret []byte, eventJSON string) error {
	return PublishEventJSONAuth(relayURL, relayURL, authSecret, eventJSON)
}

// PublishEventJSONAuth is PublishEventJSON with a separate NIP-98 AUTH URL: a
// pre-Caddy LAN dial (http://<domain>:3000) must reach the relay directly, but
// the relay verifies the NIP-98 signature against its CANONICAL public URL
// (https://<domain>) — a dial-URL-signed auth 401s with a URL mismatch. The
// request presents the bare-domain Host (buzz keys the community to it).
func PublishEventJSONAuth(dialURL, authURL string, authSecret []byte, eventJSON string) error {
	url := strings.TrimSuffix(dialURL, "/") + "/events"
	auth, err := nip98Authorization(authSecret, "POST", strings.TrimSuffix(authURL, "/")+"/events")
	if err != nil {
		return fmt.Errorf("event publish auth: %w", err)
	}
	req, err := http.NewRequest(http.MethodPost, url, strings.NewReader(eventJSON))
	if err != nil {
		return fmt.Errorf("event publish request failed: %w", err)
	}
	req.Host = hostFromAuthURL(authURL, req.URL.Hostname())
	req.Header.Set("Authorization", auth)
	req.Header.Set("Content-Type", "application/json")
	resp, err := agent().Do(req)
	if err != nil {
		return fmt.Errorf("event publish request failed: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		rb, _ := io.ReadAll(resp.Body)
		return fmt.Errorf("event publish returned HTTP %d: %s", resp.StatusCode, rb)
	}
	return nil
}

// publishEvent builds a signed NIP-01 event and publishes it.
func publishEvent(relayURL string, secret []byte, kind uint32, tags [][]string, content string) error {
	return publishEventAuth(relayURL, relayURL, secret, kind, tags, content)
}

// hostFromAuthURL is the Host header a relay call presents: the CANONICAL
// (auth) URL's bare host — the community buzz keys on — falling back to the
// dial URL's own host when no canonical URL was given.
func hostFromAuthURL(authURL, fallback string) string {
	if authURL != "" {
		h := authURL
		if i := strings.Index(h, "://"); i >= 0 {
			h = h[i+3:]
		}
		if i := strings.IndexAny(h, "/"); i >= 0 {
			h = h[:i]
		}
		if i := strings.Index(h, ":"); i >= 0 {
			h = h[:i]
		}
		if h != "" {
			return h
		}
	}
	return fallback
}

func publishEventAuth(dialURL, authURL string, secret []byte, kind uint32, tags [][]string, content string) error {
	ts := time.Now().Unix()
	pubkey, id, sig, err := wire.SignEvent(secret, kind, ts, tags, content)
	if err != nil {
		return fmt.Errorf("sign event: %w", err)
	}
	ev := map[string]interface{}{
		"id": id, "pubkey": pubkey, "created_at": ts, "kind": kind,
		"tags": tags, "content": content, "sig": sig,
	}
	evBytes, _ := json.Marshal(ev)
	return PublishEventJSONAuth(dialURL, authURL, secret, string(evBytes))
}

// CreateRunnerChannel creates (or re-asserts) a runner's private channel
// (kind 9007): tags h + name + visibility=private. Idempotent.
func CreateRunnerChannel(relayURL string, consoleSecret []byte, runnerNostrPubkey, name string) error {
	return CreateRunnerChannelAuth(relayURL, relayURL, consoleSecret, runnerNostrPubkey, name)
}

// CreateRunnerChannelAuth is CreateRunnerChannel with a separate NIP-98 auth
// URL (see PublishEventJSONAuth for the pre-Caddy LAN dial reason).
func CreateRunnerChannelAuth(dialURL, authURL string, consoleSecret []byte, runnerNostrPubkey, name string) error {
	h := RunnerChannelID(runnerNostrPubkey)
	tags := [][]string{
		{"h", h},
		{"name", "#runner-" + name},
		{"visibility", "private"},
	}
	return publishEventAuth(dialURL, authURL, consoleSecret, wire.ChannelCreate, tags, "")
}

// PutUser adds a member to a runner channel (kind 9000 put-user), idempotent.
func PutUser(relayURL string, consoleSecret []byte, runnerNostrPubkey, memberPubkey string) error {
	return PutUserAuth(relayURL, relayURL, consoleSecret, runnerNostrPubkey, memberPubkey)
}

// PutUserAuth is PutUser with a separate NIP-98 auth URL.
func PutUserAuth(dialURL, authURL string, consoleSecret []byte, runnerNostrPubkey, memberPubkey string) error {
	return membershipCommandAuth(dialURL, authURL, consoleSecret, wire.PutUser, runnerNostrPubkey, memberPubkey)
}

// RemoveUser removes a member from a runner channel (kind 9001 remove-user).
func RemoveUser(relayURL string, consoleSecret []byte, runnerNostrPubkey, memberPubkey string) error {
	return membershipCommand(relayURL, consoleSecret, wire.RemoveUser, runnerNostrPubkey, memberPubkey)
}

// PutUserChannelAuth adds a member to an EXPLICIT channel id (the h tag is the
// id itself), for channels not keyed by a runner pubkey — unlike PutUserAuth,
// which derives the channel id from the runner pubkey.
func PutUserChannelAuth(dialURL, authURL string, secret []byte, channelID, memberPubkey string) error {
	tags := [][]string{{"h", channelID}, {"p", memberPubkey}}
	return publishEventAuth(dialURL, authURL, secret, wire.PutUser, tags, "")
}

// RemoveUserChannelAuth removes a member from an EXPLICIT channel id.
func RemoveUserChannelAuth(dialURL, authURL string, secret []byte, channelID, memberPubkey string) error {
	tags := [][]string{{"h", channelID}, {"p", memberPubkey}}
	return publishEventAuth(dialURL, authURL, secret, wire.RemoveUser, tags, "")
}

// IsMemberAuth reports whether memberPubkey is a member of the channel per the
// relay's own event log: the newest kind-9000 (add) / kind-9001 (remove)
// event naming the member in that channel decides. Membership writes are
// state-idempotent but NOT event-idempotent — buzz renders every put-user as
// a fresh "you were added" event, so a reconcile that re-asserts existing
// memberships reads as churn on every bring-up. Callers consult this before
// each write and skip the re-add. An unreadable relay returns an error (the
// caller fails open to the write attempt).
func IsMemberAuth(dialURL, authURL string, secret []byte, channelID, memberPubkey string) (bool, error) {
	// The filter is scoped to ONE member in ONE channel (#h + #p), so the
	// result set only holds that member's own membership events — a world's
	// accumulation is bounded by real joins/leaves/revokes for that member
	// (the churn this check prevents is exactly what would have grown it).
	// 1000 covers any plausible history; the newest-decides read scans the
	// whole set client-side (NIP-01 gives no server-side order guarantee).
	filters := []interface{}{map[string]interface{}{
		"kinds": []interface{}{wire.PutUser, wire.RemoveUser},
		"#h":    []interface{}{channelID},
		"#p":    []interface{}{memberPubkey},
		"limit": 1000,
	}}
	evs, err := QueryEventsAuth(dialURL, authURL, secret, filters)
	if err != nil {
		return false, err
	}
	return isMemberFromEvents(evs, memberPubkey), nil
}

// ChannelMembersAuth reads a channel's whole membership in ONE relay query —
// the newest kind-9000/9001 event per member decides (the same rule as
// IsMemberAuth, but one round trip instead of one per member). Seating 20+
// agents with per-member queries trips the relay's rate limit.
func ChannelMembersAuth(dialURL, authURL string, secret []byte, channelID string) (map[string]bool, error) {
	filters := []interface{}{map[string]interface{}{
		"kinds": []interface{}{wire.PutUser, wire.RemoveUser},
		"#h":    []interface{}{channelID},
		"limit": 2000,
	}}
	evs, err := QueryEventsAuth(dialURL, authURL, secret, filters)
	if err != nil {
		return nil, err
	}
	byMember := map[string][]map[string]interface{}{}
	for _, e := range evs {
		for _, pub := range eventMemberPubkeys(e) {
			byMember[pub] = append(byMember[pub], e)
		}
	}
	out := map[string]bool{}
	for pub, evs := range byMember {
		if isMemberFromEvents(evs, pub) {
			out[pub] = true
		}
	}
	return out, nil
}

// eventMemberPubkeys returns the event's p-tag values (the member pubkeys).
func eventMemberPubkeys(e map[string]interface{}) []string {
	tags, ok := e["tags"].([]interface{})
	if !ok {
		return nil
	}
	var out []string
	for _, t := range tags {
		parts, ok := t.([]interface{})
		if !ok || len(parts) < 2 {
			continue
		}
		name, _ := parts[0].(string)
		val, _ := parts[1].(string)
		if name == "p" && val != "" {
			out = append(out, val)
		}
	}
	return out
}

// isMemberFromEvents is the pure membership read: of the events naming the
// member, the newest decides (9000 => member, 9001 => not). Events naming a
// DIFFERENT member are ignored; an empty set is not a member. A same-second
// add/remove ties to NOT a member (deterministic in both slice orders, and
// the safe side: the caller re-asserts the membership — one redundant event
// — rather than skipping a needed add).
func isMemberFromEvents(evs []map[string]interface{}, memberPubkey string) bool {
	newest := int64(-1)
	member := false
	for _, e := range evs {
		if !eventNamesMember(e, memberPubkey) {
			continue
		}
		ts := eventCreatedAt(e)
		kindIsPut := eventKindIs(e, wire.PutUser)
		switch {
		case ts > newest:
			newest, member = ts, kindIsPut
		case ts == newest && !kindIsPut:
			member = false
		}
	}
	return member
}

// eventNamesMember reports whether the event's p tag names memberPubkey.
func eventNamesMember(e map[string]interface{}, memberPubkey string) bool {
	tags, ok := e["tags"].([]interface{})
	if !ok {
		return false
	}
	for _, t := range tags {
		parts, ok := t.([]interface{})
		if !ok || len(parts) < 2 {
			continue
		}
		name, _ := parts[0].(string)
		val, _ := parts[1].(string)
		if name == "p" && val == memberPubkey {
			return true
		}
	}
	return false
}

// eventCreatedAt returns the event's created_at as seconds (-1 when absent).
func eventCreatedAt(e map[string]interface{}) int64 {
	switch v := e["created_at"].(type) {
	case float64:
		return int64(v)
	case int64:
		return v
	}
	return -1
}

// eventKindIs reports whether the event's kind equals want.
func eventKindIs(e map[string]interface{}, want int) bool {
	switch v := e["kind"].(type) {
	case float64:
		return int(v) == want
	case int:
		return v == want
	}
	return false
}

// RemoveUserAuth is RemoveUser with a separate NIP-98 auth URL.
func RemoveUserAuth(dialURL, authURL string, consoleSecret []byte, runnerNostrPubkey, memberPubkey string) error {
	return membershipCommandAuth(dialURL, authURL, consoleSecret, wire.RemoveUser, runnerNostrPubkey, memberPubkey)
}

func membershipCommand(relayURL string, consoleSecret []byte, kind uint32, runnerNostrPubkey, memberPubkey string) error {
	return membershipCommandAuth(relayURL, relayURL, consoleSecret, kind, runnerNostrPubkey, memberPubkey)
}

func membershipCommandAuth(dialURL, authURL string, consoleSecret []byte, kind uint32, runnerNostrPubkey, memberPubkey string) error {
	h := RunnerChannelID(runnerNostrPubkey)
	tags := [][]string{{"h", h}, {"p", memberPubkey}}
	return publishEventAuth(dialURL, authURL, consoleSecret, kind, tags, "")
}

// PublishRunnerMeta publishes (or replaces) a runner profile as a kind-9
// channel message marked t=fh-profile.
func PublishRunnerMeta(relayURL string, consoleSecret []byte, profile *RunnerProfile) error {
	return PublishRunnerMetaAuth(relayURL, relayURL, consoleSecret, profile)
}

// PublishRunnerMetaAuth is PublishRunnerMeta with a separate NIP-98 auth URL
// (dial the LAN origin, sign the canonical public URL).
func PublishRunnerMetaAuth(dialURL, authURL string, consoleSecret []byte, profile *RunnerProfile) error {
	h := RunnerChannelID(profile.NostrPubkey)
	content, _ := json.Marshal(profile)
	tags := [][]string{
		{"h", h},
		{"d", h},
		{"t", profileMessageTag},
	}
	return publishEventAuth(dialURL, authURL, consoleSecret, wire.ChannelMessage, tags, string(content))
}

// QueryRunnerMetas fetches the CURRENT profile of every runner (kind-9
// fh-profile messages), newest trusted per channel, sorted by name.
func QueryRunnerMetas(relayURL string, expectedAuthor string, authSecret []byte) ([]*RunnerProfile, error) {
	filters := []interface{}{map[string]interface{}{
		"kinds": []interface{}{wire.ChannelMessage},
		"#t":    []interface{}{profileMessageTag},
		"limit": 1000,
	}}
	events, err := QueryEvents(relayURL, authSecret, filters)
	if err != nil {
		return nil, err
	}
	return mergeRunnerMetas(events, expectedAuthor)
}

// parseTags extracts tag arrays and the `h` tag value from an event.
func parseTags(ev map[string]interface{}) ([][]string, string) {
	var tags [][]string
	h := ""
	switch raw := ev["tags"].(type) {
	case []interface{}:
		for _, t := range raw {
			var row []string
			if arr, ok := t.([]interface{}); ok {
				for _, a := range arr {
					if s, ok := a.(string); ok {
						row = append(row, s)
					}
				}
			} else if ss, ok := t.([]string); ok {
				row = append(row, ss...)
			}
			tags = append(tags, row)
		}
	case [][]string:
		for _, t := range raw {
			tags = append(tags, append([]string(nil), t...))
		}
	}
	for _, t := range tags {
		if len(t) > 1 && t[0] == "h" {
			h = t[1]
		}
	}
	return tags, h
}

type profileEntry struct {
	ts int64
	p  *RunnerProfile
}

func mergeRunnerMetas(events []map[string]interface{}, expectedAuthor string) ([]*RunnerProfile, error) {
	best := map[string]profileEntry{}
	for _, ev := range events {
		author, _ := ev["pubkey"].(string)
		if author != expectedAuthor {
			continue
		}
		createdAt := intOr(ev["created_at"])
		tags, h := parseTags(ev)
		if h == "" {
			continue // missing h tag — skip
		}
		content, _ := ev["content"].(string)
		sig, _ := ev["sig"].(string)
		if _, err := wire.VerifyEvent(author, createdAt, wire.ChannelMessage, tags, content, sig); err != nil {
			continue // local signature verify failed — skip
		}
		// Newest (or same-second, later-inserted) wins per channel.
		if cur, ok := best[h]; !ok || createdAt >= cur.ts {
			profile, err := ParseProfileContent(content)
			if err != nil {
				return nil, err // malformed WINNER fails the fold closed
			}
			best[h] = profileEntry{createdAt, profile}
		}
	}
	out := make([]*RunnerProfile, 0, len(best))
	for _, e := range best {
		out = append(out, e.p)
	}
	// Sort by name for a stable fold.
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j].Name < out[i].Name {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out, nil
}

// QueryChannelRoster reads the runner's current roster (its exec whitelist):
// kinds [39002] filtered by #d = the runner channel. Members = the `p` tags,
// sorted. Trust anchor = relay_pubkey (verified locally); newest wins.
// Single-URL form: the dial and the NIP-98 auth are the same origin — only
// correct when relayURL IS the canonical public origin.
func QueryChannelRoster(relayURL, relayPubkey, runnerNostrPubkey string, authSecret []byte) ([]string, error) {
	return QueryChannelRosterAuth(relayURL, relayURL, relayPubkey, runnerNostrPubkey, authSecret)
}

// QueryChannelRosterAuth is QueryChannelRoster with a separate NIP-98 auth
// URL: the dial reaches the relay on its LAN origin (by HOSTNAME — buzz keys
// the community to the request Host) while the auth signs the CANONICAL
// public URL. This is the form a runtime console needs: its recorded
// relay_url is the LAN dial, and a dial-URL-signed auth 401s "URL mismatch".
func QueryChannelRosterAuth(dialURL, authURL, relayPubkey, runnerNostrPubkey string, authSecret []byte) ([]string, error) {
	chanID := RunnerChannelID(runnerNostrPubkey)
	filters := []interface{}{map[string]interface{}{
		"kinds": []interface{}{wire.GroupMembers},
		"#d":    []interface{}{chanID},
		"limit": 100,
	}}
	events, err := QueryEventsAuth(dialURL, authURL, authSecret, filters)
	if err != nil {
		return nil, err
	}
	return mergeRoster(events, relayPubkey, chanID)
}

func mergeRoster(events []map[string]interface{}, relayPubkey, channelID string) ([]string, error) {
	newestTS := int64(-1)
	var newest []string
	for _, ev := range events {
		author, _ := ev["pubkey"].(string)
		if author != relayPubkey {
			continue
		}
		createdAt := intOr(ev["created_at"])
		tags, _ := parseTags(ev)
		// The roster's channel attribution is its d tag.
		if tagValue(tags, "d") != channelID {
			continue
		}
		content, _ := ev["content"].(string)
		sig, _ := ev["sig"].(string)
		if _, err := wire.VerifyEvent(author, createdAt, wire.GroupMembers, tags, content, sig); err != nil {
			continue
		}
		var members []string
		for _, t := range tags {
			if len(t) > 1 && t[0] == "p" {
				members = append(members, t[1])
			}
		}
		if newestTS < 0 || createdAt >= newestTS {
			newestTS = createdAt
			newest = members
		}
	}
	// Sort + dedup.
	seen := map[string]bool{}
	var out []string
	for _, m := range newest {
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	for i := 0; i < len(out); i++ {
		for j := i + 1; j < len(out); j++ {
			if out[j] < out[i] {
				out[i], out[j] = out[j], out[i]
			}
		}
	}
	return out, nil
}

func tagValue(tags [][]string, key string) string {
	for _, t := range tags {
		if len(t) > 1 && t[0] == key {
			return t[1]
		}
	}
	return ""
}

func readFloat(v interface{}) float64 {
	switch n := v.(type) {
	case float64:
		return n
	case json.Number:
		f, _ := n.Float64()
		return f
	}
	return 0
}

// intOr coerces created_at from a json float64, a Go int64/int, or json.Number.
func intOr(v interface{}) int64 {
	switch n := v.(type) {
	case float64:
		return int64(n)
	case int64:
		return n
	case int:
		return int64(n)
	case json.Number:
		i, _ := n.Int64()
		return i
	}
	return 0
}

func JoinChannel(relayURL string, secret []byte, channelID string) error {
	return JoinChannelAuth(relayURL, relayURL, secret, channelID)
}

// JoinChannelAuth is JoinChannel with a separate NIP-98 auth URL.
func JoinChannelAuth(dialURL, authURL string, secret []byte, channelID string) error {
	tags := [][]string{{"h", channelID}}
	return publishEventAuth(dialURL, authURL, secret, 9021, tags, "")
}

// PublishProfile publishes kind-0 metadata for an identity (name/about).
func PublishProfile(relayURL string, secret []byte, name, about string) error {
	return PublishProfileAuth(relayURL, relayURL, secret, name, about)
}

// PublishProfileAuth is PublishProfile with a separate NIP-98 auth URL.
func PublishProfileAuth(dialURL, authURL string, secret []byte, name, about string) error {
	content, _ := json.Marshal(map[string]string{"name": name, "about": about, "display_name": name})
	ts := time.Now().Unix()
	pubkey, id, sig, err := wire.SignEvent(secret, 0, ts, [][]string{}, string(content))
	if err != nil {
		return err
	}
	ev := map[string]interface{}{
		"id": id, "pubkey": pubkey, "created_at": ts, "kind": 0,
		"tags": [][]string{}, "content": string(content), "sig": sig,
	}
	evBytes, _ := json.Marshal(ev)
	return PublishEventJSONAuth(dialURL, authURL, secret, string(evBytes))
}

// CommunityMembersAuth returns every pubkey on the relay's current NIP-43
// membership list (kind 13534, relay-signed). Empty on an unreadable list.
func CommunityMembersAuth(dialURL, authURL string, authSecret []byte, relayPubkey string) ([]string, error) {
	if relayPubkey == "" {
		return nil, nil
	}
	events, err := QueryEventsAuth(dialURL, authURL, authSecret, []interface{}{map[string]interface{}{
		"kinds": []interface{}{wire.KINDNip43Membership}, "authors": []interface{}{relayPubkey}, "limit": 1,
	}})
	if err != nil {
		return nil, err
	}
	for _, ev := range events {
		author, _ := ev["pubkey"].(string)
		if author != relayPubkey {
			continue
		}
		createdAt := eventCreatedAt(ev)
		tags, _ := parseTags(ev)
		content, _ := ev["content"].(string)
		sig, _ := ev["sig"].(string)
		if _, err := wire.VerifyEvent(author, createdAt, wire.KINDNip43Membership, tags, content, sig); err != nil {
			continue
		}
		out := []string{}
		for _, t := range tags {
			if len(t) >= 2 && t[0] == "member" {
				out = append(out, t[1])
			}
		}
		return out, nil
	}
	return nil, nil
}

// PublishAgentProfileAuth publishes a managed agent's kind-0 profile. The
// event is authored by the agent (its own nsec) and carries exactly one
// NIP-OA auth tag attesting the owner — the provenance row Buzz renders as
// "Managed by". The body is validated by contract/agentsurface first, so a
// malformed or empty profile never reaches the relay.
func PublishAgentProfileAuth(dialURL, authURL string, agentSecret, ownerSecret []byte, agentPk string, profile agentsurface.Profile) error {
	return PublishAgentProfileAuthAt(dialURL, authURL, agentSecret, ownerSecret, agentPk, profile, time.Now().Unix())
}

// PublishAgentProfileAuthAt is PublishAgentProfileAuth with an explicit
// created_at. Reconcile uses the head's timestamp + 1 on a real difference so
// a same-second republish always supersedes (NIP-33 ties break by event id,
// and a lower-id older event would otherwise win).
func PublishAgentProfileAuthAt(dialURL, authURL string, agentSecret, ownerSecret []byte, agentPk string, profile agentsurface.Profile, ts int64) error {
	body, err := agentsurface.ProfileBody(profile)
	if err != nil {
		return fmt.Errorf("agent profile: %w", err)
	}
	tag, err := nipoa.MintProfile(agentPk, ownerSecret)
	if err != nil {
		return fmt.Errorf("agent profile attestation: %w", err)
	}
	tags := [][]string{{"auth", tag.Owner, tag.Conditions, tag.Sig}}
	pubkey, id, sig, err := wire.SignEvent(agentSecret, 0, ts, tags, string(body))
	if err != nil {
		return fmt.Errorf("agent profile signing: %w", err)
	}
	if pubkey != agentPk {
		return fmt.Errorf("agent profile signing returned pubkey %s, want %s", pubkey, agentPk)
	}
	ev := map[string]interface{}{
		"id": id, "pubkey": pubkey, "created_at": ts, "kind": 0,
		"tags": tags, "content": string(body), "sig": sig,
	}
	evBytes, _ := json.Marshal(ev)
	return PublishEventJSONAuth(dialURL, authURL, agentSecret, string(evBytes))
}

// QueryAgentProfileAuth reads the newest kind-0 event authored by the agent
// (NIP-98 signed by the agent). It returns the content, tags, and created_at;
// no event is ("", nil, 0, nil).
func QueryAgentProfileAuth(dialURL, authURL string, agentSecret []byte, agentPk string) (content string, tags [][]string, createdAt int64, err error) {
	evs, err := QueryEventsAuth(dialURL, authURL, agentSecret, []interface{}{map[string]interface{}{
		"kinds":   []interface{}{0},
		"authors": []interface{}{agentPk},
		"limit":   1,
	}})
	if err != nil {
		return "", nil, 0, err
	}
	if len(evs) == 0 {
		return "", nil, 0, nil
	}
	// A relay returns newest-first and honors limit 1, but select the newest
	// defensively: a double/test relay may hand back the whole set.
	newest := evs[0]
	for _, ev := range evs[1:] {
		if eventCreatedAt(ev) > eventCreatedAt(newest) {
			newest = ev
		}
	}
	content, _ = newest["content"].(string)
	tags, _ = parseTags(newest)
	return content, tags, eventCreatedAt(newest), nil
}

// AgentProfileMatches reports whether the current kind-0 content/tags already
// carry freehold's projection: the same owned body fields and exactly one
// NIP-OA auth tag for the expected owner, bound to kind 0. Extra body fields
// are preserved (see agentsurface.ProfileMatchesContent).
func AgentProfileMatches(content string, tags [][]string, profile agentsurface.Profile, agentPk, ownerPk string) bool {
	if !agentsurface.ProfileMatchesContent(content, profile) {
		return false
	}
	var auths [][]string
	for _, t := range tags {
		if len(t) > 0 && t[0] == "auth" {
			auths = append(auths, t)
		}
	}
	if len(auths) != 1 || len(auths[0]) != 4 {
		return false
	}
	t := auths[0]
	if t[1] != ownerPk || t[2] != nipoa.ProfileConditions || len(t[3]) != 128 {
		return false
	}
	if err := nipoa.Verify(agentPk, nipoa.Tag{Owner: t[1], Conditions: t[2], Sig: t[3]}); err != nil {
		return false
	}
	return true
}

// IsCommunityMemberAuth reports whether pubkey is a member of the relay's
// community, read from the relay's NIP-43 membership list (kind 13534, signed
// by the relay key — the same list `buzz-admin add-member` maintains; members
// ride `member` tags, NOT p-tags, so the event is fetched and scanned
// client-side). The relay pubkey is the trust anchor enforced HERE, not just
// in the query: the console dials the relay over the plaintext LAN, so an
// injected listing that names the relay key must still fail the author check
// AND signature verification (mergeRoster's discipline) before its tags are
// trusted. Console-login's member role and the member gate both use it: any
// relay member may hold a jobs-scoped session; the admin whitelist stays the
// operator gate. Dial + canonical auth URL separated (the relay rejects an
// auth whose `u` is the LAN origin).
func IsCommunityMemberAuth(dialURL, authURL string, authSecret []byte, relayPubkey, memberPubkey string) (bool, error) {
	if relayPubkey == "" || memberPubkey == "" {
		return false, fmt.Errorf("relay pubkey or member pubkey missing")
	}
	events, err := QueryEventsAuth(dialURL, authURL, authSecret, []interface{}{map[string]interface{}{
		// limit 1, newest-first (NIP-01): the relay's list is ONE
		// replaceable event republished on every membership change, so the
		// newest IS the current list. Deliberately NO freshness bound — a
		// quiet relay's list is legitimately old (it only re-emits on a
		// change), and bounding it would lock out exactly the calm worlds.
		"kinds": []interface{}{wire.KINDNip43Membership}, "authors": []interface{}{relayPubkey}, "limit": 1,
	}})
	if err != nil {
		return false, err
	}
	for _, ev := range events {
		author, _ := ev["pubkey"].(string)
		if author != relayPubkey {
			continue
		}
		createdAt := eventCreatedAt(ev)
		tags, _ := parseTags(ev)
		content, _ := ev["content"].(string)
		sig, _ := ev["sig"].(string)
		if _, err := wire.VerifyEvent(author, createdAt, wire.KINDNip43Membership, tags, content, sig); err != nil {
			continue
		}
		for _, t := range tags {
			if len(t) < 2 {
				continue
			}
			if t[0] == "member" && t[1] == memberPubkey {
				return true, nil
			}
		}
	}
	return false, nil
}
