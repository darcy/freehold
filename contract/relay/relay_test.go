package relay

import (
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"freehold/contract/agentsurface"
	"freehold/contract/crypto"
	"freehold/contract/wire"
)

func mustSecret(t *testing.T, v byte) []byte {
	s := make([]byte, 32)
	for i := range s {
		s[i] = v
	}
	return s
}

func sign(t *testing.T, secret []byte, kind uint32, ts int64, tags [][]string, content string) map[string]interface{} {
	t.Helper()
	pk, id, sig, err := wire.SignEvent(secret, kind, ts, tags, content)
	if err != nil {
		t.Fatal(err)
	}
	return map[string]interface{}{
		"id": id, "pubkey": pk, "created_at": ts, "kind": kind,
		"tags": tags, "content": content, "sig": sig,
	}
}

func hexStr(b []byte) string { return hex.EncodeToString(b) }

func TestParseProfileContentAcceptsAndRejects(t *testing.T) {
	ok := `{"name":"ssh","kind":"ssh","address":"host:22","status":"active","nostr_pubkey":"` +
		strRepeat("a", 64) + `","enc_pubkey":"` + strRepeat("b", 64) + `","secret":"ssh","created_at":5,"rotated_at":null}`
	p, err := ParseProfileContent(ok)
	if err != nil {
		t.Fatalf("parse active: %v", err)
	}
	if p.Name != "ssh" || p.Status != "active" || p.RotatedAt != nil {
		t.Fatalf("bad parse: %+v", p)
	}
	if _, err := ParseProfileContent(`{"nope":1}`); err == nil {
		t.Fatal("expected error for missing fields")
	}
	if _, err := ParseProfileContent(ok + ""); err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	badStatus := `{"name":"ssh","kind":"ssh","address":"h","status":"banana","nostr_pubkey":"` +
		strRepeat("a", 64) + `","enc_pubkey":"` + strRepeat("b", 64) + `","secret":"ssh","created_at":5}`
	if _, err := ParseProfileContent(badStatus); err == nil {
		t.Fatal("expected error for bad status")
	}
}

func TestRunnerChannelIDDeterministic(t *testing.T) {
	pk := strRepeat("a", 64)
	id1 := RunnerChannelID(pk)
	id2 := RunnerChannelID(pk)
	if id1 != id2 {
		t.Fatal("channel id must be deterministic")
	}
	if len(id1) != 36 {
		t.Fatalf("channel id should be a 36-char UUID, got %q (%d)", id1, len(id1))
	}
	// Distinct pubkey -> distinct channel id.
	if RunnerChannelID(strRepeat("a", 64)) == RunnerChannelID(strRepeat("b", 64)) {
		t.Fatal("distinct pubkeys must yield distinct channel ids")
	}
}

func TestChannelIDFromName(t *testing.T) {
	id := ChannelIDFromName("ops")
	if len(id) != 36 {
		t.Fatalf("channel id should be a 36-char UUID, got %q (%d)", id, len(id))
	}
	// Deterministic, and '#'/case are ignored (so a re-run targets the same id).
	if ChannelIDFromName("ops") != id || ChannelIDFromName("#OPS") != id || ChannelIDFromName(" ops ") != id {
		t.Fatal("channel id must be deterministic and normalize '#'/case/space")
	}
	if ChannelIDFromName("ops") == ChannelIDFromName("other") {
		t.Fatal("distinct names must yield distinct channel ids")
	}
	if ChannelIDFromName("freehold") == relayFreeholdChannelForTest() {
		t.Fatal("a derived id must not collide with the fixed freehold channel")
	}
}

// relayFreeholdChannelForTest mirrors cpbuild's fixed freehold channel id (the
// derived ids must never collide with it).
func relayFreeholdChannelForTest() string { return "00000000-0000-4000-8000-00000000f0ef" } // --- merge_runner_metas (newest wins per channel; rogue author ignored) ---

func metaEvent(t *testing.T, who []byte, p *RunnerProfile, ts int64) map[string]interface{} {
	content, _ := jsonMarshal(p)
	h := RunnerChannelID(p.NostrPubkey)
	return sign(t, who, wire.ChannelMessage, ts, [][]string{{"h", h}, {"d", h}, {"t", profileMessageTag}}, string(content))
}

func profile(name, status, nostr string) *RunnerProfile {
	return &RunnerProfile{
		Name: name, Kind: "ssh", Address: "h1:22", Status: status,
		NostrPubkey: nostr, EncPubkey: strRepeat("e", 64), Secret: name,
		CreatedAt: 1,
	}
}

func TestMetaNewestWinsPerChannelAndRogueAuthorIgnored(t *testing.T) {
	secret := mustSecret(t, 7)
	author := pubkeyOf(t, secret)
	alpha := profile("alpha", "active", strRepeat("a", 64))
	beta := profile("beta", "active", strRepeat("b", 64))
	rogue := profile("rogue", "revoked", strRepeat("a", 64))

	events := []map[string]interface{}{
		metaEvent(t, secret, alpha, 10),
		metaEvent(t, secret, beta, 10),
		metaEvent(t, mustSecret(t, 1), rogue, 999), // rogue author, newest
	}
	// Replace alpha with revoked (newest wins).
	revoked := profile("alpha", "revoked", strRepeat("a", 64))
	events = append(events, metaEvent(t, secret, revoked, 11))

	out, err := mergeRunnerMetas(events, author)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 2 {
		t.Fatalf("expected 2 runners, got %d", len(out))
	}
	var alphaOut *RunnerProfile
	for _, p := range out {
		if p.Name == "alpha" {
			alphaOut = p
		}
	}
	if alphaOut == nil || alphaOut.Status != "revoked" {
		t.Fatalf("newest alpha must win (replace): %+v", alphaOut)
	}
	if out[0].Name != "alpha" || out[1].Name != "beta" {
		t.Fatalf("not sorted by name: %+v", out)
	}
}

// --- merge_roster (relay-signed only; rogue ignored) ---

func rosterEvent(t *testing.T, who []byte, ts int64, channel string, members []string) map[string]interface{} {
	// The live buzz 39002 shape: ["p", pk, "", role] — the EMPTY element is part
	// of the signed bytes and must survive the round-trip (BLOCKING-1).
	tags := [][]string{{"d", channel}}
	for _, m := range members {
		tags = append(tags, []string{"p", m, "", "member"})
	}
	return sign(t, who, wire.GroupMembers, ts, tags, "")
}

func TestRosterNewestWinsAndRogueSignedRosterIgnored(t *testing.T) {
	relaySecret := mustSecret(t, 42)
	relayPK := pubkeyOf(t, relaySecret)
	runnerPK := strRepeat("r", 64)
	alice := strRepeat("a", 64)
	channel := RunnerChannelID(runnerPK)
	rogue := mustSecret(t, 1)
	roguePK := pubkeyOf(t, rogue)

	events := []map[string]interface{}{
		rosterEvent(t, relaySecret, 10, channel, []string{runnerPK, alice}),
		// Same channel roster REPLACE (revoke alice) — newest wins.
		rosterEvent(t, relaySecret, 11, channel, []string{runnerPK}),
		// A rogue "roster" with a NEWER timestamp — ignored.
		rosterEvent(t, rogue, 999, channel, []string{runnerPK, roguePK}),
	}
	out, err := mergeRoster(events, relayPK, channel)
	if err != nil {
		t.Fatal(err)
	}
	if len(out) != 1 || out[0] != runnerPK {
		t.Fatalf("expected only runnerPK, got %v", out)
	}
	// Different channel: nothing leaks across.
	other := RunnerChannelID(strRepeat("x", 64))
	out2, _ := mergeRoster(events, relayPK, other)
	if len(out2) != 0 {
		t.Fatalf("different channel leaked: %v", out2)
	}
}

func pubkeyOf(t *testing.T, secret []byte) string {
	t.Helper()
	pk, err := publicKeyHex(secret)
	if err != nil {
		t.Fatal(err)
	}
	return pk
}

func strRepeat(s string, n int) string {
	out := ""
	for i := 0; i < n; i++ {
		out += s
	}
	return out
}

func jsonMarshal(v interface{}) ([]byte, error) {
	return json.Marshal(v)
}

var _ = time.Now
var _ = hex.DecodeString

// publicKeyHex derives the x-only pubkey hex from a secret.
func publicKeyHex(secret []byte) (string, error) {
	return crypto.PubkeyFromSecret(secret)
}

// TestIsMemberFromEvents pins the membership read the reconcile consults
// before every channel write: the NEWEST event naming the member decides
// (9000 add => member, 9001 remove => not), events naming other members are
// ignored, and an empty set is not a member. This is what keeps a converged
// world from re-asserting memberships on every bring-up — each re-assert is
// a fresh "you were added" event on the relay.
func TestIsMemberFromEvents(t *testing.T) {
	me, other := "a1a1a1a1a1a1", "b2b2b2b2b2b2"
	ev := func(kind int, ts int, member string) map[string]interface{} {
		return map[string]interface{}{
			"kind":       float64(kind),
			"created_at": float64(ts),
			"tags":       []interface{}{[]interface{}{"h", "chan"}, []interface{}{"p", member}},
		}
	}
	add, remove := wire.PutUser, wire.RemoveUser

	if isMemberFromEvents(nil, me) {
		t.Fatal("no events must read as not a member")
	}
	if isMemberFromEvents([]map[string]interface{}{ev(add, 1, other)}, me) {
		t.Fatal("events naming another member must be ignored")
	}
	if !isMemberFromEvents([]map[string]interface{}{ev(add, 1, me)}, me) {
		t.Fatal("a lone add must read as a member")
	}
	if isMemberFromEvents([]map[string]interface{}{ev(add, 1, me), ev(remove, 2, me)}, me) {
		t.Fatal("a remove after an add must read as NOT a member")
	}
	if !isMemberFromEvents([]map[string]interface{}{ev(remove, 1, me), ev(add, 2, me)}, me) {
		t.Fatal("a re-add after a remove must read as a member")
	}
	// Newest wins regardless of slice order.
	if isMemberFromEvents([]map[string]interface{}{ev(remove, 5, me), ev(add, 2, me)}, me) {
		t.Fatal("the newest event must decide, not the last in the slice")
	}
	// Same-second add/remove ties to NOT a member — deterministic in both
	// slice orders, and the safe side (the caller re-asserts rather than
	// skipping a needed add).
	if isMemberFromEvents([]map[string]interface{}{ev(add, 5, me), ev(remove, 5, me)}, me) {
		t.Fatal("same-second add-then-remove must tie to NOT a member")
	}
	if isMemberFromEvents([]map[string]interface{}{ev(remove, 5, me), ev(add, 5, me)}, me) {
		t.Fatal("same-second remove-then-add must tie to NOT a member")
	}
}

// TestQueryGroupsAuthPaginatesPastThePageLimit pins the cursor loop: the relay
// clamps a /query page at 1000 events newest-first and kind-39000 is
// parameterized-replaceable (a busy relay holds many emissions per channel —
// the runner channels re-stage on every build), so a single-page lookup's
// window slides past quiet channels and find-by-name silently misses them
// (the librem archive-migration failure). QueryGroupsAuth must page through
// until+before_id until a short page and resolve the newest name per channel.
func TestQueryGroupsAuthPaginatesPastThePageLimit(t *testing.T) {
	secret := mustSecret(t, 7)
	// 1001 channel emissions at ascending timestamps (ts 1000..2000) plus a
	// re-emission of ch-0000 at the very top (ts 2500): served newest-first,
	// the first 1000-event page holds the rename + ts 1002..2000, so ch-0000's
	// superseded emission AND ch-0001 are only reachable on page 2.
	var all []map[string]interface{}
	for i := 0; i < 1001; i++ {
		name := fmt.Sprintf("ch-%04d", i)
		all = append(all, sign(t, secret, wire.GroupMeta, int64(1000+i),
			[][]string{{"d", ChannelIDFromName(name)}, {"name", name}}, ""))
	}
	all = append(all, sign(t, secret, wire.GroupMeta, 2500,
		[][]string{{"d", ChannelIDFromName("ch-0000")}, {"name", "ch-0000-renamed"}}, ""))

	var cursors []map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		var filters []map[string]interface{}
		if err := json.Unmarshal(body, &filters); err != nil || len(filters) != 1 {
			http.Error(w, "bad filter", http.StatusBadRequest)
			return
		}
		f := filters[0]
		cursors = append(cursors, f)
		limit := int(f["limit"].(float64))
		until, _ := f["until"].(float64)
		// Emulate the relay: newest-first (reverse slice order), clamped at
		// the requested limit, strictly older than the cursor timestamp (the
		// fake data has no same-second ties, so before_id carries no weight).
		var page []map[string]interface{}
		for i := len(all) - 1; i >= 0 && len(page) < limit; i-- {
			if until > 0 && int64(all[i]["created_at"].(int64)) >= int64(until) {
				continue
			}
			page = append(page, all[i])
		}
		_ = json.NewEncoder(w).Encode(page)
	}))
	defer srv.Close()

	groups, err := QueryGroupsAuth(srv.URL, srv.URL, mustSecret(t, 3))
	if err != nil {
		t.Fatal(err)
	}
	if len(cursors) != 2 {
		t.Fatalf("expected 2 paged queries, got %d", len(cursors))
	}
	byName := map[string]string{}
	for _, g := range groups {
		byName[g.Name] = g.ID
	}
	// The re-emitted channel must resolve to its newest name across pages...
	if _, ok := byName["ch-0000-renamed"]; !ok {
		t.Fatalf("the newest name must win across pages, got %d groups", len(groups))
	}
	if _, ok := byName["ch-0000"]; ok {
		t.Fatal("the superseded name must not survive the newest-wins dedupe")
	}
	// ...and a channel that only exists past the first page must be found —
	// the librem failure mode.
	if _, ok := byName["ch-0001"]; !ok {
		t.Fatal("a channel past the 1000-event window must be found")
	}
	// The second page's cursor: until = the oldest timestamp of page 1, plus
	// its event id (the relay's composite-cursor contract).
	second := cursors[1]
	if int64(second["until"].(float64)) != 1002 {
		t.Fatalf("page-2 until = %v, want the oldest page-1 timestamp 1002", second["until"])
	}
	if second["before_id"] == "" {
		t.Fatal("page-2 must carry before_id (the relay requires until+before_id together)")
	}
}

// TestAgentProfilePublishAndMatch pins the managed-agent profile shape: the
// event is authored by the agent, carries exactly one kind=0 NIP-OA auth tag,
// and the compare helper only skips a republish when the body and a VERIFIED
// attestation already match.
func TestAgentProfilePublishAndMatch(t *testing.T) {
	agentSec := mustSecret(t, 2)
	ownerSec := mustSecret(t, 1)
	agentPk := pubkeyOf(t, agentSec)
	ownerPk := pubkeyOf(t, ownerSec)
	var published []map[string]interface{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case strings.HasSuffix(r.URL.Path, "/events"):
			var ev map[string]interface{}
			if err := json.Unmarshal(body, &ev); err != nil {
				t.Errorf("published event not JSON: %v", err)
			}
			published = append(published, ev)
			w.WriteHeader(http.StatusOK)
		case strings.HasSuffix(r.URL.Path, "/query"):
			_ = json.NewEncoder(w).Encode([]map[string]interface{}{})
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	p := agentsurface.Profile{
		Name: "freehold", DisplayName: "freehold",
		About: "the control plane agent", Picture: "https://cp.example/avatars/" + agentPk + ".png",
		NIP05: "freehold@cp.example", IsAgent: true,
	}
	if err := PublishAgentProfileAuth(srv.URL, srv.URL, agentSec, ownerSec, agentPk, p); err != nil {
		t.Fatalf("publish: %v", err)
	}
	if len(published) != 1 {
		t.Fatalf("published %d events, want 1", len(published))
	}
	ev := published[0]
	if int(ev["kind"].(float64)) != 0 || ev["pubkey"] != agentPk {
		t.Fatalf("wrong envelope: %+v", ev)
	}
	tags := ev["tags"].([]interface{})
	if len(tags) != 1 {
		t.Fatalf("want exactly one tag, got %v", tags)
	}
	auth := tags[0].([]interface{})
	if auth[0] != "auth" || auth[1] != ownerPk || auth[2] != "kind=0" {
		t.Fatalf("wrong auth tag: %v", auth)
	}
	content := ev["content"].(string)
	if !AgentProfileMatches(content, [][]string{{"auth", ownerPk, "kind=0", auth[3].(string)}}, p, agentPk, ownerPk) {
		t.Fatal("published profile must match its own projection")
	}
	if AgentProfileMatches(content, [][]string{{"auth", ownerPk, "kind=0", strings.Repeat("a", 128)}}, p, agentPk, ownerPk) {
		t.Fatal("a forged auth signature must force a republish")
	}
	if AgentProfileMatches(content, [][]string{{"auth", ownerPk, "kind=30174", auth[3].(string)}}, p, agentPk, ownerPk) {
		t.Fatal("a non-kind-0 attestation must force a republish")
	}
}

// TestChannelMembersAuthOneQuery: the whole channel's membership resolves in
// ONE relay query — newest kind-9000/9001 per member decides (the same rule
// IsMemberAuth applies per member), instead of a query per member.
func TestChannelMembersAuthOneQuery(t *testing.T) {
	secret := mustSecret(t, 9)
	alice, bob, carol := strRepeat("a", 64), strRepeat("b", 64), strRepeat("c", 64)
	ev := func(kind int, ts int, member string) map[string]interface{} {
		return map[string]interface{}{
			"kind":       float64(kind),
			"created_at": float64(ts),
			"tags":       []interface{}{[]interface{}{"h", "chan"}, []interface{}{"p", member}},
		}
	}
	events := []map[string]interface{}{
		ev(wire.PutUser, 1, alice),
		ev(wire.PutUser, 1, bob),
		ev(wire.RemoveUser, 5, bob),
		ev(wire.PutUser, 1, carol),
		ev(wire.RemoveUser, 5, carol),
		ev(wire.PutUser, 6, carol), // re-added after the remove → member
	}
	var queries int
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		queries++
		_ = json.NewEncoder(w).Encode(events)
	}))
	defer srv.Close()

	members, err := ChannelMembersAuth(srv.URL, srv.URL, secret, "chan")
	if err != nil {
		t.Fatal(err)
	}
	if queries != 1 {
		t.Fatalf("want ONE query for the whole roster, got %d", queries)
	}
	if !members[alice] || members[bob] || !members[carol] {
		t.Fatalf("members = %v", members)
	}
}
