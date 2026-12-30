package a01_access

// NEXT99 uncertain/body/effect honesty (unit, seeded
// records only): (1) grin_share_key /
// laugh_share_key / giggle_share_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_key parivar pehle se hai,
// nod/bow/clap NEXT98 se; ye grin/laugh/
// giggle share_key compound roop baki the,
// base me absent verify).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) blessing_message/praise_message/compliment_message
// ack parivar (+camelCase blessingMessage/
// praiseMessage/complimentMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty; base me absent
// verify -- blessing/praise/compliment NEXT98 se
// pehle se the, NEXT98 report me named candidate).
// (3) IDOR effect volatile parivar: weary_time_ms /
// exhausted_time_ms / fatigued_time_ms / drained_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai
// (chaaro base me absent verify, weary NEXT98 report
// me named candidate; drowsy/sleepy/yawning/tired
// NEXT98 se hai).
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: usher_id /
// escort_id / attendant_id / valet_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha (prefix listreadback me absent verify, usher
// NEXT98 report me named candidate).
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext99UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?grin_share_key=labsecretvalue"),
		mk("https://example.test/api/items?laugh_share_key=labsecretvalue"),
		mk("https://example.test/api/items?giggle_share_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;grin_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?grin_share_key=REDACTED":                              true,
		"https://example.test/api/items?laugh_share_key=REDACTED":                             true,
		"https://example.test/api/items?giggle_share_key=REDACTED":                            true,
		"https://example.test/api/items;v=2;grin_share_key=REDACTED":                          true,
		"https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2": true,
	}
	for _, row := range rep.UncertainRows {
		if strings.Contains(row.URL, "labsecret") {
			t.Errorf("uncertain row leaks credential: %+v", row)
		}
		if !wantURLs[row.URL] {
			t.Errorf("uncertain row URL not normalised: %+v", row)
		}
		delete(wantURLs, row.URL)
	}
	if len(wantURLs) != 0 {
		t.Errorf("missing uncertain origins: %v", wantURLs)
	}
}

func TestNext99EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"blessing_message":"","data":[]}`,
		`{"blessing_message":"ok","success":true}`,
		`{"praise_message":"","data":null}`,
		`{"praise_message":"success","data":null}`,
		`{"compliment_message":"","data":[]}`,
		`{"blessingMessage":"done","data":null}`,
		`{"praiseMessage":"","data":null}`,
		`{"complimentMessage":"","data":null}`,
		`{"code":0,"compliment_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("blessing/praise/compliment message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"blessing_message":""}`,
		`{"praise_message":""}`,
		`{"compliment_message":"ok"}`,
		`{"blessing_message":"created","data":null}`,
		`{"praise_message":"forbidden","data":null}`,
		`{"compliment_message":"invalid token","data":null}`,
		`{"blessing_message":200,"data":null}`,
		`{"praise_message":"","id":5,"data":null}`,
		`{"compliment_message":"","data":[{"id":5}]}`,
		`{"blessing_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"blessing_message":"","data":[]}`}) {
		t.Errorf("non-2xx blessing_message body wrongly empty-success")
	}
}

// Owner blessing_message-empty, cross praise_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext99ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"blessing_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"praise_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("blessing_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner compliment_message-empty, cross refused: enforced.
func TestNext99ClassifyBlessingMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"compliment_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("compliment_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner blessing_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext99ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"blessing_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("blessing_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext99EffectVolatileWearyTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","weary_time_ms":"c1","exhausted_time_ms":"s1","fatigued_time_ms":12,"drained_time_ms":12,"meta":{"wearyTimeMs":"c1","exhaustedTimeMs":12,"fatiguedTimeMs":12,"drainedTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","weary_time_ms":"c2","exhausted_time_ms":"s2","fatigued_time_ms":99,"drained_time_ms":99,"meta":{"wearyTimeMs":"c2","exhaustedTimeMs":99,"fatiguedTimeMs":99,"drainedTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","weary_time_ms":"c2","exhausted_time_ms":"s2","fatigued_time_ms":99,"drained_time_ms":99,"meta":{"wearyTimeMs":"c2","exhaustedTimeMs":99,"fatiguedTimeMs":99,"drainedTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: usher/escort/attendant/valet
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext99ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"usher_id", "escort_id", "attendant_id", "valet_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"usher_id":42,"title":"foreign-usher"},{"id":42,"usher_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
