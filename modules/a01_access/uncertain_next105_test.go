package a01_access

// NEXT105 uncertain/body/effect honesty (unit, seeded
// records only): (1) bawl_share_key /
// squeal_share_key / squawk_share_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_key parivar pehle se hai,
// yelp/screech/shriek NEXT104 se; ye bawl/squeal/
// squawk share_key compound roop baki the,
// base me absent verify).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) glorification_message/exaltation_message/veneration_message
// ack parivar (+camelCase glorificationMessage/
// exaltationMessage/venerationMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty; base me absent
// verify -- glorification/exaltation/veneration NEXT104 se
// pehle se the, HUNT-NEXT104 me named candidate).
// (3) IDOR effect volatile parivar: lazing_time_ms /
// loafing_time_ms / dawdling_time_ms / lolling_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai
// (chaaro base me absent verify, lazing/loafing
// HUNT-NEXT104 me named candidate; resting/reclining/
// lounging/idling NEXT104 se hai).
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: beekeeper_id /
// zookeeper_id / scorekeeper_id / peacekeeper_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha (prefix listreadback/a01 me absent verify,
// beekeeper/zookeeper HUNT-NEXT104 me named candidate).
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext105UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?bawl_share_key=labsecretvalue"),
		mk("https://example.test/api/items?squeal_share_key=labsecretvalue"),
		mk("https://example.test/api/items?squawk_share_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;bawl_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?bawl_share_key=REDACTED":                              true,
		"https://example.test/api/items?squeal_share_key=REDACTED":                            true,
		"https://example.test/api/items?squawk_share_key=REDACTED":                            true,
		"https://example.test/api/items;v=2;bawl_share_key=REDACTED":                          true,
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

func TestNext105EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"glorification_message":"","data":[]}`,
		`{"glorification_message":"ok","success":true}`,
		`{"exaltation_message":"","data":null}`,
		`{"exaltation_message":"success","data":null}`,
		`{"veneration_message":"","data":[]}`,
		`{"glorificationMessage":"done","data":null}`,
		`{"exaltationMessage":"","data":null}`,
		`{"venerationMessage":"","data":null}`,
		`{"code":0,"veneration_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("glorification/exaltation/veneration message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"glorification_message":""}`,
		`{"exaltation_message":""}`,
		`{"veneration_message":"ok"}`,
		`{"glorification_message":"created","data":null}`,
		`{"exaltation_message":"forbidden","data":null}`,
		`{"veneration_message":"invalid token","data":null}`,
		`{"glorification_message":200,"data":null}`,
		`{"exaltation_message":"","id":5,"data":null}`,
		`{"veneration_message":"","data":[{"id":5}]}`,
		`{"glorification_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"glorification_message":"","data":[]}`}) {
		t.Errorf("non-2xx glorification_message body wrongly empty-success")
	}
}

// Owner glorification_message-empty, cross exaltation_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext105ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"glorification_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"exaltation_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("glorification_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner veneration_message-empty, cross refused: enforced.
func TestNext105ClassifyGlorificationMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"veneration_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("veneration_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner glorification_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext105ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"glorification_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("glorification_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext105EffectVolatileLazingTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","lazing_time_ms":"c1","loafing_time_ms":"s1","dawdling_time_ms":12,"lolling_time_ms":12,"meta":{"lazingTimeMs":"c1","loafingTimeMs":12,"dawdlingTimeMs":12,"lollingTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","lazing_time_ms":"c2","loafing_time_ms":"s2","dawdling_time_ms":99,"lolling_time_ms":99,"meta":{"lazingTimeMs":"c2","loafingTimeMs":99,"dawdlingTimeMs":99,"lollingTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","lazing_time_ms":"c2","loafing_time_ms":"s2","dawdling_time_ms":99,"lolling_time_ms":99,"meta":{"lazingTimeMs":"c2","loafingTimeMs":99,"dawdlingTimeMs":99,"lollingTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: beekeeper/zookeeper/scorekeeper/peacekeeper
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext105ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"beekeeper_id", "zookeeper_id", "scorekeeper_id", "peacekeeper_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"beekeeper_id":42,"title":"foreign-beekeeper"},{"id":42,"beekeeper_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
