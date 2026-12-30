package a01_access

// NEXT104 uncertain/body/effect honesty (unit, seeded
// records only): (1) yelp_share_key /
// screech_share_key / shriek_share_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_key parivar pehle se hai,
// snigger/howl/roar NEXT103 se; ye yelp/screech/
// shriek share_key compound roop baki the,
// base me absent verify).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) eulogy_message/accolade_message/homage_message
// ack parivar (+camelCase eulogyMessage/
// accoladeMessage/homageMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty; base me absent
// verify -- eulogy/accolade/homage NEXT103 se
// pehle se the, HUNT-NEXT103 me named candidate).
// (3) IDOR effect volatile parivar: resting_time_ms /
// reclining_time_ms / lounging_time_ms / idling_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai
// (chaaro base me absent verify, HUNT-NEXT103 me
// named candidate; snoozing/napping/slumbering/drowsing
// NEXT103 se hai).
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: storekeeper_id /
// bookkeeper_id / gatekeeper_id / timekeeper_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha (prefix listreadback me absent verify,
// storekeeper/bookkeeper HUNT-NEXT103 me named candidate).
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext104UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?yelp_share_key=labsecretvalue"),
		mk("https://example.test/api/items?screech_share_key=labsecretvalue"),
		mk("https://example.test/api/items?shriek_share_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;yelp_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?yelp_share_key=REDACTED":                              true,
		"https://example.test/api/items?screech_share_key=REDACTED":                           true,
		"https://example.test/api/items?shriek_share_key=REDACTED":                            true,
		"https://example.test/api/items;v=2;yelp_share_key=REDACTED":                          true,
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

func TestNext104EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"eulogy_message":"","data":[]}`,
		`{"eulogy_message":"ok","success":true}`,
		`{"accolade_message":"","data":null}`,
		`{"accolade_message":"success","data":null}`,
		`{"homage_message":"","data":[]}`,
		`{"eulogyMessage":"done","data":null}`,
		`{"accoladeMessage":"","data":null}`,
		`{"homageMessage":"","data":null}`,
		`{"code":0,"homage_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("eulogy/accolade/homage message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"eulogy_message":""}`,
		`{"accolade_message":""}`,
		`{"homage_message":"ok"}`,
		`{"eulogy_message":"created","data":null}`,
		`{"accolade_message":"forbidden","data":null}`,
		`{"homage_message":"invalid token","data":null}`,
		`{"eulogy_message":200,"data":null}`,
		`{"accolade_message":"","id":5,"data":null}`,
		`{"homage_message":"","data":[{"id":5}]}`,
		`{"eulogy_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"eulogy_message":"","data":[]}`}) {
		t.Errorf("non-2xx eulogy_message body wrongly empty-success")
	}
}

// Owner eulogy_message-empty, cross accolade_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext104ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"eulogy_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"accolade_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("eulogy_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner homage_message-empty, cross refused: enforced.
func TestNext104ClassifyEulogyMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"homage_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("homage_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner eulogy_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext104ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"eulogy_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("eulogy_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext104EffectVolatileRestingTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","resting_time_ms":"c1","reclining_time_ms":"s1","lounging_time_ms":12,"idling_time_ms":12,"meta":{"restingTimeMs":"c1","recliningTimeMs":12,"loungingTimeMs":12,"idlingTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","resting_time_ms":"c2","reclining_time_ms":"s2","lounging_time_ms":99,"idling_time_ms":99,"meta":{"restingTimeMs":"c2","recliningTimeMs":99,"loungingTimeMs":99,"idlingTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","resting_time_ms":"c2","reclining_time_ms":"s2","lounging_time_ms":99,"idling_time_ms":99,"meta":{"restingTimeMs":"c2","recliningTimeMs":99,"loungingTimeMs":99,"idlingTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: storekeeper/bookkeeper/gatekeeper/timekeeper
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext104ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"storekeeper_id", "bookkeeper_id", "gatekeeper_id", "timekeeper_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"storekeeper_id":42,"title":"foreign-storekeeper"},{"id":42,"storekeeper_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
