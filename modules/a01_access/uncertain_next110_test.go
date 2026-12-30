package a01_access

// NEXT110 uncertain/body/effect honesty (unit, seeded
// records only): (1) coo_share_key /
// honk_share_key / quack_share_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_key parivar pehle se hai,
// chirp/squeak/caw NEXT109 se; ye coo/honk/
// quack share_key compound roop baki the,
// base me absent verify).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) hail_message/salute_message/celebrate_message
// ack parivar (+camelCase hailMessage/
// saluteMessage/celebrateMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty; base me absent
// verify -- hail/salute/celebrate NEXT109 se
// pehle se the, hail/salute/celebrate HUNT-NEXT109 me named candidate).
// (3) IDOR effect volatile parivar: lurching_time_ms /
// wobbling_time_ms / stumbling_time_ms / staggering_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai
// (chaaro base me absent verify, lurching/wobbling
// HUNT-NEXT109 me named candidate; tilting/swaying/
// rocking/reeling NEXT109 se hai).
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: trailkeeper_id /
// forestkeeper_id / riverkeeper_id / lakekeeper_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha (prefix listreadback/a01 me absent verify,
// trailkeeper/forestkeeper HUNT-NEXT109 me named candidate).
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext110UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?coo_share_key=labsecretvalue"),
		mk("https://example.test/api/items?honk_share_key=labsecretvalue"),
		mk("https://example.test/api/items?quack_share_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;coo_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?coo_share_key=REDACTED":                               true,
		"https://example.test/api/items?honk_share_key=REDACTED":                              true,
		"https://example.test/api/items?quack_share_key=REDACTED":                             true,
		"https://example.test/api/items;v=2;coo_share_key=REDACTED":                           true,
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

func TestNext110EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"hail_message":"","data":[]}`,
		`{"hail_message":"ok","success":true}`,
		`{"salute_message":"","data":null}`,
		`{"salute_message":"success","data":null}`,
		`{"celebrate_message":"","data":[]}`,
		`{"hailMessage":"done","data":null}`,
		`{"saluteMessage":"","data":null}`,
		`{"celebrateMessage":"","data":null}`,
		`{"code":0,"celebrate_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("hail/salute/celebrate message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"hail_message":""}`,
		`{"salute_message":""}`,
		`{"celebrate_message":"ok"}`,
		`{"hail_message":"created","data":null}`,
		`{"salute_message":"forbidden","data":null}`,
		`{"celebrate_message":"invalid token","data":null}`,
		`{"hail_message":200,"data":null}`,
		`{"salute_message":"","id":5,"data":null}`,
		`{"celebrate_message":"","data":[{"id":5}]}`,
		`{"hail_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"hail_message":"","data":[]}`}) {
		t.Errorf("non-2xx hail_message body wrongly empty-success")
	}
}

// Owner hail_message-empty, cross salute_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext110ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"hail_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"salute_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("hail_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner celebrate_message-empty, cross refused: enforced.
func TestNext110ClassifyHailMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"celebrate_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("celebrate_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner hail_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext110ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"hail_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("hail_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext110EffectVolatileLurchingTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","lurching_time_ms":"c1","wobbling_time_ms":"s1","stumbling_time_ms":12,"staggering_time_ms":12,"meta":{"lurchingTimeMs":"c1","wobblingTimeMs":12,"stumblingTimeMs":12,"staggeringTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","lurching_time_ms":"c2","wobbling_time_ms":"s2","stumbling_time_ms":99,"staggering_time_ms":99,"meta":{"lurchingTimeMs":"c2","wobblingTimeMs":99,"stumblingTimeMs":99,"staggeringTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","lurching_time_ms":"c2","wobbling_time_ms":"s2","stumbling_time_ms":99,"staggering_time_ms":99,"meta":{"lurchingTimeMs":"c2","wobblingTimeMs":99,"stumblingTimeMs":99,"staggeringTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: trailkeeper/forestkeeper/riverkeeper/lakekeeper
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext110ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"trailkeeper_id", "forestkeeper_id", "riverkeeper_id", "lakekeeper_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"trailkeeper_id":42,"title":"foreign-trailkeeper"},{"id":42,"trailkeeper_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
