package a01_access

// NEXT108 uncertain/body/effect honesty (unit, seeded
// records only): (1) purr_share_key /
// meow_share_key / hiss_share_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_key parivar pehle se hai,
// growl/bark/whinny NEXT107 se; ye purr/meow/
// hiss share_key compound roop baki the,
// base me absent verify).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) venerate_message/adulate_message/revere_message
// ack parivar (+camelCase venerateMessage/
// adulateMessage/revereMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty; base me absent
// verify -- venerate/adulate/revere NEXT107 se
// pehle se the, venerate/adulate HUNT-NEXT107 me named candidate).
// (3) IDOR effect volatile parivar: stooping_time_ms /
// bending_time_ms / leaning_time_ms / hunching_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai
// (chaaro base me absent verify, stooping/bending
// HUNT-NEXT107 me named candidate; crouching/perching/
// kneeling/squatting NEXT107 se hai).
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: canalkeeper_id /
// lighthousekeeper_id / signalkeeper_id / harborkeeper_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha (prefix listreadback/a01 me absent verify,
// canalkeeper/lighthousekeeper HUNT-NEXT107 me named candidate).
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext108UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?purr_share_key=labsecretvalue"),
		mk("https://example.test/api/items?meow_share_key=labsecretvalue"),
		mk("https://example.test/api/items?hiss_share_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;purr_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?purr_share_key=REDACTED":                              true,
		"https://example.test/api/items?meow_share_key=REDACTED":                              true,
		"https://example.test/api/items?hiss_share_key=REDACTED":                              true,
		"https://example.test/api/items;v=2;purr_share_key=REDACTED":                          true,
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

func TestNext108EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"venerate_message":"","data":[]}`,
		`{"venerate_message":"ok","success":true}`,
		`{"adulate_message":"","data":null}`,
		`{"adulate_message":"success","data":null}`,
		`{"revere_message":"","data":[]}`,
		`{"venerateMessage":"done","data":null}`,
		`{"adulateMessage":"","data":null}`,
		`{"revereMessage":"","data":null}`,
		`{"code":0,"revere_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("venerate/adulate/revere message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"venerate_message":""}`,
		`{"adulate_message":""}`,
		`{"revere_message":"ok"}`,
		`{"venerate_message":"created","data":null}`,
		`{"adulate_message":"forbidden","data":null}`,
		`{"revere_message":"invalid token","data":null}`,
		`{"venerate_message":200,"data":null}`,
		`{"adulate_message":"","id":5,"data":null}`,
		`{"revere_message":"","data":[{"id":5}]}`,
		`{"venerate_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"venerate_message":"","data":[]}`}) {
		t.Errorf("non-2xx venerate_message body wrongly empty-success")
	}
}

// Owner venerate_message-empty, cross adulate_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext108ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"venerate_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"adulate_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("venerate_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner revere_message-empty, cross refused: enforced.
func TestNext108ClassifyVenerateMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"revere_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("revere_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner venerate_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext108ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"venerate_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("venerate_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext108EffectVolatileStoopingTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","stooping_time_ms":"c1","bending_time_ms":"s1","leaning_time_ms":12,"hunching_time_ms":12,"meta":{"stoopingTimeMs":"c1","bendingTimeMs":12,"leaningTimeMs":12,"hunchingTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","stooping_time_ms":"c2","bending_time_ms":"s2","leaning_time_ms":99,"hunching_time_ms":99,"meta":{"stoopingTimeMs":"c2","bendingTimeMs":99,"leaningTimeMs":99,"hunchingTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","stooping_time_ms":"c2","bending_time_ms":"s2","leaning_time_ms":99,"hunching_time_ms":99,"meta":{"stoopingTimeMs":"c2","bendingTimeMs":99,"leaningTimeMs":99,"hunchingTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: canalkeeper/lighthousekeeper/signalkeeper/harborkeeper
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext108ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"canalkeeper_id", "lighthousekeeper_id", "signalkeeper_id", "harborkeeper_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"canalkeeper_id":42,"title":"foreign-canalkeeper"},{"id":42,"canalkeeper_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
