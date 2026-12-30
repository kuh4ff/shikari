package a01_access

// NEXT72 uncertain/body/effect honesty (unit, seeded
// records only): (1) public_share_key /
// shared_share_key / guest_share_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_key parivar pehle se hai, visitor/anonymous/
// external share_key roop NEXT71 se, ye public/shared/
// guest share_key compound roop baki the).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) courier_message/freight_message/logistics_message
// ack parivar (+camelCase courierMessage/
// freightMessage/logisticsMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty).
// (3) IDOR effect volatile parivar: login_time_ms /
// token_time_ms / retry_time_ms / refresh_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai.
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: headmaster_id /
// superintendent_id / warden_id / prefect_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha.
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext72UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?public_share_key=labsecretvalue"),
		mk("https://example.test/api/items?shared_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_share_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;public_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?public_share_key=REDACTED":                            true,
		"https://example.test/api/items?shared_share_key=REDACTED":                            true,
		"https://example.test/api/items?guest_share_key=REDACTED":                             true,
		"https://example.test/api/items;v=2;public_share_key=REDACTED":                        true,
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

func TestNext72EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"courier_message":"","data":[]}`,
		`{"courier_message":"ok","success":true}`,
		`{"freight_message":"","data":null}`,
		`{"freight_message":"success","data":null}`,
		`{"logistics_message":"","data":[]}`,
		`{"courierMessage":"done","data":null}`,
		`{"freightMessage":"","data":null}`,
		`{"logisticsMessage":"","data":null}`,
		`{"code":0,"logistics_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("courier/freight/logistics message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"courier_message":""}`,
		`{"freight_message":""}`,
		`{"logistics_message":"ok"}`,
		`{"courier_message":"created","data":null}`,
		`{"freight_message":"forbidden","data":null}`,
		`{"logistics_message":"invalid token","data":null}`,
		`{"courier_message":200,"data":null}`,
		`{"freight_message":"","id":5,"data":null}`,
		`{"logistics_message":"","data":[{"id":5}]}`,
		`{"courier_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"courier_message":"","data":[]}`}) {
		t.Errorf("non-2xx courier_message body wrongly empty-success")
	}
}

// Owner courier_message-empty, cross freight_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext72ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"courier_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"freight_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("courier_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner logistics_message-empty, cross refused: enforced.
func TestNext72ClassifyReturnMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"logistics_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("logistics_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner courier_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext72ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"courier_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("courier_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext72EffectVolatileTraceTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","login_time_ms":"c1","token_time_ms":"s1","retry_time_ms":12,"refresh_time_ms":12,"meta":{"loginTimeMs":"c1","tokenTimeMs":12,"retryTimeMs":12,"refreshTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","login_time_ms":"c2","token_time_ms":"s2","retry_time_ms":99,"refresh_time_ms":99,"meta":{"loginTimeMs":"c2","tokenTimeMs":99,"retryTimeMs":99,"refreshTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","login_time_ms":"c2","token_time_ms":"s2","retry_time_ms":99,"refresh_time_ms":99,"meta":{"loginTimeMs":"c2","tokenTimeMs":99,"retryTimeMs":99,"refreshTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: headmaster/superintendent/warden/prefect
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext72ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"headmaster_id", "superintendent_id", "warden_id", "prefect_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"headmaster_id":42,"title":"foreign-headmaster"},{"id":42,"headmaster_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
