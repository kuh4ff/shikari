package a01_access

// NEXT65 uncertain/body/effect honesty (unit, seeded
// records only): (1) guest_share_token /
// visitor_share_token / anonymous_share_token compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_token / guest_token
// parivar pehle se hai, ye share_token compound
// roop baki the).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) warning_message/alert_message/hint_message
// ack parivar (+camelCase warningMessage/
// alertMessage/hintMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty).
// (3) IDOR effect volatile parivar: db_time_ms /
// cache_time_ms / network_time_ms / gateway_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai.
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: attendee_id /
// host_id / speaker_id / organizer_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha.
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext65UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?guest_share_token=labsecretvalue"),
		mk("https://example.test/api/items?visitor_share_token=labsecretvalue"),
		mk("https://example.test/api/items?anonymous_share_token=labsecretvalue"),
		mk("https://example.test/api/items;v=2;guest_share_token=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?guest_share_token=REDACTED":                           true,
		"https://example.test/api/items?visitor_share_token=REDACTED":                         true,
		"https://example.test/api/items?anonymous_share_token=REDACTED":                       true,
		"https://example.test/api/items;v=2;guest_share_token=REDACTED":                       true,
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

func TestNext65EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"warning_message":"","data":[]}`,
		`{"warning_message":"ok","success":true}`,
		`{"alert_message":"","data":null}`,
		`{"alert_message":"success","data":null}`,
		`{"hint_message":"","data":[]}`,
		`{"warningMessage":"done","data":null}`,
		`{"alertMessage":"","data":null}`,
		`{"hintMessage":"","data":null}`,
		`{"code":0,"hint_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("warning/alert/hint message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"warning_message":""}`,
		`{"alert_message":""}`,
		`{"hint_message":"ok"}`,
		`{"warning_message":"created","data":null}`,
		`{"alert_message":"forbidden","data":null}`,
		`{"hint_message":"invalid token","data":null}`,
		`{"warning_message":200,"data":null}`,
		`{"alert_message":"","id":5,"data":null}`,
		`{"hint_message":"","data":[{"id":5}]}`,
		`{"warning_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"warning_message":"","data":[]}`}) {
		t.Errorf("non-2xx warning_message body wrongly empty-success")
	}
}

// Owner warning_message-empty, cross alert_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext65ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"warning_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"alert_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("warning_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner hint_message-empty, cross refused: enforced.
func TestNext65ClassifyReturnMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"hint_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("hint_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner warning_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext65ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"warning_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("warning_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext65EffectVolatileTraceTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","db_time_ms":"c1","cache_time_ms":"s1","network_time_ms":12,"gateway_time_ms":12,"meta":{"dbTimeMs":"c1","cacheTimeMs":12,"networkTimeMs":12,"gatewayTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","db_time_ms":"c2","cache_time_ms":"s2","network_time_ms":99,"gateway_time_ms":99,"meta":{"dbTimeMs":"c2","cacheTimeMs":99,"networkTimeMs":99,"gatewayTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","db_time_ms":"c2","cache_time_ms":"s2","network_time_ms":99,"gateway_time_ms":99,"meta":{"dbTimeMs":"c2","cacheTimeMs":99,"networkTimeMs":99,"gatewayTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: attendee/host/speaker/organizer
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext65ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"attendee_id", "host_id", "speaker_id", "organizer_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"attendee_id":42,"title":"foreign-attendee"},{"id":42,"attendee_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
