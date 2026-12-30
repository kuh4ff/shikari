package a01_access

// NEXT63 uncertain/body/effect honesty (unit, seeded
// records only): (1) public_link_token /
// shared_link_token / invite_link_token compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_link_token NEXT60 se
// hai, ye link_token compound parivar ke bache roop).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (public_id / invite_id public id redact
// nahi waisa hi).
// (2) outcome_message/action_message/operation_message
// ack parivar (+camelCase outcomeMessage/
// actionMessage/operationMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty).
// (3) IDOR effect volatile parivar: render_time_ms /
// load_time_ms / total_time_ms / elapsed_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai.
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: requester_id /
// reporter_id / subscriber_id / watcher_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha.
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext63UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?public_link_token=labsecretvalue"),
		mk("https://example.test/api/items?shared_link_token=labsecretvalue"),
		mk("https://example.test/api/items?invite_link_token=labsecretvalue"),
		mk("https://example.test/api/items;v=2;public_link_token=labsecretvalue"),
		mk("https://example.test/api/items?public_id=publicanon&invite_id=publicinvite&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?public_link_token=REDACTED":                         true,
		"https://example.test/api/items?shared_link_token=REDACTED":                         true,
		"https://example.test/api/items?invite_link_token=REDACTED":                         true,
		"https://example.test/api/items;v=2;public_link_token=REDACTED":                     true,
		"https://example.test/api/items?public_id=publicanon&invite_id=publicinvite&page=2": true,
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

func TestNext63EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"outcome_message":"","data":[]}`,
		`{"outcome_message":"ok","success":true}`,
		`{"action_message":"","data":null}`,
		`{"action_message":"success","data":null}`,
		`{"operation_message":"","data":[]}`,
		`{"outcomeMessage":"done","data":null}`,
		`{"actionMessage":"","data":null}`,
		`{"operationMessage":"","data":null}`,
		`{"code":0,"operation_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("outcome/action/operation message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"outcome_message":""}`,
		`{"action_message":""}`,
		`{"operation_message":"ok"}`,
		`{"outcome_message":"created","data":null}`,
		`{"action_message":"forbidden","data":null}`,
		`{"operation_message":"invalid token","data":null}`,
		`{"outcome_message":200,"data":null}`,
		`{"action_message":"","id":5,"data":null}`,
		`{"operation_message":"","data":[{"id":5}]}`,
		`{"outcome_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"outcome_message":"","data":[]}`}) {
		t.Errorf("non-2xx outcome_message body wrongly empty-success")
	}
}

// Owner outcome_message-empty, cross action_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext63ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"outcome_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"action_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("outcome_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner operation_message-empty, cross refused: enforced.
func TestNext63ClassifyReturnMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"operation_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("operation_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner outcome_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext63ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"outcome_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("outcome_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext63EffectVolatileTraceTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","render_time_ms":"c1","load_time_ms":"s1","total_time_ms":12,"elapsed_time_ms":12,"meta":{"renderTimeMs":"c1","loadTimeMs":12,"totalTimeMs":12,"elapsedTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","render_time_ms":"c2","load_time_ms":"s2","total_time_ms":99,"elapsed_time_ms":99,"meta":{"renderTimeMs":"c2","loadTimeMs":99,"totalTimeMs":99,"elapsedTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","render_time_ms":"c2","load_time_ms":"s2","total_time_ms":99,"elapsed_time_ms":99,"meta":{"renderTimeMs":"c2","loadTimeMs":99,"totalTimeMs":99,"elapsedTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: requester/reporter/subscriber/watcher
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext63ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"requester_id", "reporter_id", "subscriber_id", "watcher_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"requester_id":42,"title":"foreign-requester"},{"id":42,"requester_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
