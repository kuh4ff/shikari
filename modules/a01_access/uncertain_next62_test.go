package a01_access

// NEXT62 uncertain/body/effect honesty (unit, seeded
// records only): (1) public_access_token /
// shared_access_token / invite_access_token compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (NEXT60-61 access_token compound
// parivar ke bache roop). Ab value REDACTED, naam
// verbatim, canonical-exact match hi (public_id /
// invite_id public id redact nahi waisa hi).
// (2) success_message/ret_message/code_message ack
// parivar (+camelCase successMessage/retMessage/
// codeMessage) message wala hi strict niyam: sirf
// khaali/ok/success/done string, wrapper/ack sibling ke
// saath hi (akele empty nahi; created/error/numeric
// non-empty).
// (3) IDOR effect volatile parivar: processing_time_ms /
// response_time_ms / execution_time_ms / query_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai.
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: moderator_id /
// contributor_id / collaborator_id / participant_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha.
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext62UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?public_access_token=labsecretvalue"),
		mk("https://example.test/api/items?shared_access_token=labsecretvalue"),
		mk("https://example.test/api/items?invite_access_token=labsecretvalue"),
		mk("https://example.test/api/items;v=2;public_access_token=labsecretvalue"),
		mk("https://example.test/api/items?public_id=publicanon&invite_id=publicinvite&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?public_access_token=REDACTED":                       true,
		"https://example.test/api/items?shared_access_token=REDACTED":                       true,
		"https://example.test/api/items?invite_access_token=REDACTED":                       true,
		"https://example.test/api/items;v=2;public_access_token=REDACTED":                   true,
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

func TestNext62EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"success_message":"","data":[]}`,
		`{"success_message":"ok","success":true}`,
		`{"ret_message":"","data":null}`,
		`{"ret_message":"success","data":null}`,
		`{"code_message":"","data":[]}`,
		`{"successMessage":"done","data":null}`,
		`{"retMessage":"","data":null}`,
		`{"codeMessage":"","data":null}`,
		`{"code":0,"code_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("success/ret/code message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"success_message":""}`,
		`{"ret_message":""}`,
		`{"code_message":"ok"}`,
		`{"success_message":"created","data":null}`,
		`{"ret_message":"forbidden","data":null}`,
		`{"code_message":"invalid token","data":null}`,
		`{"success_message":200,"data":null}`,
		`{"ret_message":"","id":5,"data":null}`,
		`{"code_message":"","data":[{"id":5}]}`,
		`{"success_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"success_message":"","data":[]}`}) {
		t.Errorf("non-2xx success_message body wrongly empty-success")
	}
}

// Owner success_message-empty, cross ret_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext62ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"success_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"ret_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("success_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner code_message-empty, cross refused: enforced.
func TestNext62ClassifyReturnMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"code_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("code_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner success_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext62ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"success_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("success_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext62EffectVolatileTraceTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","processing_time_ms":"c1","response_time_ms":"s1","execution_time_ms":12,"query_time_ms":12,"meta":{"processingTimeMs":"c1","responseTimeMs":12,"executionTimeMs":12,"queryTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","processing_time_ms":"c2","response_time_ms":"s2","execution_time_ms":99,"query_time_ms":99,"meta":{"processingTimeMs":"c2","responseTimeMs":99,"executionTimeMs":99,"queryTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","processing_time_ms":"c2","response_time_ms":"s2","execution_time_ms":99,"query_time_ms":99,"meta":{"processingTimeMs":"c2","responseTimeMs":99,"executionTimeMs":99,"queryTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: moderator/contributor/collaborator/participant
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext62ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"moderator_id", "contributor_id", "collaborator_id", "participant_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"moderator_id":42,"title":"foreign-moderator"},{"id":42,"moderator_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
