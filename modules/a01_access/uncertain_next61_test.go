package a01_access

// NEXT61 uncertain/body/effect honesty (unit, seeded
// records only): (1) anonymous_access_token /
// link_access_token / share_access_token compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (NEXT60 share_link_token /
// guest_access_token / visitor_access_token parivar ke
// bache compound roop). Ab value REDACTED, naam
// verbatim, canonical-exact match hi (anonymous_id /
// link_id public id redact nahi waisa hi).
// (2) resp_message/response_message/return_message ack
// parivar (+camelCase respMessage/responseMessage/
// returnMessage) message wala hi strict niyam: sirf
// khaali/ok/success/done string, wrapper/ack sibling ke
// saath hi (akele empty nahi; created/error/numeric
// non-empty).
// (3) IDOR effect volatile parivar: correlation_id /
// span_id trace noise aur duration_ms/elapsed_ms/
// took_ms/latency_ms timing noise substantive delta
// banta tha — per-request noise state change ka proof
// nahi hai. updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: editor_id/
// viewer_id/reviewer_id/approver_id relationship field
// hai, row identity nahi — own object id se takra jaye
// to galat row own row ban sakta tha.
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext61UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?anonymous_access_token=labsecretvalue"),
		mk("https://example.test/api/items?link_access_token=labsecretvalue"),
		mk("https://example.test/api/items?share_access_token=labsecretvalue"),
		mk("https://example.test/api/items;v=2;anonymous_access_token=labsecretvalue"),
		mk("https://example.test/api/items?anonymous_id=publicanon&link_id=publiclink&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?anonymous_access_token=REDACTED":                   true,
		"https://example.test/api/items?link_access_token=REDACTED":                        true,
		"https://example.test/api/items?share_access_token=REDACTED":                       true,
		"https://example.test/api/items;v=2;anonymous_access_token=REDACTED":               true,
		"https://example.test/api/items?anonymous_id=publicanon&link_id=publiclink&page=2": true,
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

func TestNext61EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"resp_message":"","data":[]}`,
		`{"resp_message":"ok","success":true}`,
		`{"response_message":"","data":null}`,
		`{"response_message":"success","data":null}`,
		`{"return_message":"","data":[]}`,
		`{"respMessage":"done","data":null}`,
		`{"responseMessage":"","data":null}`,
		`{"returnMessage":"","data":null}`,
		`{"code":0,"return_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("resp/response/return message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"resp_message":""}`,
		`{"response_message":""}`,
		`{"return_message":"ok"}`,
		`{"resp_message":"created","data":null}`,
		`{"response_message":"forbidden","data":null}`,
		`{"return_message":"invalid token","data":null}`,
		`{"resp_message":200,"data":null}`,
		`{"response_message":"","id":5,"data":null}`,
		`{"return_message":"","data":[{"id":5}]}`,
		`{"resp_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"resp_message":"","data":[]}`}) {
		t.Errorf("non-2xx resp_message body wrongly empty-success")
	}
}

// Owner resp_message-empty, cross response_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext61ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"resp_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"response_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("resp_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner return_message-empty, cross refused: enforced.
func TestNext61ClassifyReturnMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"return_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("return_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner resp_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext61ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"resp_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("resp_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: trace/timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext61EffectVolatileTraceTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","correlation_id":"c1","span_id":"s1","duration_ms":12,"elapsed_ms":12,"took_ms":12,"latency_ms":12,"meta":{"correlationId":"c1","durationMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","correlation_id":"c2","span_id":"s2","duration_ms":99,"elapsed_ms":99,"took_ms":99,"latency_ms":99,"meta":{"correlationId":"c2","durationMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("trace/timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 trace/timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","correlation_id":"c2","span_id":"s2","duration_ms":99,"elapsed_ms":99,"took_ms":99,"latency_ms":99,"meta":{"correlationId":"c2","durationMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: editor/viewer/reviewer/approver
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext61ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"editor_id", "viewer_id", "reviewer_id", "approver_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"editor_id":42,"title":"foreign-editor"},{"id":42,"editor_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
