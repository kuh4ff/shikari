package a01_access

// NEXT69 uncertain/body/effect honesty (unit, seeded
// records only): (1) public_access_key /
// shared_access_key / guest_access_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (access_key parivar NEXT46 se hai, ye public/
// shared/guest access_key compound roop baki the).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) receipt_message/acknowledgement_message/acknowledgment_message
// ack parivar (+camelCase receiptMessage/
// acknowledgementMessage/acknowledgmentMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty).
// (3) IDOR effect volatile parivar: serialize_time_ms /
// deserialize_time_ms / encode_time_ms / decode_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai.
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: advisor_id /
// examiner_id / proctor_id / invigilator_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha.
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext69UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?public_access_key=labsecretvalue"),
		mk("https://example.test/api/items?shared_access_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_access_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;public_access_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?public_access_key=REDACTED":                           true,
		"https://example.test/api/items?shared_access_key=REDACTED":                           true,
		"https://example.test/api/items?guest_access_key=REDACTED":                            true,
		"https://example.test/api/items;v=2;public_access_key=REDACTED":                       true,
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

func TestNext69EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"receipt_message":"","data":[]}`,
		`{"receipt_message":"ok","success":true}`,
		`{"acknowledgement_message":"","data":null}`,
		`{"acknowledgement_message":"success","data":null}`,
		`{"acknowledgment_message":"","data":[]}`,
		`{"receiptMessage":"done","data":null}`,
		`{"acknowledgementMessage":"","data":null}`,
		`{"acknowledgmentMessage":"","data":null}`,
		`{"code":0,"acknowledgment_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("confirmation/notification/feedback message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"receipt_message":""}`,
		`{"acknowledgement_message":""}`,
		`{"acknowledgment_message":"ok"}`,
		`{"receipt_message":"created","data":null}`,
		`{"acknowledgement_message":"forbidden","data":null}`,
		`{"acknowledgment_message":"invalid token","data":null}`,
		`{"receipt_message":200,"data":null}`,
		`{"acknowledgement_message":"","id":5,"data":null}`,
		`{"acknowledgment_message":"","data":[{"id":5}]}`,
		`{"receipt_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"receipt_message":"","data":[]}`}) {
		t.Errorf("non-2xx receipt_message body wrongly empty-success")
	}
}

// Owner receipt_message-empty, cross acknowledgement_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext69ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"receipt_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"acknowledgement_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("receipt_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner acknowledgment_message-empty, cross refused: enforced.
func TestNext69ClassifyReturnMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"acknowledgment_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("acknowledgment_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner receipt_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext69ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"receipt_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("receipt_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext69EffectVolatileTraceTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","serialize_time_ms":"c1","deserialize_time_ms":"s1","encode_time_ms":12,"decode_time_ms":12,"meta":{"serializeTimeMs":"c1","deserializeTimeMs":12,"encodeTimeMs":12,"decodeTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","serialize_time_ms":"c2","deserialize_time_ms":"s2","encode_time_ms":99,"decode_time_ms":99,"meta":{"serializeTimeMs":"c2","deserializeTimeMs":99,"encodeTimeMs":99,"decodeTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","serialize_time_ms":"c2","deserialize_time_ms":"s2","encode_time_ms":99,"decode_time_ms":99,"meta":{"serializeTimeMs":"c2","deserializeTimeMs":99,"encodeTimeMs":99,"decodeTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: guardian/supervisor/principal/counselor
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext69ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"advisor_id", "examiner_id", "proctor_id", "invigilator_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"advisor_id":42,"title":"foreign-advisor"},{"id":42,"advisor_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
