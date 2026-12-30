package a01_access

// NEXT74 uncertain/body/effect honesty (unit, seeded
// records only): (1) direct_share_key /
// open_share_key / view_share_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_key parivar pehle se hai,
// visitor/anonymous/external NEXT71, public/shared/guest NEXT72,
// invite/link/access NEXT73 se, ye direct/open/view
// share_key compound roop baki the).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) procurement_message/vendor_message/supplier_message
// ack parivar (+camelCase procurementMessage/
// vendorMessage/supplierMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty).
// (3) IDOR effect volatile parivar: invite_time_ms /
// accept_time_ms / decline_time_ms / approve_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai.
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: historian_id /
// docent_id / conservator_id / genealogist_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha.
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext74UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?direct_share_key=labsecretvalue"),
		mk("https://example.test/api/items?open_share_key=labsecretvalue"),
		mk("https://example.test/api/items?view_share_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;direct_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?direct_share_key=REDACTED":                            true,
		"https://example.test/api/items?open_share_key=REDACTED":                              true,
		"https://example.test/api/items?view_share_key=REDACTED":                              true,
		"https://example.test/api/items;v=2;direct_share_key=REDACTED":                        true,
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

func TestNext74EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"procurement_message":"","data":[]}`,
		`{"procurement_message":"ok","success":true}`,
		`{"vendor_message":"","data":null}`,
		`{"vendor_message":"success","data":null}`,
		`{"supplier_message":"","data":[]}`,
		`{"procurementMessage":"done","data":null}`,
		`{"vendorMessage":"","data":null}`,
		`{"supplierMessage":"","data":null}`,
		`{"code":0,"supplier_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("procurement/vendor/supplier message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"procurement_message":""}`,
		`{"vendor_message":""}`,
		`{"supplier_message":"ok"}`,
		`{"procurement_message":"created","data":null}`,
		`{"vendor_message":"forbidden","data":null}`,
		`{"supplier_message":"invalid token","data":null}`,
		`{"procurement_message":200,"data":null}`,
		`{"vendor_message":"","id":5,"data":null}`,
		`{"supplier_message":"","data":[{"id":5}]}`,
		`{"procurement_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"procurement_message":"","data":[]}`}) {
		t.Errorf("non-2xx procurement_message body wrongly empty-success")
	}
}

// Owner procurement_message-empty, cross vendor_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext74ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"procurement_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"vendor_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("procurement_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner supplier_message-empty, cross refused: enforced.
func TestNext74ClassifyReturnMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"supplier_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("supplier_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner procurement_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext74ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"procurement_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("procurement_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext74EffectVolatileTraceTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","invite_time_ms":"c1","accept_time_ms":"s1","decline_time_ms":12,"approve_time_ms":12,"meta":{"inviteTimeMs":"c1","acceptTimeMs":12,"declineTimeMs":12,"approveTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","invite_time_ms":"c2","accept_time_ms":"s2","decline_time_ms":99,"approve_time_ms":99,"meta":{"inviteTimeMs":"c2","acceptTimeMs":99,"declineTimeMs":99,"approveTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","invite_time_ms":"c2","accept_time_ms":"s2","decline_time_ms":99,"approve_time_ms":99,"meta":{"inviteTimeMs":"c2","acceptTimeMs":99,"declineTimeMs":99,"approveTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: historian/docent/conservator/genealogist
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext74ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"historian_id", "docent_id", "conservator_id", "genealogist_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"historian_id":42,"title":"foreign-historian"},{"id":42,"historian_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
