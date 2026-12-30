package a01_access

// NEXT75 uncertain/body/effect honesty (unit, seeded
// records only): (1) edit_share_key /
// read_share_key / write_share_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_key parivar pehle se hai,
// visitor/anonymous/external NEXT71, public/shared/guest NEXT72,
// invite/link/access NEXT73, direct/open/view NEXT74 se, ye edit/read/write
// share_key compound roop baki the).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) purchase_message/order_message/invoice_message
// ack parivar (+camelCase purchaseMessage/
// orderMessage/invoiceMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty).
// (3) IDOR effect volatile parivar: reject_time_ms /
// revoke_time_ms / expire_time_ms / renew_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai.
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: cataloguer_id /
// bibliographer_id / appraiser_id / restorer_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha.
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext75UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?edit_share_key=labsecretvalue"),
		mk("https://example.test/api/items?read_share_key=labsecretvalue"),
		mk("https://example.test/api/items?write_share_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;edit_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?edit_share_key=REDACTED":                              true,
		"https://example.test/api/items?read_share_key=REDACTED":                              true,
		"https://example.test/api/items?write_share_key=REDACTED":                             true,
		"https://example.test/api/items;v=2;edit_share_key=REDACTED":                          true,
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

func TestNext75EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"purchase_message":"","data":[]}`,
		`{"purchase_message":"ok","success":true}`,
		`{"order_message":"","data":null}`,
		`{"order_message":"success","data":null}`,
		`{"invoice_message":"","data":[]}`,
		`{"purchaseMessage":"done","data":null}`,
		`{"orderMessage":"","data":null}`,
		`{"invoiceMessage":"","data":null}`,
		`{"code":0,"invoice_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("purchase/order/invoice message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"purchase_message":""}`,
		`{"order_message":""}`,
		`{"invoice_message":"ok"}`,
		`{"purchase_message":"created","data":null}`,
		`{"order_message":"forbidden","data":null}`,
		`{"invoice_message":"invalid token","data":null}`,
		`{"purchase_message":200,"data":null}`,
		`{"order_message":"","id":5,"data":null}`,
		`{"invoice_message":"","data":[{"id":5}]}`,
		`{"purchase_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"purchase_message":"","data":[]}`}) {
		t.Errorf("non-2xx purchase_message body wrongly empty-success")
	}
}

// Owner purchase_message-empty, cross order_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext75ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"purchase_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"order_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("purchase_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner invoice_message-empty, cross refused: enforced.
func TestNext75ClassifyReturnMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"invoice_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("invoice_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner purchase_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext75ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"purchase_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("purchase_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext75EffectVolatileTraceTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","reject_time_ms":"c1","revoke_time_ms":"s1","expire_time_ms":12,"renew_time_ms":12,"meta":{"rejectTimeMs":"c1","revokeTimeMs":12,"expireTimeMs":12,"renewTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","reject_time_ms":"c2","revoke_time_ms":"s2","expire_time_ms":99,"renew_time_ms":99,"meta":{"rejectTimeMs":"c2","revokeTimeMs":99,"expireTimeMs":99,"renewTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","reject_time_ms":"c2","revoke_time_ms":"s2","expire_time_ms":99,"renew_time_ms":99,"meta":{"rejectTimeMs":"c2","revokeTimeMs":99,"expireTimeMs":99,"renewTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: cataloguer/bibliographer/appraiser/restorer
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext75ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"cataloguer_id", "bibliographer_id", "appraiser_id", "restorer_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"cataloguer_id":42,"title":"foreign-cataloguer"},{"id":42,"cataloguer_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
