package a01_access

// NEXT76 uncertain/body/effect honesty (unit, seeded
// records only): (1) delete_share_key /
// manage_share_key / admin_share_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_key parivar pehle se hai,
// visitor/anonymous/external NEXT71, public/shared/guest NEXT72,
// invite/link/access NEXT73, direct/open/view NEXT74,
// edit/read/write NEXT75 se, ye delete/manage/admin
// share_key compound roop baki the).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) payment_message/refund_message/billing_message
// ack parivar (+camelCase paymentMessage/
// refundMessage/billingMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty).
// (3) IDOR effect volatile parivar: archive_time_ms /
// restore_time_ms / delete_time_ms / publish_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai.
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: indexer_id /
// transcriber_id / translator_id / illustrator_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha.
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext76UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?delete_share_key=labsecretvalue"),
		mk("https://example.test/api/items?manage_share_key=labsecretvalue"),
		mk("https://example.test/api/items?admin_share_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;delete_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?delete_share_key=REDACTED":                            true,
		"https://example.test/api/items?manage_share_key=REDACTED":                            true,
		"https://example.test/api/items?admin_share_key=REDACTED":                             true,
		"https://example.test/api/items;v=2;delete_share_key=REDACTED":                        true,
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

func TestNext76EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"payment_message":"","data":[]}`,
		`{"payment_message":"ok","success":true}`,
		`{"refund_message":"","data":null}`,
		`{"refund_message":"success","data":null}`,
		`{"billing_message":"","data":[]}`,
		`{"paymentMessage":"done","data":null}`,
		`{"refundMessage":"","data":null}`,
		`{"billingMessage":"","data":null}`,
		`{"code":0,"billing_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("payment/refund/billing message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"payment_message":""}`,
		`{"refund_message":""}`,
		`{"billing_message":"ok"}`,
		`{"payment_message":"created","data":null}`,
		`{"refund_message":"forbidden","data":null}`,
		`{"billing_message":"invalid token","data":null}`,
		`{"payment_message":200,"data":null}`,
		`{"refund_message":"","id":5,"data":null}`,
		`{"billing_message":"","data":[{"id":5}]}`,
		`{"payment_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"payment_message":"","data":[]}`}) {
		t.Errorf("non-2xx payment_message body wrongly empty-success")
	}
}

// Owner payment_message-empty, cross refund_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext76ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"payment_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"refund_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("payment_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner billing_message-empty, cross refused: enforced.
func TestNext76ClassifyReturnMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"billing_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("billing_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner payment_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext76ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"payment_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("payment_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext76EffectVolatileTraceTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","archive_time_ms":"c1","restore_time_ms":"s1","delete_time_ms":12,"publish_time_ms":12,"meta":{"archiveTimeMs":"c1","restoreTimeMs":12,"deleteTimeMs":12,"publishTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","archive_time_ms":"c2","restore_time_ms":"s2","delete_time_ms":99,"publish_time_ms":99,"meta":{"archiveTimeMs":"c2","restoreTimeMs":99,"deleteTimeMs":99,"publishTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","archive_time_ms":"c2","restore_time_ms":"s2","delete_time_ms":99,"publish_time_ms":99,"meta":{"archiveTimeMs":"c2","restoreTimeMs":99,"deleteTimeMs":99,"publishTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: indexer/transcriber/translator/illustrator
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext76ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"indexer_id", "transcriber_id", "translator_id", "illustrator_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"indexer_id":42,"title":"foreign-indexer"},{"id":42,"indexer_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
