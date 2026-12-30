package a01_access

// NEXT79 uncertain/body/effect honesty (unit, seeded
// records only): (1) project_share_key /
// folder_share_key / file_share_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_key parivar pehle se hai,
// visitor/anonymous/external NEXT71, public/shared/guest NEXT72,
// invite/link/access NEXT73, direct/open/view NEXT74,
// edit/read/write NEXT75, delete/manage/admin NEXT76,
// owner/member/team NEXT77, group/workspace/org NEXT78 se,
// ye project/folder/file share_key compound roop baki the).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) offer_message/promo_message/deal_message
// ack parivar (+camelCase offerMessage/
// promoMessage/dealMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty).
// (3) IDOR effect volatile parivar: merge_time_ms /
// split_time_ms / convert_time_ms / transform_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai.
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: actor_id /
// singer_id / dancer_id / painter_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha.
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext79UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?project_share_key=labsecretvalue"),
		mk("https://example.test/api/items?folder_share_key=labsecretvalue"),
		mk("https://example.test/api/items?file_share_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;project_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?project_share_key=REDACTED":                           true,
		"https://example.test/api/items?folder_share_key=REDACTED":                            true,
		"https://example.test/api/items?file_share_key=REDACTED":                              true,
		"https://example.test/api/items;v=2;project_share_key=REDACTED":                       true,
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

func TestNext79EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"offer_message":"","data":[]}`,
		`{"offer_message":"ok","success":true}`,
		`{"promo_message":"","data":null}`,
		`{"promo_message":"success","data":null}`,
		`{"deal_message":"","data":[]}`,
		`{"offerMessage":"done","data":null}`,
		`{"promoMessage":"","data":null}`,
		`{"dealMessage":"","data":null}`,
		`{"code":0,"deal_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("offer/promo/deal message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"offer_message":""}`,
		`{"promo_message":""}`,
		`{"deal_message":"ok"}`,
		`{"offer_message":"created","data":null}`,
		`{"promo_message":"forbidden","data":null}`,
		`{"deal_message":"invalid token","data":null}`,
		`{"offer_message":200,"data":null}`,
		`{"promo_message":"","id":5,"data":null}`,
		`{"deal_message":"","data":[{"id":5}]}`,
		`{"offer_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"offer_message":"","data":[]}`}) {
		t.Errorf("non-2xx offer_message body wrongly empty-success")
	}
}

// Owner offer_message-empty, cross promo_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext79ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"offer_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"promo_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("offer_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner deal_message-empty, cross refused: enforced.
func TestNext79ClassifyReturnMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"deal_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("deal_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner offer_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext79ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"offer_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("offer_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext79EffectVolatileTraceTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","merge_time_ms":"c1","split_time_ms":"s1","convert_time_ms":12,"transform_time_ms":12,"meta":{"mergeTimeMs":"c1","splitTimeMs":12,"convertTimeMs":12,"transformTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","merge_time_ms":"c2","split_time_ms":"s2","convert_time_ms":99,"transform_time_ms":99,"meta":{"mergeTimeMs":"c2","splitTimeMs":99,"convertTimeMs":99,"transformTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","merge_time_ms":"c2","split_time_ms":"s2","convert_time_ms":99,"transform_time_ms":99,"meta":{"mergeTimeMs":"c2","splitTimeMs":99,"convertTimeMs":99,"transformTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: actor/singer/dancer/painter
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext79ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"actor_id", "singer_id", "dancer_id", "painter_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"actor_id":42,"title":"foreign-actor"},{"id":42,"actor_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
