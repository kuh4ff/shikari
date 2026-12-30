package a01_access

// NEXT81 uncertain/body/effect honesty (unit, seeded
// records only): (1) page_share_key /
// board_share_key / card_share_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_key parivar pehle se hai,
// visitor/anonymous/external NEXT71, public/shared/guest NEXT72,
// invite/link/access NEXT73, direct/open/view NEXT74,
// edit/read/write NEXT75, delete/manage/admin NEXT76,
// owner/member/team NEXT77, group/workspace/org NEXT78 se,
// project/folder/file NEXT79 se, document/doc/item
// NEXT80 se, ye page/board/card share_key compound
// roop baki the).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) gift_message/prize_message/cashback_message
// ack parivar (+camelCase giftMessage/
// prizeMessage/cashbackMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty).
// (3) IDOR effect volatile parivar: process_time_ms /
// generate_time_ms / compile_time_ms / build_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai.
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: choreographer_id /
// sculptor_id / architect_id / engineer_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha.
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext81UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?page_share_key=labsecretvalue"),
		mk("https://example.test/api/items?board_share_key=labsecretvalue"),
		mk("https://example.test/api/items?card_share_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;page_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?page_share_key=REDACTED":                              true,
		"https://example.test/api/items?board_share_key=REDACTED":                             true,
		"https://example.test/api/items?card_share_key=REDACTED":                              true,
		"https://example.test/api/items;v=2;page_share_key=REDACTED":                          true,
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

func TestNext81EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"gift_message":"","data":[]}`,
		`{"gift_message":"ok","success":true}`,
		`{"prize_message":"","data":null}`,
		`{"prize_message":"success","data":null}`,
		`{"cashback_message":"","data":[]}`,
		`{"giftMessage":"done","data":null}`,
		`{"prizeMessage":"","data":null}`,
		`{"cashbackMessage":"","data":null}`,
		`{"code":0,"cashback_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("gift/prize/cashback message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"gift_message":""}`,
		`{"prize_message":""}`,
		`{"cashback_message":"ok"}`,
		`{"gift_message":"created","data":null}`,
		`{"prize_message":"forbidden","data":null}`,
		`{"cashback_message":"invalid token","data":null}`,
		`{"gift_message":200,"data":null}`,
		`{"prize_message":"","id":5,"data":null}`,
		`{"cashback_message":"","data":[{"id":5}]}`,
		`{"gift_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"gift_message":"","data":[]}`}) {
		t.Errorf("non-2xx gift_message body wrongly empty-success")
	}
}

// Owner gift_message-empty, cross prize_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext81ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"gift_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"prize_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("gift_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner cashback_message-empty, cross refused: enforced.
func TestNext81ClassifyReturnMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"cashback_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("cashback_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner gift_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext81ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"gift_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("gift_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext81EffectVolatileTraceTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","process_time_ms":"c1","generate_time_ms":"s1","compile_time_ms":12,"build_time_ms":12,"meta":{"processTimeMs":"c1","generateTimeMs":12,"compileTimeMs":12,"buildTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","process_time_ms":"c2","generate_time_ms":"s2","compile_time_ms":99,"build_time_ms":99,"meta":{"processTimeMs":"c2","generateTimeMs":99,"compileTimeMs":99,"buildTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","process_time_ms":"c2","generate_time_ms":"s2","compile_time_ms":99,"build_time_ms":99,"meta":{"processTimeMs":"c2","generateTimeMs":99,"compileTimeMs":99,"buildTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: choreographer/sculptor/architect/engineer
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext81ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"choreographer_id", "sculptor_id", "architect_id", "engineer_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"choreographer_id":42,"title":"foreign-choreographer"},{"id":42,"choreographer_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
