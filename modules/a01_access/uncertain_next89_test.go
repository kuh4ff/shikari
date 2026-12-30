package a01_access

// NEXT89 uncertain/body/effect honesty (unit, seeded
// records only): (1) chat_share_key /
// message_share_key / comment_share_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_key parivar pehle se hai,
// visitor/anonymous/external NEXT71, public/shared/guest NEXT72,
// invite/link/access NEXT73, direct/open/view NEXT74,
// edit/read/write NEXT75, delete/manage/admin NEXT76,
// owner/member/team NEXT77, group/workspace/org NEXT78 se,
// project/folder/file NEXT79 se, document/doc/item
// NEXT80 se, page/board/card NEXT81 se,
// list/task/note NEXT82 se, album/photo/video
// NEXT83 se, media/image/audio NEXT84 se,
// stream/live/clip NEXT85 se,
// broadcast/channel/room NEXT86 se,
// meeting/session/call NEXT87 se,
// webinar/conference/voice NEXT88 se, ye chat/
// message/comment share_key compound roop baki the;
// base me absent verify).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) penalty_message/salary_message/wage_message
// ack parivar (+camelCase penaltyMessage/
// salaryMessage/wageMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty; base me absent verify).
// (3) IDOR effect volatile parivar: poll_time_ms /
// delay_time_ms / throttle_time_ms / cooldown_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai
// (chaaro base me absent verify; timeout/deadline/
// backoff/interval NEXT88 se hai, ye agla timing
// parivar hai).
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: successor_id /
// predecessor_id / deputy_id / proxy_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha (prefix base me absent verify).
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext89UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?chat_share_key=labsecretvalue"),
		mk("https://example.test/api/items?message_share_key=labsecretvalue"),
		mk("https://example.test/api/items?comment_share_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;chat_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?chat_share_key=REDACTED":                              true,
		"https://example.test/api/items?message_share_key=REDACTED":                           true,
		"https://example.test/api/items?comment_share_key=REDACTED":                           true,
		"https://example.test/api/items;v=2;chat_share_key=REDACTED":                          true,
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

func TestNext89EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"penalty_message":"","data":[]}`,
		`{"penalty_message":"ok","success":true}`,
		`{"salary_message":"","data":null}`,
		`{"salary_message":"success","data":null}`,
		`{"wage_message":"","data":[]}`,
		`{"penaltyMessage":"done","data":null}`,
		`{"salaryMessage":"","data":null}`,
		`{"wageMessage":"","data":null}`,
		`{"code":0,"wage_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("penalty/salary/wage message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"penalty_message":""}`,
		`{"salary_message":""}`,
		`{"wage_message":"ok"}`,
		`{"penalty_message":"created","data":null}`,
		`{"salary_message":"forbidden","data":null}`,
		`{"wage_message":"invalid token","data":null}`,
		`{"penalty_message":200,"data":null}`,
		`{"salary_message":"","id":5,"data":null}`,
		`{"wage_message":"","data":[{"id":5}]}`,
		`{"penalty_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"penalty_message":"","data":[]}`}) {
		t.Errorf("non-2xx penalty_message body wrongly empty-success")
	}
}

// Owner penalty_message-empty, cross salary_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext89ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"penalty_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"salary_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("penalty_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner wage_message-empty, cross refused: enforced.
func TestNext89ClassifyPenaltyMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"wage_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("wage_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner penalty_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext89ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"penalty_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("penalty_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext89EffectVolatilePollTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","poll_time_ms":"c1","delay_time_ms":"s1","throttle_time_ms":12,"cooldown_time_ms":12,"meta":{"pollTimeMs":"c1","delayTimeMs":12,"throttleTimeMs":12,"cooldownTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","poll_time_ms":"c2","delay_time_ms":"s2","throttle_time_ms":99,"cooldown_time_ms":99,"meta":{"pollTimeMs":"c2","delayTimeMs":99,"throttleTimeMs":99,"cooldownTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","poll_time_ms":"c2","delay_time_ms":"s2","throttle_time_ms":99,"cooldown_time_ms":99,"meta":{"pollTimeMs":"c2","delayTimeMs":99,"throttleTimeMs":99,"cooldownTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: successor/predecessor/deputy/proxy
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext89ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"successor_id", "predecessor_id", "deputy_id", "proxy_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"successor_id":42,"title":"foreign-successor"},{"id":42,"successor_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
