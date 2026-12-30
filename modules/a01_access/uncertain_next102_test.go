package a01_access

// NEXT102 uncertain/body/effect honesty (unit, seeded
// records only): (1) chortle_share_key /
// snort_share_key / whoop_share_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_key parivar pehle se hai,
// cackle/guffaw/titter NEXT101 se; ye chortle/snort/
// whoop share_key compound roop baki the,
// base me absent verify).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) commendation_message/plaudit_message/kudos_message
// ack parivar (+camelCase commendationMessage/
// plauditMessage/kudosMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty; base me absent
// verify -- commendation/plaudit/kudos NEXT101 se
// pehle se the, NEXT101 report me named candidate).
// (3) IDOR effect volatile parivar: somnolent_time_ms /
// soporific_time_ms / nodding_time_ms / dozing_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai
// (chaaro base me absent verify, somnolent NEXT101 report
// me named candidate; groggy/woozy/bleary/dozy
// NEXT101 se hai).
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: hostess_id /
// bellboy_id / housekeeper_id / maid_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha (prefix listreadback me absent verify, hostess
// NEXT101 report me named candidate).
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext102UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?chortle_share_key=labsecretvalue"),
		mk("https://example.test/api/items?snort_share_key=labsecretvalue"),
		mk("https://example.test/api/items?whoop_share_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;chortle_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?chortle_share_key=REDACTED":                           true,
		"https://example.test/api/items?snort_share_key=REDACTED":                             true,
		"https://example.test/api/items?whoop_share_key=REDACTED":                             true,
		"https://example.test/api/items;v=2;chortle_share_key=REDACTED":                       true,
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

func TestNext102EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"commendation_message":"","data":[]}`,
		`{"commendation_message":"ok","success":true}`,
		`{"plaudit_message":"","data":null}`,
		`{"plaudit_message":"success","data":null}`,
		`{"kudos_message":"","data":[]}`,
		`{"commendationMessage":"done","data":null}`,
		`{"plauditMessage":"","data":null}`,
		`{"kudosMessage":"","data":null}`,
		`{"code":0,"kudos_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("commendation/plaudit/kudos message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"commendation_message":""}`,
		`{"plaudit_message":""}`,
		`{"kudos_message":"ok"}`,
		`{"commendation_message":"created","data":null}`,
		`{"plaudit_message":"forbidden","data":null}`,
		`{"kudos_message":"invalid token","data":null}`,
		`{"commendation_message":200,"data":null}`,
		`{"plaudit_message":"","id":5,"data":null}`,
		`{"kudos_message":"","data":[{"id":5}]}`,
		`{"commendation_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"commendation_message":"","data":[]}`}) {
		t.Errorf("non-2xx commendation_message body wrongly empty-success")
	}
}

// Owner commendation_message-empty, cross plaudit_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext102ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"commendation_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"plaudit_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("commendation_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner kudos_message-empty, cross refused: enforced.
func TestNext102ClassifyCommendationMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"kudos_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("kudos_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner commendation_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext102ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"commendation_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("commendation_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext102EffectVolatileSomnolentTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","somnolent_time_ms":"c1","soporific_time_ms":"s1","nodding_time_ms":12,"dozing_time_ms":12,"meta":{"somnolentTimeMs":"c1","soporificTimeMs":12,"noddingTimeMs":12,"dozingTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","somnolent_time_ms":"c2","soporific_time_ms":"s2","nodding_time_ms":99,"dozing_time_ms":99,"meta":{"somnolentTimeMs":"c2","soporificTimeMs":99,"noddingTimeMs":99,"dozingTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","somnolent_time_ms":"c2","soporific_time_ms":"s2","nodding_time_ms":99,"dozing_time_ms":99,"meta":{"somnolentTimeMs":"c2","soporificTimeMs":99,"noddingTimeMs":99,"dozingTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: hostess/bellboy/housekeeper/maid
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext102ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"hostess_id", "bellboy_id", "housekeeper_id", "maid_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"hostess_id":42,"title":"foreign-hostess"},{"id":42,"hostess_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
