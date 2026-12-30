package a01_access

// NEXT103 uncertain/body/effect honesty (unit, seeded
// records only): (1) snigger_share_key /
// howl_share_key / roar_share_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_key parivar pehle se hai,
// chortle/snort/whoop NEXT102 se; ye snigger/howl/
// roar share_key compound roop baki the,
// base me absent verify).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) laudation_message/panegyric_message/encomium_message
// ack parivar (+camelCase laudationMessage/
// panegyricMessage/encomiumMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty; base me absent
// verify -- commendation/plaudit/kudos NEXT102 se
// pehle se the, NEXT102 report me named candidate).
// (3) IDOR effect volatile parivar: snoozing_time_ms /
// napping_time_ms / slumbering_time_ms / drowsing_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai
// (chaaro base me absent verify, snoozing NEXT102 report
// me named candidate; somnolent/soporific/nodding/dozing
// NEXT102 se hai).
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: groundskeeper_id /
// gamekeeper_id / innkeeper_id / shopkeeper_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha (prefix listreadback me absent verify,
// groundskeeper NEXT102 report me named candidate).
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext103UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?snigger_share_key=labsecretvalue"),
		mk("https://example.test/api/items?howl_share_key=labsecretvalue"),
		mk("https://example.test/api/items?roar_share_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;snigger_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?snigger_share_key=REDACTED":                           true,
		"https://example.test/api/items?howl_share_key=REDACTED":                              true,
		"https://example.test/api/items?roar_share_key=REDACTED":                              true,
		"https://example.test/api/items;v=2;snigger_share_key=REDACTED":                       true,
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

func TestNext103EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"laudation_message":"","data":[]}`,
		`{"laudation_message":"ok","success":true}`,
		`{"panegyric_message":"","data":null}`,
		`{"panegyric_message":"success","data":null}`,
		`{"encomium_message":"","data":[]}`,
		`{"laudationMessage":"done","data":null}`,
		`{"panegyricMessage":"","data":null}`,
		`{"encomiumMessage":"","data":null}`,
		`{"code":0,"encomium_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("laudation/panegyric/encomium message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"laudation_message":""}`,
		`{"panegyric_message":""}`,
		`{"encomium_message":"ok"}`,
		`{"laudation_message":"created","data":null}`,
		`{"panegyric_message":"forbidden","data":null}`,
		`{"encomium_message":"invalid token","data":null}`,
		`{"laudation_message":200,"data":null}`,
		`{"panegyric_message":"","id":5,"data":null}`,
		`{"encomium_message":"","data":[{"id":5}]}`,
		`{"laudation_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"laudation_message":"","data":[]}`}) {
		t.Errorf("non-2xx laudation_message body wrongly empty-success")
	}
}

// Owner laudation_message-empty, cross panegyric_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext103ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"laudation_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"panegyric_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("laudation_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner encomium_message-empty, cross refused: enforced.
func TestNext103ClassifyLaudationMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"encomium_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("encomium_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner laudation_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext103ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"laudation_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("laudation_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext103EffectVolatileSnoozingTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","snoozing_time_ms":"c1","napping_time_ms":"s1","slumbering_time_ms":12,"drowsing_time_ms":12,"meta":{"snoozingTimeMs":"c1","nappingTimeMs":12,"slumberingTimeMs":12,"drowsingTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","snoozing_time_ms":"c2","napping_time_ms":"s2","slumbering_time_ms":99,"drowsing_time_ms":99,"meta":{"snoozingTimeMs":"c2","nappingTimeMs":99,"slumberingTimeMs":99,"drowsingTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","snoozing_time_ms":"c2","napping_time_ms":"s2","slumbering_time_ms":99,"drowsing_time_ms":99,"meta":{"snoozingTimeMs":"c2","nappingTimeMs":99,"slumberingTimeMs":99,"drowsingTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: groundskeeper/gamekeeper/innkeeper/shopkeeper
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext103ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"groundskeeper_id", "gamekeeper_id", "innkeeper_id", "shopkeeper_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"groundskeeper_id":42,"title":"foreign-groundskeeper"},{"id":42,"groundskeeper_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
