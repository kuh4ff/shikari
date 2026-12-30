package a01_access

// NEXT107 uncertain/body/effect honesty (unit, seeded
// records only): (1) growl_share_key /
// bark_share_key / whinny_share_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_key parivar pehle se hai,
// grunt/bellow/neigh NEXT106 se; ye growl/bark/
// whinny share_key compound roop baki the,
// base me absent verify).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) worship_message/glorify_message/exalt_message
// ack parivar (+camelCase worshipMessage/
// glorifyMessage/exaltMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty; base me absent
// verify -- adoration/reverence/devotion NEXT106 se
// pehle se the, worship/glorify HUNT-NEXT106 me named candidate).
// (3) IDOR effect volatile parivar: crouching_time_ms /
// perching_time_ms / kneeling_time_ms / squatting_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai
// (chaaro base me absent verify, crouching/perching
// HUNT-NEXT106 me named candidate; sprawling/reposing/
// slouching/slumping NEXT106 se hai).
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: tollkeeper_id /
// warekeeper_id / lockkeeper_id / damkeeper_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha (prefix listreadback/a01 me absent verify,
// tollkeeper/warekeeper HUNT-NEXT106 me named candidate).
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext107UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?growl_share_key=labsecretvalue"),
		mk("https://example.test/api/items?bark_share_key=labsecretvalue"),
		mk("https://example.test/api/items?whinny_share_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;growl_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?growl_share_key=REDACTED":                             true,
		"https://example.test/api/items?bark_share_key=REDACTED":                              true,
		"https://example.test/api/items?whinny_share_key=REDACTED":                            true,
		"https://example.test/api/items;v=2;growl_share_key=REDACTED":                         true,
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

func TestNext107EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"worship_message":"","data":[]}`,
		`{"worship_message":"ok","success":true}`,
		`{"glorify_message":"","data":null}`,
		`{"glorify_message":"success","data":null}`,
		`{"exalt_message":"","data":[]}`,
		`{"worshipMessage":"done","data":null}`,
		`{"glorifyMessage":"","data":null}`,
		`{"exaltMessage":"","data":null}`,
		`{"code":0,"exalt_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("worship/glorify/exalt message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"worship_message":""}`,
		`{"glorify_message":""}`,
		`{"exalt_message":"ok"}`,
		`{"worship_message":"created","data":null}`,
		`{"glorify_message":"forbidden","data":null}`,
		`{"exalt_message":"invalid token","data":null}`,
		`{"worship_message":200,"data":null}`,
		`{"glorify_message":"","id":5,"data":null}`,
		`{"exalt_message":"","data":[{"id":5}]}`,
		`{"worship_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"worship_message":"","data":[]}`}) {
		t.Errorf("non-2xx worship_message body wrongly empty-success")
	}
}

// Owner worship_message-empty, cross glorify_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext107ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"worship_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"glorify_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("worship_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner exalt_message-empty, cross refused: enforced.
func TestNext107ClassifyWorshipMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"exalt_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("exalt_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner worship_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext107ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"worship_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("worship_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext107EffectVolatileCrouchingTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","crouching_time_ms":"c1","perching_time_ms":"s1","kneeling_time_ms":12,"squatting_time_ms":12,"meta":{"crouchingTimeMs":"c1","perchingTimeMs":12,"kneelingTimeMs":12,"squattingTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","crouching_time_ms":"c2","perching_time_ms":"s2","kneeling_time_ms":99,"squatting_time_ms":99,"meta":{"crouchingTimeMs":"c2","perchingTimeMs":99,"kneelingTimeMs":99,"squattingTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","crouching_time_ms":"c2","perching_time_ms":"s2","kneeling_time_ms":99,"squatting_time_ms":99,"meta":{"crouchingTimeMs":"c2","perchingTimeMs":99,"kneelingTimeMs":99,"squattingTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: tollkeeper/warekeeper/lockkeeper/damkeeper
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext107ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"tollkeeper_id", "warekeeper_id", "lockkeeper_id", "damkeeper_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"tollkeeper_id":42,"title":"foreign-tollkeeper"},{"id":42,"tollkeeper_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
