package a01_access

// NEXT109 uncertain/body/effect honesty (unit, seeded
// records only): (1) chirp_share_key /
// squeak_share_key / caw_share_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_key parivar pehle se hai,
// purr/meow/hiss NEXT108 se; ye chirp/squeak/
// caw share_key compound roop baki the,
// base me absent verify).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) extol_message/laud_message/commend_message
// ack parivar (+camelCase extolMessage/
// laudMessage/commendMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty; base me absent
// verify -- extol/laud/commend NEXT108 se
// pehle se the, extol/laud/commend HUNT-NEXT108 me named candidate).
// (3) IDOR effect volatile parivar: tilting_time_ms /
// swaying_time_ms / rocking_time_ms / reeling_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai
// (chaaro base me absent verify, tilting/swaying
// HUNT-NEXT108 me named candidate; stooping/bending/
// leaning/hunching NEXT108 se hai).
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: ferrykeeper_id /
// dockkeeper_id / pathkeeper_id / roadkeeper_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha (prefix listreadback/a01 me absent verify,
// ferrykeeper/dockkeeper HUNT-NEXT108 me named candidate).
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext109UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?chirp_share_key=labsecretvalue"),
		mk("https://example.test/api/items?squeak_share_key=labsecretvalue"),
		mk("https://example.test/api/items?caw_share_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;chirp_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?chirp_share_key=REDACTED":                             true,
		"https://example.test/api/items?squeak_share_key=REDACTED":                            true,
		"https://example.test/api/items?caw_share_key=REDACTED":                               true,
		"https://example.test/api/items;v=2;chirp_share_key=REDACTED":                         true,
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

func TestNext109EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"extol_message":"","data":[]}`,
		`{"extol_message":"ok","success":true}`,
		`{"laud_message":"","data":null}`,
		`{"laud_message":"success","data":null}`,
		`{"commend_message":"","data":[]}`,
		`{"extolMessage":"done","data":null}`,
		`{"laudMessage":"","data":null}`,
		`{"commendMessage":"","data":null}`,
		`{"code":0,"commend_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("extol/laud/commend message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"extol_message":""}`,
		`{"laud_message":""}`,
		`{"commend_message":"ok"}`,
		`{"extol_message":"created","data":null}`,
		`{"laud_message":"forbidden","data":null}`,
		`{"commend_message":"invalid token","data":null}`,
		`{"extol_message":200,"data":null}`,
		`{"laud_message":"","id":5,"data":null}`,
		`{"commend_message":"","data":[{"id":5}]}`,
		`{"extol_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"extol_message":"","data":[]}`}) {
		t.Errorf("non-2xx extol_message body wrongly empty-success")
	}
}

// Owner extol_message-empty, cross laud_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext109ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"extol_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"laud_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("extol_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner commend_message-empty, cross refused: enforced.
func TestNext109ClassifyExtolMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"commend_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("commend_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner extol_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext109ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"extol_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("extol_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext109EffectVolatileTiltingTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","tilting_time_ms":"c1","swaying_time_ms":"s1","rocking_time_ms":12,"reeling_time_ms":12,"meta":{"tiltingTimeMs":"c1","swayingTimeMs":12,"rockingTimeMs":12,"reelingTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","tilting_time_ms":"c2","swaying_time_ms":"s2","rocking_time_ms":99,"reeling_time_ms":99,"meta":{"tiltingTimeMs":"c2","swayingTimeMs":99,"rockingTimeMs":99,"reelingTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","tilting_time_ms":"c2","swaying_time_ms":"s2","rocking_time_ms":99,"reeling_time_ms":99,"meta":{"tiltingTimeMs":"c2","swayingTimeMs":99,"rockingTimeMs":99,"reelingTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: ferrykeeper/dockkeeper/pathkeeper/roadkeeper
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext109ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"ferrykeeper_id", "dockkeeper_id", "pathkeeper_id", "roadkeeper_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"ferrykeeper_id":42,"title":"foreign-ferrykeeper"},{"id":42,"ferrykeeper_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
