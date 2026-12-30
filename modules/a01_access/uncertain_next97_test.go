package a01_access

// NEXT97 uncertain/body/effect honesty (unit, seeded
// records only): (1) wave_share_key /
// smile_share_key / wink_share_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_key parivar pehle se hai,
// kiss/hug/cheer NEXT96 se; ye wave/smile/
// wink share_key compound roop baki the,
// base me absent verify).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) compassion_message/empathy_message/sympathy_message
// ack parivar (+camelCase compassionMessage/
// empathyMessage/sympathyMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty; base me absent
// verify -- compassion/empathy/sympathy NEXT96 se
// pehle se the, NEXT96 report me named candidate).
// (3) IDOR effect volatile parivar: restful_time_ms /
// soothing_time_ms / relaxing_time_ms / mellow_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai
// (chaaro base me absent verify, restful NEXT96 report
// me named candidate; calm/serene/tranquil/peaceful
// NEXT96 se hai).
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: alumni_id /
// donor_id / patron_id / benefactor_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha (prefix base me absent verify, alumni
// NEXT96 report me named candidate).
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext97UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?wave_share_key=labsecretvalue"),
		mk("https://example.test/api/items?smile_share_key=labsecretvalue"),
		mk("https://example.test/api/items?wink_share_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;wave_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?wave_share_key=REDACTED":                              true,
		"https://example.test/api/items?smile_share_key=REDACTED":                             true,
		"https://example.test/api/items?wink_share_key=REDACTED":                              true,
		"https://example.test/api/items;v=2;wave_share_key=REDACTED":                          true,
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

func TestNext97EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"compassion_message":"","data":[]}`,
		`{"compassion_message":"ok","success":true}`,
		`{"empathy_message":"","data":null}`,
		`{"empathy_message":"success","data":null}`,
		`{"sympathy_message":"","data":[]}`,
		`{"compassionMessage":"done","data":null}`,
		`{"empathyMessage":"","data":null}`,
		`{"sympathyMessage":"","data":null}`,
		`{"code":0,"sympathy_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("compassion/empathy/sympathy message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"compassion_message":""}`,
		`{"empathy_message":""}`,
		`{"sympathy_message":"ok"}`,
		`{"compassion_message":"created","data":null}`,
		`{"empathy_message":"forbidden","data":null}`,
		`{"sympathy_message":"invalid token","data":null}`,
		`{"compassion_message":200,"data":null}`,
		`{"empathy_message":"","id":5,"data":null}`,
		`{"sympathy_message":"","data":[{"id":5}]}`,
		`{"compassion_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"compassion_message":"","data":[]}`}) {
		t.Errorf("non-2xx compassion_message body wrongly empty-success")
	}
}

// Owner compassion_message-empty, cross empathy_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext97ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"compassion_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"empathy_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("compassion_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner sympathy_message-empty, cross refused: enforced.
func TestNext97ClassifyCompassionMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"sympathy_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("sympathy_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner compassion_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext97ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"compassion_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("compassion_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext97EffectVolatileRestfulTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","restful_time_ms":"c1","soothing_time_ms":"s1","relaxing_time_ms":12,"mellow_time_ms":12,"meta":{"restfulTimeMs":"c1","soothingTimeMs":12,"relaxingTimeMs":12,"mellowTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","restful_time_ms":"c2","soothing_time_ms":"s2","relaxing_time_ms":99,"mellow_time_ms":99,"meta":{"restfulTimeMs":"c2","soothingTimeMs":99,"relaxingTimeMs":99,"mellowTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","restful_time_ms":"c2","soothing_time_ms":"s2","relaxing_time_ms":99,"mellow_time_ms":99,"meta":{"restfulTimeMs":"c2","soothingTimeMs":99,"relaxingTimeMs":99,"mellowTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: alumni/donor/patron/benefactor
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext97ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"alumni_id", "donor_id", "patron_id", "benefactor_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"alumni_id":42,"title":"foreign-alumni"},{"id":42,"alumni_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
