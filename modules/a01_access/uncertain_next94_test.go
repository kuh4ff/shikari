package a01_access

// NEXT94 uncertain/body/effect honesty (unit, seeded
// records only): (1) pin_share_key /
// save_share_key / star_share_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_key parivar pehle se hai,
// share/favorite/subscribe NEXT93 se; ye pin/save/
// star share_key compound roop baki the,
// NEXT93 report me named candidate;
// base me absent verify).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) aid_message/assistance_message/support_message
// ack parivar (+camelCase aidMessage/
// assistanceMessage/supportMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty; base me absent
// verify -- aid/assistance/support NEXT93 se
// pehle se the).
// (3) IDOR effect volatile parivar: catnap_time_ms /
// powernap_time_ms / drowse_time_ms / microsleep_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai
// (chaaro base me absent verify; repose/siesta/
// snooze/torpor NEXT93 se hai).
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: intern_id /
// trainee_id / apprentice_id / fellow_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha (prefix base me absent verify).
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext94UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?pin_share_key=labsecretvalue"),
		mk("https://example.test/api/items?save_share_key=labsecretvalue"),
		mk("https://example.test/api/items?star_share_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;pin_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?pin_share_key=REDACTED":                               true,
		"https://example.test/api/items?save_share_key=REDACTED":                              true,
		"https://example.test/api/items?star_share_key=REDACTED":                              true,
		"https://example.test/api/items;v=2;pin_share_key=REDACTED":                           true,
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

func TestNext94EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"aid_message":"","data":[]}`,
		`{"aid_message":"ok","success":true}`,
		`{"assistance_message":"","data":null}`,
		`{"assistance_message":"success","data":null}`,
		`{"support_message":"","data":[]}`,
		`{"aidMessage":"done","data":null}`,
		`{"assistanceMessage":"","data":null}`,
		`{"supportMessage":"","data":null}`,
		`{"code":0,"support_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("aid/assistance/support message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"aid_message":""}`,
		`{"assistance_message":""}`,
		`{"support_message":"ok"}`,
		`{"aid_message":"created","data":null}`,
		`{"assistance_message":"forbidden","data":null}`,
		`{"support_message":"invalid token","data":null}`,
		`{"aid_message":200,"data":null}`,
		`{"assistance_message":"","id":5,"data":null}`,
		`{"support_message":"","data":[{"id":5}]}`,
		`{"aid_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"aid_message":"","data":[]}`}) {
		t.Errorf("non-2xx aid_message body wrongly empty-success")
	}
}

// Owner aid_message-empty, cross assistance_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext94ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"aid_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"assistance_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("aid_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner support_message-empty, cross refused: enforced.
func TestNext94ClassifyAidMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"support_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("support_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner aid_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext94ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"aid_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("aid_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext94EffectVolatileCatnapTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","catnap_time_ms":"c1","powernap_time_ms":"s1","drowse_time_ms":12,"microsleep_time_ms":12,"meta":{"catnapTimeMs":"c1","powernapTimeMs":12,"drowseTimeMs":12,"microsleepTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","catnap_time_ms":"c2","powernap_time_ms":"s2","drowse_time_ms":99,"microsleep_time_ms":99,"meta":{"catnapTimeMs":"c2","powernapTimeMs":99,"drowseTimeMs":99,"microsleepTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","catnap_time_ms":"c2","powernap_time_ms":"s2","drowse_time_ms":99,"microsleep_time_ms":99,"meta":{"catnapTimeMs":"c2","powernapTimeMs":99,"drowseTimeMs":99,"microsleepTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: intern/trainee/apprentice/fellow
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext94ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"intern_id", "trainee_id", "apprentice_id", "fellow_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"intern_id":42,"title":"foreign-intern"},{"id":42,"intern_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
