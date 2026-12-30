package a01_access

// NEXT95 uncertain/body/effect honesty (unit, seeded
// records only): (1) react_share_key /
// heart_share_key / love_share_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_key parivar pehle se hai,
// pin/save/star NEXT94 se; ye react/heart/
// love share_key compound roop baki the,
// base me absent verify).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) charity_message/donation_message/philanthropy_message
// ack parivar (+camelCase charityMessage/
// donationMessage/philanthropyMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty; base me absent
// verify -- charity/donation/philanthropy NEXT94 se
// pehle se the, NEXT94 report me named candidate).
// (3) IDOR effect volatile parivar: quiet_time_ms /
// hush_time_ms / silence_time_ms / still_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai
// (chaaro base me absent verify, quiet NEXT94 report
// me named candidate; catnap/powernap/
// drowse/microsleep NEXT94 se hai).
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: protege_id /
// mentee_id / pupil_id / scholar_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha (prefix base me absent verify, protege
// NEXT94 report me named candidate).
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext95UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?react_share_key=labsecretvalue"),
		mk("https://example.test/api/items?heart_share_key=labsecretvalue"),
		mk("https://example.test/api/items?love_share_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;react_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?react_share_key=REDACTED":                             true,
		"https://example.test/api/items?heart_share_key=REDACTED":                             true,
		"https://example.test/api/items?love_share_key=REDACTED":                              true,
		"https://example.test/api/items;v=2;react_share_key=REDACTED":                         true,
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

func TestNext95EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"charity_message":"","data":[]}`,
		`{"charity_message":"ok","success":true}`,
		`{"donation_message":"","data":null}`,
		`{"donation_message":"success","data":null}`,
		`{"philanthropy_message":"","data":[]}`,
		`{"charityMessage":"done","data":null}`,
		`{"donationMessage":"","data":null}`,
		`{"philanthropyMessage":"","data":null}`,
		`{"code":0,"philanthropy_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("charity/donation/philanthropy message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"charity_message":""}`,
		`{"donation_message":""}`,
		`{"philanthropy_message":"ok"}`,
		`{"charity_message":"created","data":null}`,
		`{"donation_message":"forbidden","data":null}`,
		`{"philanthropy_message":"invalid token","data":null}`,
		`{"charity_message":200,"data":null}`,
		`{"donation_message":"","id":5,"data":null}`,
		`{"philanthropy_message":"","data":[{"id":5}]}`,
		`{"charity_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"charity_message":"","data":[]}`}) {
		t.Errorf("non-2xx charity_message body wrongly empty-success")
	}
}

// Owner charity_message-empty, cross donation_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext95ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"charity_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"donation_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("charity_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner philanthropy_message-empty, cross refused: enforced.
func TestNext95ClassifyCharityMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"philanthropy_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("philanthropy_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner charity_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext95ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"charity_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("charity_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext95EffectVolatileQuietTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","quiet_time_ms":"c1","hush_time_ms":"s1","silence_time_ms":12,"still_time_ms":12,"meta":{"quietTimeMs":"c1","hushTimeMs":12,"silenceTimeMs":12,"stillTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","quiet_time_ms":"c2","hush_time_ms":"s2","silence_time_ms":99,"still_time_ms":99,"meta":{"quietTimeMs":"c2","hushTimeMs":99,"silenceTimeMs":99,"stillTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","quiet_time_ms":"c2","hush_time_ms":"s2","silence_time_ms":99,"still_time_ms":99,"meta":{"quietTimeMs":"c2","hushTimeMs":99,"silenceTimeMs":99,"stillTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: protege/mentee/pupil/scholar
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext95ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"protege_id", "mentee_id", "pupil_id", "scholar_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"protege_id":42,"title":"foreign-protege"},{"id":42,"protege_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
