package a01_access

// NEXT93 uncertain/body/effect honesty (unit, seeded
// records only): (1) share_share_key /
// favorite_share_key / subscribe_share_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_key parivar pehle se hai,
// reaction/mention/notification NEXT91 se,
// like/follow/bookmark NEXT92 se; ye share/favorite/
// subscribe share_key compound roop baki the,
// NEXT92 report me named candidate;
// base me absent verify).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) subsidy_message/grant_message/relief_message
// ack parivar (+camelCase subsidyMessage/
// grantMessage/reliefMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty; base me absent
// verify -- subsidy/grant/relief NEXT92 se
// pehle se the).
// (3) IDOR effect volatile parivar: repose_time_ms /
// siesta_time_ms / snooze_time_ms / torpor_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai
// (chaaro base me absent verify; slumber/hibernation/
// dream/doze NEXT92 se hai).
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: temp_id /
// seasonal_id / contract_id / volunteer_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha (prefix base me absent verify).
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext93UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?share_share_key=labsecretvalue"),
		mk("https://example.test/api/items?favorite_share_key=labsecretvalue"),
		mk("https://example.test/api/items?subscribe_share_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;share_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?share_share_key=REDACTED":                             true,
		"https://example.test/api/items?favorite_share_key=REDACTED":                          true,
		"https://example.test/api/items?subscribe_share_key=REDACTED":                         true,
		"https://example.test/api/items;v=2;share_share_key=REDACTED":                         true,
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

func TestNext93EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"subsidy_message":"","data":[]}`,
		`{"subsidy_message":"ok","success":true}`,
		`{"grant_message":"","data":null}`,
		`{"grant_message":"success","data":null}`,
		`{"relief_message":"","data":[]}`,
		`{"subsidyMessage":"done","data":null}`,
		`{"grantMessage":"","data":null}`,
		`{"reliefMessage":"","data":null}`,
		`{"code":0,"relief_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("subsidy/grant/relief message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"subsidy_message":""}`,
		`{"grant_message":""}`,
		`{"relief_message":"ok"}`,
		`{"subsidy_message":"created","data":null}`,
		`{"grant_message":"forbidden","data":null}`,
		`{"relief_message":"invalid token","data":null}`,
		`{"subsidy_message":200,"data":null}`,
		`{"grant_message":"","id":5,"data":null}`,
		`{"relief_message":"","data":[{"id":5}]}`,
		`{"subsidy_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"subsidy_message":"","data":[]}`}) {
		t.Errorf("non-2xx subsidy_message body wrongly empty-success")
	}
}

// Owner subsidy_message-empty, cross grant_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext93ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"subsidy_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"grant_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("subsidy_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner relief_message-empty, cross refused: enforced.
func TestNext93ClassifySubsidyMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"relief_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("relief_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner subsidy_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext93ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"subsidy_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("subsidy_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext93EffectVolatileReposeTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","repose_time_ms":"c1","siesta_time_ms":"s1","snooze_time_ms":12,"torpor_time_ms":12,"meta":{"reposeTimeMs":"c1","siestaTimeMs":12,"snoozeTimeMs":12,"torporTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","repose_time_ms":"c2","siesta_time_ms":"s2","snooze_time_ms":99,"torpor_time_ms":99,"meta":{"reposeTimeMs":"c2","siestaTimeMs":99,"snoozeTimeMs":99,"torporTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","repose_time_ms":"c2","siesta_time_ms":"s2","snooze_time_ms":99,"torpor_time_ms":99,"meta":{"reposeTimeMs":"c2","siestaTimeMs":99,"snoozeTimeMs":99,"torporTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: temp/seasonal/contract/volunteer
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext93ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"temp_id", "seasonal_id", "contract_id", "volunteer_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"temp_id":42,"title":"foreign-temp"},{"id":42,"temp_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
