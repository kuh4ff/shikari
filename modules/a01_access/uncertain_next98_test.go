package a01_access

// NEXT98 uncertain/body/effect honesty (unit, seeded
// records only): (1) nod_share_key /
// bow_share_key / clap_share_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_key parivar pehle se hai,
// wave/smile/wink NEXT97 se; ye nod/bow/
// clap share_key compound roop baki the,
// base me absent verify).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) gratitude_message/appreciation_message/thankfulness_message
// ack parivar (+camelCase gratitudeMessage/
// appreciationMessage/thankfulnessMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty; base me absent
// verify -- gratitude/appreciation/thankfulness NEXT97 se
// pehle se the, NEXT97 report me named candidate).
// (3) IDOR effect volatile parivar: drowsy_time_ms /
// sleepy_time_ms / yawning_time_ms / tired_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai
// (chaaro base me absent verify, drowsy NEXT97 report
// me named candidate; restful/soothing/relaxing/mellow
// NEXT97 se hai).
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: guide_id /
// facilitator_id / chaperone_id / supporter_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha (prefix base me absent verify, guide
// NEXT97 report me named candidate).
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext98UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?nod_share_key=labsecretvalue"),
		mk("https://example.test/api/items?bow_share_key=labsecretvalue"),
		mk("https://example.test/api/items?clap_share_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;nod_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?nod_share_key=REDACTED":                               true,
		"https://example.test/api/items?bow_share_key=REDACTED":                               true,
		"https://example.test/api/items?clap_share_key=REDACTED":                              true,
		"https://example.test/api/items;v=2;nod_share_key=REDACTED":                           true,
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

func TestNext98EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"gratitude_message":"","data":[]}`,
		`{"gratitude_message":"ok","success":true}`,
		`{"appreciation_message":"","data":null}`,
		`{"appreciation_message":"success","data":null}`,
		`{"thankfulness_message":"","data":[]}`,
		`{"gratitudeMessage":"done","data":null}`,
		`{"appreciationMessage":"","data":null}`,
		`{"thankfulnessMessage":"","data":null}`,
		`{"code":0,"thankfulness_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("gratitude/appreciation/thankfulness message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"gratitude_message":""}`,
		`{"appreciation_message":""}`,
		`{"thankfulness_message":"ok"}`,
		`{"gratitude_message":"created","data":null}`,
		`{"appreciation_message":"forbidden","data":null}`,
		`{"thankfulness_message":"invalid token","data":null}`,
		`{"gratitude_message":200,"data":null}`,
		`{"appreciation_message":"","id":5,"data":null}`,
		`{"thankfulness_message":"","data":[{"id":5}]}`,
		`{"gratitude_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"gratitude_message":"","data":[]}`}) {
		t.Errorf("non-2xx gratitude_message body wrongly empty-success")
	}
}

// Owner gratitude_message-empty, cross appreciation_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext98ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"gratitude_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"appreciation_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("gratitude_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner thankfulness_message-empty, cross refused: enforced.
func TestNext98ClassifyGratitudeMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"thankfulness_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("thankfulness_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner gratitude_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext98ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"gratitude_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("gratitude_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext98EffectVolatileDrowsyTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","drowsy_time_ms":"c1","sleepy_time_ms":"s1","yawning_time_ms":12,"tired_time_ms":12,"meta":{"drowsyTimeMs":"c1","sleepyTimeMs":12,"yawningTimeMs":12,"tiredTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","drowsy_time_ms":"c2","sleepy_time_ms":"s2","yawning_time_ms":99,"tired_time_ms":99,"meta":{"drowsyTimeMs":"c2","sleepyTimeMs":99,"yawningTimeMs":99,"tiredTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","drowsy_time_ms":"c2","sleepy_time_ms":"s2","yawning_time_ms":99,"tired_time_ms":99,"meta":{"drowsyTimeMs":"c2","sleepyTimeMs":99,"yawningTimeMs":99,"tiredTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: guide/facilitator/chaperone/supporter
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext98ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"guide_id", "facilitator_id", "chaperone_id", "supporter_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"guide_id":42,"title":"foreign-guide"},{"id":42,"guide_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
