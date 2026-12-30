package a01_access

// NEXT100 uncertain/body/effect honesty (unit, seeded
// records only): (1) chuckle_share_key /
// snicker_share_key / smirk_share_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (share_key parivar pehle se hai,
// grin/laugh/giggle NEXT99 se; ye chuckle/snicker/
// smirk share_key compound roop baki the,
// base me absent verify).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) honor_message/glory_message/tribute_message
// ack parivar (+camelCase honorMessage/
// gloryMessage/tributeMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty; base me absent
// verify -- honor/glory/tribute NEXT99 se
// pehle se the, NEXT99 report me named candidate).
// (3) IDOR effect volatile parivar: sluggish_time_ms /
// lethargic_time_ms / torpid_time_ms / languid_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai
// (chaaro base me absent verify, sluggish NEXT99 report
// me named candidate; weary/exhausted/fatigued/drained
// NEXT99 se hai).
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: concierge_id /
// doorman_id / bellhop_id / footman_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha (prefix listreadback me absent verify, concierge
// NEXT99 report me named candidate).
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext100UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?chuckle_share_key=labsecretvalue"),
		mk("https://example.test/api/items?snicker_share_key=labsecretvalue"),
		mk("https://example.test/api/items?smirk_share_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;chuckle_share_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?chuckle_share_key=REDACTED":                           true,
		"https://example.test/api/items?snicker_share_key=REDACTED":                           true,
		"https://example.test/api/items?smirk_share_key=REDACTED":                             true,
		"https://example.test/api/items;v=2;chuckle_share_key=REDACTED":                       true,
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

func TestNext100EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"honor_message":"","data":[]}`,
		`{"honor_message":"ok","success":true}`,
		`{"glory_message":"","data":null}`,
		`{"glory_message":"success","data":null}`,
		`{"tribute_message":"","data":[]}`,
		`{"honorMessage":"done","data":null}`,
		`{"gloryMessage":"","data":null}`,
		`{"tributeMessage":"","data":null}`,
		`{"code":0,"tribute_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("honor/glory/tribute message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"honor_message":""}`,
		`{"glory_message":""}`,
		`{"tribute_message":"ok"}`,
		`{"honor_message":"created","data":null}`,
		`{"glory_message":"forbidden","data":null}`,
		`{"tribute_message":"invalid token","data":null}`,
		`{"honor_message":200,"data":null}`,
		`{"glory_message":"","id":5,"data":null}`,
		`{"tribute_message":"","data":[{"id":5}]}`,
		`{"honor_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"honor_message":"","data":[]}`}) {
		t.Errorf("non-2xx honor_message body wrongly empty-success")
	}
}

// Owner honor_message-empty, cross glory_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext100ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"honor_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"glory_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("honor_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner tribute_message-empty, cross refused: enforced.
func TestNext100ClassifyHonorMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"tribute_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("tribute_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner honor_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext100ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"honor_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("honor_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext100EffectVolatileSluggishTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","sluggish_time_ms":"c1","lethargic_time_ms":"s1","torpid_time_ms":12,"languid_time_ms":12,"meta":{"sluggishTimeMs":"c1","lethargicTimeMs":12,"torpidTimeMs":12,"languidTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","sluggish_time_ms":"c2","lethargic_time_ms":"s2","torpid_time_ms":99,"languid_time_ms":99,"meta":{"sluggishTimeMs":"c2","lethargicTimeMs":99,"torpidTimeMs":99,"languidTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","sluggish_time_ms":"c2","lethargic_time_ms":"s2","torpid_time_ms":99,"languid_time_ms":99,"meta":{"sluggishTimeMs":"c2","lethargicTimeMs":99,"torpidTimeMs":99,"languidTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: concierge/doorman/bellhop/footman
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext100ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"concierge_id", "doorman_id", "bellhop_id", "footman_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"concierge_id":42,"title":"foreign-concierge"},{"id":42,"concierge_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
