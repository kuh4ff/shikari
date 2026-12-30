package a01_access

// NEXT64 uncertain/body/effect honesty (unit, seeded
// records only): (1) guest_link_token /
// visitor_link_token / anonymous_link_token compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (public/shared/invite_link_token NEXT63 se
// hain, ye link_token compound parivar ke bache roop).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) notice_message/info_message/detail_message
// ack parivar (+camelCase noticeMessage/
// infoMessage/detailMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty).
// (3) IDOR effect volatile parivar: queue_time_ms /
// wait_time_ms / service_time_ms / upstream_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai.
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: invitee_id /
// follower_id / mention_id / delegate_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha.
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext64UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?guest_link_token=labsecretvalue"),
		mk("https://example.test/api/items?visitor_link_token=labsecretvalue"),
		mk("https://example.test/api/items?anonymous_link_token=labsecretvalue"),
		mk("https://example.test/api/items;v=2;guest_link_token=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?guest_link_token=REDACTED":                            true,
		"https://example.test/api/items?visitor_link_token=REDACTED":                          true,
		"https://example.test/api/items?anonymous_link_token=REDACTED":                        true,
		"https://example.test/api/items;v=2;guest_link_token=REDACTED":                        true,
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

func TestNext64EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"notice_message":"","data":[]}`,
		`{"notice_message":"ok","success":true}`,
		`{"info_message":"","data":null}`,
		`{"info_message":"success","data":null}`,
		`{"detail_message":"","data":[]}`,
		`{"noticeMessage":"done","data":null}`,
		`{"infoMessage":"","data":null}`,
		`{"detailMessage":"","data":null}`,
		`{"code":0,"detail_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("notice/info/detail message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"notice_message":""}`,
		`{"info_message":""}`,
		`{"detail_message":"ok"}`,
		`{"notice_message":"created","data":null}`,
		`{"info_message":"forbidden","data":null}`,
		`{"detail_message":"invalid token","data":null}`,
		`{"notice_message":200,"data":null}`,
		`{"info_message":"","id":5,"data":null}`,
		`{"detail_message":"","data":[{"id":5}]}`,
		`{"notice_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"notice_message":"","data":[]}`}) {
		t.Errorf("non-2xx notice_message body wrongly empty-success")
	}
}

// Owner notice_message-empty, cross info_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext64ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"notice_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"info_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("notice_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner detail_message-empty, cross refused: enforced.
func TestNext64ClassifyReturnMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"detail_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("detail_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner notice_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext64ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"notice_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("notice_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext64EffectVolatileTraceTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","queue_time_ms":"c1","wait_time_ms":"s1","service_time_ms":12,"upstream_time_ms":12,"meta":{"queueTimeMs":"c1","waitTimeMs":12,"serviceTimeMs":12,"upstreamTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","queue_time_ms":"c2","wait_time_ms":"s2","service_time_ms":99,"upstream_time_ms":99,"meta":{"queueTimeMs":"c2","waitTimeMs":99,"serviceTimeMs":99,"upstreamTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","queue_time_ms":"c2","wait_time_ms":"s2","service_time_ms":99,"upstream_time_ms":99,"meta":{"queueTimeMs":"c2","waitTimeMs":99,"serviceTimeMs":99,"upstreamTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: invitee/follower/mention/delegate
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext64ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"invitee_id", "follower_id", "mention_id", "delegate_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"invitee_id":42,"title":"foreign-invitee"},{"id":42,"invitee_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
