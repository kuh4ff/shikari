package a01_access

// NEXT68 uncertain/body/effect honesty (unit, seeded
// records only): (1) share_access_key /
// link_access_key / invite_access_key compound
// credential naam query/matrix roop me row URL me
// verbatim chhapte the (access_key parivar NEXT46 se hai, ye share/link/
// invite access_key compound roop baki the).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (guest_id / visitor_id public id redact
// nahi waisa hi).
// (2) confirmation_message/notification_message/feedback_message
// ack parivar (+camelCase confirmationMessage/
// notificationMessage/feedbackMessage) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty).
// (3) IDOR effect volatile parivar: handshake_time_ms /
// transfer_time_ms / download_time_ms / upload_time_ms
// timing noise substantive delta banta tha --
// per-request noise state change ka proof nahi hai.
// updated_at/state substantive waisa hi.
// (4) Read-back foreign-key parivar: guardian_id /
// supervisor_id / principal_id / counselor_id
// relationship field hai, row identity nahi -- own
// object id se takra jaye to galat row own row ban
// sakta tha.
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext68UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?share_access_key=labsecretvalue"),
		mk("https://example.test/api/items?link_access_key=labsecretvalue"),
		mk("https://example.test/api/items?invite_access_key=labsecretvalue"),
		mk("https://example.test/api/items;v=2;share_access_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?share_access_key=REDACTED":                            true,
		"https://example.test/api/items?link_access_key=REDACTED":                             true,
		"https://example.test/api/items?invite_access_key=REDACTED":                           true,
		"https://example.test/api/items;v=2;share_access_key=REDACTED":                        true,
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

func TestNext68EmptyRespMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"confirmation_message":"","data":[]}`,
		`{"confirmation_message":"ok","success":true}`,
		`{"notification_message":"","data":null}`,
		`{"notification_message":"success","data":null}`,
		`{"feedback_message":"","data":[]}`,
		`{"confirmationMessage":"done","data":null}`,
		`{"notificationMessage":"","data":null}`,
		`{"feedbackMessage":"","data":null}`,
		`{"code":0,"feedback_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("confirmation/notification/feedback message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"confirmation_message":""}`,
		`{"notification_message":""}`,
		`{"feedback_message":"ok"}`,
		`{"confirmation_message":"created","data":null}`,
		`{"notification_message":"forbidden","data":null}`,
		`{"feedback_message":"invalid token","data":null}`,
		`{"confirmation_message":200,"data":null}`,
		`{"notification_message":"","id":5,"data":null}`,
		`{"feedback_message":"","data":[{"id":5}]}`,
		`{"confirmation_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"confirmation_message":"","data":[]}`}) {
		t.Errorf("non-2xx confirmation_message body wrongly empty-success")
	}
}

// Owner confirmation_message-empty, cross notification_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext68ClassifyRespMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"confirmation_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"notification_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("confirmation_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner feedback_message-empty, cross refused: enforced.
func TestNext68ClassifyReturnMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"feedback_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("feedback_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner confirmation_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm gate waisa hi.
func TestNext68ClassifyRespMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"confirmation_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("confirmation_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}

// Effect delta: timing noise akela volatile hai,
// substantive nahi; state field substantive waisa hi.
func TestNext68EffectVolatileTraceTiming(t *testing.T) {
	before := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","handshake_time_ms":"c1","transfer_time_ms":"s1","download_time_ms":12,"upload_time_ms":12,"meta":{"handshakeTimeMs":"c1","transferTimeMs":12,"downloadTimeMs":12,"uploadTimeMs":12}}`)}
	after := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"private","updated_at":"t1","handshake_time_ms":"c2","transfer_time_ms":"s2","download_time_ms":99,"upload_time_ms":99,"meta":{"handshakeTimeMs":"c2","transferTimeMs":99,"downloadTimeMs":99,"uploadTimeMs":99}}`)}
	sub, vol := effectDelta(before, after)
	if len(sub) != 0 {
		t.Errorf("timing noise substantive delta=%v want none (volatile=%v)", sub, vol)
	}
	if len(vol) != 8 {
		t.Errorf("volatile delta=%v want 8 timing fields", vol)
	}
	changed := effectSnap{fields: flattenEffectBody(
		`{"id":42,"state":"shared","updated_at":"t2","handshake_time_ms":"c2","transfer_time_ms":"s2","download_time_ms":99,"upload_time_ms":99,"meta":{"handshakeTimeMs":"c2","transferTimeMs":99,"downloadTimeMs":99,"uploadTimeMs":99}}`)}
	sub, _ = effectDelta(before, changed)
	if len(sub) != 2 {
		t.Errorf("state substantive delta=%v want state+updated_at", sub)
	}
}

// Read-back row identity: guardian/supervisor/principal/counselor
// relationship field own id se mile to bhi own row nahi;
// asal id field wala row hi milta hai.
func TestNext68ReadbackRelationshipFieldsNotIdentity(t *testing.T) {
	for _, field := range []string{"guardian_id", "supervisor_id", "principal_id", "counselor_id"} {
		body := `{"items":[{"` + field + `":42,"title":"foreign-row"}]}`
		if row, ok := extractOwnListRow(body, "42"); ok {
			t.Errorf("%s-only row wrongly own row: %s", field, row)
		}
	}
	body := `{"items":[{"guardian_id":42,"title":"foreign-guardian"},{"id":42,"guardian_id":7,"title":"own-row"}]}`
	row, ok := extractOwnListRow(body, "42")
	if !ok || !strings.Contains(row, "own-row") {
		t.Errorf("own row extract ok=%v row=%s want own-row", ok, row)
	}
}
