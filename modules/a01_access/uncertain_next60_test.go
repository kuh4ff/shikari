package a01_access

// NEXT60 uncertain/body honesty (unit, seeded records
// only): (1) share_link_token / guest_access_token /
// visitor_access_token credential naam query/matrix roop
// me row URL me verbatim chhapte the (share_token /
// access_token / guest_token parivar pehle se hai, ye
// compound roop baki the). Ab value REDACTED, naam
// verbatim, canonical-exact match hi (share_id /
// guest_id public id redact nahi waisa hi).
// (2) status_message/status_msg/result_message ack
// parivar (+camelCase statusMessage/resultMessage)
// message wala hi strict niyam: sirf khaali/ok/success/
// done string, wrapper/ack sibling ke saath hi (akele
// empty nahi; created/error/numeric non-empty).
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext60UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?share_link_token=labsecretvalue"),
		mk("https://example.test/api/items?guest_access_token=labsecretvalue"),
		mk("https://example.test/api/items?visitor_access_token=labsecretvalue"),
		mk("https://example.test/api/items;v=2;share_link_token=labsecretvalue"),
		mk("https://example.test/api/items?share_id=publicshare&guest_id=publicguest&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?share_link_token=REDACTED":                        true,
		"https://example.test/api/items?guest_access_token=REDACTED":                      true,
		"https://example.test/api/items?visitor_access_token=REDACTED":                    true,
		"https://example.test/api/items;v=2;share_link_token=REDACTED":                    true,
		"https://example.test/api/items?share_id=publicshare&guest_id=publicguest&page=2": true,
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

func TestNext60EmptyStatusMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"status_message":"","data":[]}`,
		`{"status_message":"ok","success":true}`,
		`{"status_msg":"","data":null}`,
		`{"status_msg":"success","data":null}`,
		`{"result_message":"","data":[]}`,
		`{"statusMessage":"done","data":null}`,
		`{"resultMessage":"","data":null}`,
		`{"code":0,"status_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("status/result message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"status_message":""}`,
		`{"status_msg":""}`,
		`{"result_message":"ok"}`,
		`{"status_message":"created","data":null}`,
		`{"status_msg":"forbidden","data":null}`,
		`{"result_message":"invalid token","data":null}`,
		`{"status_message":200,"data":null}`,
		`{"status_message":"","id":5,"data":null}`,
		`{"status_msg":"","data":[{"id":5}]}`,
		`{"result_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"status_message":"","data":[]}`}) {
		t.Errorf("non-2xx status_message body wrongly empty-success")
	}
}

// Owner status_message-empty, cross status_msg-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext60ClassifyStatusMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"status_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"status_msg":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("status_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner status_message-empty, cross refused: enforced.
func TestNext60ClassifyStatusMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"status_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("status_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner result_message-empty, cross body me seeded
// marker, guest saaf: signal-1 leak; reconfirm gate.
func TestNext60ClassifyResultMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"result_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("result_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}
