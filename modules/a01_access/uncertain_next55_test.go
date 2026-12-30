package a01_access

// NEXT55 uncertain/body honesty (unit, seeded records
// only): (1) x-guest-token (NEXT55 presentation naam),
// guest_key, visitor_key, anonymous_key aur
// __Secure-next-auth.session-token credential naam row
// URL me verbatim chhapte the. Ab value REDACTED, naam
// verbatim, canonical-exact match hi (guest_id /
// visitor_id / anonymous_id public id redact nahi waisa
// hi). (2) NEXT54 named baki returnCode / err_code ack
// parivar strict shart ke saath: returnCode parivar
// sirf numeric 200/0, err_code parivar sirf numeric 0,
// dono wrapper/ack sibling ke saath hi (akele empty
// nahi; 201/404/string non-empty). Uncertain candidate
// nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext55UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?x-guest-token=labsecretvalue"),
		mk("https://example.test/api/items?guest_key=labsecretvalue"),
		mk("https://example.test/api/items?visitor_key=labsecretvalue"),
		mk("https://example.test/api/items?anonymous_key=labsecretvalue"),
		mk("https://example.test/api/items?__Secure-next-auth.session-token=labsecretvalue"),
		mk("https://example.test/api/items;v=2;x-guest-token=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&anonymous_id=publicanon&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 7 || len(rep.UncertainRows) != 7 {
		t.Fatalf("uncertain distinct=%d rows=%d want 7/7 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?x-guest-token=REDACTED":                                                       true,
		"https://example.test/api/items?guest_key=REDACTED":                                                           true,
		"https://example.test/api/items?visitor_key=REDACTED":                                                         true,
		"https://example.test/api/items?anonymous_key=REDACTED":                                                       true,
		"https://example.test/api/items?__Secure-next-auth.session-token=REDACTED":                                    true,
		"https://example.test/api/items;v=2;x-guest-token=REDACTED":                                                   true,
		"https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&anonymous_id=publicanon&page=2": true,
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

func TestNext55EmptyReturnCodeErrCodeShapes(t *testing.T) {
	for _, body := range []string{
		`{"returnCode":200,"data":[]}`,
		`{"returnCode":0,"success":true}`,
		`{"return_code":200,"data":null}`,
		`{"return_code":0,"data":null}`,
		`{"err_code":0,"data":null}`,
		`{"errCode":0,"data":[]}`,
		`{"returnCode":200,"err_code":0,"data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("returnCode/err_code empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"returnCode":200}`,
		`{"return_code":0}`,
		`{"err_code":0}`,
		`{"errCode":0}`,
		`{"returnCode":201,"data":null}`,
		`{"returnCode":404,"data":null}`,
		`{"returnCode":"200","data":null}`,
		`{"return_code":201,"data":null}`,
		`{"err_code":200,"data":null}`,
		`{"err_code":404,"data":null}`,
		`{"errCode":"0","data":null}`,
		`{"returnCode":200,"message":"created","data":null}`,
		`{"err_code":0,"id":5,"data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"returnCode":200,"data":[]}`}) {
		t.Errorf("non-2xx returnCode body wrongly empty-success")
	}
}

// Owner returnCode-empty, cross err_code-empty, guest
// denied: named uncertain-empty-body, leak nahi,
// candidate nahi — status alone kabhi leak nahi.
func TestNext55ClassifyReturnCodeUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"returnCode":200,"data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"err_code":0,"data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("returnCode pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner returnCode-empty, cross refused: enforced.
func TestNext55ClassifyReturnCodeCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"returnCode":200,"data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("returnCode refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner err_code-empty, cross body me seeded marker,
// guest saaf: signal-1 leak (marker oracle, ack nahi);
// reconfirm ab bhi candidate gate hai.
func TestNext55ClassifyErrCodeCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"err_code":0,"data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("err_code marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}
