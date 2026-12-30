package a01_access

// NEXT52 uncertain/body honesty (unit, seeded records
// only): (1) magic_token, signin_token,
// passwordless_token, one_time_token, temporary_token
// credential naam row URL me verbatim chhapte the. Ab
// value REDACTED, naam verbatim, canonical-exact match
// hi (magic_link / signin_count / passwordless_enabled /
// one_time_status / temporary_id public/resource data
// redact nahi waisa hi). (2) NEXT51 named baki camelCase
// ack roop strict shart ke saath: statusCode sirf numeric
// 200/0 aur wrapper/ack sibling ke saath (akele
// {"statusCode":200} empty nahi; 201/404/string
// non-empty waisi hi), errorCode sirf numeric 0 aur
// sibling ke saath (akele {"errorCode":0} empty nahi).
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext52UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	rep := &DeepReport{Endpoints: []EndpointResult{
		{
			URL:    "https://example.test/api/items?magic_token=labsecretone&signin_token=labsecrettwo&page=2",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL:    "https://example.test/api/items?passwordless_token=labsecretthree&one_time_token=labsecretfour",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL:    "https://example.test/api/items?temporary_token=labsecretfive",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL:    "https://example.test/api/items;v=2;magic_token=labsecretsix",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			// Non-credential naam redact nahi waisa hi:
			// magic_link/signin_count/passwordless_enabled/
			// one_time_status resource data, temporary_id
			// public id hai.
			URL:    "https://example.test/api/items?magic_link=publiclink&signin_count=3&passwordless_enabled=true&one_time_status=pending&temporary_id=publictemp&page=2",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?magic_token=REDACTED&signin_token=REDACTED&page=2":                                                                     true,
		"https://example.test/api/items?passwordless_token=REDACTED&one_time_token=REDACTED":                                                                   true,
		"https://example.test/api/items?temporary_token=REDACTED":                                                                                              true,
		"https://example.test/api/items;v=2;magic_token=REDACTED":                                                                                              true,
		"https://example.test/api/items?magic_link=publiclink&signin_count=3&passwordless_enabled=true&one_time_status=pending&temporary_id=publictemp&page=2": true,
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

func TestNext52EmptyStatusCodeErrorCodeShapes(t *testing.T) {
	for _, body := range []string{
		`{"statusCode":200,"data":[]}`,
		`{"statusCode":0,"success":true}`,
		`{"errorCode":0,"data":null}`,
		`{"errorCode":0,"success":true}`,
		`{"statusCode":200,"errorCode":0,"data":null}`,
		`{"statusCode":200,"result":"ok","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("statusCode/errorCode empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"statusCode":200}`,
		`{"errorCode":0}`,
		`{"statusCode":200,"errorCode":0}`,
		`{"statusCode":201,"data":null}`,
		`{"statusCode":404,"data":null}`,
		`{"statusCode":"200","data":null}`,
		`{"errorCode":404,"data":null}`,
		`{"errorCode":"0","data":null}`,
		`{"statusCode":200,"message":"created","data":null}`,
		`{"statusCode":200,"id":5,"data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"statusCode":200,"data":[]}`}) {
		t.Errorf("non-2xx statusCode body wrongly empty-success")
	}
}

// Owner statusCode-empty, cross errorCode-empty, guest
// denied: named uncertain-empty-body, leak nahi,
// candidate nahi — status alone kabhi leak nahi.
func TestNext52ClassifyStatusCodeErrorCodeUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"statusCode":200,"data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"errorCode":0,"data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("statusCode pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner statusCode-empty, cross refused: enforced.
func TestNext52ClassifyStatusCodeCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"statusCode":200,"data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("statusCode refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner errorCode-empty, cross body me seeded marker,
// guest saaf: signal-1 leak (marker oracle, ack nahi);
// reconfirm ab bhi candidate gate hai.
func TestNext52ClassifyErrorCodeCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"errorCode":0,"data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("errorCode marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}
