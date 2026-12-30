package a01_access

// NEXT53 uncertain/body honesty (unit, seeded records
// only): (1) x-link-token, authjs.session-token,
// next-auth.session-token, bearer_token, sso_token
// credential naam row URL me verbatim chhapte the. Ab
// value REDACTED, naam verbatim, canonical-exact match
// hi (x_link_id / authjs_provider / bearer_type /
// sso_provider / public_id public/resource data redact
// nahi waisa hi). (2) NEXT52 named baki resultCode/
// ret_code ack roop strict shart ke saath: resultCode/
// result_code sirf numeric 200/0 aur wrapper/ack sibling
// ke saath (akele {"resultCode":200} empty nahi;
// 201/404/string non-empty), ret_code sirf numeric 0
// (retcode wala hi niyam). Uncertain candidate nahi,
// status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext53UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	rep := &DeepReport{Endpoints: []EndpointResult{
		{
			URL:    "https://example.test/api/items?x-link-token=labsecretone&bearer_token=labsecrettwo&page=2",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL:    "https://example.test/api/items?authjs.session-token=labsecretthree&next-auth.session-token=labsecretfour",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL:    "https://example.test/api/items?sso_token=labsecretfive",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL:    "https://example.test/api/items;v=2;x-link-token=labsecretsix",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL:    "https://example.test/api/items?x_link_id=publiclink&authjs_provider=google&bearer_type=jwt&sso_provider=okta&public_id=publictemp&page=2",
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
		"https://example.test/api/items?x-link-token=REDACTED&bearer_token=REDACTED&page=2":                                                        true,
		"https://example.test/api/items?authjs.session-token=REDACTED&next-auth.session-token=REDACTED":                                            true,
		"https://example.test/api/items?sso_token=REDACTED":                                                                                        true,
		"https://example.test/api/items;v=2;x-link-token=REDACTED":                                                                                 true,
		"https://example.test/api/items?x_link_id=publiclink&authjs_provider=google&bearer_type=jwt&sso_provider=okta&public_id=publictemp&page=2": true,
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

func TestNext53EmptyResultCodeRetCodeShapes(t *testing.T) {
	for _, body := range []string{
		`{"resultCode":200,"data":[]}`,
		`{"resultCode":0,"success":true}`,
		`{"result_code":200,"data":null}`,
		`{"ret_code":0,"data":null}`,
		`{"ret_code":0,"success":true}`,
		`{"resultCode":200,"ret_code":0,"data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("resultCode/ret_code empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"resultCode":200}`,
		`{"result_code":0}`,
		`{"ret_code":0}`,
		`{"resultCode":200,"ret_code":0}`,
		`{"resultCode":201,"data":null}`,
		`{"resultCode":404,"data":null}`,
		`{"resultCode":"200","data":null}`,
		`{"ret_code":200,"data":null}`,
		`{"ret_code":404,"data":null}`,
		`{"ret_code":"0","data":null}`,
		`{"resultCode":200,"message":"created","data":null}`,
		`{"resultCode":200,"id":5,"data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"resultCode":200,"data":[]}`}) {
		t.Errorf("non-2xx resultCode body wrongly empty-success")
	}
}

// Owner resultCode-empty, cross ret_code-empty, guest
// denied: named uncertain-empty-body, leak nahi,
// candidate nahi — status alone kabhi leak nahi.
func TestNext53ClassifyResultCodeRetCodeUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"resultCode":200,"data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"ret_code":0,"data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("resultCode pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner resultCode-empty, cross refused: enforced.
func TestNext53ClassifyResultCodeCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"resultCode":200,"data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("resultCode refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner ret_code-empty, cross body me seeded marker,
// guest saaf: signal-1 leak (marker oracle, ack nahi);
// reconfirm ab bhi candidate gate hai.
func TestNext53ClassifyRetCodeCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"ret_code":0,"data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("ret_code marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}
