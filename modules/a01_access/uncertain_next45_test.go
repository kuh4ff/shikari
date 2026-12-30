package a01_access

// NEXT45 uncertain honesty (unit, seeded records only):
// (1) credential teen aur roop me row URL me verbatim
// chhapta tha — semicolon separator, dot-naam, array
// suffix — aur session-id/refresh naam list me hi nahi
// the. Ab value REDACTED, naam+separator verbatim,
// canonical-exact match hi (token_type/monkey/bare key
// redact nahi waisa hi). (2) wrapper-empty body
// ({"data":null} wagairah) empty-success nahi padhta tha
// — enforced evidence bhool + galat uncertain kind. Ab
// strict single-wrapper-key recursive-empty shape
// empty-success hai; errors/data-bearing/ack shape nahi.
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext45UncertainQueryCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	rep := &DeepReport{Endpoints: []EndpointResult{
		{
			URL: "https://example.test/api/items?page=2;api_key=labsecretone", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL: "https://example.test/api/items?api.key=labsecrettwo&page=2", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL: "https://example.test/api/items?api_key[]=labsecretthree&page=2", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL: "https://example.test/api/items?session_id=labsecretfour&connect.sid=labsecretfive&refresh_token=labsecretsix&page=2", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			// Non-credential naam redact nahi waisa hi.
			URL: "https://example.test/api/items?token_type=bearer&monkey=banana&key=resourcekey&page=2", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?page=2;api_key=REDACTED":                                                true,
		"https://example.test/api/items?api.key=REDACTED&page=2":                                                true,
		"https://example.test/api/items?api_key[]=REDACTED&page=2":                                              true,
		"https://example.test/api/items?session_id=REDACTED&connect.sid=REDACTED&refresh_token=REDACTED&page=2": true,
		"https://example.test/api/items?token_type=bearer&monkey=banana&key=resourcekey&page=2":                 true,
	}
	for _, row := range rep.UncertainRows {
		if strings.Contains(row.URL, "labsecret") {
			t.Errorf("uncertain row leaks query credential: %+v", row)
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

func TestNext45EmptyWrapperBodyShapes(t *testing.T) {
	for _, body := range []string{
		`{"data":null}`, `{"data":{}}`, `{"items":null}`,
		`{"result":{"data":null}}`, `{"data":{"createShare":null}}`,
		`{"results":[]}`, `{"data":""}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("wrapper-empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"data":{"id":5}}`, `{"data":null,"errors":[{"message":"x"}]}`,
		`{"data":{"deleted":false}}`, // NEXT46: ack-only ab empty hai
		`{"count":0}`, `{"data":[1]}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"data":null}`}) {
		t.Errorf("non-2xx wrapper-empty wrongly empty-success")
	}
}

// Owner+cross dono wrapper-empty, guest denied: named
// uncertain-empty-body, leak nahi, candidate nahi.
func TestNext45ClassifyWrapperEmptyBothUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"data":null}`}
	cross := &core.Result{Status: 200, Body: `{"result":{"data":null}}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("wrapper-empty pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner wrapper-empty, cross refused: enforced evidence
// (pehle baseline arm me jaata hi nahi tha).
func TestNext45ClassifyWrapperEmptyCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"data":null}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("wrapper-empty refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner wrapper-empty, cross body me seeded marker, guest
// saaf: signal-1 leak (marker oracle, status nahi);
// reconfirm ab bhi candidate gate hai.
func TestNext45ClassifyWrapperEmptyCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("wrapper-empty marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}
