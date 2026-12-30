package a01_access

// NEXT51 uncertain/body honesty (unit, seeded records
// only): (1) oauth_token, login_token, recovery_token,
// activation_token, device_token credential naam row URL
// me verbatim chhapte the. Ab value REDACTED, naam
// verbatim, canonical-exact match hi (oauth_provider /
// device_id / activation_status / share_id public id
// redact nahi waisa hi). (2) NEXT50 named baki strict
// roop me: result:"ok" string-ack sirf wrapper/ack
// sibling ke saath (akele {"result":"ok"} empty nahi,
// result wrapper nahi banta), status_code ack sirf
// numeric 200/0 aur wrapper/ack sibling ke saath (akele
// {"status_code":200} empty nahi; 201 created-effect,
// 404, string "200" non-empty waisi hi). Uncertain
// candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext51UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	rep := &DeepReport{Endpoints: []EndpointResult{
		{
			URL:    "https://example.test/api/items?oauth_token=labsecretone&login_token=labsecrettwo&page=2",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL:    "https://example.test/api/items?recovery_token=labsecretthree&activation_token=labsecretfour",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL:    "https://example.test/api/items?device_token=labsecretfive",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL:    "https://example.test/api/items;v=2;oauth_token=labsecretsix",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			// Non-credential naam redact nahi waisa hi:
			// oauth_provider/device_id/share_id public id,
			// activation_status resource data hai.
			URL:    "https://example.test/api/items?oauth_provider=google&device_id=publicdevice&activation_status=pending&share_id=publicshare&page=2",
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
		"https://example.test/api/items?oauth_token=REDACTED&login_token=REDACTED&page=2":                                                   true,
		"https://example.test/api/items?recovery_token=REDACTED&activation_token=REDACTED":                                                  true,
		"https://example.test/api/items?device_token=REDACTED":                                                                              true,
		"https://example.test/api/items;v=2;oauth_token=REDACTED":                                                                           true,
		"https://example.test/api/items?oauth_provider=google&device_id=publicdevice&activation_status=pending&share_id=publicshare&page=2": true,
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

func TestNext51EmptyResultStatusCodeShapes(t *testing.T) {
	for _, body := range []string{
		`{"result":"ok","data":null}`,
		`{"result":"success","data":[]}`,
		`{"result":"done","success":true}`,
		`{"status_code":200,"data":[]}`,
		`{"status_code":0,"success":true}`,
		`{"status_code":200,"result":"ok","data":null}`,
		`{"result":null,"data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("result/status_code empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"result":"ok"}`,
		`{"status_code":200}`,
		`{"result":"ok","status_code":200}`,
		`{"result":"created","data":null}`,
		`{"result":"ok","id":5}`,
		`{"result":"ok","data":[{"id":5}]}`,
		`{"status_code":201,"data":null}`,
		`{"status_code":404,"data":null}`,
		`{"status_code":"200","data":null}`,
		`{"status_code":200,"message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"result":"ok","data":null}`}) {
		t.Errorf("non-2xx result body wrongly empty-success")
	}
}

// Owner result-ok-empty, cross status_code-empty, guest
// denied: named uncertain-empty-body, leak nahi,
// candidate nahi — status/result alone kabhi leak nahi.
func TestNext51ClassifyResultStatusCodeUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"result":"ok","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"status_code":200,"data":[]}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("result pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner status_code-empty, cross refused: enforced.
func TestNext51ClassifyStatusCodeCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"status_code":200,"data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("status_code refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner result-ok-empty, cross body me seeded marker,
// guest saaf: signal-1 leak (marker oracle, result-ack
// nahi); reconfirm ab bhi candidate gate hai.
func TestNext51ClassifyResultCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"result":"ok","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("result marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}
