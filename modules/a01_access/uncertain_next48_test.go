package a01_access

// NEXT48 uncertain/body honesty (unit, seeded records
// only): (1) framework credential naam row URL me verbatim
// chhapte the — Rails authenticity_token, Django
// csrfmiddlewaretoken, x-csrf-token / x-xsrf-token header
// naam query/matrix roop me, laravel_session, bare sid,
// Devise remember_token / confirmation_token, PKCE
// code_verifier. Ab value REDACTED, naam verbatim,
// canonical-exact match hi (code_challenge public hai,
// client_id, token_type, bare code/key/auth redact nahi
// waisa hi). (2) status-done / code-ack empty shape
// ({"status":"done"}, {"code":200,"data":[]},
// {"code":0,"data":null}, {"success":true,"message":"done"})
// empty-success nahi padhta tha — NEXT47 named baki ka
// strict hissa. Code 201/404/string, sirf {"code":200},
// effect message wale shape non-empty waisi hi. Uncertain
// candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext48UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	rep := &DeepReport{Endpoints: []EndpointResult{
		{
			URL:    "https://example.test/api/items?authenticity_token=labsecretone&csrfmiddlewaretoken=labsecrettwo&page=2",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL:    "https://example.test/api/items?x-csrf-token=labsecretthree&x-xsrf-token=labsecretfour&laravel_session=labsecretfive&sid=labsecretsix&page=2",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL:    "https://example.test/api/items?remember_token=labsecretseven&confirmation_token=labsecreteight&code_verifier=labsecretnine&page=2",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL:    "https://example.test/api/items;v=2;sid=labsecretten",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			// Non-credential naam redact nahi waisa hi:
			// code_challenge PKCE public value hai.
			URL:    "https://example.test/api/items?code_challenge=publicchallenge&code=resourcecode&key=resourcekey&auth=resourceauth&token_type=bearer&client_id=publicclient&page=2",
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
		"https://example.test/api/items?authenticity_token=REDACTED&csrfmiddlewaretoken=REDACTED&page=2":                                                                    true,
		"https://example.test/api/items?x-csrf-token=REDACTED&x-xsrf-token=REDACTED&laravel_session=REDACTED&sid=REDACTED&page=2":                                           true,
		"https://example.test/api/items?remember_token=REDACTED&confirmation_token=REDACTED&code_verifier=REDACTED&page=2":                                                  true,
		"https://example.test/api/items;v=2;sid=REDACTED":                                                                                                                   true,
		"https://example.test/api/items?code_challenge=publicchallenge&code=resourcecode&key=resourcekey&auth=resourceauth&token_type=bearer&client_id=publicclient&page=2": true,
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

func TestNext48EmptyStatusDoneCodeAckShapes(t *testing.T) {
	for _, body := range []string{
		`{"status":"done"}`,
		`{"status":"done","data":null}`,
		`{"success":true,"message":"done"}`,
		`{"code":200,"data":[]}`,
		`{"code":0,"data":null}`,
		`{"code":200,"status":"ok"}`,
		`{"code":0,"success":true,"message":""}`,
		`{"code":200,"data":[],"meta":{"total":0,"page":1}}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("status-done/code-ack empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"code":200}`,
		`{"code":0}`,
		`{"code":201,"data":null}`,
		`{"code":404,"data":null}`,
		`{"code":"200","data":[]}`,
		`{"code":200,"data":[{"id":5}]}`,
		`{"code":200,"id":5}`,
		`{"status":"done","deleted":true}`,
		`{"status":"completed"}`,
		`{"success":true,"message":"deleted"}`,
		`{"message":"done"}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"status":"done"}`}) {
		t.Errorf("non-2xx status-done wrongly empty-success")
	}
}

// Owner code-ack-empty, cross status-done, guest denied:
// named uncertain-empty-body, leak nahi, candidate nahi —
// status/code alone kabhi leak nahi.
func TestNext48ClassifyCodeAckStatusDoneUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"code":200,"data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"status":"done"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("code-ack/status-done pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner status-done, cross refused: enforced evidence.
func TestNext48ClassifyStatusDoneCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"status":"done"}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("status-done refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner code-ack-empty, cross body me seeded marker, guest
// saaf: signal-1 leak (marker oracle, status/code nahi);
// reconfirm ab bhi candidate gate hai.
func TestNext48ClassifyCodeAckCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"code":0,"data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("code-ack marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}
