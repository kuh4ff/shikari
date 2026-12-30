package a01_access

// NEXT46 uncertain honesty (unit, seeded records only):
// (1) credential aur roop me row URL me verbatim chhapta
// tha — path matrix param (;jsessionid=), plus/space-naam
// (?api+key= / ?api%20key=), aur csrf/api-token/key-
// parivar naam list me hi nahi the. Ab value REDACTED,
// naam+separator verbatim, canonical-exact match hi
// (token_type/monkey/bare key/bare auth redact nahi waisa
// hi, matrix non-credential param verbatim). (2) two-key
// wrapper ({"data":null,"meta":{}}) aur ack-only
// ({"success":true}/{"ok":true}) body empty-success nahi
// padhta tha — NEXT45 named design baki. Ab strict shape:
// keys sirf wrapper/meta/ack, wrapper+meta recursively
// khaali, ack sirf true; errors/deleted/id/message/
// request_id wale shape non-empty waisi hi. Uncertain
// candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext46UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	rep := &DeepReport{Endpoints: []EndpointResult{
		{
			URL: "https://example.test/api/items;v=2;jsessionid=labsecretone?page=2", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL: "https://example.test/api/items?api+key=labsecrettwo&page=2", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL: "https://example.test/api/items?api%20key=labsecretthree&page=2", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL: "https://example.test/api/items?csrf_token=labsecretfour&xsrf_token=labsecretfive&api_token=labsecretsix&access_key=labsecretseven&secret_key=labsecreteight&auth_key=labsecretnine&session_key=labsecretten&share_key=labsecreteleven&page=2", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			// Non-credential naam redact nahi waisa hi.
			URL: "https://example.test/api/items?token_type=bearer&monkey=banana&key=resourcekey&auth=resourceauth&page=2", Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items;v=2;jsessionid=REDACTED?page=2": true,
		"https://example.test/api/items?api+key=REDACTED&page=2":        true,
		"https://example.test/api/items?api%20key=REDACTED&page=2":      true,
		"https://example.test/api/items?csrf_token=REDACTED&xsrf_token=REDACTED&api_token=REDACTED&access_key=REDACTED&secret_key=REDACTED&auth_key=REDACTED&session_key=REDACTED&share_key=REDACTED&page=2": true,
		"https://example.test/api/items?token_type=bearer&monkey=banana&key=resourcekey&auth=resourceauth&page=2":                                                                                            true,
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

func TestNext46EmptyWrapperAckShapes(t *testing.T) {
	for _, body := range []string{
		`{"data":null,"meta":{}}`, `{"data":[],"meta":null}`,
		`{"success":true}`, `{"ok":true}`,
		`{"success":true,"data":null}`, `{"ok":true,"meta":{}}`,
		`{"data":null,"meta":{"page":null}}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("wrapper/ack-empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"success":false}`, `{"success":true,"deleted":true}`,
		`{"ok":true,"id":5}`, `{"data":null,"meta":{"request_id":"x"}}`,
		`{"data":null,"errors":[{"message":"x"}]}`,
		`{"data":{"id":5},"meta":{}}`, `{"meta":{}}`,
		`{"success":true,"message":"created"}`,
		`{"success":"yes"}`, `{"data":null,"meta":{"total":3}}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"success":true}`}) {
		t.Errorf("non-2xx ack wrongly empty-success")
	}
}

// Owner ack-only, cross two-key wrapper, guest denied:
// named uncertain-empty-body, leak nahi, candidate nahi.
func TestNext46ClassifyAckWrapperBothUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"success":true}`}
	cross := &core.Result{Status: 200, Body: `{"data":null,"meta":{}}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("ack/wrapper pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner ack-only, cross refused: enforced evidence.
func TestNext46ClassifyAckCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"ok":true}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("ack refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner two-key wrapper-empty, cross body me seeded
// marker, guest saaf: signal-1 leak (marker oracle,
// status nahi); reconfirm ab bhi candidate gate hai.
func TestNext46ClassifyWrapperMetaCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"data":null,"meta":{}}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("wrapper-meta marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}
