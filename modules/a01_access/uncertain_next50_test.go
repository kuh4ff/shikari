package a01_access

// NEXT50 uncertain/body honesty (unit, seeded records
// only): (1) ASP.NET asp.net_sessionid, password_reset_
// token, remember_me_token, mfa_token, email_verification_
// token credential naam row URL me verbatim chhapte the.
// Ab value REDACTED, naam verbatim, canonical-exact match
// hi (password_reset_id / mfa_type / remember_me flag
// redact nahi waisa hi). (2) errno/retcode empty shape
// ({"errno":0,"data":null}, {"retcode":0,"success":true})
// aur error:false + wrapper shape ({"error":false,"data":
// null}) empty-success nahi padhta tha — object data
// bilkul nahi, sirf no-error ack hai. Strict: errno/
// retcode sirf numeric 0, error:false sirf wrapper/ack ke
// saath (akele {"error":false} / {"errno":0} empty nahi,
// meta/code wala hi niyam); errno 404/string, error:true,
// data-bearing shape non-empty waisi hi. Uncertain
// candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext50UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	rep := &DeepReport{Endpoints: []EndpointResult{
		{
			URL:    "https://example.test/api/items?asp.net_sessionid=labsecretone&mfa_token=labsecrettwo&page=2",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL:    "https://example.test/api/items?password_reset_token=labsecretthree&remember_me_token=labsecretfour",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL:    "https://example.test/api/items?email_verification_token=labsecretfive",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL:    "https://example.test/api/items;v=2;asp.net_sessionid=labsecretsix",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			// Non-credential naam redact nahi waisa hi:
			// password_reset_id public id, mfa_type aur
			// remember_me flag resource data hain.
			URL:    "https://example.test/api/items?password_reset_id=publicreset&mfa_type=totp&remember_me=true&page=2",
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
		"https://example.test/api/items?asp.net_sessionid=REDACTED&mfa_token=REDACTED&page=2":                true,
		"https://example.test/api/items?password_reset_token=REDACTED&remember_me_token=REDACTED":            true,
		"https://example.test/api/items?email_verification_token=REDACTED":                                   true,
		"https://example.test/api/items;v=2;asp.net_sessionid=REDACTED":                                      true,
		"https://example.test/api/items?password_reset_id=publicreset&mfa_type=totp&remember_me=true&page=2": true,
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

func TestNext50EmptyErrnoRetcodeShapes(t *testing.T) {
	for _, body := range []string{
		`{"errno":0,"data":null}`,
		`{"retcode":0,"success":true}`,
		`{"errno":0,"errors":[],"data":[]}`,
		`{"error":false,"data":null}`,
		`{"error":false,"success":true}`,
		`{"errno":0,"code":200,"data":[]}`,
		`{"retcode":0,"status":"ok","meta":{"total":0}}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("errno/retcode empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"errno":0}`,
		`{"retcode":0}`,
		`{"error":false}`,
		`{"errno":404,"data":null}`,
		`{"errno":"0","data":null}`,
		`{"retcode":40001,"data":null}`,
		`{"error":true,"data":null}`,
		`{"errno":0,"data":[{"id":5}]}`,
		`{"error":false,"id":5}`,
		`{"code":0,"errno":0}`,
		`{"errno":0,"message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"errno":0,"data":null}`}) {
		t.Errorf("non-2xx errno body wrongly empty-success")
	}
}

// Owner errno-empty, cross error-false-empty, guest
// denied: named uncertain-empty-body, leak nahi,
// candidate nahi — status/error-absence alone kabhi leak
// nahi.
func TestNext50ClassifyErrnoUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"errno":0,"data":null}`}
	cross := &core.Result{Status: 200, Body: `{"error":false,"data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("errno pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner retcode-empty, cross refused: enforced evidence.
func TestNext50ClassifyRetcodeCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"retcode":0,"success":true}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("retcode refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner errno-empty, cross body me seeded marker, guest
// saaf: signal-1 leak (marker oracle, error-absence
// nahi); reconfirm ab bhi candidate gate hai.
func TestNext50ClassifyErrnoCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"errno":0,"data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("errno marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}
