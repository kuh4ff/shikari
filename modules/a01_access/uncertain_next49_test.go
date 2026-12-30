package a01_access

// NEXT49 uncertain/body honesty (unit, seeded records
// only): (1) CodeIgniter ci_session, bare sess, Devise
// unlock_token, invitation_token, magic_link_token
// credential naam row URL me verbatim chhapte the. Ab
// value REDACTED, naam verbatim, canonical-exact match hi
// (invitation_id / device_id public id hain, sess_type /
// bare ci redact nahi waisa hi). (2) error-envelope empty
// shape ({"error":null,"data":null},
// {"errors":[],"data":[]}, {"error_code":0,"data":null},
// {"errcode":0,"success":true}) empty-success nahi padhta
// tha — object data bilkul nahi, sirf error-absence ack
// hai. Strict: error sirf null/khaali/[], errors sirf [],
// error_code/errcode sirf numeric 0 aur sirf wrapper/ack
// ke saath (akele {"error_code":0} empty nahi, meta/code
// wala hi niyam); error string, errors me entry, code
// 404/string, data-bearing shape non-empty waisi hi.
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext49UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	rep := &DeepReport{Endpoints: []EndpointResult{
		{
			URL:    "https://example.test/api/items?ci_session=labsecretone&sess=labsecrettwo&page=2",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL:    "https://example.test/api/items?unlock_token=labsecretthree&invitation_token=labsecretfour",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL:    "https://example.test/api/items?magic_link_token=labsecretfive",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			URL:    "https://example.test/api/items;v=2;ci_session=labsecretsix",
			Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base},
		},
		{
			// Non-credential naam redact nahi waisa hi:
			// invitation_id/device_id public id hain.
			URL:    "https://example.test/api/items?invitation_id=publicinvite&device_id=publicdevice&sess_type=web&ci=publicci&page=2",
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
		"https://example.test/api/items?ci_session=REDACTED&sess=REDACTED&page=2":                                           true,
		"https://example.test/api/items?unlock_token=REDACTED&invitation_token=REDACTED":                                    true,
		"https://example.test/api/items?magic_link_token=REDACTED":                                                          true,
		"https://example.test/api/items;v=2;ci_session=REDACTED":                                                            true,
		"https://example.test/api/items?invitation_id=publicinvite&device_id=publicdevice&sess_type=web&ci=publicci&page=2": true,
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

func TestNext49EmptyErrorEnvelopeShapes(t *testing.T) {
	for _, body := range []string{
		`{"error":null,"data":null}`,
		`{"error":"","data":[]}`,
		`{"errors":[],"data":[]}`,
		`{"error":[],"success":true}`,
		`{"error_code":0,"data":null}`,
		`{"errcode":0,"success":true}`,
		`{"error":null,"code":200,"data":[]}`,
		`{"errors":[],"status":"ok","meta":{"total":0}}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("error-envelope empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"error":null}`,
		`{"error_code":0}`,
		`{"errcode":0}`,
		`{"error":"not found","data":null}`,
		`{"errors":["bad"],"data":null}`,
		`{"error":{"code":404},"data":null}`,
		// NEXT50: error:false+wrapper ab empty hai, isliye ye shape yahan nahi.
		`{"error_code":404,"data":null}`,
		`{"error_code":"0","data":null}`,
		`{"errcode":40001,"data":null}`,
		`{"error":null,"data":[{"id":5}]}`,
		`{"error":null,"id":5}`,
		`{"code":0,"error":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"error":null,"data":null}`}) {
		t.Errorf("non-2xx error-envelope wrongly empty-success")
	}
}

// Owner error-envelope-empty, cross status-done, guest
// denied: named uncertain-empty-body, leak nahi,
// candidate nahi — status/error-absence alone kabhi leak
// nahi.
func TestNext49ClassifyErrorEnvelopeUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"error":null,"data":null}`}
	cross := &core.Result{Status: 200, Body: `{"errcode":0,"success":true}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("error-envelope pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner error-envelope-empty, cross refused: enforced
// evidence.
func TestNext49ClassifyErrorEnvelopeCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"errors":[],"data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("error-envelope refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner error-envelope-empty, cross body me seeded
// marker, guest saaf: signal-1 leak (marker oracle,
// error-absence nahi); reconfirm ab bhi candidate gate
// hai.
func TestNext49ClassifyErrorEnvelopeCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"error_code":0,"data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("error-envelope marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}
