package a01_access

// NEXT54 uncertain/body honesty (unit, seeded records
// only): (1) x-link-key, link_key, guest_token,
// visitor_token, anonymous_token credential naam row URL
// me verbatim chhapte the. Ab value REDACTED, naam
// verbatim, canonical-exact match hi (guest_id /
// visitor_id / anonymous_id / link_id public id redact
// nahi waisa hi). (2) NEXT53 named baki respCode /
// response_code ack parivar strict shart ke saath: sirf
// numeric 200/0 aur wrapper/ack sibling ke saath (akele
// respCode empty nahi; 201/404/string non-empty).
// Uncertain candidate nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext54UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?x-link-key=labsecretvalue"),
		mk("https://example.test/api/items?link_key=labsecretvalue"),
		mk("https://example.test/api/items?guest_token=labsecretvalue"),
		mk("https://example.test/api/items?visitor_token=labsecretvalue"),
		mk("https://example.test/api/items?anonymous_token=labsecretvalue"),
		mk("https://example.test/api/items;v=2;x-link-key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&anonymous_id=publicanon&link_id=publiclink&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 7 || len(rep.UncertainRows) != 7 {
		t.Fatalf("uncertain distinct=%d rows=%d want 7/7 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?x-link-key=REDACTED":                                                                             true,
		"https://example.test/api/items?link_key=REDACTED":                                                                               true,
		"https://example.test/api/items?guest_token=REDACTED":                                                                            true,
		"https://example.test/api/items?visitor_token=REDACTED":                                                                          true,
		"https://example.test/api/items?anonymous_token=REDACTED":                                                                        true,
		"https://example.test/api/items;v=2;x-link-key=REDACTED":                                                                         true,
		"https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&anonymous_id=publicanon&link_id=publiclink&page=2": true,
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

func TestNext54EmptyRespCodeShapes(t *testing.T) {
	for _, body := range []string{
		`{"respCode":200,"data":[]}`,
		`{"respCode":0,"success":true}`,
		`{"resp_code":200,"data":null}`,
		`{"response_code":0,"data":null}`,
		`{"responseCode":200,"data":null}`,
		`{"respCode":200,"response_code":0,"data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("respCode empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"respCode":200}`,
		`{"resp_code":0}`,
		`{"response_code":0}`,
		`{"respCode":200,"response_code":0}`,
		`{"respCode":201,"data":null}`,
		`{"respCode":404,"data":null}`,
		`{"respCode":"200","data":null}`,
		`{"response_code":201,"data":null}`,
		`{"response_code":404,"data":null}`,
		`{"responseCode":"0","data":null}`,
		`{"respCode":200,"message":"created","data":null}`,
		`{"respCode":200,"id":5,"data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"respCode":200,"data":[]}`}) {
		t.Errorf("non-2xx respCode body wrongly empty-success")
	}
}

// Owner respCode-empty, cross response_code-empty, guest
// denied: named uncertain-empty-body, leak nahi,
// candidate nahi — status alone kabhi leak nahi.
func TestNext54ClassifyRespCodeUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"respCode":200,"data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"response_code":0,"data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("respCode pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner respCode-empty, cross refused: enforced.
func TestNext54ClassifyRespCodeCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"respCode":200,"data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("respCode refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner response_code-empty, cross body me seeded
// marker, guest saaf: signal-1 leak (marker oracle, ack
// nahi); reconfirm ab bhi candidate gate hai.
func TestNext54ClassifyResponseCodeCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"response_code":0,"data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("response_code marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}
