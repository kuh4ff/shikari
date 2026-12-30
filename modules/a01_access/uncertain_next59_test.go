package a01_access

// NEXT59 uncertain/body honesty (unit, seeded records
// only): (1) x-anonymous-secret / x-share-key /
// x-share-link header-naam query/matrix roop me
// credential naam row URL me verbatim chhapte the
// (x-anonymous-token/key NEXT56-57 se hai par secret
// roop baki tha; x-share-key/x-share-link presentation
// naam hain par credential naam list me nahi the —
// NEXT58 named baki ka sachha hissa; x-anonymous-token
// pehle se tha, dobara nahi liya). Ab value REDACTED,
// naam verbatim, canonical-exact match hi (share_id /
// anonymous_id public id redact nahi waisa hi).
// (2) error_message/err_message ack parivar (NEXT58
// named baki err_msg ke bache roop) message wala hi
// strict niyam: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty). Uncertain candidate
// nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext59UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?x-anonymous-secret=labsecretvalue"),
		mk("https://example.test/api/items?x-share-key=labsecretvalue"),
		mk("https://example.test/api/items?x-share-link=labsecretvalue"),
		mk("https://example.test/api/items;v=2;x-anonymous-secret=labsecretvalue"),
		mk("https://example.test/api/items?share_id=publicshare&anonymous_id=publicanon&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 5 || len(rep.UncertainRows) != 5 {
		t.Fatalf("uncertain distinct=%d rows=%d want 5/5 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?x-anonymous-secret=REDACTED":                         true,
		"https://example.test/api/items?x-share-key=REDACTED":                                true,
		"https://example.test/api/items?x-share-link=REDACTED":                               true,
		"https://example.test/api/items;v=2;x-anonymous-secret=REDACTED":                     true,
		"https://example.test/api/items?share_id=publicshare&anonymous_id=publicanon&page=2": true,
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

func TestNext59EmptyErrorMessageShapes(t *testing.T) {
	for _, body := range []string{
		`{"error_message":"","data":[]}`,
		`{"error_message":"ok","success":true}`,
		`{"err_message":"","data":null}`,
		`{"err_message":"success","data":null}`,
		`{"errorMessage":"","data":[]}`,
		`{"errMessage":"done","data":null}`,
		`{"code":0,"error_message":"","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("error/err message empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"error_message":""}`,
		`{"err_message":""}`,
		`{"errorMessage":"ok"}`,
		`{"error_message":"created","data":null}`,
		`{"err_message":"forbidden","data":null}`,
		`{"error_message":"invalid token","data":null}`,
		`{"error_message":200,"data":null}`,
		`{"error_message":"","id":5,"data":null}`,
		`{"err_message":"","data":[{"id":5}]}`,
		`{"error_message":"","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"error_message":"","data":[]}`}) {
		t.Errorf("non-2xx error_message body wrongly empty-success")
	}
}

// Owner error_message-empty, cross err_message-empty,
// guest denied: named uncertain-empty-body, leak nahi.
func TestNext59ClassifyErrorMessageUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"error_message":"","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"err_message":"","data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("error_message pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner error_message-empty, cross refused: enforced.
func TestNext59ClassifyErrorMessageCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"error_message":"","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("error_message refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner err_message-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm candidate gate.
func TestNext59ClassifyErrMessageCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"err_message":"","data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("err_message marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}
