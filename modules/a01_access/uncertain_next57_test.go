package a01_access

// NEXT57 uncertain/body honesty (unit, seeded records
// only): (1) x-visitor-key / x-anonymous-key header-naam
// query/matrix roop me aur guest_secret / visitor_secret
// / anonymous_secret credential naam row URL me verbatim
// chhapte the (share/link secret parivar NEXT56 se hai,
// guest/visitor/anonymous secret baki tha). Ab value
// REDACTED, naam verbatim, canonical-exact match hi
// (guest_id / visitor_id / anonymous_id / link_id public
// id redact nahi waisa hi). (2) return_msg/resp_msg ack
// parivar (NEXT56 named baki) message wala hi strict
// niyam: sirf khaali/ok/success/done string, wrapper/ack
// sibling ke saath hi (akele empty nahi; created/error/
// numeric non-empty). Uncertain candidate nahi, status
// alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext57UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?x-visitor-key=labsecretvalue"),
		mk("https://example.test/api/items?x-anonymous-key=labsecretvalue"),
		mk("https://example.test/api/items?guest_secret=labsecretvalue"),
		mk("https://example.test/api/items?visitor_secret=labsecretvalue"),
		mk("https://example.test/api/items?anonymous_secret=labsecretvalue"),
		mk("https://example.test/api/items;v=2;x-anonymous-key=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&anonymous_id=publicanon&link_id=publiclink&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 7 || len(rep.UncertainRows) != 7 {
		t.Fatalf("uncertain distinct=%d rows=%d want 7/7 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?x-visitor-key=REDACTED":                                                                          true,
		"https://example.test/api/items?x-anonymous-key=REDACTED":                                                                        true,
		"https://example.test/api/items?guest_secret=REDACTED":                                                                           true,
		"https://example.test/api/items?visitor_secret=REDACTED":                                                                         true,
		"https://example.test/api/items?anonymous_secret=REDACTED":                                                                       true,
		"https://example.test/api/items;v=2;x-anonymous-key=REDACTED":                                                                    true,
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

func TestNext57EmptyReturnRespMsgShapes(t *testing.T) {
	for _, body := range []string{
		`{"return_msg":"ok","data":[]}`,
		`{"return_msg":"success","success":true}`,
		`{"resp_msg":"ok","resp_code":0,"data":null}`,
		`{"response_msg":"","data":null}`,
		`{"returnMsg":"done","data":[]}`,
		`{"respMsg":"","data":null}`,
		`{"code":0,"return_msg":"ok","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("return/resp msg empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"return_msg":"ok"}`,
		`{"resp_msg":"ok"}`,
		`{"response_msg":""}`,
		`{"return_msg":"created","data":null}`,
		`{"resp_msg":"created","data":null}`,
		`{"response_msg":"forbidden","data":null}`,
		`{"return_msg":200,"data":null}`,
		`{"return_msg":"ok","id":5,"data":null}`,
		`{"resp_msg":"ok","data":[{"id":5}]}`,
		`{"return_msg":"ok","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"return_msg":"ok","data":[]}`}) {
		t.Errorf("non-2xx return_msg body wrongly empty-success")
	}
}

// Owner return_msg-empty, cross resp_msg-empty, guest
// denied: named uncertain-empty-body, leak nahi.
func TestNext57ClassifyReturnMsgUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"return_msg":"ok","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"resp_msg":"ok","resp_code":0,"data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("return_msg pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner return_msg-empty, cross refused: enforced.
func TestNext57ClassifyReturnMsgCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"return_msg":"ok","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("return_msg refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner resp_msg-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm candidate gate.
func TestNext57ClassifyRespMsgCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"resp_msg":"ok","resp_code":0,"data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("resp_msg marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}
