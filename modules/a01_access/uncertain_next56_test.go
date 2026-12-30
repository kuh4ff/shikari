package a01_access

// NEXT56 uncertain/body honesty (unit, seeded records
// only): (1) x-visitor-token (NEXT56 presentation naam),
// __Secure-authjs.session-token, x-anonymous-token,
// share_secret aur link_secret credential naam row URL
// me verbatim chhapte the. Ab value REDACTED, naam
// verbatim, canonical-exact match hi (guest_id /
// visitor_id / anonymous_id / link_id public id redact
// nahi waisa hi). (2) msg/errmsg ack parivar strict
// shart ke saath: sirf khaali/ok/success/done string,
// wrapper/ack sibling ke saath hi (akele empty nahi;
// created/error/numeric non-empty). Uncertain candidate
// nahi, status alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext56UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?x-visitor-token=labsecretvalue"),
		mk("https://example.test/api/items?__Secure-authjs.session-token=labsecretvalue"),
		mk("https://example.test/api/items?x-anonymous-token=labsecretvalue"),
		mk("https://example.test/api/items?share_secret=labsecretvalue"),
		mk("https://example.test/api/items?link_secret=labsecretvalue"),
		mk("https://example.test/api/items;v=2;x-visitor-token=labsecretvalue"),
		mk("https://example.test/api/items?guest_id=publicguest&visitor_id=publicvisitor&anonymous_id=publicanon&link_id=publiclink&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 7 || len(rep.UncertainRows) != 7 {
		t.Fatalf("uncertain distinct=%d rows=%d want 7/7 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?x-visitor-token=REDACTED":                                                                        true,
		"https://example.test/api/items?__Secure-authjs.session-token=REDACTED":                                                          true,
		"https://example.test/api/items?x-anonymous-token=REDACTED":                                                                      true,
		"https://example.test/api/items?share_secret=REDACTED":                                                                           true,
		"https://example.test/api/items?link_secret=REDACTED":                                                                            true,
		"https://example.test/api/items;v=2;x-visitor-token=REDACTED":                                                                    true,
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

func TestNext56EmptyMsgErrmsgShapes(t *testing.T) {
	for _, body := range []string{
		`{"msg":"ok","data":[]}`,
		`{"msg":"success","success":true}`,
		`{"errmsg":"ok","errcode":0,"data":null}`,
		`{"err_msg":"","data":null}`,
		`{"error_msg":"done","data":[]}`,
		`{"msg":"","data":null}`,
		`{"code":0,"msg":"ok","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("msg/errmsg empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"msg":"ok"}`,
		`{"errmsg":"ok"}`,
		`{"err_msg":""}`,
		`{"msg":"created","data":null}`,
		`{"errmsg":"created","data":null}`,
		`{"error_msg":"forbidden","data":null}`,
		`{"msg":200,"data":null}`,
		`{"msg":"ok","id":5,"data":null}`,
		`{"msg":"ok","data":[{"id":5}]}`,
		`{"err_msg":"ok","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"msg":"ok","data":[]}`}) {
		t.Errorf("non-2xx msg body wrongly empty-success")
	}
}

// Owner msg-empty, cross errmsg-empty, guest denied:
// named uncertain-empty-body, leak nahi, candidate
// nahi — status alone kabhi leak nahi.
func TestNext56ClassifyMsgUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"msg":"ok","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"errmsg":"ok","errcode":0,"data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("msg pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner msg-empty, cross refused: enforced.
func TestNext56ClassifyMsgCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"msg":"ok","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("msg refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner errmsg-empty, cross body me seeded marker,
// guest saaf: signal-1 leak (marker oracle, ack nahi);
// reconfirm ab bhi candidate gate hai.
func TestNext56ClassifyErrmsgCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"errmsg":"ok","errcode":0,"data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("errmsg marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}
