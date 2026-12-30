package a01_access

// NEXT58 uncertain/body honesty (unit, seeded records
// only): (1) x-share-secret / x-link-secret / x-guest-key
// / x-guest-secret / x-visitor-secret header-naam
// query/matrix roop me credential naam row URL me
// verbatim chhapte the (bare share/link/guest/visitor
// secret NEXT56-57 se hai, x-prefixed roop baki tha).
// Ab value REDACTED, naam verbatim, canonical-exact
// match hi (share_id / link_id / guest_id / visitor_id
// public id redact nahi waisa hi). (2) ret_msg/result_msg
// ack parivar (NEXT57 named baki) message wala hi strict
// niyam: sirf khaali/ok/success/done string, wrapper/ack
// sibling ke saath hi (akele empty nahi; created/error/
// numeric non-empty). Uncertain candidate nahi, status
// alone leak kabhi nahi.

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestNext58UncertainCredentialShapes(t *testing.T) {
	base := PairResult{A: "test-a", B: "test-b", Verdict: "uncertain",
		Control: controlUncertainEmptyBody, ObjectID: "42",
		ABase: 204, BCross: 204,
		Note: "owner and cross empty success - named uncertain"}
	mk := func(u string) EndpointResult {
		return EndpointResult{URL: u, Method: "POST", Kind: "body-id",
			Pairs: []PairResult{base}}
	}
	rep := &DeepReport{Endpoints: []EndpointResult{
		mk("https://example.test/api/items?x-share-secret=labsecretvalue"),
		mk("https://example.test/api/items?x-link-secret=labsecretvalue"),
		mk("https://example.test/api/items?x-guest-key=labsecretvalue"),
		mk("https://example.test/api/items?x-guest-secret=labsecretvalue"),
		mk("https://example.test/api/items?x-visitor-secret=labsecretvalue"),
		mk("https://example.test/api/items;v=2;x-guest-key=labsecretvalue"),
		mk("https://example.test/api/items?share_id=publicshare&link_id=publiclink&guest_id=publicguest&visitor_id=publicvisitor&page=2"),
	}}
	summarizeUncertain(rep)
	if rep.Uncertain != 7 || len(rep.UncertainRows) != 7 {
		t.Fatalf("uncertain distinct=%d rows=%d want 7/7 (%+v)",
			rep.Uncertain, len(rep.UncertainRows), rep.UncertainRows)
	}
	wantURLs := map[string]bool{
		"https://example.test/api/items?x-share-secret=REDACTED":                                                                      true,
		"https://example.test/api/items?x-link-secret=REDACTED":                                                                       true,
		"https://example.test/api/items?x-guest-key=REDACTED":                                                                         true,
		"https://example.test/api/items?x-guest-secret=REDACTED":                                                                      true,
		"https://example.test/api/items?x-visitor-secret=REDACTED":                                                                    true,
		"https://example.test/api/items;v=2;x-guest-key=REDACTED":                                                                     true,
		"https://example.test/api/items?share_id=publicshare&link_id=publiclink&guest_id=publicguest&visitor_id=publicvisitor&page=2": true,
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

func TestNext58EmptyRetResultMsgShapes(t *testing.T) {
	for _, body := range []string{
		`{"ret_msg":"ok","data":[]}`,
		`{"ret_msg":"success","success":true}`,
		`{"result_msg":"ok","result_code":0,"data":null}`,
		`{"result_msg":"","data":null}`,
		`{"retMsg":"done","data":[]}`,
		`{"resultMsg":"","data":null}`,
		`{"code":0,"ret_msg":"ok","data":null}`,
	} {
		if !isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("ret/result msg empty body not empty-success: %s", body)
		}
	}
	for _, body := range []string{
		`{"ret_msg":"ok"}`,
		`{"result_msg":"ok"}`,
		`{"resultMsg":""}`,
		`{"ret_msg":"created","data":null}`,
		`{"result_msg":"created","data":null}`,
		`{"ret_msg":"forbidden","data":null}`,
		`{"ret_msg":200,"data":null}`,
		`{"ret_msg":"ok","id":5,"data":null}`,
		`{"result_msg":"ok","data":[{"id":5}]}`,
		`{"ret_msg":"ok","message":"created","data":null}`,
	} {
		if isEmptySuccess(&core.Result{Status: 200, Body: body}) {
			t.Errorf("data-bearing body wrongly empty-success: %s", body)
		}
	}
	if isEmptySuccess(&core.Result{Status: 403, Body: `{"ret_msg":"ok","data":[]}`}) {
		t.Errorf("non-2xx ret_msg body wrongly empty-success")
	}
}

// Owner ret_msg-empty, cross result_msg-empty, guest
// denied: named uncertain-empty-body, leak nahi.
func TestNext58ClassifyRetMsgUncertain(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"ret_msg":"ok","data":[]}`}
	cross := &core.Result{Status: 200, Body: `{"result_msg":"ok","result_code":0,"data":null}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "uncertain" || pr.Control != controlUncertainEmptyBody {
		t.Fatalf("ret_msg pair verdict=%q control=%q leak=%v want uncertain/%s/false (%s)",
			pr.Verdict, pr.Control, pr.Leak, controlUncertainEmptyBody, pr.Note)
	}
}

// Owner ret_msg-empty, cross refused: enforced.
func TestNext58ClassifyRetMsgCrossRefusedEnforced(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 403}
	base := &core.Result{Status: 200, Body: `{"ret_msg":"ok","data":[]}`}
	cross := &core.Result{Status: 403, Body: `{"error":"forbidden"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if pr.Leak || pr.Verdict != "enforced" {
		t.Fatalf("ret_msg refused verdict=%q leak=%v want enforced/false (%s)",
			pr.Verdict, pr.Leak, pr.Note)
	}
}

// Owner result_msg-empty, cross body me seeded marker,
// guest saaf: signal-1 leak; reconfirm candidate gate.
func TestNext58ClassifyResultMsgCrossMarkerSignal(t *testing.T) {
	pr := PairResult{A: "test-a", B: "test-b", ABase: 200, BCross: 200}
	base := &core.Result{Status: 200, Body: `{"result_msg":"ok","result_code":0,"data":null}`}
	cross := &core.Result{Status: 200, Body: `{"id":42,"title":"seeded-marker"}`}
	classifyEmptyBaseline(&pr, "GET", base, cross, 401, "", []string{"seeded-marker"})
	if !pr.Leak || !pr.MarkerHit {
		t.Fatalf("result_msg marker leak=%v marker=%v want true/true (%s)",
			pr.Leak, pr.MarkerHit, pr.Note)
	}
}
