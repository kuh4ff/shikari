package share_link

// NEXT38 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw token
// kabhi nahi): extraction-named query presentation parity
// (?link_token= write surface), edit-surface POST 204
// acceptance parity, clean-link POST control (pass and
// fail). Bina approve write ran 0.

import (
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

// Every query name link extraction recognises must have a
// replay/write presentation under that exact name.
func TestNext38ShareQueryPresentationParity(t *testing.T) {
	presented := map[string]bool{}
	for _, pres := range tokenPresentations {
		u, _ := pres.apply("http://127.0.0.1/api/chats", "labtokenvalue")
		if strings.Contains(u, "labtokenvalue") {
			presented[u] = true
		}
	}
	for _, param := range shareQueryParams {
		found := false
		for u := range presented {
			if strings.Contains(u, param+"=labtokenvalue") {
				found = true
			}
		}
		if !found {
			t.Errorf("extraction query param %q has no token presentation", param)
		}
	}
	// NEXT39: 13 -> 17 (header:share-token, auth:token,
	// cookie:link_token, cookie:linkToken appended).
	// NEXT40: 17 -> 20 (header:x-auth-token,
	// query:access_token, query:auth_token appended).
	// NEXT41: 20 -> 23, NEXT42: 23 -> 26 (cookie:auth_token,
	// header:x-api-key, auth:basic appended; cookie:access_token,
	// header:x-access-token, auth:apikey appended).
	if got := len(writePresentations()); got != 230 {
		t.Errorf("write presentations=%d want 230 (NEXT47: 38 -> 41 PHPSESSID/x-token/session)", got)
	}
}

// ?link_token=-only API write surface: 1 High naming
// query:link_token; bina approve ran 0.
func TestNext38ShareAPIWriteLinkTokenVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("link_token") == "labcreeptoken" {
				_, _ = w.Write([]byte(`{"id":102,"updated":true}`))
				return
			}
			w.WriteHeader(401)
		default:
			w.WriteHeader(401)
		}
	}
	eps := []discovery.Endpoint{
		{Path: "/share/labcreeptoken"}, {Path: "/share/labcleantoken"},
		{Method: "PATCH", Path: "/api/chats/102"},
	}
	_, rep := next35Run(t, handler, Options{}, eps...)
	if rep.WriteProbesRan != 0 || writes != 0 {
		t.Fatalf("bina approve write ran=%d writes=%d want 0/0", rep.WriteProbesRan, writes)
	}
	cands, rep := next35Run(t, handler, Options{ApproveWrite: true}, eps...)
	if rep.Candidates != 1 || rep.HighConfidence != 1 {
		t.Fatalf("link_token api-write candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via query:link_token presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") {
		t.Errorf("link_token proof: %s", cands[0].Proof)
	}
}

// Edit POST answers 204 (empty success) via bearer only,
// clean-link POST control refused: proven write, High,
// signal names HTTP 204 + clean POST control.
func TestNext38ShareEditSurface204CleanPostControl(t *testing.T) {
	var posts int
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts++
			if r.URL.Path == "/share/labcreeptoken/settings" &&
				r.Header.Get("Authorization") == "Bearer labcreeptoken" {
				w.WriteHeader(204)
				return
			}
			w.WriteHeader(403)
			return
		}
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/share/labcreeptoken/settings":
			_, _ = w.Write([]byte(`{"chatId":101,"can_manage":true}`))
		default:
			w.WriteHeader(403)
		}
	}
	eps := []discovery.Endpoint{
		{Path: "/share/labcreeptoken"}, {Path: "/share/labcleantoken"},
	}
	_, rep := next35Run(t, handler, Options{}, eps...)
	if rep.WriteProbesRan != 0 || posts != 0 {
		t.Fatalf("bina approve write ran=%d posts=%d want 0/0", rep.WriteProbesRan, posts)
	}
	cands, rep := next35Run(t, handler, Options{ApproveWrite: true}, eps...)
	if rep.Candidates != 1 || rep.HighConfidence != 1 {
		t.Fatalf("204 edit candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "via bearer presentation -> HTTP 204") ||
		!strings.Contains(cands[0].Proof, "clean-link POST control via bearer -> HTTP 403") ||
		!strings.Contains(cands[0].Proof, "control:pass") {
		t.Errorf("204 edit proof: %s", cands[0].Proof)
	}
	// header/cookie/query refused, bearer accepted, +1 clean POST.
	if rep.WriteProbesRan != 5 || posts != 5 {
		t.Errorf("edit write probes ran=%d posts=%d want 5/5", rep.WriteProbesRan, posts)
	}
}

// Clean link POSTs the same surface successfully too:
// normal behaviour — candidate stays needs-review, High 0,
// control fail named (GET control alone would have passed).
func TestNext38ShareEditSurfaceCleanPostAlsoWrites(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			if strings.HasSuffix(r.URL.Path, "/settings") &&
				strings.HasPrefix(r.Header.Get("Authorization"), "Bearer lab") {
				w.WriteHeader(204)
				return
			}
			w.WriteHeader(403)
			return
		}
		switch r.URL.Path {
		case "/share/labcreeptoken", "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case "/share/labcreeptoken/settings":
			_, _ = w.Write([]byte(`{"chatId":101,"can_manage":true}`))
		default:
			w.WriteHeader(403)
		}
	}
	cands, rep := next35Run(t, handler, Options{ApproveWrite: true},
		discovery.Endpoint{Path: "/share/labcreeptoken"},
		discovery.Endpoint{Path: "/share/labcleantoken"})
	if rep.Candidates != 1 || rep.HighConfidence != 0 || rep.NeedsReview != 1 {
		t.Fatalf("clean-posts-too candidates=%d high=%d review=%d want 1/0/1 %+v",
			rep.Candidates, rep.HighConfidence, rep.NeedsReview, cands)
	}
	if !strings.Contains(cands[0].Proof, "control:fail") ||
		!strings.Contains(cands[0].Proof, "also POSTs editable") {
		t.Errorf("clean-posts-too proof: %s", cands[0].Proof)
	}
}
