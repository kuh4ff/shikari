package share_link

// NEXT37 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw
// token kabhi nahi): API-write full presentation set
// (query:token-only write surface), edit-surface POST
// variant presentations (bearer-only), share-creation
// form-encoded body variant (415 JSON refusal), auth
// refusal still never retried. Bina approve write ran 0.

import (
	"io"
	"net/http"
	"strings"
	"testing"

	"shikari/discovery"
)

// Query:token-only API write: every earlier presentation
// refused, ?token=<creep> accepted, clean ?token= denied,
// guest denied = 1 High naming query:token.
func TestNext37ShareAPIWriteQueryTokenVariant(t *testing.T) {
	var writes int
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes++
			if r.URL.Query().Get("token") == "labcreeptoken" {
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
		t.Fatalf("query:token api-write candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=api-write-surface") ||
		!strings.Contains(cands[0].Proof, "via query:token presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") {
		t.Errorf("query:token proof: %s", cands[0].Proof)
	}
}

// Bearer-only edit-surface POST: GET /settings marker for
// creep link only, clean refused; POST accepted only with
// Authorization Bearer <creep> (canonical header refused).
// Signal names the bearer presentation; bina approve
// POSTs 0.
func TestNext37ShareEditSurfaceWriteBearerVariant(t *testing.T) {
	var posts int
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.Method == http.MethodPost {
			posts++
			if r.URL.Path == "/share/labcreeptoken/settings" &&
				r.Header.Get("Authorization") == "Bearer labcreeptoken" {
				_, _ = w.Write([]byte(`{"updated":true}`))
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
		t.Fatalf("bearer edit-write candidates=%d high=%d want 1/1 %+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=read-link-edit-surface") ||
		!strings.Contains(cands[0].Proof, "via bearer presentation") ||
		!strings.Contains(cands[0].Proof, "control:pass") {
		t.Errorf("bearer edit-write proof: %s", cands[0].Proof)
	}
	// header, cookie, query refused; bearer accepted = 4,
	// +1 NEXT38 clean-link POST control (refused) = 5.
	if rep.WriteProbesRan != 5 || posts != 5 {
		t.Errorf("edit write probes ran=%d posts=%d want 5/5 (stop at first acceptance + clean POST control)", rep.WriteProbesRan, posts)
	}
}

// Form-only creation row: JSON bodies -> 415, form
// read-only fields + owner session -> extra-scope link
// (candidate names form variant); guest form -> 401
// decided. Bina approve ran 0.
func TestNext37ShareCreationFormVariant(t *testing.T) {
	eps := []discovery.Endpoint{
		{Path: "/share/labcleantoken"},
		{Method: "POST", Path: "/api/chats/101/share"},
	}
	handler := func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		switch {
		case r.URL.Path == "/api/chats/101/share" && r.Method == http.MethodPost:
			if !strings.Contains(r.Header.Get("Content-Type"), "application/x-www-form-urlencoded") {
				w.WriteHeader(415)
				return
			}
			if !strings.Contains(string(body), "access=view") {
				w.WriteHeader(422)
				return
			}
			if strings.Contains(r.Header.Get("Cookie"), "twin-a") {
				_, _ = w.Write([]byte(`{"share_url":"/share/labcreatedtoken"}`))
				return
			}
			w.WriteHeader(401)
		case r.URL.Path == "/share/labcreatedtoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab","drive_items":[{"id":999}]}`))
		case r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		default:
			w.WriteHeader(401)
		}
	}
	_, rep := next35Run(t, handler, Options{}, eps...)
	if rep.WriteProbesRan != 0 {
		t.Fatalf("bina approve creation write ran=%d want 0", rep.WriteProbesRan)
	}
	cands, rep := next35Run(t, handler, Options{ApproveWrite: true}, eps...)
	if rep.Candidates != 1 || rep.HighConfidence != 1 ||
		!strings.Contains(cands[0].Proof, "angle=share-creation-extra-scope") ||
		!strings.Contains(cands[0].Proof, "form-read-only-fields body") {
		t.Fatalf("form creation candidates=%d high=%d %+v", rep.Candidates, rep.HighConfidence, cands)
	}
}

// Auth refusal (401) on the first body is decided: the
// form variant must not turn it into a retry either.
func TestNext37ShareCreationAuthRefusalNoFormRetry(t *testing.T) {
	eps := []discovery.Endpoint{
		{Path: "/share/labcleantoken"},
		{Method: "POST", Path: "/api/chats/101/share"},
	}
	guestSends := 0
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/chats/101/share" && r.Method == http.MethodPost:
			if strings.Contains(r.Header.Get("Cookie"), "twin-a") {
				_, _ = w.Write([]byte(`{"share_url":"/share/labcreatedtoken"}`))
				return
			}
			guestSends++
			w.WriteHeader(401)
		case r.URL.Path == "/share/labcreatedtoken", r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		default:
			w.WriteHeader(401)
		}
	}
	cands, rep := next35Run(t, handler, Options{ApproveWrite: true}, eps...)
	if guestSends != 1 {
		t.Fatalf("guest auth refusal retried: sends=%d want 1", guestSends)
	}
	if rep.Candidates != 0 || len(cands) != 0 {
		t.Fatalf("clean fresh link minted candidate: %+v", cands)
	}
}
