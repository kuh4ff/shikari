package share_link

// NEXT35 lab proofs (seeded httptest only; seeded !=
// payable, confirmed real 0, muse.ai NOT PROBED, raw token
// kabhi nahi): structural extra-scope (drive_items novel
// vocabulary), HTML non-JSON extra scope, API-write surface
// approve-gated, share creation guest + fresh-link extra
// scope, reconfirm needs-review bina approve write ran 0.

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func next35Inventory(base string, eps ...discovery.Endpoint) discovery.Inventory {
	inv := discovery.Inventory{Target: "127.0.0.1"}
	for _, ep := range eps {
		ep.Subdomain = "127.0.0.1"
		ep.URL = base + ep.Path
		ep.Protocol = "rest"
		ep.Source = "lab"
		if ep.Method == "" {
			ep.Method = "GET"
		}
		inv.Endpoints = append(inv.Endpoints, ep)
	}
	return inv
}

func next35Run(t *testing.T, handler http.HandlerFunc, opts Options, eps ...discovery.Endpoint) ([]core.Candidate, *Report) {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(handler))
	t.Cleanup(srv.Close)
	c, scope := testClient()
	scope.AllowedMethods = []string{"GET", "HEAD", "POST", "PUT", "PATCH"}
	cands, rep := Run(c, next35Inventory(srv.URL, eps...), scope, twinSessions(), opts)
	for _, cd := range cands {
		for _, raw := range []string{"labcreeptoken", "labcleantoken", "labcreatedtoken", "labguesttoken"} {
			if strings.Contains(cd.URL+cd.Proof+cd.Title, raw) {
				t.Errorf("candidate leaks raw token %q: %s", raw, cd.Proof)
			}
		}
	}
	if rep.AnglesTested != rep.RejectedAngles+rep.Candidates {
		t.Errorf("angles %d != rejected %d + candidates %d (skips=%v)",
			rep.AnglesTested, rep.RejectedAngles, rep.Candidates, rep.Skips)
	}
	return cands, rep
}

// Structural extra scope: drive_items is in no name list;
// shape (id-bearing objects != shared id) catches it.
// messages/shared_files intended scope does not count;
// clean link stays the passing control. Single signal =
// needs-review, High nahi.
func TestNext35ShareStructuralExtraScope(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab","drive_items":[{"id":999,"name":"x"}],"messages":[{"id":1},{"id":2}],"shared_files":[{"id":201}]}`))
		case "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab","messages":[{"id":1}],"shared_files":[{"id":201}]}`))
		default:
			w.WriteHeader(401)
		}
	}
	cands, rep := next35Run(t, handler, Options{},
		discovery.Endpoint{Path: "/share/labcreeptoken"},
		discovery.Endpoint{Path: "/share/labcleantoken"})
	if rep.Candidates != 1 || rep.HighConfidence != 0 || rep.WriteProbesRan != 0 {
		t.Fatalf("candidates=%d high=%d writeRan=%d want 1/0/0", rep.Candidates, rep.HighConfidence, rep.WriteProbesRan)
	}
	if !strings.Contains(cands[0].Proof, "drive_items") || !strings.Contains(cands[0].Proof, "control:pass") {
		t.Errorf("structural proof missing drive_items/control: %s", cands[0].Proof)
	}
	if strings.Contains(cands[0].Proof, "messages") {
		t.Errorf("intended sub-resource counted: %s", cands[0].Proof)
	}
}

// HTML share response linking another object: path recorded,
// query (token-bearing) stripped, clean HTML control passes.
func TestNext35ShareHTMLExtraScope(t *testing.T) {
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/share/labcreeptoken":
			_, _ = w.Write([]byte(`<html><body data-chat-id="101"><h1>Chat 101</h1><a href="/api/chats/102?token=labcreeptoken">other</a></body></html>`))
		case "/share/labcleantoken":
			_, _ = w.Write([]byte(`<html><body data-chat-id="101"><h1>Chat 101</h1><a href="/api/chats/101">self</a></body></html>`))
		default:
			w.WriteHeader(401)
		}
	}
	// Unit: query stripped, self path excluded.
	paths := htmlExtraScopePaths(`<a href="/api/chats/102?token=secret">x</a><a href="/api/chats/101">s</a>`, "101", "")
	if len(paths) != 1 || paths[0] != "/api/chats/102" {
		t.Fatalf("html paths=%v want [/api/chats/102] query stripped", paths)
	}
	cands, rep := next35Run(t, handler, Options{},
		discovery.Endpoint{Path: "/share/labcreeptoken"},
		discovery.Endpoint{Path: "/share/labcleantoken"})
	if rep.Candidates != 1 || rep.WriteProbesRan != 0 {
		t.Fatalf("html extra-scope candidates=%d writeRan=%d want 1/0", rep.Candidates, rep.WriteProbesRan)
	}
	if !strings.Contains(cands[0].Proof, "/api/chats/102") || !strings.Contains(cands[0].Proof, "control:pass") {
		t.Errorf("html proof missing other-object path/control: %s", cands[0].Proof)
	}
}

// API-write surface: PATCH sibling grants only creep token.
// Bina approve write ran 0 + named skip; approve par controls
// denied + write accepted = 1 High.
func TestNext35ShareAPIWriteSurface(t *testing.T) {
	var writes []string
	handler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/share/labcreeptoken" || r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/api/chats/102" && r.Method == http.MethodPatch:
			writes = append(writes, r.Header.Get("X-Share-Token"))
			if r.Header.Get("X-Share-Token") == "labcreeptoken" {
				_, _ = w.Write([]byte(`{"id":102,"updated":true}`))
				return
			}
			w.WriteHeader(401)
		case r.URL.Path == "/api/chats/102":
			w.WriteHeader(401)
		default:
			w.WriteHeader(404)
		}
	}
	eps := []discovery.Endpoint{
		{Path: "/share/labcreeptoken"}, {Path: "/share/labcleantoken"},
		{Method: "PATCH", Path: "/api/chats/102"},
	}
	_, rep := next35Run(t, handler, Options{}, eps...)
	if rep.WriteProbesRan != 0 || len(writes) != 0 {
		t.Fatalf("bina approve write ran=%d writes=%v want 0", rep.WriteProbesRan, writes)
	}
	joined := strings.Join(rep.Skips, " ")
	if !strings.Contains(joined, "API-write surface angle not sent") {
		t.Fatalf("api-write skip not named: %v", rep.Skips)
	}
	cands, rep := next35Run(t, handler, Options{ApproveWrite: true}, eps...)
	// Creep link candidate 1; clean link as creep-subject is
	// refused (its token is the clean control) = rejected.
	if rep.Candidates != 1 || rep.HighConfidence != 1 {
		t.Fatalf("candidates=%d high=%d want 1/1 proofs=%+v", rep.Candidates, rep.HighConfidence, cands)
	}
	if !strings.Contains(cands[0].Proof, "angle=api-write-surface") ||
		!strings.Contains(cands[0].Proof, "control:pass") {
		t.Errorf("api-write proof: %s", cands[0].Proof)
	}
}

// Share creation: guest mints a link (privilege creep) in
// lab A; owner-created fresh link grants extra scope in
// lab B. Bina approve creation write ran 0 named skip.
func TestNext35ShareCreationGuestAndExtraScope(t *testing.T) {
	guestHandler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/chats/101/share" && r.Method == http.MethodPost:
			_, _ = w.Write([]byte(`{"share_url":"/share/labguesttoken"}`))
		case r.URL.Path == "/share/labguesttoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		case r.URL.Path == "/share/labcleantoken":
			_, _ = w.Write([]byte(`{"chatId":101,"title":"lab"}`))
		default:
			w.WriteHeader(401)
		}
	}
	eps := []discovery.Endpoint{
		{Path: "/share/labcleantoken"},
		{Method: "POST", Path: "/api/chats/101/share"},
	}
	_, rep := next35Run(t, guestHandler, Options{}, eps...)
	if rep.WriteProbesRan != 0 || !strings.Contains(strings.Join(rep.Skips, " "), "share-creation angle") {
		t.Fatalf("bina approve creation ran=%d skips=%v", rep.WriteProbesRan, rep.Skips)
	}
	cands, rep := next35Run(t, guestHandler, Options{ApproveWrite: true}, eps...)
	if rep.Candidates != 1 || rep.HighConfidence != 1 ||
		!strings.Contains(cands[0].Proof, "angle=share-creation-guest") {
		t.Fatalf("guest creation candidates=%d high=%d %+v", rep.Candidates, rep.HighConfidence, cands)
	}

	ownerHandler := func(w http.ResponseWriter, r *http.Request) {
		switch {
		case r.URL.Path == "/api/chats/101/share" && r.Method == http.MethodPost:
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
	cands, rep = next35Run(t, ownerHandler, Options{ApproveWrite: true}, eps...)
	if rep.Candidates != 1 || rep.HighConfidence != 1 ||
		!strings.Contains(cands[0].Proof, "angle=share-creation-extra-scope") ||
		!strings.Contains(cands[0].Proof, "drive_items") {
		t.Fatalf("owner creation candidates=%d high=%d %+v", rep.Candidates, rep.HighConfidence, cands)
	}
}

// Reconfirm bina approve: creation/API-write candidate =
// needs-review named, write ran 0 (handler write counter).
func TestNext35ShareReconfirmWriteAngleNeedsReview(t *testing.T) {
	writes := 0
	handler := func(w http.ResponseWriter, r *http.Request) {
		if r.Method != http.MethodGet {
			writes++
		}
		w.WriteHeader(401)
	}
	srv := httptest.NewServer(http.HandlerFunc(handler))
	defer srv.Close()
	c, scope := testClient()
	cd := core.Candidate{Module: Module, URL: srv.URL + "/api/chats/102",
		Proof: "angle=api-write-surface share=sha256:abcd1234 control:pass"}
	ok, reason := Reconfirm(c, next35Inventory(srv.URL), scope, cd)
	if ok || !strings.HasPrefix(reason, "needs-review:") || writes != 0 {
		t.Fatalf("reconfirm bina approve ok=%v reason=%q writes=%d", ok, reason, writes)
	}
}
