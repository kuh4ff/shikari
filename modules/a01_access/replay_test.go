package a01_access

import (
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func testClient(srv *httptest.Server) *core.Client {
	s := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 50}
	_ = srv
	return core.NewClient(s)
}

// stubServer returns a server modelling /api/user?id=N.
// mode "vuln": any session sees any id's data.
// mode "fixed": a session sees only its own id (1=A, 2=B), else 403.
// mode "generic": every id returns the same 200 template body.
func stubServer(mode string) *httptest.Server {
	owners := map[string]string{"1": "Alice", "2": "Bob"}
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id := r.URL.Query().Get("id")
		cookie := r.Header.Get("Cookie")
		switch mode {
		case "generic":
			w.WriteHeader(200)
			_, _ = w.Write([]byte("generic user page"))
			return
		case "fixed":
			if (cookie == "session-a" && id == "1") || (cookie == "session-b" && id == "2") {
				w.WriteHeader(200)
				_, _ = w.Write([]byte(owners[id]))
				return
			}
			w.WriteHeader(403)
			return
		default: // vuln: any session reads any owner; guest denied
			if cookie != "session-a" && cookie != "session-b" {
				w.WriteHeader(401)
				return
			}
			name, ok := owners[id]
			if !ok {
				w.WriteHeader(404)
				return
			}
			w.WriteHeader(200)
			_, _ = w.Write([]byte(name))
		}
	}))
}

func invFor(srv *httptest.Server) discovery.Inventory {
	return discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/user", URL: srv.URL + "/api/user?id=1",
			Params: []string{"id"}, Source: "crawl"},
	}}
}

func TestReplayFindsVuln(t *testing.T) {
	srv := stubServer("vuln")
	defer srv.Close()
	sessions := []core.Session{{Role: "usera", Cookie: "session-a"}, {Role: "userb", Cookie: "session-b"}}
	got := Replay(testClient(srv), invFor(srv), sessions)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate on vuln stub, got %d: %+v", len(got), got)
	}
	if got[0].CWE != "CWE-639" {
		t.Fatalf("want CWE-639, got %s", got[0].CWE)
	}
}

func TestReplayNoCandidateWhenFixed(t *testing.T) {
	srv := stubServer("fixed")
	defer srv.Close()
	sessions := []core.Session{{Role: "usera", Cookie: "session-a"}, {Role: "userb", Cookie: "session-b"}}
	if got := Replay(testClient(srv), invFor(srv), sessions); len(got) != 0 {
		t.Fatalf("want 0 candidates on fixed stub, got %+v", got)
	}
}

func TestReplayRejectsGeneric200(t *testing.T) {
	srv := stubServer("generic")
	defer srv.Close()
	sessions := []core.Session{{Role: "usera", Cookie: "session-a"}, {Role: "userb", Cookie: "session-b"}}
	if got := Replay(testClient(srv), invFor(srv), sessions); len(got) != 0 {
		t.Fatalf("want 0 candidates on generic-200 stub, got %+v", got)
	}
}

func TestReplayNeedsTwoSessions(t *testing.T) {
	srv := stubServer("vuln")
	defer srv.Close()
	if got := Replay(testClient(srv), invFor(srv), []core.Session{{Role: "usera", Cookie: "session-a"}}); len(got) != 0 {
		t.Fatalf("want 0 candidates with one session, got %+v", got)
	}
}

// TestNoGuessedIDControlSent is the P0-1 regression: the deleted
// randomIDURL 999999999 guess must never be requested by Replay,
// DeepReplay or OneAccountReplay — only the harvested own-object
// id (1) may appear in any requested URL (identity-sentinel
// /me-class routes and own-object variants carry no other id).
func TestNoGuessedIDControlSent(t *testing.T) {
	var seen []string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		seen = append(seen, r.URL.String())
		cookie := r.Header.Get("Cookie")
		if cookie != "session-a" && cookie != "session-b" {
			w.WriteHeader(401)
			return
		}
		if r.URL.Query().Get("id") != "1" {
			w.WriteHeader(404)
			return
		}
		w.WriteHeader(200)
		_, _ = w.Write([]byte("Alice"))
	}))
	defer srv.Close()
	sessions := []core.Session{{Role: "usera", Cookie: "session-a"}, {Role: "userb", Cookie: "session-b"}}
	if got := Replay(testClient(srv), invFor(srv), sessions); len(got) != 1 {
		t.Fatalf("want 1 Replay candidate, got %d", len(got))
	}
	if got, _ := DeepReplay(testClient(srv), invFor(srv), sessions, "test"); len(got) != 1 {
		t.Fatalf("want 1 DeepReplay candidate, got %d", len(got))
	}
	OneAccountReplay(testClient(srv), invFor(srv), sessions[0], true,
		[]HarvestedObject{{Kind: "numeric-id", Value: "1", Source: "test"}})
	if len(seen) == 0 {
		t.Fatal("no requests recorded — test harness broken")
	}
	// Identity-sentinel routes carry no object id; variant
	// expansion (export/download/print/share/format) reuses
	// the harvested own-object id only. Anything addressing
	// an id other than 1 is a guessed/neighbour probe.
	identity := map[string]bool{"/api/user/me": true, "/api/me": true,
		"/api/auth/me": true, "/api/profile": true, "/me": true}
	for _, u := range seen {
		parsed, err := url.Parse(u)
		if err != nil {
			t.Fatalf("unparseable requested URL %q: %v", u, err)
		}
		if identity[parsed.Path] {
			continue
		}
		if parsed.Query().Get("id") != "1" || strings.Contains(u, "999999999") {
			t.Fatalf("guessed/neighbour id requested: %s (all: %v)", u, seen)
		}
	}
}
