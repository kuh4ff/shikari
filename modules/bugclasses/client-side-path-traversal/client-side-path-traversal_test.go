package pathtraversal

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func testClient(t *testing.T) *core.Client {
	t.Helper()
	s := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100,
	}
	return core.NewClient(s)
}

func TestFindPathTraversalSinks(t *testing.T) {
	cases := []struct {
		name  string
		chunk string
		want  int
	}{
		{"concat of location.search into fetch", `fetch("/api/files/" + location.search);`, 1},
		{"concat of route param into XHR", `xhr.open("GET", "/files/" + params.id);`, 1},
		{"template literal with route param", "fetch(`/api/${route.slug}`);", 1},
		{"encoded param is a miss", `fetch("/api/files/" + encodeURIComponent(location.search));`, 0},
		{"constant URL is a miss", `fetch("/api/files/static");`, 0},
		{"constant concat is a miss", `fetch("/api/" + "files");`, 0},
		// Baseline-contains-signal: the word "location" appears but the
		// URL is a constant — no flow, no sink.
		{"location mentioned, constant URL", `const loc = location.href; fetch("/api/files/static");`, 0},
		{"encodeURI guard is a miss", `fetch("/api/" + encodeURI(query.q));`, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := findPathTraversalSinks(tc.chunk); len(got) != tc.want {
				t.Fatalf("got %d sinks (%v), want %d", len(got), got, tc.want)
			}
		})
	}
}

func TestRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`const q = new URLSearchParams(location.search).get("f"); fetch("/api/files/" + q);`))
	})
	mux.HandleFunc("/clean.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`fetch("/api/files/" + encodeURIComponent(location.search));`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	inv := discovery.Inventory{
		Target: "127.0.0.1",
		Endpoints: []discovery.Endpoint{
			{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js"},
			{Method: "GET", Path: "/clean.js", URL: srv.URL + "/clean.js"},
		},
	}
	c := testClient(t)
	got, _ := Hunter{}.Run(c, inv, c.Scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	if got[0].ID != "EV-BC08-001" || got[0].Module != "bc_client-side-path-traversal" {
		t.Fatalf("bad candidate identity: %+v", got[0])
	}
	// Batch13: static sink is unproven, Info not Low.
	if got[0].Severity != "Info" || got[0].URL != srv.URL+"/app.js" {
		t.Fatalf("clean chunk flagged or wrong URL: %+v", got[0])
	}
	ok, why := (Hunter{}).Reconfirm(c, got[0])
	if !ok {
		t.Fatalf("want reconfirm true, got false (%s)", why)
	}
}
