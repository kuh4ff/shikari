package domclobbering

import (
	"net/http"
	"net/http/httptest"
	"strings"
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

func TestFindClobberPaths(t *testing.T) {
	cases := []struct {
		name  string
		chunk string
		want  int
	}{
		{"id shadows window.config", `var c = window.config; document.body.innerHTML = '<div id="config"></div>';`, 1},
		{"name shadows window.utils", `window.utils.doThing(); '<form name="utils"></form>';`, 1},
		{"window prop used, no element", `var c = window.config;`, 0},
		{"element present, prop unused", `'<div id="config"></div>'; var x = 1;`, 0},
		{"non-shadowable prop is a miss", `var l = window.location; '<div id="location"></div>';`, 0},
		// Baseline-contains-signal: the string "config" appears as a
		// plain word and as an id, but window.config is never used.
		{"id present, window prop never used", `const config = {a:1}; '<div id="config"></div>';`, 0},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := findClobberPaths(tc.chunk); len(got) != tc.want {
				t.Fatalf("got %d paths (%v), want %d", len(got), got, tc.want)
			}
		})
	}
}

func TestRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`var c = window.config; document.body.innerHTML = '<div id="config"></div>';`))
	})
	mux.HandleFunc("/clean.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`var c = window.config; var x = 1;`))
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
	if got[0].ID != "EV-BC12-001" || got[0].Module != "bc_dom-clobbering" {
		t.Fatalf("bad candidate identity: %+v", got[0])
	}
	if got[0].Severity != "Low" || !strings.Contains(got[0].Proof, "window.config") {
		t.Fatalf("wrong severity or proof: %+v", got[0])
	}
	ok, why := (Hunter{}).Reconfirm(c, got[0])
	if !ok {
		t.Fatalf("want reconfirm true, got false (%s)", why)
	}
}
