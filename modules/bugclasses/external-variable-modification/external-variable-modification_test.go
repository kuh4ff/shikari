package externalvarmod

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestStaticVarWrites(t *testing.T) {
	cases := []struct {
		name string
		body string
		want int
	}{
		{"window from search", `window.debug = new URLSearchParams(location.search).get("debug");`, 1},
		{"window from href", `window.cfg = location.href.split("?")[1];`, 1},
		{"constant write", `window.version = "1.0.0";`, 0},
		{"clean", `function add(a,b){ return a+b; }`, 0},
		{"local var", `const q = new URLSearchParams(location.search).get("q");`, 0},
	}
	for _, tc := range cases {
		if got := staticVarWrites(tc.body); len(got) != tc.want {
			t.Errorf("%s: want %d, got %v", tc.name, tc.want, got)
		}
	}
}

func TestLiveVarWrite(t *testing.T) {
	if !liveVarWrite(`<script>window.debug="SHIKARI-MARKER";</script>`, spec.Marker) {
		t.Error("want live write detected")
	}
	if liveVarWrite(`<html>SHIKARI-MARKER reflected as plain text</html>`, spec.Marker) {
		t.Error("plain-text reflection is not a variable write")
	}
	if liveVarWrite(`<html>hello</html>`, spec.Marker) {
		t.Error("no marker must not match")
	}
}

func testClient(t *testing.T) *core.Client {
	t.Helper()
	s := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100,
	}
	return core.NewClient(s)
}

func TestRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`window.debug = new URLSearchParams(location.search).get("debug");`))
	})
	mux.HandleFunc("/clean.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`function add(a,b){ return a+b; }`))
	})
	mux.HandleFunc("/page", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("debug") == spec.Marker {
			_, _ = w.Write([]byte(`<script>window.debug="` + spec.Marker + `";</script>`))
			return
		}
		_, _ = w.Write([]byte(`<html>page</html>`))
	})
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html>home</html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js"},
		{Method: "GET", Path: "/clean.js", URL: srv.URL + "/clean.js"},
		{Method: "GET", Path: "/page", URL: srv.URL + "/page"},
	}}
	c := testClient(t)
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	cands, _ := Hunter{}.Run(c, inv, &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}})
	if len(cands) != 2 {
		t.Fatalf("want 2 candidates (static + live), got %+v", cands)
	}
	for _, cd := range cands {
		if cd.Severity != "Low" {
			t.Fatalf("want Low severity, got %+v", cd)
		}
		if strings.Contains(cd.URL, "debug=") {
			ok, _ := (Hunter{}).Reconfirm(c, cd)
			if !ok {
				t.Fatalf("want live reconfirm to reproduce %+v", cd)
			}
		}
	}
}
