package domredirect

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestDetectDOMRedirect(t *testing.T) {
	hit := "window.location.href = new URLSearchParams(location.search).get(\"next\");"
	if len(detectDOMRedirect(hit)) != 1 {
		t.Errorf("want 1 hit, got %v", detectDOMRedirect(hit))
	}
	safe := "window.location.href = \"/dashboard\";"
	if len(detectDOMRedirect(safe)) != 0 {
		t.Errorf("want 0 hits for constant assignment, got %v", detectDOMRedirect(safe))
	}
	if len(detectDOMRedirect("console.log(location.search);")) != 0 {
		t.Error("want 0 hits for read-only URL input use")
	}
}

func TestHunterRun(t *testing.T) {
	chunk := "window.location.href = new URLSearchParams(location.search).get(\"next\");\n"
	clean := "console.log(\"clean\");\n"
	mux := http.NewServeMux()
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(chunk))
	})
	mux.HandleFunc("/static/clean.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(clean))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/static/app.js", URL: srv.URL + "/static/app.js"},
		{Method: "GET", Path: "/static/clean.js", URL: srv.URL + "/static/clean.js"},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "psw_dom-open-redirect" || cd.Severity != "Info" || cd.ID != "EV-PSW09-001" {
		t.Fatalf("bad candidate: %+v", cd)
	}
}
