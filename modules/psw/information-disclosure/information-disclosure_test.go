package infodisclosure

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestDetectDisclosure(t *testing.T) {
	cases := []struct{ name, body, base, want string }{
		{"hit traceback", "Traceback (most recent call last): File x", "", "traceback (most recent call last)"},
		{"hit stack trace", "Error: stack trace at com.app.Main", "", "stack trace"},
		{"miss clean", `{"results":[]}`, "", ""},
		{"miss baseline has it", "Traceback (most recent call last)", "Traceback (most recent call last)", ""},
		{"miss empty", "", "", ""},
	}
	for _, tc := range cases {
		if got := detectDisclosure(tc.body, tc.base); got != tc.want {
			t.Errorf("%s: want %q, got %q", tc.name, tc.want, got)
		}
	}
}

func TestHunterRun(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/debug", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("Traceback (most recent call last): File \"/app/views.py\", line 42"))
	})
	mux.HandleFunc("/api/status", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`{"status":"ok"}`))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/debug", URL: srv.URL + "/api/debug"},
		{Method: "GET", Path: "/api/status", URL: srv.URL + "/api/status"},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "psw_information-disclosure" || cd.Severity != "Medium" || cd.ID != "EV-PSW04-001" {
		t.Fatalf("bad candidate: %+v", cd)
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cd); !ok {
		t.Fatal("want reconfirm to reproduce the disclosure")
	}
}

// TestStaticChunkNoCandidate (final-test F3): a shipped JS chunk
// containing the Next.js "stack trace" dev-mode hint is framework
// text, not a disclosure — PSW04 must not emit it, and a stale
// candidate on a static URL must not re-confirm.
func TestStaticChunkNoCandidate(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/_next/static/chunks/abc.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(`console.error("To get a more detailed stack trace, start the app in development mode")`))
	})
	mux.HandleFunc("/api/debug", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("Traceback (most recent call last): File \"/app/views.py\", line 42"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/_next/static/chunks/abc.js", URL: srv.URL + "/_next/static/chunks/abc.js", Kind: "static"},
		{Method: "GET", Path: "/api/debug", URL: srv.URL + "/api/debug", Kind: "api"},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 || got[0].URL != srv.URL+"/api/debug" {
		t.Fatalf("want exactly the /api/debug candidate, got %+v", got)
	}
	stale := core.Candidate{ID: "EV-PSW04-001", Module: "psw_information-disclosure", URL: srv.URL + "/_next/static/chunks/abc.js"}
	if ok, why := (Hunter{}).Reconfirm(c, stale); ok {
		t.Fatalf("static-asset candidate must not re-confirm, got ok (%s)", why)
	}
}
