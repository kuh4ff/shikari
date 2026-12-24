package oauthredirect

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestDetectRedirect(t *testing.T) {
	if !detectRedirect(302, "https://evil.example/cb?code=x") {
		t.Error("want hit for 302 to evil host")
	}
	if detectRedirect(200, "https://evil.example/cb") {
		t.Error("want miss for non-3xx")
	}
	if detectRedirect(302, "https://app.example/cb") {
		t.Error("want miss for redirect to own host")
	}
}

func TestFindClientID(t *testing.T) {
	chunks := map[string]string{"x": `const CLIENT_ID = "twin-client-123";`}
	if got := findClientID(chunks); got != "twin-client-123" {
		t.Errorf("want twin-client-123, got %q", got)
	}
	if got := findClientID(map[string]string{"x": "console.log(1);"}); got != "" {
		t.Errorf("want empty, got %q", got)
	}
}

func TestHunterRun(t *testing.T) {
	// Batch14: redirect_uri probe is payload-gated.
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	mux := http.NewServeMux()
	mux.HandleFunc("/oauth/authorize", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Query().Get("client_id") == "twin-client-123" && r.URL.Query().Get("redirect_uri") != "" {
			w.Header().Set("Location", r.URL.Query().Get("redirect_uri"))
			w.WriteHeader(http.StatusFound)
			return
		}
		w.WriteHeader(http.StatusBadRequest)
		_, _ = w.Write([]byte(`{"error":"invalid_client"}`))
	})
	mux.HandleFunc("/static/app.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("const CLIENT_ID = \"twin-client-123\";\n"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/oauth/authorize", URL: srv.URL + "/oauth/authorize"},
		{Method: "GET", Path: "/static/app.js", URL: srv.URL + "/static/app.js"},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	got, _ := Hunter{}.Run(c, inv, scope)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate, got %d: %+v", len(got), got)
	}
	cd := got[0]
	if cd.Module != "psw_oauth-redirect-uri" || cd.Severity != "Low" || cd.ID != "EV-PSW15-001" {
		t.Fatalf("bad candidate: %+v", cd)
	}
	if ok, _ := (Hunter{}).Reconfirm(c, cd); !ok {
		t.Fatal("want reconfirm to reproduce the evil redirect")
	}
}
