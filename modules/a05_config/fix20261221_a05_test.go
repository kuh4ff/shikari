package a05_config

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// fix20261221: missing CSP on 401 JSON is not a finding; missing
// headers on 200 text/html still is a candidate.
func TestFixHeadersHTMLOnly(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api" {
			w.Header().Set("Content-Type", "application/json")
			w.WriteHeader(401)
			_, _ = w.Write([]byte(`{"error":"unauthorized"}`))
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte("<html>hi</html>"))
	}))
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100, AllowedMethods: []string{"GET", "HEAD"}}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{URL: srv.URL + "/api"}, {URL: srv.URL + "/"},
	}}
	cands := HeaderCheck(c, inv)
	for _, cd := range cands {
		if cd.URL == srv.URL+"/api" {
			t.Fatalf("401 JSON flagged for headers: %+v", cd)
		}
	}
	if len(cands) == 0 {
		t.Fatal("200 text/html missing headers not flagged")
	}
}
