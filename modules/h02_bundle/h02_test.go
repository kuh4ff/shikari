package h02_bundle

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestHiddenEndpointProbe(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/api/hidden" {
			w.WriteHeader(200)
			_, _ = w.Write([]byte("hidden data"))
			return
		}
		w.WriteHeader(404)
	}))
	defer srv.Close()
	s := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 50}
	c := core.NewClient(s)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/hidden", URL: srv.URL + "/api/hidden", Source: "js-chunk"},
		{Method: "GET", Path: "/api/gone", URL: srv.URL + "/api/gone", Source: "js-chunk"},
		{Method: "GET", Path: "/", URL: srv.URL + "/", Source: "crawl"},
	}}
	got := HiddenEndpointProbe(c, inv)
	if len(got) != 1 {
		t.Fatalf("want 1 candidate (JS-only 200), got %d: %+v", len(got), got)
	}
	if got[0].Module != "h02_bundle" {
		t.Fatalf("want module h02_bundle, got %s", got[0].Module)
	}
}
