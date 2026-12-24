package h02_bundle

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// next5: /api-shaped JS-only path answering an HTML document
// is SPA-shell behaviour, not hidden API data (0.156 NR 5/5).
// JSON API data on the same shape still candidates.
func TestNext5H02HTMLShellControl(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/api/shell":
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte("<!doctype html><html><body>app shell</body></html>"))
		case "/api/data":
			w.Header().Set("Content-Type", "application/json")
			_, _ = w.Write([]byte(`{"secret":"x"}`))
		default:
			w.WriteHeader(404)
		}
	}))
	defer srv.Close()
	s := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 50}
	c := core.NewClient(s)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/shell", URL: srv.URL + "/api/shell", Source: "js-chunk"},
		{Method: "GET", Path: "/api/data", URL: srv.URL + "/api/data", Source: "js-chunk"},
	}}
	got := HiddenEndpointProbe(c, inv)
	if len(got) != 1 || !strings.Contains(got[0].URL, "/api/data") {
		t.Fatalf("want only /api/data candidate, got %+v", got)
	}
	if !strings.Contains(got[0].Proof, "application/json") {
		t.Fatalf("proof must carry content-type: %q", got[0].Proof)
	}
}
