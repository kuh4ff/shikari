package dos

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestBatch13MissingURLAndExclusions(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/api/limited", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-RateLimit-Remaining", "99")
		_, _ = w.Write([]byte("ok"))
	})
	mux.HandleFunc("/api/open", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("/gone", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(404) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/gone", URL: srv.URL + "/gone"},
		{Method: "GET", Path: "/api/limited", URL: srv.URL + "/api/limited", Kind: "api"},
		{Method: "GET", Path: "/api/open", URL: srv.URL + "/api/open", Kind: "api"},
	}}
	got, _ := Hunter{}.Run(core.NewClient(scope), inv, scope)
	if len(got) != 1 || got[0].URL != srv.URL+"/api/open" {
		t.Fatalf("candidate must point at first missing endpoint, got %+v", got)
	}
	if !strings.Contains(got[0].Proof, "do not prove absent") {
		t.Fatalf("proof must caveat header absence, got %q", got[0].Proof)
	}
}
