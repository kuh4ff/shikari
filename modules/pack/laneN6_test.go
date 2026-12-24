package pack

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
)

// Lane N6: h15 first-hop status threaded (was hardcode 0).
func TestLaneNH15FirstStatus(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/redir", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Location", "https://example.com/shikari7x7")
		w.WriteHeader(302)
	})
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) })
	srv := httptest.NewServer(mux)
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET"}, RateLimitPerSec: 1000}
	c := core.NewClient(scope)
	_, host, sent, status := followRedirectChain(c, scope, srv.URL+"/redir?next=x", 3)
	if !sent || status != 302 || host != "example.com" {
		t.Fatalf("redir: sent=%v status=%d host=%s", sent, status, host)
	}
	_, _, sent, status = followRedirectChain(c, scope, srv.URL+"/ok", 3)
	if !sent || status != 200 {
		t.Fatalf("ok: sent=%v status=%d", sent, status)
	}
}
