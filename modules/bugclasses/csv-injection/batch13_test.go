package csvinj

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

func TestBatch13GateStarvationAndEcho(t *testing.T) {
	hits := 0
	mux := http.NewServeMux()
	mux.HandleFunc("/export", func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte("name\n" + r.URL.Query().Get("name")))
	})
	mux.HandleFunc("/export-echo", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		_, _ = w.Write([]byte("<html>you searched =" + r.URL.Query().Get("name") + "</html>"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	c := core.NewClient(scope)
	// Export endpoint buried at position 10 (old FirstEndpoints(8) starved it).
	var eps []discovery.Endpoint
	for i := 0; i < 9; i++ {
		eps = append(eps, discovery.Endpoint{Method: "GET", Path: "/page", URL: srv.URL + "/page", Params: []string{"q"}})
	}
	eps = append(eps,
		discovery.Endpoint{Method: "GET", Path: "/export-echo", URL: srv.URL + "/export-echo", Params: []string{"name"}},
		discovery.Endpoint{Method: "GET", Path: "/export", URL: srv.URL + "/export", Params: []string{"token", "name"}},
		discovery.Endpoint{Method: "GET", Path: "/downloadable", URL: srv.URL + "/export", Params: []string{"name"}},
	)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: eps}
	spec.SetPayloadsApproved(false)
	got, skips := Hunter{}.Run(c, inv, scope)
	if len(got) != 0 || hits != 0 || len(skips) == 0 || !strings.Contains(skips[0], "payload-gated") {
		t.Fatalf("gate-denied must send nothing, got %v hits=%d skips=%v", got, hits, skips)
	}
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	got, _ = Hunter{}.Run(c, inv, scope)
	if len(got) != 1 || !strings.Contains(got[0].URL, "/export?") || strings.Contains(got[0].URL, "token=") {
		t.Fatalf("want 1 candidate on buried /export with name param (not token/echo/downloadable), got %+v", got)
	}
	if ok, why := (Hunter{}).Reconfirm(c, got[0]); !ok {
		t.Fatalf("want reconfirm true, got %s", why)
	}
}
