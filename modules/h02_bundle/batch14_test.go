package h02_bundle

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestBatch14CatchAllAndStatic(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// SPA catch-all: every path answers the same shell.
		_, _ = w.Write([]byte("<html>app shell</html>"))
	}))
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100}
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/api/hidden", URL: srv.URL + "/api/hidden", Source: "js-chunk"},
		{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js", Source: "js-chunk", Kind: "static"},
		{Method: "POST", Path: "/api/post", URL: srv.URL + "/api/post", Source: "katana"},
	}}
	if got := HiddenEndpointProbe(core.NewClient(scope), inv); len(got) != 0 {
		t.Fatalf("catch-all shell must not mint H02 candidates: %+v", got)
	}
}
