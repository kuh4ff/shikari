package spec

import (
	"net/http"
	"net/http/httptest"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// TestJSChunksBrowseSource is the gap-1 regression test (fix-all
// 2026-12-03): a browse-captured bundle (Source "browse-js")
// must be fetched even when its URL carries no .js suffix —
// hostinger's /cake/ bundles are application/javascript live.
// A plain non-.js endpoint must still never be fetched here.
func TestJSChunksBrowseSource(t *testing.T) {
	body := `el.innerHTML = location.search;`
	mux := http.NewServeMux()
	mux.HandleFunc("/cake/RfByupJa", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	})
	mux.HandleFunc("/other", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	scope := &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100,
	}
	c := core.NewClient(scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/cake/RfByupJa", URL: srv.URL + "/cake/RfByupJa", Source: "browse-js", Kind: "static"},
		{Method: "GET", Path: "/other", URL: srv.URL + "/other"},
		{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js"},
	}}
	got, skips := JSChunks(c, inv, scope, 5)
	if len(skips) != 0 {
		t.Fatalf("want no skips, got %v", skips)
	}
	if len(got) != 2 {
		t.Fatalf("want 2 chunks (browse-js /cake/ + .js /app.js), got %d: %v", len(got), got)
	}
	if got[srv.URL+"/cake/RfByupJa"] != body {
		t.Fatal("browse-js /cake/ chunk body missing or wrong")
	}
	if got[srv.URL+"/app.js"] != body {
		t.Fatal(".js /app.js chunk body missing or wrong")
	}
	if _, ok := got[srv.URL+"/other"]; ok {
		t.Fatal("plain /other endpoint must not be fetched as a JS chunk")
	}
}
