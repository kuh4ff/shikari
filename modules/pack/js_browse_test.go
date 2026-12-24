package pack

import (
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"shikari/discovery"
)

// TestFetchJSChunksBrowseSource is the gap-1 regression test
// (fix-all 2026-12-03): a browse-captured bundle (Source
// "browse-js") must be fetched as a JS chunk even when its URL
// carries no .js suffix — hostinger's /cake/ bundles are
// application/javascript live. A plain non-.js endpoint must
// still never be fetched here.
func TestFetchJSChunksBrowseSource(t *testing.T) {
	var hits int32
	body := `el.innerHTML = location.search;`
	mux := http.NewServeMux()
	mux.HandleFunc("/cake/RfByupJa", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte(body))
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte(body))
	})
	mux.HandleFunc("/other", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte(body))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/cake/RfByupJa", URL: srv.URL + "/cake/RfByupJa", Source: "browse-js", Kind: "static"},
		{Method: "GET", Path: "/other", URL: srv.URL + "/other"},
		{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js"},
	}}
	c := testClient(t, srv)
	chunks := FetchJSChunks(c, inv, 5)
	if len(chunks) != 2 {
		t.Fatalf("want 2 chunks (browse-js /cake/ + .js /app.js), got %d: %+v", len(chunks), chunks)
	}
	for _, ch := range chunks {
		if got := TaintCandidates(TaintTrace(ch.Body, ch.URL)); len(got) != 1 || got[0].Source != "location.search" {
			t.Fatalf("want 1 location.search taint candidate in %s, got %+v", ch.URL, got)
		}
	}
	if atomic.LoadInt32(&hits) != 2 {
		t.Fatalf("server saw %d fetches, want 2 (the plain /other endpoint must not be fetched)", hits)
	}
}
