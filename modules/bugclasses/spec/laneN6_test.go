package spec

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync/atomic"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// Lane N6: cap 48 coverage + shared cache (second hunter call
// fetches nothing again).
func TestLaneNJSChunksCacheAndCoverage(t *testing.T) {
	var hits int64
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt64(&hits, 1)
		_, _ = w.Write([]byte("//chunk"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	var eps []discovery.Endpoint
	for i := 0; i < 20; i++ {
		p := fmt.Sprintf("/app-%d.js", i)
		eps = append(eps, discovery.Endpoint{Method: "GET", Path: p, URL: srv.URL + p})
	}
	inv := discovery.Inventory{Endpoints: eps}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET"}, RateLimitPerSec: 1000}
	chunks, _ := JSChunksRanked(core.NewClient(scope), inv, scope, 48)
	if len(chunks) != 20 {
		t.Fatalf("want 20 chunks under cap 48, got %d", len(chunks))
	}
	first := atomic.LoadInt64(&hits)
	chunks2, _ := JSChunksRanked(core.NewClient(scope), inv, scope, 48)
	if len(chunks2) != 20 || atomic.LoadInt64(&hits) != first {
		t.Fatalf("cache miss on second call: hits %d -> %d", first, atomic.LoadInt64(&hits))
	}
}
