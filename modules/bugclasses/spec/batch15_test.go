package spec

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestBatch15Segments(t *testing.T) {
	if HasPathSegment("/samland", "saml") || HasPathSegment("/graphql-docs", "graphql") {
		t.Fatal("substring shapes must not segment-match")
	}
	if !HasPathSegment("/saml2/sso", "saml2") || !HasPathSegment("/api/graphql", "graphql") {
		t.Fatal("segment shapes must match")
	}
}

func TestBatch15PageEndpointsStarved(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/app.js", URL: "https://x.example/app.js", Kind: "static"},
		{Method: "POST", Path: "/api/x", URL: "https://x.example/api/x"},
		{Method: "GET", Path: "/page?token=abc", URL: "https://x.example/page?token=abc"},
		{Method: "GET", Path: "/page", URL: "https://x.example/page"},
		{Method: "GET", Path: "/other", URL: "https://evil.example/other"},
	}}
	scope := &core.Scope{Target: "x.example", InScope: []string{"x.example"}}
	pages, eligible, oos := PageEndpoints(inv, scope, 8)
	if len(pages) != 1 || eligible != 1 || oos != 1 {
		t.Fatalf("pages=%v eligible=%d oos=%d", pages, eligible, oos)
	}
}

func TestBatch15JSChunksRankedAppFirst(t *testing.T) {
	mux := http.NewServeMux()
	for _, p := range []string{"/vendor.js", "/jquery.js", "/app.js"} {
		p := p
		mux.HandleFunc(p, func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("//" + p)) })
	}
	srv := httptest.NewServer(mux)
	defer srv.Close()
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/vendor.js", URL: srv.URL + "/vendor.js"},
		{Method: "GET", Path: "/jquery.js", URL: srv.URL + "/jquery.js"},
		{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js"},
		{Method: "GET", Path: "/evil.js", URL: "https://evil.example/evil.js"},
	}}
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, AllowedMethods: []string{"GET"}, RateLimitPerSec: 100}
	chunks, skips := JSChunksRanked(core.NewClient(scope), inv, scope, 1)
	if len(chunks) != 1 {
		t.Fatalf("chunks=%v skips=%v", chunks, skips)
	}
	for u := range chunks {
		if !strings.HasSuffix(u, "/app.js") {
			t.Fatalf("app chunk must win the budget, got %s", u)
		}
	}
	joined := strings.Join(skips, " ")
	if !strings.Contains(joined, "out-of-scope") || !strings.Contains(joined, "capped") {
		t.Fatalf("skips must name OOS + cap: %v", skips)
	}
}
