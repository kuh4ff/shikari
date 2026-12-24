// Proxy behaviour-lock tests (Resilience Phase A, DESIGN.md
// §6.1 A5): the Pool field must change NOTHING when it is
// empty, and must route through the proxy when one is set.
package core

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"sync"
	"testing"

	"shikari/core/proxy"
)

func proxyTestScope() *Scope {
	return &Scope{Target: "127.0.0.1", RateLimitPerSec: 100, H1User: "kuashal",
		AllowedMethods: []string{"GET", "HEAD", "POST"}}
}

// TestNoBehaviourChangeWithoutProxies locks today's behaviour:
// with no pool (nil, or an empty pool) the client connects
// direct, sends the same X-Bug-Bounty header and User-Agent,
// and the target server sees the request itself (no proxy in
// the path). Any future change to the default path must update
// this test deliberately, not silently.
func TestNoBehaviourChangeWithoutProxies(t *testing.T) {
	rec := &headerRecorder{}
	srv := httptest.NewServer(rec)
	defer srv.Close()

	for _, tc := range []struct {
		name string
		pool *proxy.Pool
	}{
		{"nil pool", nil},
		{"empty pool", proxy.New(nil)},
		{"disabled config pool", proxy.New(&proxy.Config{Enabled: false, Proxies: []string{"http://proxy1.example.com:8080"}})},
	} {
		t.Run(tc.name, func(t *testing.T) {
			c := NewClient(proxyTestScope())
			c.Pool = tc.pool
			if _, err := c.Get(srv.URL + "/direct"); err != nil {
				t.Fatalf("Get: %v", err)
			}
			if _, err := c.GetNoRedirect(srv.URL + "/direct-nr"); err != nil {
				t.Fatalf("GetNoRedirect: %v", err)
			}
			if _, err := c.PostJSON(srv.URL+"/direct-post", []byte(`{"x":1}`), true); err != nil {
				t.Fatalf("PostJSON: %v", err)
			}
		})
	}

	rec.mu.Lock()
	defer rec.mu.Unlock()
	// 3 cases x 3 requests, all direct to the target server.
	if len(rec.values) != 9 {
		t.Fatalf("target server saw %d requests, want 9 (3 cases x 3, all direct)", len(rec.values))
	}
	for i, v := range rec.values {
		if v != "HackerOne-kuashal" {
			t.Errorf("request %d: X-Bug-Bounty=%q, want HackerOne-kuashal", i, v)
		}
	}
	for i, ua := range rec.uas {
		if ua != "SHIKARI/0.1.0-phase0 (own-site testing)" {
			t.Errorf("request %d: User-Agent=%q, want the default", i, ua)
		}
	}
}

// TestClientPoolRoutesThroughProxy: with a pool set, the
// request goes through the selected proxy — the proxy sees the
// absolute target URI and the same headers — while the scope
// guard still runs first (an out-of-scope host is refused
// before any proxy is even selected).
func TestClientPoolRoutesThroughProxy(t *testing.T) {
	var mu sync.Mutex
	var seenURIs []string
	var seenHeaders []http.Header
	fakeProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		mu.Lock()
		seenURIs = append(seenURIs, r.URL.String())
		seenHeaders = append(seenHeaders, r.Header.Clone())
		mu.Unlock()
		fmt.Fprintln(w, "proxied-ok")
	}))
	defer fakeProxy.Close()

	cfg := proxy.Defaults()
	cfg.RotateEvery = 1
	cfg.Proxies = []string{fakeProxy.URL}
	c := NewClient(proxyTestScope())
	c.Pool = proxy.New(cfg)

	if _, err := c.Get("http://127.0.0.1:9/proxied"); err != nil {
		t.Fatalf("Get through the proxy: %v", err)
	}
	mu.Lock()
	defer mu.Unlock()
	if len(seenURIs) != 1 {
		t.Fatalf("proxy saw %d requests, want 1", len(seenURIs))
	}
	if seenURIs[0] != "http://127.0.0.1:9/proxied" {
		t.Fatalf("proxy must see the absolute target URI, saw %q", seenURIs[0])
	}
	if seenHeaders[0].Get("X-Bug-Bounty") != "HackerOne-kuashal" {
		t.Fatalf("proxied request must carry X-Bug-Bounty, got %q", seenHeaders[0].Get("X-Bug-Bounty"))
	}
	if seenHeaders[0].Get("User-Agent") != "SHIKARI/0.1.0-phase0 (own-site testing)" {
		t.Fatalf("proxied request must carry the default User-Agent, got %q", seenHeaders[0].Get("User-Agent"))
	}

	// Scope guard first: an out-of-scope host never reaches
	// the proxy at all. (The mutex is released before this
	// call so a stray proxy request could not deadlock the
	// test; the count is re-checked after.)
	mu.Unlock()
	if _, err := c.Get("http://example.com/out-of-scope"); err == nil {
		t.Fatal("an out-of-scope host must be refused even with a pool set")
	}
	mu.Lock()
	if len(seenURIs) != 1 {
		t.Fatalf("the refused request must never reach the proxy (saw %d)", len(seenURIs))
	}
}
