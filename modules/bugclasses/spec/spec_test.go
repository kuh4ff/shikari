package spec

import (
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func testScope(t *testing.T) *core.Scope {
	t.Helper()
	return &core.Scope{
		Target: "127.0.0.1", InScope: []string{"127.0.0.1"},
		AllowedMethods: []string{"GET", "HEAD"}, RateLimitPerSec: 100,
	}
}

func testClient(t *testing.T, s *core.Scope) *core.Client {
	t.Helper()
	return core.NewClient(s)
}

func joinSkips(skips []string) string {
	return strings.Join(skips, "\n")
}

// TestJSChunksSkipsOutOfScope is the regression test for the
// 2026-11-27 hostinger.com run: the BC22 hunter's JS chunk fetch
// attempted third-party script URLs carried in the inventory
// (tag manager, CAPTCHA widget, analytics beacons) and recorded
// the client-guard refusal as "js chunk fetch failed" noise.
// Out-of-scope chunk URLs must be skipped with a clear note and
// never fetched; in-scope chunks must still fetch.
func TestJSChunksSkipsOutOfScope(t *testing.T) {
	var hits int32
	const body = `const a = params.get("debug");`
	mux := http.NewServeMux()
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte(body))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	scope := testScope(t)
	c := testClient(t, scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/gtm.js", URL: "https://www.googletagmanager.com/gtm.js?id=GTM-KL4FQVG"},
		{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js"},
		{Method: "GET", Path: "/api.js", URL: "https://challenges.cloudflare.com/turnstile/v0/api.js"},
		{Method: "GET", Path: "/page", URL: srv.URL + "/page"},
		{Method: "GET", Path: "/pixel.gif", URL: "https://static.cloudflareinsights.com/pixel.gif"},
	}}
	out, skips := JSChunks(c, inv, scope, 5)

	if len(out) != 1 {
		t.Fatalf("want exactly 1 fetched chunk, got %d: %v", len(out), out)
	}
	if got := out[srv.URL+"/app.js"]; got != body {
		t.Fatalf("in-scope chunk body = %q, want %q", got, body)
	}
	for _, u := range []string{
		"https://www.googletagmanager.com/gtm.js?id=GTM-KL4FQVG",
		"https://challenges.cloudflare.com/turnstile/v0/api.js",
	} {
		if _, ok := out[u]; ok {
			t.Fatalf("out-of-scope chunk %q must never be fetched", u)
		}
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("want exactly 1 request to the test server (the in-scope chunk), got %d", got)
	}
	joined := joinSkips(skips)
	for _, u := range []string{
		"https://www.googletagmanager.com/gtm.js?id=GTM-KL4FQVG",
		"https://challenges.cloudflare.com/turnstile/v0/api.js",
	} {
		if !strings.Contains(joined, "js chunk skipped (out of scope): "+u) {
			t.Fatalf("want an out-of-scope skip note for %q, got skips:\n%s", u, joined)
		}
	}
	for _, s := range skips {
		if strings.Contains(s, "googletagmanager") && !strings.Contains(s, "out of scope") {
			t.Fatalf("out-of-scope URL must not be mislabelled as a fetch failure: %q", s)
		}
		if strings.Contains(s, "pixel.gif") {
			t.Fatalf("non-.js endpoints must get no skip note, got: %q", s)
		}
	}
}

// TestJSChunksOutOfScopeDoesNotConsumeBudget pins that a skipped
// out-of-scope URL does not eat one of the maxChunks fetch slots.
func TestJSChunksOutOfScopeDoesNotConsumeBudget(t *testing.T) {
	var hits int32
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		atomic.AddInt32(&hits, 1)
		_, _ = w.Write([]byte("const x = 1;"))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	scope := testScope(t)
	c := testClient(t, scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/gtm.js", URL: "https://www.googletagmanager.com/gtm.js?id=GTM-KL4FQVG"},
		{Method: "GET", Path: "/a.js", URL: srv.URL + "/a.js"},
		{Method: "GET", Path: "/b.js", URL: srv.URL + "/b.js"},
	}}
	out, skips := JSChunks(c, inv, scope, 1)

	if len(out) != 1 {
		t.Fatalf("want exactly 1 fetched chunk with maxChunks=1, got %d", len(out))
	}
	if _, ok := out[srv.URL+"/a.js"]; !ok {
		t.Fatalf("want the first in-scope chunk fetched, got %v", out)
	}
	if got := atomic.LoadInt32(&hits); got != 1 {
		t.Fatalf("want exactly 1 request to the test server, got %d", got)
	}
	if !strings.Contains(joinSkips(skips), "js chunk skipped (out of scope): https://www.googletagmanager.com/gtm.js?id=GTM-KL4FQVG") {
		t.Fatalf("want the out-of-scope skip note, got: %v", skips)
	}
}

// TestJSChunksUnparseableURLSkipped pins the unparseable-URL branch:
// a chunk URL that does not parse is skipped, never passed to the
// client (which would fail it as "fetch failed" instead).
func TestJSChunksUnparseableURLSkipped(t *testing.T) {
	scope := testScope(t)
	c := testClient(t, scope)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/x.js", URL: "http://[::1/x.js"},
	}}
	out, skips := JSChunks(c, inv, scope, 5)

	if len(out) != 0 {
		t.Fatalf("want no fetched chunks, got %v", out)
	}
	if !strings.Contains(joinSkips(skips), "js chunk skipped (unparseable URL): http://[::1/x.js") {
		t.Fatalf("want the unparseable-URL skip note, got: %v", skips)
	}
}

// TestJSChunksNilScopeFetches pins the nil-scope fallback: a caller
// with no scope keeps the old behaviour (fetch). Every hunter
// passes its Run scope; this only guards an unknown future caller.
func TestJSChunksNilScopeFetches(t *testing.T) {
	const body = `const y = 2;`
	mux := http.NewServeMux()
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte(body))
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()

	c := testClient(t, testScope(t))
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js"},
	}}
	out, _ := JSChunks(c, inv, nil, 5)

	if got := out[srv.URL+"/app.js"]; got != body {
		t.Fatalf("nil scope must still fetch the chunk, got %q", got)
	}
}
