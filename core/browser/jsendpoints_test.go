package browser

import (
	"strings"
	"testing"
)

const fixtureBundle = `
	// A fixture JS bundle: fetch targets, a route table, plain
	// URL strings, and strings that are NOT URLs.
	const API = "https://api.example.test/v1/users";
	fetch("/api/items", {method: "GET"});
	fetch('/api/orders', {method: 'POST'});
	fetch("https://cdn.example.test/lib.js");
	const routes = [
		{ path: "/dashboard" },
		{ path: "/settings/profile" },
		{ route: "/admin" },
	];
	const notAUrl = "hello world";
	const alsoNot = "someVariableName";
	const tpl = "/api/" + userId;
	const spec = "https://api.example.test/openapi.json";
	const gql = "/graphql";
	const dataUrl = "data:text/plain,hello";
`

// TestExtractJSEndpoints: endpoint strings are extracted from a
// fixture bundle — fetch targets (with method), route-table
// entries, and plain URL strings — all as candidates.
func TestExtractJSEndpoints(t *testing.T) {
	got := ExtractJSEndpoints([]byte(fixtureBundle), "https://example.test/app.js", "https://example.test/")
	urls := map[string]string{}
	for _, ep := range got {
		urls[ep.URL] = ep.Method
		if ep.Confidence != "candidate" {
			t.Fatalf("endpoint %s confidence = %q, want candidate", ep.URL, ep.Confidence)
		}
		if ep.Source != "js-bundle" && ep.Source != "js-bundle-spec" {
			t.Fatalf("endpoint %s source = %q", ep.URL, ep.Source)
		}
	}
	want := []string{
		"https://api.example.test/v1/users",
		"https://example.test/api/items",
		"https://example.test/api/orders",
		"https://cdn.example.test/lib.js",
		"https://example.test/dashboard",
		"https://example.test/settings/profile",
		"https://example.test/admin",
		"https://api.example.test/openapi.json",
		"https://example.test/graphql",
	}
	for _, u := range want {
		if _, ok := urls[u]; !ok {
			t.Fatalf("missing endpoint %s (got %v)", u, urls)
		}
	}
	if urls["https://example.test/api/orders"] != "POST" {
		t.Fatalf("POST method not captured for /api/orders: %v", urls)
	}
	if urls["https://example.test/api/items"] != "GET" {
		t.Fatalf("GET method not captured for /api/items: %v", urls)
	}
}

// TestExtractJSEndpointsNonURLNotEmitted: a string that is not a
// URL is not emitted — bare words, template fragments, relative
// paths, and data: URLs never become candidates.
func TestExtractJSEndpointsNonURLNotEmitted(t *testing.T) {
	got := ExtractJSEndpoints([]byte(fixtureBundle), "https://example.test/app.js", "https://example.test/")
	// Exact set: 12 candidates (the fetch targets appear twice —
	// once method-less from the URL-string scan, once with the
	// method from the fetch-call scan; "/api/" is the bundle's
	// own path-prefix string, a real URL). Anything else is a
	// non-URL string leaking through.
	if len(got) != 12 {
		t.Fatalf("got %d endpoints, want exactly 12: %v", len(got), got)
	}
	for _, ep := range got {
		u := ep.URL
		if strings.Contains(u, "hello world") || strings.Contains(u, "hello%20world") ||
			strings.Contains(u, "someVariableName") ||
			strings.Contains(u, "data:") || strings.Contains(u, "${") || strings.Contains(u, "userId") {
			t.Fatalf("non-URL string emitted as endpoint: %q", u)
		}
	}
	// An empty bundle and a bundle with no URLs yield nothing.
	if got := ExtractJSEndpoints(nil, "https://example.test/app.js", "https://example.test/"); len(got) != 0 {
		t.Fatalf("empty bundle yielded %d endpoints", len(got))
	}
	if got := ExtractJSEndpoints([]byte(`const x = "just words"; function f() { return 42; }`), "https://example.test/app.js", "https://example.test/"); len(got) != 0 {
		t.Fatalf("word-only bundle yielded %v", got)
	}
}

// TestExtractJSEndpointsSpecHarvest: API spec URLs are harvested
// for R8 with source js-bundle-spec (the endpoint itself is
// still confidence candidate).
func TestExtractJSEndpointsSpecHarvest(t *testing.T) {
	got := ExtractJSEndpoints([]byte(fixtureBundle), "https://example.test/app.js", "https://example.test/")
	specs := map[string]bool{}
	for _, ep := range got {
		if ep.Source == "js-bundle-spec" {
			specs[ep.URL] = true
		}
	}
	if !specs["https://api.example.test/openapi.json"] {
		t.Fatalf("openapi.json not harvested as spec: %v", got)
	}
	if !specs["https://example.test/graphql"] {
		t.Fatalf("graphql endpoint not harvested as spec: %v", got)
	}
	if specs["https://example.test/api/items"] {
		t.Fatal("/api/items must not be a spec URL")
	}
}

// TestExtractJSEndpointsDedup: the same endpoint string twice in
// one bundle is emitted once.
func TestExtractJSEndpointsDedup(t *testing.T) {
	bundle := `fetch("/api/dup"); fetch("/api/dup"); const a = "/api/dup";`
	got := ExtractJSEndpoints([]byte(bundle), "https://example.test/app.js", "https://example.test/")
	n := 0
	for _, ep := range got {
		if ep.URL == "https://example.test/api/dup" {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("duplicate endpoint emitted %d times, want 1", n)
	}
}

// TestNormaliseEndpoint: query strings and fragments are
// stripped; userinfo is dropped; non-http(s) schemes rejected.
func TestNormaliseEndpoint(t *testing.T) {
	ep, ok := normaliseEndpoint("https://example.test/api/x?token=abc#frag", "https://example.test/app.js", "https://example.test/")
	if !ok || ep != "https://example.test/api/x" {
		t.Fatalf("got %q %v, want https://example.test/api/x true", ep, ok)
	}
	ep, ok = normaliseEndpoint("/api/y?x=1", "https://example.test/app.js", "https://example.test/")
	if !ok || ep != "https://example.test/api/y" {
		t.Fatalf("got %q %v, want https://example.test/api/y true", ep, ok)
	}
	for _, raw := range []string{"javascript:alert(1)", "data:text/plain,x", "mailto:a@b.c", "relative/path", "bareword", "https://user:pass@example.test/"} {
		ep, ok := normaliseEndpoint(raw, "https://example.test/app.js", "https://example.test/")
		if raw == "https://user:pass@example.test/" {
			if !ok || strings.Contains(ep, "user:pass") {
				t.Fatalf("userinfo must be dropped: %q %v", ep, ok)
			}
			continue
		}
		if ok {
			t.Fatalf("raw %q should be rejected, got %q", raw, ep)
		}
	}
}
