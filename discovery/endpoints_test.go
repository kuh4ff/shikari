package discovery

import (
	"reflect"
	"testing"

	"shikari/core"
)

// resolve: RFC 3986 joining. The Juice Shop discover inventory held
// 114 distinct malformed deep-page rows (route + asset with no slash:
// /10main.js, /aboutmain.js, /address/createassets/public/
// favicon_js.ico, ...) — a page at /10 linking to the relative asset
// "main.js" was joined verbatim. A relative ref now replaces the
// base's last path segment, exactly as a browser resolves it.
func TestResolveJoin(t *testing.T) {
	cases := []struct{ base, ref, want string }{
		// The Juice bug: relative asset on a route page.
		{"http://127.0.0.1:3000/10", "main.js", "http://127.0.0.1:3000/main.js"},
		{"http://127.0.0.1:3000/10", "polyfills.js", "http://127.0.0.1:3000/polyfills.js"},
		{"http://127.0.0.1:3000/address/create", "assets/public/favicon_js.ico", "http://127.0.0.1:3000/address/assets/public/favicon_js.ico"},
		// Base already ends in a slash: unchanged behaviour.
		{"http://127.0.0.1:3000/", "main.js", "http://127.0.0.1:3000/main.js"},
		{"https://example.com/", "assets/x.ico", "https://example.com/assets/x.ico"},
		// Absolute path: host-rooted.
		{"http://127.0.0.1:3000/about", "/main.js", "http://127.0.0.1:3000/main.js"},
		// Absolute URL: passes through untouched.
		{"http://127.0.0.1:3000/about", "https://fonts.googleapis.com/css2?family=x", "https://fonts.googleapis.com/css2?family=x"},
		// Scheme-relative: inherits the base scheme.
		{"http://127.0.0.1:3000/about", "//cdn.example.com/x.js", "http://cdn.example.com/x.js"},
		{"https://example.com/about", "//cdn.example.com/x.js", "https://cdn.example.com/x.js"},
		// Dot segments: resolved, not concatenated.
		{"https://example.com/a/b", "../x.js", "https://example.com/x.js"},
		{"https://example.com/a/b", "./y.js", "https://example.com/a/y.js"},
		// Query-only and empty refs.
		{"https://example.com/a/b", "?q=1", "https://example.com/a/b?q=1"},
		{"https://example.com/a/b", "", "https://example.com/a/b"},
	}
	for _, tc := range cases {
		if got := resolve(tc.base, tc.ref); got != tc.want {
			t.Errorf("resolve(%q, %q) = %q, want %q", tc.base, tc.ref, got, tc.want)
		}
	}
}

// pageBase: a <base href> wins over the page URL (browser semantics).
func TestPageBase(t *testing.T) {
	cases := []struct {
		body, page, want string
	}{
		{`<html><head><base href="/"></head></html>`, "http://127.0.0.1:3000/address/create", "http://127.0.0.1:3000/"},
		{`<html><head><base href="/app/"></head></html>`, "http://127.0.0.1:3000/address/create", "http://127.0.0.1:3000/app/"},
		{`<html><head></head></html>`, "http://127.0.0.1:3000/address/create", "http://127.0.0.1:3000/address/create"},
		{`<base href="https://cdn.example.com/static/">`, "http://127.0.0.1:3000/x", "https://cdn.example.com/static/"},
	}
	for _, tc := range cases {
		if got := pageBase(tc.body, tc.page); got != tc.want {
			t.Errorf("pageBase(%q, %q) = %q, want %q", tc.body, tc.page, got, tc.want)
		}
	}
}

// addURL scope gate: an out-of-scope absolute URL from a crawled page
// (the https://fonts.googleapis.com stylesheet link a deep-page fetch
// extracted on Juice Shop) is dropped instead of inventoried.
func TestAddURLScopeGate(t *testing.T) {
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}}
	inv := Inventory{Target: "127.0.0.1"}
	// In-scope: added.
	if !addURL(&inv, scope, "GET", "http://127.0.0.1:3000/main.js", "deep-page") {
		t.Fatal("want in-scope URL added")
	}
	if len(inv.Endpoints) != 1 || inv.Endpoints[0].Path != "/main.js" {
		t.Fatalf("endpoints = %+v", inv.Endpoints)
	}
	// Out-of-scope absolute URLs: dropped (both with and without a path).
	if addURL(&inv, scope, "GET", "https://fonts.googleapis.com/css2?family=x", "deep-page") {
		t.Fatal("want fonts.googleapis.com dropped")
	}
	if addURL(&inv, scope, "GET", "https://fonts.gstatic.com/s/x.woff2", "deep-page") {
		t.Fatal("want fonts.gstatic.com dropped")
	}
	if len(inv.Endpoints) != 1 {
		t.Fatalf("want 1 endpoint after out-of-scope drops, got %d", len(inv.Endpoints))
	}
	// Same path, new query: merged params, no duplicate row.
	if !addURL(&inv, scope, "GET", "http://127.0.0.1:3000/rest/products/search?q=1", "js-chunk") {
		t.Fatal("want new path added")
	}
	if addURL(&inv, scope, "GET", "http://127.0.0.1:3000/rest/products/search?page=2", "js-chunk") {
		t.Fatal("want duplicate path merged, not added")
	}
	if len(inv.Endpoints) != 2 {
		t.Fatalf("want 2 endpoints, got %d", len(inv.Endpoints))
	}
	if !reflect.DeepEqual(inv.Endpoints[1].Params, []string{"q", "page"}) {
		t.Fatalf("want merged params [q page], got %v", inv.Endpoints[1].Params)
	}
	// No host at all: dropped.
	if addURL(&inv, scope, "GET", "/relative/path", "deep-page") {
		t.Fatal("want host-less URL dropped")
	}
}
