package external

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// NEXT126 chain differentials (CMS twin wave):
//  1. inventoryRoots https-wins dedup is hostname-only/port-blind:
//     https://127.0.0.1:8443/ folds away http://127.0.0.1:18081/
//     (the WordPress CMS root) -- a different service on a
//     different port is not the same target. Default-port
//     http/https pair must still fold (lane D intent).
//  2. joomscan scanned roots[0] blind; wpscan binds to the
//     fingerprinted base (bindWPBase). Joomla needs the same
//     binding or it scans the clean main root and reports a
//     false-clean. wpprobe likewise must scan only
//     WordPress-evidence roots, not every root.
func TestNext126RootsPortBlindFold(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: "http://127.0.0.1:8080/", Path: "/"},
		{URL: "http://127.0.0.1:18081/wp-json/", Path: "/wp-json/"},
		{URL: "http://127.0.0.1:18082/administrator/", Path: "/administrator/"},
		{URL: "https://127.0.0.1:8443/", Path: "/"},
		{URL: "https://127.0.0.1:9443/", Path: "/"},
	}}
	roots := inventoryRoots(inv)
	joined := strings.Join(roots, " ")
	for _, want := range []string{"http://127.0.0.1:18081", "http://127.0.0.1:18082", "http://127.0.0.1:8080"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("roots %v missing %s (port-blind https fold)", roots, want)
		}
	}
	// Lane D intent preserved: http://host (default port) folds
	// into https://host.
	inv2 := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: "http://example.test/", Path: "/"},
		{URL: "https://example.test/", Path: "/"},
	}}
	if r := inventoryRoots(inv2); len(r) != 1 || r[0] != "https://example.test" {
		t.Fatalf("default-port fold broken: %v", r)
	}
}

func TestNext126CMSBaseBinding(t *testing.T) {
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}}
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: "http://127.0.0.1:8080/", Path: "/"},
		{URL: "http://127.0.0.1:18081/wp-json/", Path: "/wp-json/"},
		{URL: "http://127.0.0.1:18082/language/en-GB/en-GB.xml", Path: "/language/en-GB/en-GB.xml"},
		{URL: "https://127.0.0.1:8443/", Path: "/"},
	}}
	roots := scopeRoots(inv, scope)
	if got := bindJoomlaBase(inv, scope, t.TempDir(), roots); got != "http://127.0.0.1:18082" {
		t.Fatalf("bindJoomlaBase=%q want joomla root (roots %v)", got, roots)
	}
	wpRoots := wpEvidenceRoots(inv, scope, t.TempDir(), roots)
	if len(wpRoots) != 1 || wpRoots[0] != "http://127.0.0.1:18081" {
		t.Fatalf("wpEvidenceRoots=%v want only wordpress root", wpRoots)
	}
	// whatweb producer: crawl base alone never fingerprints the
	// CMS roots, so tech:wordpress/joomla cannot mint from
	// whatweb. Bases = crawl first + inventory roots (http
	// before https: TLS roots are already TLS-probed).
	bases := WhatWebBases(inv, scope, []string{"http://127.0.0.1:8080"})
	joined := strings.Join(bases, " ")
	for _, want := range []string{"http://127.0.0.1:8080", "http://127.0.0.1:18081", "http://127.0.0.1:18082"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("WhatWebBases %v missing %s", bases, want)
		}
	}
	if bases[0] != "http://127.0.0.1:8080" {
		t.Fatalf("WhatWebBases crawl base not first: %v", bases)
	}
	// Joomscan real output carries ANSI colour before [++]
	// (live NEXT126: "\x1b[33m[++] Joomla 4.4.3") -- parser
	// dropped every finding, summary findings=0 false-clean.
	if text, ok := parseJoomscanLine("\x1b[33m[++] Joomla 4.4.3\x1b[0m"); !ok || text != "Joomla 4.4.3" {
		t.Fatalf("parseJoomscanLine ANSI = %q,%v", text, ok)
	}
	if _, ok := parseJoomscanLine("\x1b[31m[++] Target Joomla core is not vulnerable\x1b[0m"); ok {
		t.Fatalf("negative joomscan line became a finding")
	}
}
