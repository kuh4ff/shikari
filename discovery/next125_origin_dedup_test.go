package discovery

import (
	"testing"

	"shikari/core"
)

// NEXT125: dedup identity host+method+path made
// https://localhost:9443/ fold into http://localhost:8080/ --
// the TLS surface vanished from inventory, surface.tls/TLS
// tools starved. Origin (scheme+host:port) is part of identity;
// same-origin dedup unchanged.
func TestNext125OriginDedup(t *testing.T) {
	s := &core.Scope{Target: "localhost", InScope: []string{"localhost"}}
	inv := Inventory{Target: "localhost"}
	if !addURL(&inv, s, "GET", "http://localhost:8080/", "test") {
		t.Fatal("http root not added")
	}
	if !addURL(&inv, s, "GET", "https://localhost:9443/", "test") {
		t.Fatal("https weak root folded into http root (origin-blind dedup)")
	}
	if !addURL(&inv, s, "GET", "https://localhost:8443/", "test") {
		t.Fatal("https modern root folded (port-blind dedup)")
	}
	if addURL(&inv, s, "GET", "https://localhost:9443/", "test") {
		t.Fatal("same-origin duplicate added twice")
	}
	if len(inv.Endpoints) != 3 {
		t.Fatalf("want 3 distinct-origin endpoints, got %d: %+v", len(inv.Endpoints), inv.Endpoints)
	}
	// MergeURLs path (discover prior-inventory merge) same rule.
	f := MergeURLs(&inv, s, "GET", []string{"https://localhost:9443/", "https://localhost:10443/"}, "prior-inventory")
	if f.Routed != 2 || len(inv.Endpoints) != 4 {
		t.Fatalf("MergeURLs routed=%d endpoints=%d, want 2/4 (one folds, one new origin)", f.Routed, len(inv.Endpoints))
	}
	// Out-of-scope still refused.
	if addURL(&inv, s, "GET", "https://evil.example/", "test") {
		t.Fatal("out-of-scope https added")
	}
}
