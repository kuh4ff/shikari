// Hunters lane tests (2026-11-27): probeBaseFromInv is the base fix A2
// relies on - the inventory's scheme+host (with port) wins over the
// scope target's default base. These pass on current code; they pin
// the premise the main.go patch builds on.
package main

import (
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestProbeBaseFromInvTwin(t *testing.T) {
	inv := discovery.Inventory{
		Target: "127.0.0.1",
		Endpoints: []discovery.Endpoint{
			{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/search", URL: "http://127.0.0.1:12777/api/search", Source: "twin"},
		},
	}
	got := probeBaseFromInv(inv, &core.Scope{Target: "127.0.0.1"})
	if got != "http://127.0.0.1:12777" {
		t.Fatalf("twin inventory base = %q, want %q", got, "http://127.0.0.1:12777")
	}
}

func TestProbeBaseFromInvFallback(t *testing.T) {
	got := probeBaseFromInv(discovery.Inventory{Target: "example.com"}, &core.Scope{Target: "example.com"})
	if got != "https://example.com" {
		t.Fatalf("empty inventory fallback = %q, want %q", got, "https://example.com")
	}
}
