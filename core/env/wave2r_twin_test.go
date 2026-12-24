package env

import (
	"strings"
	"testing"

	"shikari/discovery"
)

// Wave2-R: a non-twin loopback lab (target 127.0.0.1, inventory
// written by the lab, no source=twin endpoints) must NOT get twin
// routes seeded into its inventory. Before the fix, IsTwin was
// derived from target==127.0.0.1 alone and 16 routes pointing at
// 127.0.0.1:12777 were seeded and then probed.
func TestWave2RNonTwinLoopbackLabNotSeeded(t *testing.T) {
	dir := testDir(t, true)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/search", URL: "http://127.0.0.1:18923/search?q=hello", Params: []string{"q"}, Protocol: "rest", Source: "wave2-r-lab"},
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/orders/1001", URL: "http://127.0.0.1:18923/api/orders/1001", Protocol: "rest", Source: "wave2-r-lab"},
	}}
	if err := discovery.WriteInventory(dir, inv); err != nil {
		t.Fatal(err)
	}
	p := NewProvisioner(dir, "nonexistent-vendor", testScope(), true, 0)
	res, err := p.Provision("cors-misconfiguration")
	if err != nil {
		t.Fatalf("lab provision cors: %v", err)
	}
	if !res.Ready {
		t.Fatalf("lab provision not ready: %+v", res)
	}
	if len(res.Seeded) != 0 {
		t.Fatalf("non-twin lab got %d seeded twin route(s): %v", len(res.Seeded), res.Seeded)
	}
	got, err := discovery.LoadInventory(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(got.Endpoints) != 2 {
		t.Fatalf("lab inventory polluted: %d endpoints, want 2: %+v", len(got.Endpoints), got.Endpoints)
	}
	for _, ep := range got.Endpoints {
		if ep.Source == "twin" || strings.Contains(ep.URL, ":12777") {
			t.Fatalf("twin route leaked into lab inventory: %+v", ep)
		}
	}
}

// Wave2-R: a real twin on a custom port seeds routes on THAT port
// (derived from the twin inventory), not the default 12777.
func TestWave2RTwinCustomPortDerivedFromInventory(t *testing.T) {
	dir := testDir(t, true)
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/", URL: "http://127.0.0.1:18999/", Protocol: "rest", Source: "twin"},
	}}
	if err := discovery.WriteInventory(dir, inv); err != nil {
		t.Fatal(err)
	}
	p := NewProvisioner(dir, "nonexistent-vendor", testScope(), true, 0)
	res, err := p.Provision("cors-misconfiguration")
	if err != nil {
		t.Fatalf("twin provision cors: %v", err)
	}
	if len(res.Seeded) != 1 {
		t.Fatalf("twin seeded = %v, want 1 route", res.Seeded)
	}
	got, _ := discovery.LoadInventory(dir)
	found := false
	for _, ep := range got.Endpoints {
		if ep.Path == "/api/cors" {
			found = true
			if ep.URL != "http://127.0.0.1:18999/api/cors" {
				t.Fatalf("seeded URL = %q, want custom twin port 18999", ep.URL)
			}
		}
	}
	if !found {
		t.Fatal("/api/cors not seeded on real twin")
	}
}
