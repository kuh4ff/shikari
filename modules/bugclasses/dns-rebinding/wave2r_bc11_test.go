package dnsrebinding

import (
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// Wave2-R: an out-of-scope inventory host (localhost canary in a
// 127.0.0.1 lab scope) must not be DNS-resolved or flagged.
// Before the fix it minted a confirmed High DNS-rebinding
// finding for a host outside scope.
func TestWave2ROutOfScopeHostNotResolved(t *testing.T) {
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1", "api.lab.test"}, RateLimitPerSec: 5}
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "localhost", URL: "http://localhost:18924/search?q=hello"},
		{Subdomain: "api.lab.test", URL: "https://api.lab.test/x"},
		{Subdomain: "evil.example", URL: "https://evil.example/x"},
		{Subdomain: "127.0.0.1", URL: "http://127.0.0.1:18923/"},
	}}
	hosts := inventoryHosts(inv, scope)
	for _, h := range hosts {
		if h == "localhost" || h == "evil.example" {
			t.Fatalf("out-of-scope host %q in resolve list %v", h, hosts)
		}
	}
	found := false
	for _, h := range hosts {
		if h == "api.lab.test" {
			found = true
		}
	}
	if !found {
		t.Fatalf("in-scope host api.lab.test missing from %v", hosts)
	}
}
