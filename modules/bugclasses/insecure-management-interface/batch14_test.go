package insecmgmt

import (
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestBatch14MarkerTiersAndOrigins(t *testing.T) {
	if ok, _, strong := managementMarker("<h1>Admin Dashboard</h1>"); !ok || strong {
		t.Fatal("admin dashboard must be a weak marker")
	}
	if ok, _, strong := managementMarker("Spring Boot Actuator"); !ok || !strong {
		t.Fatal("actuator must be a strong marker")
	}
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/", URL: "https://x.test/"},
		{Method: "GET", Path: "/actuator/env", URL: "https://api.x.test/actuator/env"},
		{Method: "GET", Path: "/admin", URL: "https://evil.test/admin"},
	}}
	scope := &core.Scope{Target: "x.test", InScope: []string{"x.test", "api.x.test"}}
	urls, _ := probeURLs(inv, scope)
	foundEnv, foundEvil := false, false
	for _, u := range urls {
		if u == "https://api.x.test/actuator/env" {
			foundEnv = true
		}
		if u == "https://evil.test/admin" {
			foundEvil = true
		}
	}
	if !foundEnv {
		t.Fatalf("inventory mgmt path on subdomain starved: %v", urls)
	}
	if foundEvil {
		t.Fatalf("out-of-scope origin probed: %v", urls)
	}
}
