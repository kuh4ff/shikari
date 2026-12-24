package discovery

import (
	"testing"

	"shikari/core"
)

// phase374 integrate B4-B6: apex-only scope admits no subdomains;
// explicit wildcard does; OOS subtree always vetoed.
func TestBatch456SubdomainScopeWildcardGate(t *testing.T) {
	apex := &core.Scope{Target: "example.com", InScope: []string{"example.com"}}
	if subdomainInScope(apex, "api.example.com") {
		t.Fatal("apex-only scope must not admit api.example.com")
	}
	if !subdomainInScope(apex, "example.com") {
		t.Fatal("apex itself must be in scope")
	}
	wild := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}, OutOfScope: []string{"admin.example.com"}}
	if !subdomainInScope(wild, "api.example.com") {
		t.Fatal("wildcard scope must admit api.example.com")
	}
	if subdomainInScope(wild, "x.admin.example.com") {
		t.Fatal("OOS subtree must veto x.admin.example.com")
	}
	// DigHosts: non-live in-scope names included after live (dangling CNAME).
	hosts := DigHosts(wild, []SubdomainResult{{Name: "dead.example.com", Live: false}, {Name: "api.example.com", Live: true}}, 10)
	found := map[string]bool{}
	for _, h := range hosts {
		found[h] = true
	}
	if !found["dead.example.com"] || !found["api.example.com"] {
		t.Fatalf("DigHosts must include non-live dangling names: %v", hosts)
	}
}
