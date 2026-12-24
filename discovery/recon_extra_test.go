// Tests for Batch 7's discovery-side helpers (recon_extra.go):
// the SubdomainInScope export, dig host selection, and the
// CNAME merge through addURL. No binary is needed for any test
// here — the merge and selection are pure inventory logic.
package discovery

import (
	"fmt"
	"strings"
	"testing"

	"shikari/core"
)

func TestSubdomainInScopeExport(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}, OutOfScope: []string{"bad.example.com"}}
	cases := []struct {
		host string
		want bool
	}{
		{"example.com", true},           // the target itself
		{"www.example.com", true},       // proper subdomain
		{"a.b.example.com", true},       // deeper subdomain
		{"evil-example.com", false},     // suffix lookalike, not a subdomain
		{"example.com.evil.com", false}, // target as a prefix of another domain
		{"bad.example.com", false},      // OutOfScope vetoes first
		{"other.org", false},            // unrelated
		{"", false},
	}
	for _, tc := range cases {
		if got := SubdomainInScope(s, tc.host); got != tc.want {
			t.Errorf("SubdomainInScope(%q) = %v, want %v", tc.host, got, tc.want)
		}
		// The export must agree with the unexported predicate
		// it wraps — a drift between the two would silently
		// split the scope rule in two.
		if got := subdomainInScope(s, tc.host); got != tc.want {
			t.Errorf("subdomainInScope(%q) = %v, want %v", tc.host, got, tc.want)
		}
	}
}

func TestDigHosts(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}}
	results := []SubdomainResult{
		{Name: "www.example.com", Live: true},
		{Name: "api.example.com", Live: true},
		{Name: "evil.example.org", Live: true},     // out of scope: never queried
		{Name: "staging.example.com", Live: false}, // not live: no round trip
		{Name: "example.com", Live: true},          // dup of the target
	}
	got := DigHosts(s, results, 50)
	want := []string{"example.com", "api.example.com", "www.example.com", "staging.example.com"} // phase374 B4: non-live dangling names included after live
	if strings.Join(got, ",") != strings.Join(want, ",") {
		t.Fatalf("DigHosts = %v, want %v (target first, then sorted Live in-scope names)", got, want)
	}
}

func TestDigHostsIPTarget(t *testing.T) {
	s := &core.Scope{Target: "93.184.216.34"}
	// An IP target has no names to query — not even itself.
	if got := DigHosts(s, []SubdomainResult{{Name: "93.184.216.34", Live: true}}, 50); len(got) != 0 {
		t.Fatalf("DigHosts(IP target) = %v, want empty", got)
	}
}

func TestDigHostsCap(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}}
	var results []SubdomainResult
	for i := 0; i < 60; i++ {
		results = append(results, SubdomainResult{Name: fmt.Sprintf("h%02d.example.com", i), Live: true})
	}
	got := DigHosts(s, results, 50)
	if len(got) != 50 {
		t.Fatalf("DigHosts cap: got %d hosts, want 50", len(got))
	}
	// Target first, then the first 49 sorted Live names.
	if got[0] != "example.com" || got[1] != "h00.example.com" || got[49] != "h48.example.com" {
		t.Fatalf("DigHosts cap order wrong: first=%q second=%q last=%q", got[0], got[1], got[49])
	}
}

func TestMergeDigCNAMEs(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "cdn.example.com", "www.example.com"}}
	inv := &Inventory{Target: "example.com"}
	added := MergeDigCNAMEs(s, inv, []string{"cdn.example.com", "evil.example.org", "www.example.com"})
	// cdn merges (its GET "/" row is new); www does NOT become
	// a second row — addURL dedups on (method, path), so the
	// "/" row cdn just created absorbs it; evil is out of
	// scope and never reaches addURL. The count is what
	// addURL reports, not what was attempted.
	// wave9 host-aware dedup: cdn and www roots are distinct.
	if added != 2 {
		t.Fatalf("MergeDigCNAMEs added = %d, want 2 (cdn + www)", added)
	}
	if len(inv.Endpoints) != 2 || inv.Endpoints[0].Subdomain != "cdn.example.com" {
		t.Fatalf("inventory = %+v, want cdn + www rows", inv.Endpoints)
	}
	if inv.Endpoints[0].Source != "dig" {
		t.Fatalf("row source = %q, want dig", inv.Endpoints[0].Source)
	}
}

func TestMergeDigCNAMEsRootAlreadyPresent(t *testing.T) {
	// The documented dedup consequence: when the inventory
	// already has a GET "/" row (the normal case — the target
	// root), a CNAME root collides with it and adds nothing.
	// The merge is attempted, the count is honest (0), and the
	// CNAME target stays visible in dig.json, not in the
	// inventory.
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "cdn.example.com"}}
	inv := &Inventory{Target: "example.com"}
	if !addURL(inv, s, "GET", "https://example.com/", "endpoints") {
		t.Fatal("seed row did not add")
	}
	if added := MergeDigCNAMEs(s, inv, []string{"cdn.example.com"}); added != 1 {
		t.Fatalf("MergeDigCNAMEs added = %d, want 1 (cdn root distinct from apex, wave9)", added)
	}
	if len(inv.Endpoints) != 2 {
		t.Fatalf("endpoints = %d, want 2", len(inv.Endpoints))
	}
}

func TestMergeDigCNAMEsNilSafe(t *testing.T) {
	if n := MergeDigCNAMEs(nil, nil, nil); n != 0 {
		t.Fatalf("MergeDigCNAMEs(nil) = %d, want 0", n)
	}
	if n := MergeDigCNAMEs(&core.Scope{Target: "example.com"}, &Inventory{}, nil); n != 0 {
		t.Fatalf("MergeDigCNAMEs(no targets) = %d, want 0", n)
	}
}
