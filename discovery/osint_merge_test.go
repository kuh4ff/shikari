package discovery

import (
	"testing"

	"shikari/core"
)

// MergeOSINTSubdomains (wire-all Phase 2 Batch 6): the same
// shape as TestMergeDigCNAMEs — the first host merges (its
// GET "/" row is new), the second does NOT become a second
// row (addURL dedups on (method, path)), and the out-of-scope
// name never reaches addURL.
func TestMergeOSINTSubdomains(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "cdn.example.com", "www.example.com"}}
	inv := &Inventory{Target: "example.com"}
	added := MergeOSINTSubdomains(s, inv, []string{"cdn.example.com", "evil.example.org", "www.example.com"}, "theharvester")
	// wave9 host-aware dedup: cdn and www roots are distinct rows.
	if added != 2 {
		t.Fatalf("MergeOSINTSubdomains added = %d, want 2 (cdn + www, evil out of scope)", added)
	}
	if len(inv.Endpoints) != 2 || inv.Endpoints[0].Subdomain != "cdn.example.com" {
		t.Fatalf("inventory = %+v, want cdn + www rows", inv.Endpoints)
	}
	if inv.Endpoints[0].Source != "theharvester" {
		t.Fatalf("row source = %q, want theharvester", inv.Endpoints[0].Source)
	}
}

func TestMergeOSINTSubdomainsRootAlreadyPresent(t *testing.T) {
	// The documented dedup consequence (same as dig): when
	// the inventory already has a GET "/" row (the normal
	// case — the target root), a subdomain root collides with
	// it and adds nothing. The merge is attempted, the count
	// is honest (0), and the names stay visible in
	// theharvester.json / recon-ng.json / spiderfoot.json.
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "cdn.example.com"}}
	inv := &Inventory{Target: "example.com"}
	if !addURL(inv, s, "GET", "https://example.com/", "endpoints") {
		t.Fatal("seed row did not add")
	}
	// wave9: subdomain root no longer collides with apex root.
	if added := MergeOSINTSubdomains(s, inv, []string{"cdn.example.com"}, "recon-ng"); added != 1 {
		t.Fatalf("MergeOSINTSubdomains added = %d, want 1 (cdn root distinct from apex)", added)
	}
	if len(inv.Endpoints) != 2 {
		t.Fatalf("endpoints = %d, want 2", len(inv.Endpoints))
	}
}

func TestMergeOSINTSubdomainsNilSafe(t *testing.T) {
	if n := MergeOSINTSubdomains(nil, nil, nil, "spiderfoot"); n != 0 {
		t.Fatalf("MergeOSINTSubdomains(nil) = %d, want 0", n)
	}
	if n := MergeOSINTSubdomains(&core.Scope{Target: "example.com"}, &Inventory{}, nil, "spiderfoot"); n != 0 {
		t.Fatalf("MergeOSINTSubdomains(no hosts) = %d, want 0", n)
	}
}

func TestMergeOSINTSubdomainsSkipsIPs(t *testing.T) {
	// An IP in the host list (spiderfoot reports IPs
	// separately, but a sloppy list must not become a row).
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "cdn.example.com"}}
	inv := &Inventory{Target: "example.com"}
	added := MergeOSINTSubdomains(s, inv, []string{"93.184.216.34", "cdn.example.com"}, "spiderfoot")
	if added != 1 {
		t.Fatalf("MergeOSINTSubdomains added = %d, want 1 (cdn only, IP skipped)", added)
	}
}
