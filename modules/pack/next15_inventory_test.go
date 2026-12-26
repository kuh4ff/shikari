package pack

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// NEXT15: stub hunters ki ek-ek wajah. Pehle H20/H29/H47/H49/
// H50/H52 ek shared "no evidence in this inventory" line lete
// the (6 distinct rows, identical reason) aur H27/H28 dono
// "no surface in inventory" -- asal missing surface sirf code
// comment me thi. Ab har hunter ki apni named wajah.
func TestNext15StubHunterSkipReasonsDistinct(t *testing.T) {
	scope := &core.Scope{Target: "x.example", InScope: []string{"x.example"}}
	_, skips := RunInventory(nil, discovery.Inventory{Target: "x.example"}, scope)
	joined := strings.Join(skips, "\n")
	if strings.Contains(joined, "h20/h29/h47/h49/h50/h52") {
		t.Fatalf("shared stub skip line ab bhi hai: %v", skips)
	}
	for _, want := range []string{
		"h20: no IaC reference (.tfstate/terraform)",
		"h29: no resilience matrix 5xx data",
		"h47: no multi-version evidence beyond H10",
		"h49: no browser/computer-use agent surface",
		"h50: no cascade/circuit data",
		"h52: no human-trust UX evidence",
		"h27: no WASM module (.wasm)",
		"h28: no A2A/MCP agent endpoint",
	} {
		if !strings.Contains(joined, want) {
			t.Fatalf("skip reason gayab %q in %v", want, skips)
		}
	}
	// Distinct: 8 hunter, 8 alag reason line.
	seen := map[string]bool{}
	for _, sk := range skips {
		for _, id := range []string{"h20:", "h29:", "h47:", "h49:", "h50:", "h52:", "h27:", "h28:"} {
			if strings.HasPrefix(sk, id) {
				if seen[sk] {
					t.Fatalf("duplicate skip reason: %q", sk)
				}
				seen[sk] = true
			}
		}
	}
	if len(seen) != 8 {
		t.Fatalf("distinct stub reasons = %d, want 8 (%v)", len(seen), seen)
	}
}

// H20 IaC surface mile to skip line nahi aani chahiye (candidate
// hai, skip jhooth hoga).
func TestNext15H20NoSkipWhenIaCPresent(t *testing.T) {
	scope := &core.Scope{Target: "x.example", InScope: []string{"x.example"}}
	inv := discovery.Inventory{Target: "x.example", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/.tfstate", URL: "https://x.example/.tfstate", Subdomain: "x.example"},
	}}
	cands, skips := RunInventory(nil, inv, scope)
	found := false
	for _, cd := range cands {
		if cd.Module == "h20_iac" {
			found = true
		}
	}
	if !found {
		t.Fatalf("h20_iac candidate gayab: %v", cands)
	}
	for _, sk := range skips {
		if strings.HasPrefix(sk, "h20:") {
			t.Fatalf("IaC present par h20 skip line: %q", sk)
		}
	}
}
