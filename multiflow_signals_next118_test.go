package main

import (
	"testing"

	"shikari/discovery"
)

// NEXT118 (28 Dec 2026): batch-2 localhost lab hunt me
// host.live tha par host.resolved nahi -- alterx/gotator
// not-triggered reh gaye. Root: multiflowSignals
// inventory target ko endpoints par live manta hai
// (multiflow_signals.go), recon producer sirf store
// hosts dekhta hai, store hunt-end par banta hai.
// Probe pehle FAIL, fix ke baad wahi evidence rule
// recon me bhi; bina endpoint ke mint 0.
func TestNext118ReconInventoryTargetResolved(t *testing.T) {
	facts := multiflowFacts{
		Inv: discovery.Inventory{
			Target: "localhost",
			Endpoints: []discovery.Endpoint{
				{Subdomain: "localhost", Path: "/api/health"},
				{Subdomain: "localhost", Path: "/api/items"},
			},
		},
	}
	found := false
	for _, s := range multiflowReconSignals(facts) {
		if s.Kind == "host.resolved" && s.Target == "localhost" {
			found = true
		}
	}
	if !found {
		t.Errorf("host.resolved localhost nahi mila, want inventory-target live evidence se mint")
	}
	// Bina endpoint: absence se mint kabhi nahi.
	empty := multiflowFacts{Inv: discovery.Inventory{Target: "localhost"}}
	for _, s := range multiflowReconSignals(empty) {
		if s.Kind == "host.resolved" {
			t.Errorf("bina endpoint host.resolved mint hua: %+v", s)
		}
	}
}

func TestNext118AlterxStdinCap(t *testing.T) {
	if got := next118AlterxStdin(nil); got != "" {
		t.Errorf("empty hosts: %q, want empty", got)
	}
	hosts := []string{"localhost", "admin.localhost", "internal.localhost"}
	if got := next118AlterxStdin(hosts); got != "localhost\nadmin.localhost\ninternal.localhost\n" {
		t.Errorf("scope hosts: %q", got)
	}
	many := make([]string, 25)
	for i := range many {
		many[i] = "h.localhost"
	}
	if n := len(next118AlterxStdin(many)); n != 20*len("h.localhost\n") {
		t.Errorf("cap 20: bytes=%d", n)
	}
}
