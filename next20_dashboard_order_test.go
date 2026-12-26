package main

// NEXT20: dashboard approve-all must install core tools before
// OAST managed setup (interactsh-client is a core tool; OAST
// first left it WARN while the summary claimed done).

import "testing"

func TestApproveAllOrderToolsBeforeOASTNext20(t *testing.T) {
	rows := []readinessRow{
		{ID: "setup"}, {ID: "scope"}, {ID: "ca"}, {ID: "chrome"},
		{ID: "oast"}, {ID: "keys"}, {ID: "tools"}, {ID: "ai"},
	}
	got := approveAllOrder(rows)
	idx := map[string]int{}
	for i, r := range got {
		idx[r.ID] = i
	}
	if idx["tools"] > idx["oast"] {
		t.Fatalf("tools must run before oast: %v", got)
	}
	if len(got) != len(rows) {
		t.Fatalf("order dropped rows: %d != %d", len(got), len(rows))
	}
	// Stable for the rest: setup still before chrome before keys.
	if !(idx["setup"] < idx["chrome"] && idx["chrome"] < idx["keys"]) {
		t.Fatalf("non-dependency order not stable: %v", got)
	}
	// Input slice untouched.
	if rows[4].ID != "oast" || rows[6].ID != "tools" {
		t.Fatal("approveAllOrder mutated its input")
	}
}
