package tools

import "testing"

func TestFix1623InconclusiveNotPruned(t *testing.T) {
	got := pruneNames([]BrokenTool{{Name: "fping", Inconclusive: true}, {Name: "realbroken"}})
	if len(got) != 1 || got[0] != "realbroken" {
		t.Fatalf("pruneNames=%v", got)
	}
}
