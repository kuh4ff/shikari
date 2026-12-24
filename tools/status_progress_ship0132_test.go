package tools

import "testing"

// Ship0132 hang fix: verify progress must fire once per tool
// with a monotonic done count ending at total, so `tools
// status` never sits silent while probes run.
func TestVerifyToolsParallelProgressShip0132(t *testing.T) {
	names := []string{"a", "b", "c", "d", "e"}
	var dones []int
	results := verifyToolsParallelProgress(names, 2, func(n string) VerifyResult {
		return VerifyResult{Name: n, OK: true}
	}, func(done, total int, name string) {
		if total != len(names) {
			t.Errorf("total=%d want %d", total, len(names))
		}
		dones = append(dones, done)
	})
	if len(results) != len(names) {
		t.Fatalf("results=%d want %d", len(results), len(names))
	}
	if len(dones) != len(names) {
		t.Fatalf("progress calls=%d want %d", len(dones), len(names))
	}
	for i, d := range dones {
		if d != i+1 {
			t.Fatalf("progress done sequence %v not monotonic 1..%d", dones, len(names))
		}
	}
}
