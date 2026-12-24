// Resilience Phase C C4b tests (DESIGN.md §6 C4): the DAG ffuf
// fallback's TargetType stays "unknown" (§5.4 — a documented
// limitation, not a bug: the Endpoints step runs BEFORE the
// TargetType step, so no classification exists yet when the
// fallback selects its strategy).
package orchestrate

import (
	"testing"
)

// TestFFUFallbackStaysUnknown pins the §5.4 decision: the ffuf
// fallback strategy is selected with target type "unknown"
// (seed-driven, no target-type bias). If this test ever fails
// because someone "fixed" the unknown, the DAG order was
// broken — the classifier needs the endpoints the fallback is
// still discovering.
func TestFFUFallbackStaysUnknown(t *testing.T) {
	r := &runnerEnv{cfg: Config{Target: "example.test", BaseURL: "https://example.test", Safe: true, Strategy: mustPhaseBEngine(t), RunID: "run-1"}, base: "https://example.test"}
	st := NewState("example.test", "https://example.test")
	_, _, sel := r.ffufStrategyArgs(st)
	if sel == nil {
		t.Fatal("engine set but no selection returned")
	}
	if sel.Context.TargetType != "unknown" {
		t.Errorf("ffuf fallback target type = %q, want \"unknown\" (Endpoints runs before TargetType)", sel.Context.TargetType)
	}
}
