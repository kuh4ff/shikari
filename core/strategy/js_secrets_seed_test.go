package strategy

// js-secrets seed-collision mechanism test (follow-up to the
// js-secrets identity collision, 2026-12-04). The engine seeds
// by sha256(target|tool|runID|index): three selections with the
// same tool and the same index draw the same seed and record
// three identical strategy rows. The fix is at the call sites
// (main.go: jsluice/jsleak/jsubfinder take indexes 0/1/2 —
// PlanAll's own rule is one index per tool); this test pins the
// engine contract the fix relies on: same tool + same index
// collides, same tool + distinct indexes separates.

import "testing"

func TestJSSecretsSeedCollision(t *testing.T) {
	e := mustEngine(t, nil, allApprovals())
	ctx := InvocationContext{Target: "hostinger.com", TargetType: "e-commerce", RunID: "run-jssec", Phase: "hunt"}
	// Three selections exactly as the unpatched call sites made
	// them (tool "js-secrets", index 0 three times): one seed.
	var seeds [3]string
	for i := 0; i < 3; i++ {
		ctx.Index = 0
		s, err := e.SelectWithinBudget("js-secrets", ctx)
		if err != nil {
			t.Fatalf("SelectWithinBudget js-secrets index 0: %v", err)
		}
		if s == nil {
			t.Fatalf("SelectWithinBudget js-secrets index 0 returned nil (over budget?)")
		}
		seeds[i] = s.Seed
	}
	if seeds[0] != seeds[1] || seeds[1] != seeds[2] {
		t.Fatalf("same tool + same index must draw the same seed (collision mechanism), got %q %q %q", seeds[0], seeds[1], seeds[2])
	}
	// The fixed call sites (indexes 0/1/2): three distinct seeds.
	var fixed [3]string
	for i := 0; i < 3; i++ {
		ctx.Index = i
		s, err := e.SelectWithinBudget("js-secrets", ctx)
		if err != nil {
			t.Fatalf("SelectWithinBudget js-secrets index %d: %v", i, err)
		}
		if s == nil {
			t.Fatalf("SelectWithinBudget js-secrets index %d returned nil (over budget %d?)", i, DefaultStrategyBudget)
		}
		fixed[i] = s.Seed
	}
	if fixed[0] == fixed[1] || fixed[1] == fixed[2] || fixed[0] == fixed[2] {
		t.Fatalf("distinct indexes must draw distinct seeds, got %q %q %q", fixed[0], fixed[1], fixed[2])
	}
}
