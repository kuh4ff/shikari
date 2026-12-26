package multiflow

import "testing"

// NEXT8 distinct-tool-first: after tool "ran" spends budget,
// a distinct tool's mid-priority job pops before "ran"
// repeat jobs up to penalty above it; a top-priority repeat
// still wins; flag off keeps legacy priority order.
func TestNext8DistinctToolFirstOrdering(t *testing.T) {
	variants := []Variant{
		{FlowID: "ran.first", Tool: "ran", TriggerKinds: []string{"go"}, Cost: 1, Priority: 50},
		{FlowID: "ran.repeat-mid", Tool: "ran", TriggerKinds: []string{"go"}, Cost: 1, Priority: 40},
		{FlowID: "ran.repeat-top", Tool: "ran", TriggerKinds: []string{"go"}, Cost: 1, Priority: 60},
		{FlowID: "new.mid", Tool: "newtool", TriggerKinds: []string{"go"}, Cost: 1, Priority: 30},
	}
	order := func(policy *BudgetPolicy) []string {
		w := New(variants, Options{Policy: policy})
		w.Seed(Signal{Kind: "go", Target: "h1", Fingerprint: "f1"})
		var out []string
		w.Run(func(j Job) Result { out = append(out, j.FlowID); return Result{} })
		return out
	}
	// Legacy: pure priority.
	if got := order(nil); got[0] != "ran.repeat-top" || got[1] != "ran.first" ||
		got[2] != "ran.repeat-mid" || got[3] != "new.mid" {
		t.Fatalf("legacy order = %v", got)
	}
	// Distinct-first: first job is still the top repeat
	// (nothing ran yet, no penalty); once "ran" has spent,
	// its remaining jobs take -15: new.mid (30) beats
	// ran.first (50-15=35)? No -- 35 > 30, so ran.first is
	// second, then new.mid (30) beats ran.repeat-mid
	// (40-15=25). Distinct coverage no longer waits behind
	// every repeat.
	got := order(&BudgetPolicy{DistinctToolFirst: true})
	want := []string{"ran.repeat-top", "ran.first", "new.mid", "ran.repeat-mid"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("distinct-first order = %v, want %v", got, want)
		}
	}
	if !DefaultPolicy(600).DistinctToolFirst {
		t.Fatal("DefaultPolicy must enable DistinctToolFirst (hunt wire uses it)")
	}
}
