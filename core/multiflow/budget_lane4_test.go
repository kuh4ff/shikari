package multiflow

import (
	"fmt"
	"strings"
	"testing"
)

func TestBudgetForTableBounded(t *testing.T) {
	if got := BudgetForTable(AllVariants()); got != 580 {
		t.Fatalf("BudgetForTable(58 variants) = %d, want 580", got)
	}
	big := make([]Variant, 586)
	for i := range big {
		big[i] = Variant{FlowID: fmt.Sprintf("t.f%d", i), Tool: "t"}
	}
	if got := BudgetForTable(big); got != 1200 {
		t.Fatalf("BudgetForTable(586) = %d, want cap 1200", got)
	}
	if got := BudgetForTable(nil); got != 200 {
		t.Fatalf("BudgetForTable(nil) = %d, want floor 200", got)
	}
	// Checkpoint allowance cumulative 40/75/100.
	if a, b, c := CheckpointAllowance(1000, 0, 3),
		CheckpointAllowance(1000, 1, 3), CheckpointAllowance(1000, 2, 3); a != 400 || b != 750 || c != 1000 {
		t.Fatalf("allowances = %d/%d/%d", a, b, c)
	}
}

func TestPolicyCapsForceSpread(t *testing.T) {
	// One tool with many cheap jobs must not eat the pool:
	// per-tool cap defers its excess by name while another
	// tool's job still runs.
	var variants []Variant
	for i := 0; i < 10; i++ {
		variants = append(variants, Variant{
			FlowID: fmt.Sprintf("spam.f%d", i), Tool: "spam",
			TriggerKinds: []string{"go"}, Cost: 10, Priority: 50,
		})
	}
	variants = append(variants, Variant{
		FlowID: "other.f1", Tool: "other",
		TriggerKinds: []string{"go"}, Cost: 10, Priority: 10,
	})
	policy := &BudgetPolicy{PerToolSpentCap: 30, PerTargetSpentCap: 1000, PerFlowJobCap: 25}
	w := New(variants, Options{Budget: 1000, Policy: policy})
	w.Seed(Signal{Kind: "go", Target: "h1", Fingerprint: "f1"})
	ran := map[string]int{}
	w.Run(func(j Job) Result { ran[j.Tool]++; return Result{} })
	if ran["spam"] != 3 || ran["other"] != 1 {
		t.Fatalf("ran = %v, want spam capped at 3, other 1", ran)
	}
	deferred := 0
	for _, r := range w.Records() {
		if r.State == StateDeferred && strings.Contains(r.Reason, "budget:tool-cap:spam") {
			deferred++
		}
	}
	if deferred != 7 {
		t.Fatalf("tool-cap deferred = %d, want 7 named", deferred)
	}
	if w.Spent() != 40 {
		t.Fatalf("spent = %d, want 40", w.Spent())
	}
}

func TestPolicyWideAndFlowCapsAndTopUp(t *testing.T) {
	variants := []Variant{
		{FlowID: "w.a", Tool: "w", TriggerKinds: []string{"go"}, Cost: 100, Priority: 30},
		{FlowID: "w.b", Tool: "w", TriggerKinds: []string{"go"}, Cost: 100, Priority: 20},
		{FlowID: "c.a", Tool: "c", TriggerKinds: []string{"go"}, Cost: 1, Priority: 10, MaxJobs: 300},
	}
	policy := &BudgetPolicy{WideCostThreshold: 50, WideJobCap: 1, PerFlowJobCap: 2}
	w := New(variants, Options{Budget: 150, Policy: policy})
	for i := 0; i < 5; i++ {
		w.Seed(Signal{Kind: "go", Target: "h1", Fingerprint: fmt.Sprintf("f%d", i)})
	}
	w.Run(func(Job) Result { return Result{} })
	reasons := map[string]int{}
	for _, r := range w.Records() {
		reasons[r.Reason]++
	}
	joined := fmt.Sprint(reasons)
	if !strings.Contains(joined, "budget:wide-cap") {
		t.Fatalf("no wide-cap deferral: %v", reasons)
	}
	// Top-up revives deferred only via re-seed (honest rows).
	before := len(w.Records())
	w.AddBudget(1000)
	w.Seed(Signal{Kind: "go", Target: "h1", Fingerprint: "f9"})
	w.Run(func(Job) Result { return Result{} })
	if len(w.Records()) <= before {
		t.Fatal("top-up + re-seed produced no new records")
	}
}

func TestPolicyNilKeepsLegacyOrdering(t *testing.T) {
	// Same priority, expensive first enqueued: legacy FIFO
	// runs it first; cheap-first policy flips it. Both
	// pinned so the opt-in is explicit.
	variants := []Variant{
		{FlowID: "t.expensive", Tool: "t", TriggerKinds: []string{"go"}, Cost: 50, Priority: 10},
		{FlowID: "t.cheap", Tool: "t", TriggerKinds: []string{"go"}, Cost: 1, Priority: 10},
	}
	order := func(policy *BudgetPolicy) []string {
		w := New(variants, Options{Policy: policy})
		w.Seed(Signal{Kind: "go", Target: "h1", Fingerprint: "f1"})
		var out []string
		w.Run(func(j Job) Result { out = append(out, j.FlowID); return Result{} })
		return out
	}
	if got := order(nil); got[0] != "t.expensive" {
		t.Fatalf("legacy order = %v", got)
	}
	if got := order(&BudgetPolicy{CheapFirstTieBreak: true}); got[0] != "t.cheap" {
		t.Fatalf("cheap-first order = %v", got)
	}
}
