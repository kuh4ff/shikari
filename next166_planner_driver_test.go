package main

import (
	"strings"
	"testing"

	"shikari/core/planner"
	"shikari/core/targets"
)

// NEXT166 wiring: default run planner-driven, explicit
// --modules and --plan file orders respected, gates are
// not touched by ordering (order != approval).
func TestNext166PlannerDrivesDefaultModuleOrder(t *testing.T) {
	mods := append([]string{}, targets.DefaultModules...)
	hyps := []planner.Hypothesis{
		{ID: "h1", Engine: planner.EngineR5, Class: planner.ClassRace},
		{ID: "h2", Engine: planner.EngineR2, Class: planner.ClassAuthz},
	}
	ordered, note, changed := applyPlannerModuleOrder166([]string{"hunt", "--safe"}, mods, hyps, false)
	if !changed {
		t.Fatalf("default run must be planner-driven, note=%q", note)
	}
	// h08 takes the first governed slot, a01 second;
	// ungoverned a05/h02 keep slots 1,2.
	if ordered[0] != "h08" || ordered[1] != "a05" || ordered[2] != "h02" || ordered[3] != "a01" {
		t.Fatalf("ordered = %v", ordered)
	}
	if !strings.Contains(note, "order approval nahi") {
		t.Fatalf("note must name gate invariant: %q", note)
	}
	// Same module set, only permuted.
	if len(ordered) != len(mods) {
		t.Fatalf("module count changed: %v vs %v", ordered, mods)
	}
	seen := map[string]int{}
	for _, m := range ordered {
		seen[m]++
	}
	for _, m := range mods {
		if seen[m] != 1 {
			t.Fatalf("module %s count %d in %v", m, seen[m], ordered)
		}
	}

	// Explicit --modules: user order wins, no reorder.
	ordered, note, changed = applyPlannerModuleOrder166(
		[]string{"hunt", "--safe", "--modules", "a01,h08"}, []string{"a01", "h08"}, hyps, false)
	if changed || ordered[0] != "a01" || !strings.Contains(note, "sammanit") {
		t.Fatalf("explicit order must stand: %v changed=%v note=%q", ordered, changed, note)
	}
	// --all-modules likewise.
	if _, _, changed = applyPlannerModuleOrder166(
		[]string{"hunt", "--safe", "--all-modules"}, mods, hyps, false); changed {
		t.Fatal("--all-modules order must not be planner-reordered")
	}
	// --plan file: PlanModuleOrder already ran, no double.
	if _, note, changed = applyPlannerModuleOrder166(
		[]string{"hunt", "--safe", "--plan", "plan.json"}, mods, hyps, true); changed || !strings.Contains(note, "double nahi") {
		t.Fatalf("plan-file must not double-reorder: changed=%v note=%q", changed, note)
	}
	// No hypotheses: fixed order, named.
	if ordered, _, changed = applyPlannerModuleOrder166(
		[]string{"hunt", "--safe"}, mods, nil, false); changed || ordered[0] != "a01" {
		t.Fatalf("no-hyp must keep fixed order: %v changed=%v", ordered, changed)
	}
}
