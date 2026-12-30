package planner

import "testing"

// NEXT166: default-run hypotheses drive governed-module
// order slot-preserving; fixed order only when nothing
// ranks differently.
func TestNext166HypothesisModuleOrder(t *testing.T) {
	mods := []string{"a01", "a05", "h02", "h05", "burp-otp", "h06", "h08", "pack-live"}
	// Top hypothesis race (r5/h08), then api-surface
	// (r8/h06): governed slots are 0,3,5,6 and must refill
	// h08,h06, then unranked a01,h05 in original order.
	// Ungoverned a05/h02/burp-otp/pack-live never move.
	hyps := []Hypothesis{
		{ID: "h1", Engine: EngineR5, PayoffRank: PayoffRace},
		{ID: "h2", Engine: EngineR8, PayoffRank: PayoffAPISurface},
		{ID: "h3", Engine: EngineR4, PayoffRank: PayoffInjection},
	}
	got := HypothesisModuleOrder(mods, hyps)
	want := []string{"h08", "a05", "h02", "h06", "burp-otp", "a01", "h05", "pack-live"}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("order = %v, want %v", got, want)
		}
	}
	// Input slice untouched.
	if mods[0] != "a01" {
		t.Fatalf("input mutated: %v", mods)
	}
	// No hypotheses: byte-for-byte fixed order.
	if got := HypothesisModuleOrder(mods, nil); got[0] != "a01" || got[6] != "h08" {
		t.Fatalf("no-hyp order changed: %v", got)
	}
	// r4-only (governs no module): fixed order stands.
	r4 := []Hypothesis{{ID: "h1", Engine: EngineR4}}
	if got := HypothesisModuleOrder(mods, r4); got[0] != "a01" || got[3] != "h05" || got[5] != "h06" {
		t.Fatalf("r4-only order changed: %v", got)
	}
	// Rank matching fixed order (r2 first) is a no-op, not
	// a reshuffle.
	r2first := []Hypothesis{
		{ID: "h1", Engine: EngineR2}, {ID: "h2", Engine: EngineR3},
		{ID: "h3", Engine: EngineR8}, {ID: "h4", Engine: EngineR5},
	}
	got = HypothesisModuleOrder(mods, r2first)
	for i := range mods {
		if got[i] != mods[i] {
			t.Fatalf("rank==fixed must be no-op: %v vs %v", got, mods)
		}
	}
}
