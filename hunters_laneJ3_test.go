package main

import "testing"

// Lane J3: 0.144 muse.ai registry showed starved 10 even
// though altflow alternate-ran for all 10, because primary
// and altflow hunter records both carry status done and the
// first (primary starved) reason won the evidence slot.
// Alternate-ran (degraded:partial) must outrank primary
// starved; a genuine primary ran must still outrank the
// alternate.
func TestRegistryAltflowPartialOutranksStarvedLaneJ3(t *testing.T) {
	j := &journalData{Records: []journalRecord{
		{Kind: "hunter", Name: "BC06", Module: "BC06", Status: "done",
			Reason: "0 new candidate(s) - csv-injection: no-surface (no GET export endpoint with a probeable field param)"},
		{Kind: "hunter", Name: "BC06", Module: "BC06", Status: "done",
			Reason: "0 new candidate(s) - degraded:partial alternate-only (export-route mining): consumed endpoints=800 matched=9; candidates=0, primary flow not tested, next: user supplies own test-a session"},
		{Kind: "hunter", Name: "BC03", Module: "BC03", Status: "done",
			Reason: "0 new candidate(s) - brute-force-rate-limit: probed login point, no lockout signal"},
		{Kind: "hunter", Name: "BC03", Module: "BC03", Status: "done",
			Reason: "0 new candidate(s) - degraded:partial alternate-only (auth-route mining): candidates=0, primary flow not tested"},
	}}
	rows := buildRegistryAccounting(&bundleModel{}, j)
	byID := map[string]registryRow{}
	for _, r := range rows {
		if r.Kind == "hunter" {
			byID[r.ID] = r
		}
	}
	if got := byID["BC06"].Status; got != "degraded:partial" {
		t.Fatalf("BC06 status=%q want degraded:partial (reason=%q)", got, byID["BC06"].Reason)
	}
	if got := byID["BC03"].Status; got != "ran" {
		t.Fatalf("BC03 status=%q want ran (genuine primary beats alternate, reason=%q)", got, byID["BC03"].Reason)
	}
}

// Lane J3: an alternate-only detail that also names the
// primary no-surface is partial, not starved.
func TestNormalizeAlternateOnlyBeatsNoSurfaceLaneJ3(t *testing.T) {
	got := normalizeHunterRowState("ran",
		"degraded:partial alternate-only: primary no-surface, alternate consumed endpoints=800")
	if got != "degraded:partial" {
		t.Fatalf("normalize=%q want degraded:partial", got)
	}
	if got := normalizeHunterRowState("ran", "csv-injection: no-surface"); got != "starved:no-surface" {
		t.Fatalf("normalize primary starved=%q want starved:no-surface", got)
	}
}
