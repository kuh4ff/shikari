package main

import "testing"

// Run-2 cases verbatim: muse.ai, no live sessions, Luna OFF.
var run2 = RunBlockers{LiveSessions: nil, LunaEnabled: false}

func TestRun2States(t *testing.T) {
	cases := []struct {
		o    HunterOutcome
		want HunterState
	}{
		{HunterOutcome{ID: "H06", MissingApproval: "graphql"}, StateBlockedApprove},
		{HunterOutcome{ID: "H08", MissingApproval: "race", MissingConfig: "config/race-targets.json"}, StateBlockedApprove},
		{HunterOutcome{ID: "H05", MissingConfig: "config/flows.json"}, StateBlockedConfig},
		{HunterOutcome{ID: "H42", Detail: "h42: config/spec.yaml missing - drift check skipped (config-missing)"}, StateBlockedConfig},
		{HunterOutcome{ID: "H58", Detail: "no H58 probe in this run"}, StateStarvedNoSurface},
		{HunterOutcome{ID: "H20", Detail: "h20/h29/h47/h49/h50/h52: no evidence in this inventory"}, StateStarvedNoSurface},
		{HunterOutcome{ID: "BC05", Detail: "css-injection: no-surface (no GET endpoint with a probeable param)"}, StateStarvedNoSurface},
		{HunterOutcome{ID: "H03", OtherCommand: "burp"}, StateNotCovered},
		{HunterOutcome{ID: "H01", NeedsSession: true}, StateBlockedSession},
		{HunterOutcome{ID: "H17", NeedsLuna: true}, StateBlockedLuna},
		{HunterOutcome{ID: "BC12", Probes: 8, ChunksScanned: 8, ChunksTotal: 54}, StateDegradedPartial},
		{HunterOutcome{ID: "PSW06", Probes: 10}, StateRan},
	}
	for _, c := range cases {
		if got := NormalizeState(c.o, run2); got != c.want {
			t.Errorf("%s: got %s want %s", c.o.ID, got, c.want)
		}
	}
}

func TestPackCopyDropped(t *testing.T) {
	o := HunterOutcome{ID: "H07", Candidates: 0, PackCandidates: 1}
	if OwnedCandidates(o) != 0 {
		t.Fatal("pack candidate must not count for member hunter")
	}
}

func TestConfirmGates(t *testing.T) {
	base := ValidateEvidence{Signal1: true, Signal2: true, BenignControlPass: true}
	bc20 := base
	bc20.Class, bc20.RealParam, bc20.SemanticDiff = "BC20", false, false
	if Confirmable(bc20) {
		t.Fatal("BC20 synthetic-param diff must not confirm")
	}
	bc41 := base
	bc41.Class, bc41.BodyTruncated = "BC41", true
	if Confirmable(bc41) {
		t.Fatal("BC41 truncated-body diff must not confirm")
	}
	bc38 := base
	bc38.Class, bc38.ModernBrowserSafe = "BC38", true
	if Confirmable(bc38) {
		t.Fatal("BC38 legacy-only tabnabbing is info")
	}
	bc33 := base
	bc33.Class, bc33.BenignControlPass = "BC33", false
	if Confirmable(bc33) {
		t.Fatal("BC33 without benign control stays needs-review")
	}
	ok := base
	ok.Class = "BC04"
	if !Confirmable(ok) {
		t.Fatal("two signals + benign control should confirm")
	}
}

func TestChainHypothesisNeedsProbe(t *testing.T) {
	if ChainHopState(false, false, false) != "blocked" {
		t.Fatal("predicate count alone must not hypothesise a hop")
	}
}

func TestNormalizeHunterRowStateLaneF1(t *testing.T) {
	cases := []struct{ status, reason, want string }{
		{"ran", "css-injection: no-surface (no GET endpoint)", "starved:no-surface"},
		{"failed", "h42: config/spec.yaml missing - drift check skipped", "blocked:config"},
		{"failed", "graphql approve required, not granted", "blocked:approve"},
		{"ran", "no live session for test-a/test-b", "blocked:session"},
		{"ran", "ai_enabled=false, luna off", "blocked:luna-off"},
		{"ran", "probed 10 endpoints, 0 candidates", "ran"},
		{"skipped", "skipped: budget", "skipped"},
	}
	for _, c := range cases {
		if got := normalizeHunterRowState(c.status, c.reason); got != c.want {
			t.Errorf("%s/%q: got %s want %s", c.status, c.reason, got, c.want)
		}
	}
}
