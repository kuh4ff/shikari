package tui

import (
	"strings"
	"testing"

	"shikari/core/events"
)

// dashboardRaceLine returns the race-won segment from the
// dashboard parts, or "" when the model shows none.
func dashboardRaceLine(t *testing.T, m LiveModel) string {
	t.Helper()
	for _, p := range m.dashboardParts() {
		if strings.HasPrefix(p.label, "race:") {
			return p.label
		}
	}
	return ""
}

func TestRaceStatusLineQuietWithoutEvents(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModelVerbose(dir, nil, false)
	if got := dashboardRaceLine(t, m); got != "" {
		t.Errorf("race line with no race events = %q, want none (quiet-when-zero)", got)
	}
	if got := raceStatusLine(0); got != "" {
		t.Errorf("raceStatusLine(0) = %q, want empty", got)
	}
}

func TestRaceStatusLineFromEvents(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModelVerbose(dir, nil, false)
	// A race-lost round must NOT light the line: only
	// race-won rounds count.
	m.applyEvent(events.RaceResult("req-redeem", 10, 1, "race-lost", ""))
	if got := dashboardRaceLine(t, m); got != "" {
		t.Errorf("race line after a race-lost round = %q, want none", got)
	}
	m.applyEvent(events.RaceResult("req-redeem", 10, 7, "race-won", "races.jsonl round 1 applied 7"))
	if got := dashboardRaceLine(t, m); got != "race: 1 won" {
		t.Errorf("race line after 1 won round = %q", got)
	}
	m.applyEvent(events.RaceResult("req-redeem", 10, 9, "race-won", "races.jsonl round 2 applied 9"))
	if got := dashboardRaceLine(t, m); got != "race: 2 won" {
		t.Errorf("race line after 2 won rounds = %q", got)
	}
	// An inconclusive round must not increment it either.
	m.applyEvent(events.RaceResult("req-redeem", 10, -1, "inconclusive", ""))
	if got := dashboardRaceLine(t, m); got != "race: 2 won" {
		t.Errorf("race line after an inconclusive round = %q", got)
	}
	if got := raceStatusLine(3); got != "race: 3 won" {
		t.Fatalf("raceStatusLine(3) = %q, want %q", got, "race: 3 won")
	}
}

func TestRaceWonDoesNotDisturbFlowLine(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModelVerbose(dir, nil, false)
	m.applyEvent(events.FlowDeviation("flow-test-1", "skip", "skip-bypassed", "replay/flow-test.json:req-2"))
	m.applyEvent(events.RaceResult("req-redeem", 10, 7, "race-won", "races.jsonl round 1 applied 7"))
	if got := dashboardFlowLine(t, m); got != "flow: 1 deviations" {
		t.Errorf("flow line after race event = %q", got)
	}
	if got := dashboardRaceLine(t, m); got != "race: 1 won" {
		t.Errorf("race line = %q", got)
	}
}
