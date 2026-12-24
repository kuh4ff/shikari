package tui

import (
	"testing"

	"shikari/core/events"
)

func TestPlanStatusLineQuietWithoutEvents(t *testing.T) {
	m := NewLiveModelVerbose(fixtureDir(t), nil, false)
	if m.evPlanHypotheses != 0 {
		t.Errorf("evPlanHypotheses with no plan events = %d, want 0", m.evPlanHypotheses)
	}
	if got := planStatusLine(0); got != "" {
		t.Errorf("planStatusLine(0) = %q, want empty", got)
	}
}

func TestPlanStatusLineFromEvents(t *testing.T) {
	m := NewLiveModelVerbose(fixtureDir(t), nil, false)
	m.applyEvent(events.HypothesisPlanned("hyp-1", "GET /api/user/123", "authz", "r2"))
	if m.evPlanHypotheses != 1 {
		t.Fatalf("evPlanHypotheses after one hypothesis_planned = %d, want 1", m.evPlanHypotheses)
	}
	if got := planStatusLine(m.evPlanHypotheses); got != "plan: 1 hypothesis" {
		t.Errorf("plan line after one hypothesis = %q", got)
	}
	m.applyEvent(events.HypothesisPlanned("hyp-2", "GET /api/user/123", "injection", "r4"))
	if got := planStatusLine(m.evPlanHypotheses); got != "plan: 2 hypotheses" {
		t.Errorf("plan line after two hypotheses = %q", got)
	}
	// A hypothesis_closed event does not decrement the
	// planned count (it counts hypotheses planned, not
	// hypotheses still open).
	m.applyEvent(events.HypothesisClosed("hyp-1", "falsified", "account B got 403"))
	if got := planStatusLine(m.evPlanHypotheses); got != "plan: 2 hypotheses" {
		t.Errorf("plan line after hypothesis_closed = %q, want the count unchanged", got)
	}
	// A replay_done event does not disturb the count.
	m.applyEvent(events.ReplayDone("plan-x", map[string]int{"same": 2, "differs": 1}, "differs"))
	if got := planStatusLine(m.evPlanHypotheses); got != "plan: 2 hypotheses" {
		t.Errorf("plan line after replay_done = %q", got)
	}
}

func TestPlanStatusLineHelpers(t *testing.T) {
	if got := planStatusLine(1); got != "plan: 1 hypothesis" {
		t.Errorf("planStatusLine(1) = %q", got)
	}
	if got := planStatusLine(3); got != "plan: 3 hypotheses" {
		t.Errorf("planStatusLine(3) = %q", got)
	}
	if got := planStatusLine(-1); got != "" {
		t.Errorf("planStatusLine(-1) = %q, want empty", got)
	}
}
