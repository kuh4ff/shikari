package tui

import (
	"testing"

	"shikari/core/events"
)

func TestAPIStatusLineQuietWithoutEvents(t *testing.T) {
	m := NewLiveModelVerbose(fixtureDir(t), nil, false)
	if m.evAPIFindings != 0 {
		t.Errorf("evAPIFindings with no api events = %d, want 0", m.evAPIFindings)
	}
	if got := apiStatusLine(0); got != "" {
		t.Errorf("apiStatusLine(0) = %q, want empty", got)
	}
}

func TestAPIStatusLineFromEvents(t *testing.T) {
	m := NewLiveModelVerbose(fixtureDir(t), nil, false)
	m.applyEvent(events.APIFinding("mass-assignment", "http://127.0.0.1/api/user", "confirmed", "api-candidates.md#api-1"))
	if m.evAPIFindings != 1 {
		t.Fatalf("evAPIFindings after one api_finding = %d, want 1", m.evAPIFindings)
	}
	if got := apiStatusLine(m.evAPIFindings); got != "api: 1 finding" {
		t.Errorf("api line after one finding = %q", got)
	}
	m.applyEvent(events.APIFinding("graphql-field-authz", "http://127.0.0.1/graphql", "confirmed", "api-candidates.md#api-2"))
	if got := apiStatusLine(m.evAPIFindings); got != "api: 2 findings" {
		t.Errorf("api line after two findings = %q", got)
	}
	// A replay_done event does not disturb the count (the
	// batch detail lives in the run dir).
	m.applyEvent(events.ReplayDone("api-x", map[string]int{"same": 2, "differs": 1}, "differs"))
	if got := apiStatusLine(m.evAPIFindings); got != "api: 2 findings" {
		t.Errorf("api line after replay_done = %q", got)
	}
}

func TestAPIStatusLineHelpers(t *testing.T) {
	if got := apiStatusLine(1); got != "api: 1 finding" {
		t.Errorf("apiStatusLine(1) = %q", got)
	}
	if got := apiStatusLine(3); got != "api: 3 findings" {
		t.Errorf("apiStatusLine(3) = %q", got)
	}
	if got := apiStatusLine(-1); got != "" {
		t.Errorf("apiStatusLine(-1) = %q, want empty", got)
	}
}
