package tui

import (
	"strings"
	"testing"

	"shikari/core/events"
)

// dashboardFlowLine returns the flow deviation segment
// from the dashboard parts, or "" when the model shows none.
func dashboardFlowLine(t *testing.T, m LiveModel) string {
	t.Helper()
	for _, p := range m.dashboardParts() {
		if strings.HasPrefix(p.label, "flow:") {
			return p.label
		}
	}
	return ""
}

func TestFlowStatusLineQuietWithoutEvents(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModelVerbose(dir, nil, false)
	if got := dashboardFlowLine(t, m); got != "" {
		t.Errorf("flow line with no flow events = %q, want none (quiet-when-zero)", got)
	}
	if got := flowStatusLine(0); got != "" {
		t.Errorf("flowStatusLine(0) = %q, want empty", got)
	}
}

func TestFlowStatusLineFromEvents(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModelVerbose(dir, nil, false)
	m.applyEvent(events.FlowDeviation("flow-test-1", "skip", "skip-bypassed", "replay/flow-test.json:req-2"))
	if got := dashboardFlowLine(t, m); got != "flow: 1 deviations" {
		t.Errorf("flow line after 1 deviation = %q", got)
	}
	m.applyEvent(events.FlowDeviation("flow-test-1", "lifecycle", "resurrection", "replay/flow-test.json:req-3"))
	if got := dashboardFlowLine(t, m); got != "flow: 2 deviations" {
		t.Errorf("flow line after 2 deviations = %q", got)
	}
	if got := flowStatusLine(3); got != "flow: 3 deviations" {
		t.Errorf("flowStatusLine(3) = %q, want %q", got, "flow: 3 deviations")
	}
}

func TestFlowDeviationDoesNotDisturbAuthzLine(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModelVerbose(dir, nil, false)
	m.applyEvent(events.AuthzCandidate("GET /api/objects/1", []string{"A", "B"}, "bypassed", "replay/authz-test.json:req-1"))
	m.applyEvent(events.FlowDeviation("flow-test-1", "skip", "skip-bypassed", "replay/flow-test.json:req-2"))
	if got := dashboardAuthzLine(t, m); got != "authz: 1 candidates" {
		t.Errorf("authz line after flow event = %q", got)
	}
	if got := dashboardFlowLine(t, m); got != "flow: 1 deviations" {
		t.Errorf("flow line = %q", got)
	}
}
