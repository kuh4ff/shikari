package tui

import (
	"strings"
	"testing"

	"shikari/core/events"
)

// dashboardDiffLine returns the diff status segment from the
// dashboard parts, or "" when the model shows none.
func dashboardDiffLine(t *testing.T, m LiveModel) string {
	t.Helper()
	for _, p := range m.dashboardParts() {
		if strings.HasPrefix(p.label, "diff:") {
			return p.label
		}
	}
	return ""
}

func TestDiffStatusLineQuietWithoutEvents(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModelVerbose(dir, nil, false)
	if got := dashboardDiffLine(t, m); got != "" {
		t.Errorf("diff line with no diff events = %q, want none (quiet-when-zero)", got)
	}
	if got := detectStatusLine(0); got != "" {
		t.Errorf("detectStatusLine(0) = %q, want empty", got)
	}
}

func TestDiffStatusLineFromEvents(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModelVerbose(dir, nil, false)
	m.applyEvent(events.DiffCandidate("boolean-blind", "http://127.0.0.1/item?id=1", "confirmed", "diff-candidates.md#diff-x-1"))
	if got := dashboardDiffLine(t, m); got != "diff: 1 candidate" {
		t.Errorf("diff line after one candidate = %q", got)
	}
	m.applyEvent(events.DiffCandidate("time-based", "http://127.0.0.1/item?id=1", "confirmed", "diff-candidates.md#diff-x-2"))
	if got := dashboardDiffLine(t, m); got != "diff: 2 candidates" {
		t.Errorf("diff line after two candidates = %q", got)
	}
	// A replay_done event does not disturb the line (the batch
	// detail lives in the run dir).
	m.applyEvent(events.ReplayDone("diff-x", map[string]int{"same": 2, "differs": 1}, "differs"))
	if got := dashboardDiffLine(t, m); got != "diff: 2 candidates" {
		t.Errorf("diff line after replay_done = %q", got)
	}
}

func TestDiffStatusLineHelpers(t *testing.T) {
	if got := detectStatusLine(1); got != "diff: 1 candidate" {
		t.Errorf("detectStatusLine(1) = %q", got)
	}
	if got := detectStatusLine(3); got != "diff: 3 candidates" {
		t.Errorf("detectStatusLine(3) = %q", got)
	}
}
