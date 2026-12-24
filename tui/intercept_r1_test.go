package tui

import (
	"strings"
	"testing"

	"shikari/core/events"
)

// dashboardProxyLine returns the proxy status segment from the
// dashboard parts, or "" when the model shows none.
func dashboardProxyLine(t *testing.T, m LiveModel) string {
	t.Helper()
	for _, p := range m.dashboardParts() {
		if strings.HasPrefix(p.label, "proxy:") {
			return p.label
		}
	}
	return ""
}

func TestInterceptStatusLineQuietWithoutEvents(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModelVerbose(dir, nil, false)
	if got := dashboardProxyLine(t, m); got != "" {
		t.Errorf("proxy line with no intercept events = %q, want none (quiet-when-zero)", got)
	}
	if got := interceptStatusLine("", 0); got != "" {
		t.Errorf("interceptStatusLine(\"\", 0) = %q, want empty", got)
	}
}

func TestInterceptStatusLineFromEvents(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModelVerbose(dir, nil, false)
	m.applyEvent(events.InterceptStarted("127.0.0.1:8080", "example.com", "0123456789abcdef"))
	if got := dashboardProxyLine(t, m); got != "proxy: listening 127.0.0.1:8080 · 0 recorded" {
		t.Errorf("proxy line after started = %q", got)
	}
	m.applyEvent(events.InterceptRecorded(25, []string{"example.com"}))
	if got := dashboardProxyLine(t, m); got != "proxy: listening 127.0.0.1:8080 · 25 recorded" {
		t.Errorf("proxy line after 25 recorded = %q", got)
	}
	m.applyEvent(events.InterceptRecorded(50, []string{"example.com", "api.example.com"}))
	if got := dashboardProxyLine(t, m); got != "proxy: listening 127.0.0.1:8080 · 50 recorded" {
		t.Errorf("proxy line after 50 recorded = %q", got)
	}
	// A replay_done event does not disturb the line (R1 shows
	// only the proxy status line; batch detail lives in the
	// run dir).
	m.applyEvent(events.ReplayDone("batch-1", map[string]int{"same": 2, "differs": 1}, "differs"))
	if got := dashboardProxyLine(t, m); got != "proxy: listening 127.0.0.1:8080 · 50 recorded" {
		t.Errorf("proxy line after replay_done = %q", got)
	}
}

func TestInterceptStatusLineHelpers(t *testing.T) {
	if got := interceptStatusLine("127.0.0.1:8080", 25); got != "proxy: listening 127.0.0.1:8080 · 25 recorded" {
		t.Errorf("interceptStatusLine = %q", got)
	}
	if got := interceptStatusLine("", 25); got != "proxy: 25 recorded" {
		t.Errorf("interceptStatusLine without addr = %q", got)
	}
}
