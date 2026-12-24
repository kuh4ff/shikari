package tui

import (
	"strings"
	"testing"

	"shikari/core/events"
)

// dashboardBrowserLine returns the browser status segment from
// the dashboard parts, or "" when the model shows none.
func dashboardBrowserLine(t *testing.T, m LiveModel) string {
	t.Helper()
	for _, p := range m.dashboardParts() {
		if strings.HasPrefix(p.label, "browser:") {
			return p.label
		}
	}
	return ""
}

func TestBrowserStatusLineQuietWithoutEvents(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModelVerbose(dir, nil, false)
	if got := dashboardBrowserLine(t, m); got != "" {
		t.Errorf("browser line with no browser events = %q, want none (quiet-when-zero)", got)
	}
	if got := browserStatusLine(0); got != "" {
		t.Errorf("browserStatusLine(0) = %q, want empty", got)
	}
}

func TestBrowserStatusLineFromEvents(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModelVerbose(dir, nil, false)
	m.applyEvent(events.BrowserCaptured(12, 3, 1, 5))
	if got := dashboardBrowserLine(t, m); got != "browser: 12 captured" {
		t.Errorf("browser line after captured = %q", got)
	}
	// A second capture overwrites the count (latest run wins).
	m.applyEvent(events.BrowserCaptured(4, 1, 0, 2))
	if got := dashboardBrowserLine(t, m); got != "browser: 4 captured" {
		t.Errorf("browser line after second captured = %q", got)
	}
}

func TestBrowserStatusLineHelpers(t *testing.T) {
	if got := browserStatusLine(12); got != "browser: 12 captured" {
		t.Errorf("browserStatusLine(12) = %q", got)
	}
	if got := browserStatusLine(-1); got != "" {
		t.Errorf("browserStatusLine(-1) = %q, want empty", got)
	}
}

// TestBrowserCapturedEventShape: the constructor carries the
// counts in Detail and the total in Probes (the TUI field),
// never request detail.
func TestBrowserCapturedEventShape(t *testing.T) {
	ev := events.BrowserCaptured(7, 2, 1, 3)
	if ev.Type != events.TypeBrowserCaptured {
		t.Fatalf("type = %q", ev.Type)
	}
	if ev.Item != "7" || ev.Probes != 7 {
		t.Fatalf("item/probes = %q/%d, want 7/7", ev.Item, ev.Probes)
	}
	if ev.Detail != "7 captured · 2 routes · 1 sinks · 3 js-endpoints" {
		t.Fatalf("detail = %q", ev.Detail)
	}
}
