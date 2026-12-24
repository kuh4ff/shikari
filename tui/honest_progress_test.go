package tui

// Honest-progress prove-fail tests (3 Dec 2026). These use only
// APIs that exist on the old code, so they COMPILE there — and
// they FAIL there, which is the proof the old behaviour is the
// bug. After the fix they pass. The new-API tests (work lines,
// exitMeaning, flow/plan, keys verbose) live in
// honest_progress_new_test.go: they do not compile on old code
// at all, which is their prove-fail.

import (
	"strings"
	"testing"

	"shikari/core/events"
)

// The phase bar must never render a percent: the fixture has 1
// of 7 phases done (hunt checkpoint only, P1-1), and the old
// inference code rendered "85% · 6/7 phases"
// — a phase-count percent that reads as work done.
func TestPhaseBarHasNoPercent(t *testing.T) {
	m := NewLiveModel(fixtureDir(t), nil)
	v := m.View().Content
	if !strings.Contains(v, "1/7 phases") {
		t.Fatalf("left rail must show the phase count:\n%s", v)
	}
	if strings.Contains(v, "85%") {
		t.Fatalf("phase bar must not render a percent:\n%s", v)
	}
}

// The dashboard strip's phase segment must not carry a percent
// either: it is the same phase-count percent in a second place.
func TestDashboardPhasePartHasNoPercent(t *testing.T) {
	m := NewLiveModel(fixtureDir(t), nil)
	parts := m.dashboardParts()
	if len(parts) == 0 {
		t.Fatal("dashboard must have at least the phase segment")
	}
	if !strings.Contains(parts[0].label, "phase 1/7") {
		t.Fatalf("first dashboard segment must be the phase count, got %q", parts[0].label)
	}
	if strings.Contains(parts[0].label, "%") {
		t.Fatalf("dashboard phase segment must not render a percent, got %q", parts[0].label)
	}
}

// A lone 4xx must stay a question AND gain its plain-language
// qualifier: 4xx alone is not proof of a WAF. The old headline
// ("WAF?: 1x 4xx — probes blocked") is kept verbatim — the fix
// adds the explanation after it.
func TestWAFWeakBranchExplainsInPlainLanguage(t *testing.T) {
	dir := fixtureDir(t)
	e, err := events.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	events.SetCurrent(e)
	events.SetStep("hunt")
	events.Emit(events.Request("GET", "https://example.test/api/x", 404, 10))
	_ = e.Close()
	events.SetCurrent(nil)
	m := NewLiveModel(dir, nil)
	got := m.View().Content
	// The headline wraps in the 28-col sidebar, so it is
	// asserted by its wrapped segments, like TestWAFSignal.
	if !strings.Contains(got, "WAF?: 1x 4xx — probes") || !strings.Contains(got, "blocked") {
		t.Fatalf("weak WAF headline must stay:\n%s", got)
	}
	if !strings.Contains(got, "Not proof of a WAF") {
		t.Fatalf("weak WAF line must carry the plain-language qualifier:\n%s", got)
	}
}

// The full-verbose event stream must show a tool failure's
// reason: the old formatEvent dropped ev.Detail from tool_done,
// so the stream hid exactly what the user needs for exit=1.
func TestFormatEventToolDoneShowsDetail(t *testing.T) {
	ev := events.ToolDone(
		[]string{"s3enum", "-wordlist", "w"},
		1, 25,
		"s3enum.exe failed (exit 1): s3enum -wordlist wordlist.txt -suffixlist suffixlist.txt [-workers 50] [-nameserver 1.1.1.1] <name>...",
	)
	got := formatEvent(ev)
	if !strings.Contains(got, "tool_done") || !strings.Contains(got, "exit=1") {
		t.Fatalf("tool_done line must keep type + exit, got %q", got)
	}
	if !strings.Contains(got, "failed (exit 1)") {
		t.Fatalf("tool_done line must show the failure reason from Detail, got %q", got)
	}
}
