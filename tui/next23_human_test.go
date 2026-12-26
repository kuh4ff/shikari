package tui

// NEXT23 human journey regressions: 80-col results strip shed
// tools/payable whole, report FAILED footer note truncated to
// "FAILED…" (reason + retry shed), auto-approve card invalid
// keys silent, results 1/2 already-focused silent.

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func TestNext23ResultsStripKeepsToolsPayableAt80(t *testing.T) {
	m := DashboardModel{sum: Summary{ToolsRun: 5, ToolsMissing: 65, Endpoints: 4}}
	strip := m.dashboardSummaryStrip(80)
	for _, want := range []string{"Confirmed 0", "Candidates 0", "Rejected 0",
		"tools run 5, missing 65", "payable 0 claimed"} {
		if !strings.Contains(strip, want) {
			t.Fatalf("80-col results strip missing %q:\n%s", want, strip)
		}
	}
	if rows := m.dashboardStripRows(80); rows != 2 {
		t.Fatalf("80-col strip rows=%d, want 2", rows)
	}
	for _, line := range strings.Split(strip, "\n") {
		if len([]rune(line)) > 80 {
			t.Fatalf("strip line exceeds 80: %q", line)
		}
	}
	// Wide stays one row with the full title.
	wide := m.dashboardSummaryStrip(160)
	if strings.Contains(wide, "\n") || !strings.Contains(wide, "payable 0 claimed") {
		t.Fatalf("160-col strip must stay one row: %q", wide)
	}
	if rows := m.dashboardStripRows(160); rows != 1 {
		t.Fatalf("160-col strip rows=%d, want 1", rows)
	}
	// Geometry reserves the second strip row narrow.
	m.width, m.height, m.redesigned = 80, 24, true
	if g := m.dashboardGeom(); g.bodyTop != 4 {
		t.Fatalf("80x24 bodyTop=%d, want 4 (2-row strip)", g.bodyTop)
	}
}

func TestNext23ReportFailedFooterNoteKeepsReasonRetry(t *testing.T) {
	note := footerNoteText("report bundle: FAILED — quota exceeded while writing the bundle · press R or [Report] to retry", 30)
	if !strings.Contains(note, "FAILED") || !strings.Contains(note, "quota") ||
		!strings.Contains(note, "R retry") {
		t.Fatalf("FAILED footer note shed reason/retry: %q", note)
	}
	if len([]rune(note)) > 30 {
		t.Fatalf("FAILED footer note exceeds budget: %q", note)
	}
	// Non-FAILED notes keep the old rendering.
	if got := footerNoteText("display resumed", 40); got != "— display resumed" {
		t.Fatalf("plain note changed: %q", got)
	}
	// Whole finished footer at 80: Help+q + reason + retry.
	dir := fixtureDir(t)
	m := NewLiveModel(dir, nil)
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	m = updated.(LiveModel)
	m.finished = true
	m.lastAction = "report bundle: FAILED — quota exceeded while writing the bundle · press R or [Report] to retry"
	line := stripANSI(m.footerBandLine())
	for _, want := range []string{"[?] Help", "[q] Detach", "quota", "R retry"} {
		if !strings.Contains(line, want) {
			t.Fatalf("80-col finished footer missing %q: %q", want, line)
		}
	}
}

func TestNext23AutoApproveInvalidKeyNamed(t *testing.T) {
	m := newAutoApproveModel(MotionPrefs{Reduced: true})
	updated, _ := m.Update(tea.KeyPressMsg{Code: 'z', Text: "z"})
	m = updated.(autoApproveModel)
	if m.toggle.On() {
		t.Fatal("invalid key must never flip auto-approve ON")
	}
	if !strings.Contains(m.note, "key z: no action here") {
		t.Fatalf("invalid key silent: note=%q", m.note)
	}
	if !strings.Contains(stripANSI(m.View().Content), "key z") {
		t.Fatalf("invalid-key note not rendered: %q", m.View().Content)
	}
	// A valid key clears the note and still defaults OFF.
	updated, _ = m.Update(tea.KeyPressMsg{Code: 'n', Text: "n"})
	m = updated.(autoApproveModel)
	if m.note != "" || m.toggle.On() {
		t.Fatalf("n must clear note and stay OFF: note=%q on=%v", m.note, m.toggle.On())
	}
}

func TestNext23ResultsFocusKeysNamed(t *testing.T) {
	m := DashboardModel{redesigned: true, width: 140, height: 42}
	updated, _ := m.Update(tea.KeyPressMsg{Code: '1', Text: "1"})
	m = updated.(DashboardModel)
	if !strings.Contains(m.note, "already on [1] Stats") {
		t.Fatalf("1 already-focused silent: note=%q", m.note)
	}
	updated, _ = m.Update(tea.KeyPressMsg{Code: '2', Text: "2"})
	m = updated.(DashboardModel)
	if m.focus != 1 || !strings.Contains(m.note, "focus: [2] Findings") {
		t.Fatalf("2 focus unnamed: focus=%d note=%q", m.focus, m.note)
	}
	updated, _ = m.Update(tea.KeyPressMsg{Code: '2', Text: "2"})
	m = updated.(DashboardModel)
	if !strings.Contains(m.note, "already on [2] Findings") {
		t.Fatalf("2 already-focused silent: note=%q", m.note)
	}
}
