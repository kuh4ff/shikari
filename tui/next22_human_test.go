package tui

import (
	"os"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// NEXT22 human journey regressions: finished-screen footer
// shed Help/q at 80 cols behind the feedback note; results
// screen never showed payable; finished hunters still read
// "running".

func TestNext22FooterBandKeepsHelpQuitAt80(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModel(dir, nil)
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	m = updated.(LiveModel)
	m.finished = true
	m.lastAction = "report bundle: FAILED — quota exceeded while writing the bundle, press R to retry"
	line := stripANSI(m.footerBandLine())
	if !strings.Contains(line, "[?] Help") || !strings.Contains(line, "[q] Detach") {
		t.Fatalf("80-col finished footer must keep Help+q: %q", line)
	}
	// NEXT23: compact FAILED note â reason + retry, not "FAILEDâ¦".
	if !strings.Contains(line, "FAILED") || !strings.Contains(line, "R retry") {
		t.Fatalf("feedback note must still show reason+retry: %q", line)
	}
	// Whole finished view: footer row carries q/help too.
	v := stripANSI(m.View().Content)
	rows := strings.Split(strings.TrimRight(v, "\n"), "\n")
	footer := rows[len(rows)-1]
	if !strings.Contains(footer, "[q]") || !strings.Contains(footer, "[?]") {
		t.Fatalf("finished view footer shed q/help: %q", footer)
	}
}

func TestNext22ResultsPayableSeparate(t *testing.T) {
	m := DashboardModel{sum: Summary{ToolsRun: 5, ToolsMissing: 65}}
	strip := m.dashboardSummaryStrip(140)
	for _, want := range []string{"tools run 5, missing 65", "payable 0 claimed"} {
		if !strings.Contains(strip, want) {
			t.Fatalf("results strip missing %q: %q", want, strip)
		}
	}
	empty := strings.Join(m.dashboardEmptyLines(), "\n")
	if !strings.Contains(empty, "payable 0 claimed") {
		t.Fatalf("empty results must name payable 0: %q", empty)
	}
	inspector := stripANSI(strings.Join(m.dashboardSessionLines(), "\n"))
	if !strings.Contains(inspector, "payable: 0 claimed") ||
		!strings.Contains(inspector, "tools run: 5, missing: 65") {
		t.Fatalf("inspector must carry tools + payable apart: %q", inspector)
	}
}

func TestNext22FinishedHuntersNotRunning(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModel(dir, nil)
	m.finished = true
	lines := strings.Join(m.hunterCountsLine(), "\n")
	if strings.Contains(lines, " running") {
		t.Fatalf("finished hunt must not label hunters running: %q", lines)
	}
}

func TestNext22ReportAutoLockDeadPidReplaced(t *testing.T) {
	dir := t.TempDir()
	path := dir + "/" + reportAutoLockName
	// Holder pid that cannot be alive (above any pid_max).
	if err := os.WriteFile(path, []byte("pid 999999999 started 2026-12-26T14:22:22Z\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := acquireReportAutoLock(dir); err != nil {
		t.Fatalf("dead-holder lock must be replaced now, not after stale window: %v", err)
	}
	releaseReportAutoLock(dir)
}
