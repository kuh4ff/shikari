package main

// NEXT19 human lane root regressions: dashboard skip with an
// out-of-range / non-numeric number was a silent dead input
// (prompt reprint only), approving/skipping an already-PASS
// row ran its action again, and Ctrl-D/EOF dropped into main
// with no word. Setup wizard palette/theme/text/click/paste
// silent spots are covered live in the tmux proof; the
// dashboard line reader is unit-pinned here.

import (
	"bytes"
	"strings"
	"testing"
)

func TestNext19DashboardSkipInvalidFeedback(t *testing.T) {
	home := t.TempDir()
	st := &readinessState{Version: 1, Skipped: map[string]string{}, Rows: []readinessRow{
		{ID: "scope", Title: "Scope", Status: "FAIL"},
		{ID: "disk", Title: "Disk", Status: "PASS"},
		{ID: "ai", Title: "AI", Status: "WARN", Consequence: "deterministic only"},
	}}
	var out bytes.Buffer
	in := strings.NewReader("s 99\ns x\ns 0\n2\ns 2\nq\n")
	// NEXT23: q at the dashboard quits (it used to open main).
	if err := dashboardInteractive(home, st, in, &out); err != errDashboardQuit {
		t.Fatalf("q must quit, got %v", err)
	}
	s := out.String()
	if strings.Count(s, "not recognised - skip needs s <number> between 1 and 3") != 3 {
		t.Fatalf("skip-invalid feedback missing:\n%s", s)
	}
	if !strings.Contains(s, "disk is already PASS - nothing to approve") {
		t.Fatalf("approve-PASS feedback missing:\n%s", s)
	}
	if !strings.Contains(s, "disk is already PASS - nothing to skip") {
		t.Fatalf("skip-PASS feedback missing:\n%s", s)
	}
}

func TestNext19DashboardEOFNamed(t *testing.T) {
	home := t.TempDir()
	st := &readinessState{Version: 1, Skipped: map[string]string{}, Rows: []readinessRow{
		{ID: "scope", Title: "Scope", Status: "FAIL"},
	}}
	var out bytes.Buffer
	if err := dashboardInteractive(home, st, strings.NewReader(""), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "dashboard closed (EOF); opening main") {
		t.Fatalf("EOF feedback missing:\n%s", out.String())
	}
}
