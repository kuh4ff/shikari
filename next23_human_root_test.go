package main

// NEXT23 human lane root regressions (user-as-self journey):
// dashboard q opened main instead of quitting, resume re-ran
// the dashboard mid-process, and an invalid setup install
// target was answered with the disk message, never named.

import (
	"bytes"
	"strings"
	"testing"
)

func TestNext23DashboardQuitQuits(t *testing.T) {
	home := t.TempDir()
	st := &readinessState{Version: 1, Skipped: map[string]string{}, Rows: []readinessRow{
		{ID: "scope", Title: "Scope", Status: "FAIL"},
	}}
	for _, in := range []string{"q\n", "quit\n"} {
		var out bytes.Buffer
		err := dashboardInteractive(home, st, strings.NewReader(in), &out)
		if err != errDashboardQuit {
			t.Fatalf("%q: err=%v, want errDashboardQuit", strings.TrimSpace(in), err)
		}
		if !strings.Contains(out.String(), "quitting (nothing started") {
			t.Fatalf("%q: quit not named:\n%s", strings.TrimSpace(in), out.String())
		}
		if strings.Contains(out.String(), "opening main") {
			t.Fatalf("%q: q must not open main:\n%s", strings.TrimSpace(in), out.String())
		}
	}
	// Enter still opens main.
	var out bytes.Buffer
	if err := dashboardInteractive(home, st, strings.NewReader("\n"), &out); err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(out.String(), "opening main") {
		t.Fatalf("Enter must open main:\n%s", out.String())
	}
}

func TestNext23DashboardOncePerProcess(t *testing.T) {
	dashboardShownOnce = true
	defer func() { dashboardShownOnce = false }()
	if maybeDashboardBeforeTUI(t.TempDir()) {
		t.Fatal("second dashboard call must be a no-op, not a quit")
	}
}

func TestNext23SetupToolsInvalidTargetNamed(t *testing.T) {
	sio := &setupIO{out: &bytes.Buffer{}}
	sig := setupStepTools(t.TempDir(), setupOpts{toolsInstall: "zzz-no-such-tool"}, sio)
	if !strings.Contains(sig.Detail, "nothing matched install target zzz-no-such-tool") {
		t.Fatalf("invalid install target must be named first: %+v", sig)
	}
	if !strings.Contains(sig.Detail, "nothing downloaded") {
		t.Fatalf("no-download must be stated: %+v", sig)
	}
}
