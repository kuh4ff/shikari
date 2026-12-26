package main

import (
	"strings"
	"testing"

	"shikari/tools"
)

// NEXT20-TUI root regressions: first-launch dashboard guidance
// and install-consent Yes-path clarity. Default stays No.

func TestNext20DashboardStartHere(t *testing.T) {
	st := &readinessState{Rows: []readinessRow{
		{Title: "Scope", Status: "FAIL", Tier: "core", Detail: "no scope", Unlocks: "scans", Consequence: "cannot scan"},
	}}
	out := renderReadiness(st)
	for _, want := range []string{"welcome", "Start here: press Enter", "new hunt", "nothing scanned yet", "setup incomplete"} {
		if !strings.Contains(out, want) {
			t.Fatalf("dashboard missing %q:\n%s", want, out)
		}
	}
	if strings.Contains(out, "ready=false") {
		t.Fatalf("dashboard must not print raw ready=false:\n%s", out)
	}
}

func TestNext20InstallCardYesPathClear(t *testing.T) {
	plan := tools.ConsentPlan{Native: []tools.ConsentTool{{Name: "httpx"}}, EstBytes: 1 << 20}
	title := installConsentCardTitle(plan)
	for _, want := range []string{"Press y = Yes", "Enter = No (default)", "--install-tools core", "[i/N]", "never grants them"} {
		if !strings.Contains(title, want) {
			t.Fatalf("install card missing %q:\n%s", want, title)
		}
	}
}
