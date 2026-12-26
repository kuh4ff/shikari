package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// NEXT20-TUI user-as-self journey regressions.

func TestNext20HuntSetupHeader(t *testing.T) {
	defer ClearHuntSetupStep()
	ClearHuntSetupStep()
	if got := withHuntSetupHeader("Q?"); got != "Q?" {
		t.Fatalf("standalone card must have no header, got %q", got)
	}
	SetHuntSetupStep(7, 7, "tool install")
	got := withHuntSetupHeader("Install?")
	for _, want := range []string{"Hunt setup 7/7", "tool install", "Enter = safe No", "y = Yes", "Install?"} {
		if !strings.Contains(got, want) {
			t.Fatalf("header missing %q in %q", want, got)
		}
	}
	// First card names the whole sequence.
	SetHuntSetupStep(1, 7, "auto-approve")
	frame := NewAutoApproveToggle(MotionPrefs{}).Render(140)
	for _, want := range []string{"Hunt setup 1/7", "graphql", "payloads", "all default No", "Auto-approve ALL gates"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("auto-approve frame missing %q:\n%s", want, frame)
		}
	}
}

func TestNext20OptionalRowsNeverBlocked(t *testing.T) {
	st := StartMenuState(StartInput{
		Sessions: 0, SetupSummary: "setup 0/5 gates PASS (complete=true)",
		SetupPass: 0, SetupTotal: 5,
		KeysSummary: "keys 0/14 ok", KeysOK: 0, KeysTotal: 14,
	})
	joined := strings.Join(st.Rows, "\n")
	if strings.Contains(joined, "[BLOCKED] guided setup") || strings.Contains(joined, "[BLOCKED] API keys") {
		t.Fatalf("optional rows must not read BLOCKED:\n%s", joined)
	}
	for _, want := range []string{"[DEGRADED] guided setup", "hunt still runs", "[DEGRADED] API keys", "optional"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("rows missing %q:\n%s", want, joined)
		}
	}
}

func TestNext20SetupDetailEnterDoesAndSummary(t *testing.T) {
	if got := setupEnterDoes("tools"); !strings.Contains(got, "ask before any download") {
		t.Fatalf("tools Enter-does wrong: %q", got)
	}
	if got := setupEnterDoes("wsl"); !strings.Contains(got, "not needed on Linux") {
		t.Fatalf("wsl Enter-does wrong: %q", got)
	}
}

func TestNext20NowSegShortAndPhaseNames(t *testing.T) {
	if got := nowSegShort("hunter: none yet"); got != "hunter: none yet" {
		t.Fatalf("none-yet must survive shortening, got %q", got)
	}
	if got := nowSegShort("H17 Something Long"); got != "H17" {
		t.Fatalf("normal segment shortens to first word, got %q", got)
	}
	m := LiveModel{width: 140}
	line := m.pipelineFlowLineWidth(140)
	for _, want := range []string{"disc", "hunt", "report", "phase"} {
		if !strings.Contains(line, want) {
			t.Fatalf("phase strip at 140 must name phases, missing %q in %q", want, line)
		}
	}
}

func TestNext20SummaryToolsFallbackWithoutCoverage(t *testing.T) {
	dir := t.TempDir()
	rows := `{"tool":"nmap","status":"done"}
{"tool":"nmap","status":"done"}
{"tool":"whatweb","status":"failed"}
{"tool":"naabu","status":"blocked"}
{"tool":"gau","status":"not-applicable"}
`
	if err := os.WriteFile(filepath.Join(dir, "toolruns.jsonl"), []byte(rows), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "discovery"), 0o755); err != nil {
		t.Fatal(err)
	}
	missing := `[{"tool":"dnsx"},{"tool":"dnsx"},{"tool":"katana"}]`
	if err := os.WriteFile(filepath.Join(dir, "discovery", "missing-tools.json"), []byte(missing), 0o644); err != nil {
		t.Fatal(err)
	}
	s := LoadSummary(dir)
	if s.ToolsRun != 2 || s.ToolsMissing != 2 {
		t.Fatalf("fallback counts wrong: run=%d missing=%d (want 2/2 distinct)", s.ToolsRun, s.ToolsMissing)
	}
}
