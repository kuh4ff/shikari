package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Wave8-A: capture offer is per-target, after target chosen.
func TestWave8ATargetCaptureOfferLines(t *testing.T) {
	lines := TargetCaptureOfferLines("example.test", nil)
	joined := strings.Join(lines, "\n")
	for _, want := range []string{"Target chosen: example.test", "test-a -> test-b", "test-c / test-admin", "Skip consequence"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("offer missing %q:\n%s", want, joined)
		}
	}
	// Frame widths: every offer line fits 80 cols.
	for _, l := range lines {
		if len(l) > 78 {
			t.Fatalf("offer line too wide for 80 frame: %q", l)
		}
	}
	t.Logf("target offer frame:\n%s", joined)
}

// Migration: old setup-state incomplete only due the removed
// sessions step does not offer the wizard.
func TestWave8ASetupIncompleteMigration(t *testing.T) {
	base := t.TempDir()
	if err := os.MkdirAll(filepath.Join(base, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	old := `{"version":1,"complete":false,"steps":{"target":{"status":"SKIP"},"chrome":{"status":"SKIP"},"ca":{"status":"SKIP"},"sessions":{"status":"FAIL"},"oast":{"status":"SKIP"},"keys":{"status":"SKIP"},"ai":{"status":"SKIP"},"wsl":{"status":"SKIP"},"tools":{"status":"SKIP"},"report":{"status":"PASS"}}}`
	if err := os.WriteFile(filepath.Join(base, "config", "setup-state.json"), []byte(old), 0o600); err != nil {
		t.Fatal(err)
	}
	if SetupIncomplete(base) {
		t.Fatal("old sessions FAIL still marks setup incomplete")
	}
	if out := SessionSummaryText(base, ""); strings.Contains(out, "CA, sessions") {
		t.Fatalf("session summary still lists sessions in setup:\n%s", out)
	}
}
