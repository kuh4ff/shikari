package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// Wave3-W1: TUI first-run offers the setup wizard while setup
// is incomplete (press s), without forcing it.
func TestWave3W1SetupOffer(t *testing.T) {
	base := t.TempDir()
	if !SetupIncomplete(base) {
		t.Fatal("no setup state must read incomplete")
	}
	if err := os.MkdirAll(filepath.Join(base, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(base, "config", "setup-state.json"),
		[]byte(`{"version":1,"complete":true,"steps":{}}`), 0o600); err != nil {
		t.Fatal(err)
	}
	if SetupIncomplete(base) {
		t.Fatal("complete setup state must not offer the wizard")
	}
	// Summary text offers the wizard only while incomplete.
	fresh := t.TempDir()
	if out := SessionSummaryText(fresh, ""); !strings.Contains(out, "shikari setup") {
		t.Fatalf("fresh summary must offer setup wizard:\n%s", out)
	}
	// Pressing s yields the setup choice.
	m := NewSessionModel(fresh, "")
	updated, _ := m.Update(tea.KeyPressMsg{Code: 's', Text: "s"})
	model, ok := updated.(SessionModel)
	if !ok {
		t.Fatalf("update returned %T", updated)
	}
	if model.Choice().Kind != "setup" {
		t.Fatalf("s key choice = %q, want setup", model.Choice().Kind)
	}
}
