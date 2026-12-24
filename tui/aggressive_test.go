// Aggressive-mode TUI tests (cred-lane Batch 6, DESIGN.md §4.1).
// The interactive confirms (ConfirmAggressive, RunWizard) need a
// TTY and are exercised on the laptop by hand; what is unit
// testable here is the never-persisted rule: no scope file the
// TUI writes may ever carry an aggression key.
package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestWriteScopeFileNeverWritesAggressive(t *testing.T) {
	dir := t.TempDir()
	if err := WriteScopeFile(dir, "example.test", nil, false); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "config", "scope.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "aggressive") {
		t.Fatalf("a TUI-written scope.yaml must never carry an aggression key:\n%s", data)
	}
	// The wizard's per-run aggression choice is printed, not
	// saved: appending it by hand and re-reading must still
	// show the scope target intact (the file is hostnames only).
	if err := WriteScopeFile(dir, "second.test", nil, true); err != nil {
		t.Fatal(err)
	}
	data, err = os.ReadFile(filepath.Join(dir, "config", "scope.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), "target: second.test") {
		t.Fatalf("forced scope rewrite must keep the target:\n%s", data)
	}
}
