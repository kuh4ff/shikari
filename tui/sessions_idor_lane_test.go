package tui

// Master-wave IDOR/AUTH lane TUI proof: readiness verdict,
// capture how-to, empty-enter guidance (enter-enter fix).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestSessionsScreenIDORLaneGuidance(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"),
		[]byte("target: lab.example\nin_scope:\n  - lab.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := NewSessionsScreen(dir)
	if !strings.Contains(s.idorReadinessLine(), "IDOR BLOCKED") {
		t.Fatalf("empty screen must say BLOCKED: %q", s.idorReadinessLine())
	}
	s.startEdit("")
	// Empty enter: guidance, not a silent no-op.
	s.pasteInput.SetValue("")
	s.saveEdit()
	if !s.editing || !strings.Contains(s.note, "DevTools") {
		t.Fatalf("empty enter must teach capture steps: editing=%v note=%q", s.editing, s.note)
	}
	body := strings.Join(s.bodyLines(), "\n")
	for _, want := range []string{"IDOR BLOCKED", "DevTools F12", "ALAG account", "masked"} {
		if !strings.Contains(body, want) {
			t.Fatalf("capture form missing %q:\n%s", want, body)
		}
	}
	// Capture pair; readiness flips and loop stops.
	s.pasteInput.SetValue("session=synthetic-a")
	s.saveEdit()
	if !strings.Contains(s.idorReadinessLine(), "test-b missing") {
		t.Fatalf("after test-a readiness: %q", s.idorReadinessLine())
	}
	s.pasteInput.SetValue("session=synthetic-b")
	s.saveEdit()
	if s.editing || !strings.Contains(s.idorReadinessLine(), "IDOR READY") {
		t.Fatalf("after pair: editing=%v readiness=%q", s.editing, s.idorReadinessLine())
	}
}
