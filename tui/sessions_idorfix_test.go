package tui

// Regression tests for the 2026-12-17 IDOR cookie audit
// (P0-6 paste limit/masking, guided role lock; synthetic only).

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"charm.land/bubbles/v2/textinput"

	"shikari/core/sessions"
)

func idorFixScreen(t *testing.T) (*SessionsScreen, string) {
	t.Helper()
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"),
		[]byte("target: lab.example\nin_scope:\n  - lab.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	return NewSessionsScreen(dir), dir
}

func TestPasteLimitAndMasking(t *testing.T) {
	s, dir := idorFixScreen(t)
	if s.pasteInput.CharLimit < 65536 {
		t.Fatalf("paste CharLimit = %d, want >= 65536 (4096 truncated real headers)", s.pasteInput.CharLimit)
	}
	if s.pasteInput.EchoMode != textinput.EchoPassword {
		t.Fatal("paste echo must be masked (credential on screen)")
	}
	// Case 12: 5000-char header stored in full.
	s.startEdit("")
	long := "session=" + strings.Repeat("a", 5000)
	s.pasteInput.SetValue(long)
	s.saveEdit()
	list, _ := sessions.NewStore(sessions.DefaultPath(dir)).Load()
	if len(list) != 1 || len(list[0].Cookies) != 1 || len(list[0].Cookies[0].Value) != 5000 {
		t.Fatalf("long paste truncated: %+v note=%q", list, s.note)
	}
}

func TestGuidedRoleLocked(t *testing.T) {
	// Case 19: changing test-b's role field to test-a is
	// rejected and test-a is not overwritten.
	s, dir := idorFixScreen(t)
	s.startEdit("")
	s.pasteInput.SetValue("session=synthetic-a")
	s.saveEdit() // advances to test-b, locked
	if s.roleInput.Value() != "test-b" {
		t.Fatalf("role = %q, want test-b", s.roleInput.Value())
	}
	s.roleInput.SetValue("test-a")
	s.pasteInput.SetValue("session=synthetic-b")
	s.saveEdit()
	if !strings.Contains(s.note, "locked") {
		t.Fatalf("role change must be rejected as locked, note=%q", s.note)
	}
	list, _ := sessions.NewStore(sessions.DefaultPath(dir)).Load()
	if len(list) != 1 || list[0].Role != "test-a" || list[0].Cookies[0].Value != "synthetic-a" {
		t.Fatalf("test-a overwritten: %+v", list)
	}
}
