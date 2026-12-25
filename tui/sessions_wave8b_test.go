package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core/sessions"
)

// Wave8-B bug 2 in the live sessions screen: saving test-a
// auto-opens test-b; identical test-b FAILs and re-asks test-b;
// esc skips with consequence; loop stops after the required pair.
func TestWave8BSessionsScreenGuidedLoop(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"),
		[]byte("target: lab.example\nin_scope:\n  - lab.example\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	s := NewSessionsScreen(dir)
	if s.target != "lab.example" {
		t.Fatalf("screen target = %q", s.target)
	}
	s.startEdit("")
	if got := s.roleInput.Value(); got != "test-a" {
		t.Fatalf("first role = %q, want test-a", got)
	}
	s.pasteInput.SetValue("session=synthetic-a")
	s.saveEdit()
	if !s.editing || s.roleInput.Value() != "test-b" {
		t.Fatalf("after test-a, editing=%v role=%q note=%q; want test-b form open", s.editing, s.roleInput.Value(), s.note)
	}
	// Same account again: FAIL, nothing stored, still test-b.
	s.pasteInput.SetValue("session=synthetic-a")
	s.saveEdit()
	if !strings.Contains(s.note, "FAIL") || s.roleInput.Value() != "test-b" {
		t.Fatalf("identical test-b note=%q role=%q", s.note, s.roleInput.Value())
	}
	list, _ := sessions.NewStore(sessions.DefaultPath(dir)).Load()
	if len(list) != 1 || list[0].Target != "lab.example" {
		t.Fatalf("stored = %+v, want only bound test-a", list)
	}
	// Distinct test-b saves and the loop STOPS (master-wave
	// IDOR lane: optional test-c/test-admin forms opening by
	// themselves were the "enter-enter bekar" complaint).
	s.pasteInput.SetValue("session=synthetic-b")
	s.saveEdit()
	if s.editing {
		t.Fatalf("after test-b editing must stop, role=%q note=%q", s.roleInput.Value(), s.note)
	}
	if !strings.Contains(s.note, "IDOR READY") {
		t.Fatalf("after test-b note must carry readiness verdict: %q", s.note)
	}
	if !s.Dismissible() {
		t.Fatal("screen must be dismissible once capture loop stops")
	}
	// Optional roles remain one explicit 'a' away.
	s.startEdit("")
	if s.roleInput.Value() != "test-c" {
		t.Fatalf("explicit add after pair must offer test-c, got %q", s.roleInput.Value())
	}
	if s.Dismissible() {
		t.Fatal("screen must not be dismissible while editing (esc = skip role)")
	}
	// Esc skips the optional role and stops (no test-admin form).
	s.skipEdit()
	if s.editing || !strings.Contains(s.note, "skipped test-c") {
		t.Fatalf("after optional skip editing=%v note=%q", s.editing, s.note)
	}
}
