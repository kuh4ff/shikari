package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// NEXT21: the Enter after a single-key y must not answer the
// next setup prompt unseen (OAST managed y + Enter ate the
// install ask as No).
func TestNext21SetupEnterLeakGuard(t *testing.T) {
	m := newSetupTUIModel(t.TempDir(), newSetupBridge(), newSetupState())
	reply := make(chan string, 1)
	m.prompt = &setupBridgeEvent{kind: "yesno", text: "start managed?", reply: reply}
	m.lastKey = "y"
	out, _ := m.answer("y")
	m = out.(setupTUIModel)
	if got := <-reply; got != "y" {
		t.Fatalf("first answer = %q, want y", got)
	}
	// Next prompt arrives; the habitual Enter is ignored once.
	reply2 := make(chan string, 1)
	m.prompt = &setupBridgeEvent{kind: "yesno", text: "install it now?", reply: reply2}
	out, _ = m.handleKey("enter")
	m = out.(setupTUIModel)
	select {
	case got := <-reply2:
		t.Fatalf("leaked Enter answered the next prompt with %q", got)
	default:
	}
	if !strings.Contains(m.note, "enter ignored") {
		t.Fatalf("guard must name itself, note=%q", m.note)
	}
	// A deliberate second Enter answers the default.
	m.enterGuardUntil = time.Time{}
	out, _ = m.handleKey("enter")
	m = out.(setupTUIModel)
	if got := <-reply2; got != "" {
		t.Fatalf("second enter answer = %q, want default empty", got)
	}
}

// NEXT21: install consent is consulted before the inventory
// precondition, so a Yes is never swallowed by
// "run discover first". An unknown --install-tools name is
// refused by the consent step before the inventory error.
func TestNext21ConsentBeforeInventory(t *testing.T) {
	dir := t.TempDir()
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	scope := "target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\nrate_limit: 5\n"
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"), []byte(scope), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Chdir(dir)
	err := cmdHunt([]string{"--safe", "--install-tools", "nosuchtool21", "--yes"})
	if err == nil {
		t.Fatal("unknown install-tools name must refuse")
	}
	if !strings.Contains(err.Error(), "nosuchtool21") {
		t.Fatalf("consent refusal must name the tool before inventory error, got: %v", err)
	}
	if strings.Contains(err.Error(), "discover") {
		t.Fatalf("inventory precondition swallowed the consent step: %v", err)
	}
}
