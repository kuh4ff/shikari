package tui

import (
	"strings"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"shikari/core/gate"
)

// TestGatePrompterTUI is the A1 proof (DESIGN.md §6.1): a gate
// card sent through the TUI prompter opens the gate card dialog
// on the live screen, and the user's dialog decision comes back
// to the waiting scan — the scan never blocks on stdin. This is
// the 2026-11-29 hang (arjun gate, CLIPrompter on stdin, 1.5 h
// silent) made impossible.
//
// Negative control: reverting the wiring — the GatePromptMsg
// case in LiveModel.Update, or the prompter itself — makes this
// test fail (no dialog opens, no decision returns, the
// 5 s guard fires).
func TestGatePrompterTUI(t *testing.T) {
	dir := fixtureDir(t)
	done := make(chan error, 1)
	model := NewLiveModel(dir, done)
	var mu sync.Mutex
	getModel := func() LiveModel {
		mu.Lock()
		defer mu.Unlock()
		return model
	}
	// The test message sink: a stand-in for the *tea.Program's
	// Send — it applies each message to the model, exactly as
	// the program's event loop would.
	send := func(msg tea.Msg) {
		mu.Lock()
		defer mu.Unlock()
		updated, _ := model.Update(msg)
		model = updated.(LiveModel)
	}

	prompter := PrompterWithSend(send)
	if prompter == nil {
		t.Fatal("PrompterWithSend must return a prompter")
	}
	card := gate.NewCard("arjun", "param-mine", "GET", "https://example.com", "",
		"magic:arjun", "", "sends probe requests that may be logged by the target", true)

	result := make(chan gate.Decision, 1)
	go func() {
		d, err := prompter(card)
		if err != nil {
			t.Errorf("the TUI prompter must answer without error, got %v", err)
			return
		}
		result <- d
	}()

	// Wait for the dialog to open (the prompter's send runs
	// in its own goroutine; the model must show the pause
	// before the user can decide).
	deadline := time.Now().Add(5 * time.Second)
	for {
		m := getModel()
		if m.IsGatePaused() {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the gate card must open the dialog (model never paused)")
		}
		time.Sleep(5 * time.Millisecond)
	}
	m := getModel()
	if m.dialogs.Len() != 1 {
		t.Fatalf("the gate dialog must be on the stack, len = %d", m.dialogs.Len())
	}
	view := stripANSI(m.View().Content)
	if !strings.Contains(view, "PAUSED — confirmation needed") {
		t.Fatalf("the paused view must show the gate banner:\\n%s", view)
	}

	// The user decides: "1" = Allow once.
	send(tea.KeyPressMsg{Text: "1"})

	select {
	case d := <-result:
		if d != gate.DecisionAllowOnce {
			t.Fatalf("the dialog decision must come back as AllowOnce, got %v", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the prompter must return once the user decides (scan blocked?)")
	}
	// (getModel() returns a value, which is not addressable -
	// the pointer-receiver IsGatePaused needs a local.)
	m = getModel()
	if m.IsGatePaused() {
		t.Fatal("the pause must clear after the decision")
	}
}

// TestGatePrompterDenyStop comes back as DenyStop too (the
// dialog's `q`), so a deny+stop ends the run without a fresh
// prompt — the gate's stopped state is honoured end to end.
func TestGatePrompterDenyStop(t *testing.T) {
	dir := fixtureDir(t)
	done := make(chan error, 1)
	model := NewLiveModel(dir, done)
	var mu sync.Mutex
	send := func(msg tea.Msg) {
		mu.Lock()
		defer mu.Unlock()
		updated, _ := model.Update(msg)
		model = updated.(LiveModel)
	}
	prompter := PrompterWithSend(send)
	card := gate.NewCard("arjun", "param-mine", "GET", "https://example.com", "",
		"magic:arjun", "", "sends probe requests", true)
	result := make(chan gate.Decision, 1)
	go func() {
		d, err := prompter(card)
		if err != nil {
			t.Errorf("the TUI prompter must answer without error, got %v", err)
			return
		}
		result <- d
	}()
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		paused := model.IsGatePaused()
		mu.Unlock()
		if paused {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the gate card must open the dialog (model never paused)")
		}
		time.Sleep(5 * time.Millisecond)
	}
	send(tea.KeyPressMsg{Text: "q"})
	select {
	case d := <-result:
		if d != gate.DecisionDenyStop {
			t.Fatalf("`q` must come back as DenyStop, got %v", d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the prompter must return once the user decides")
	}
}

// TestGatePrompterNilWithoutProgram is the fail-closed half:
// with no TUI program registered (plain CLI, headless run),
// TUIPrompter returns nil — the gate's prompter stays nil and
// Consult denies without prompting, never hangs.
func TestGatePrompterNilWithoutProgram(t *testing.T) {
	ClearTestGateSend()
	ClearGateProgram(nil)
	if TUIPrompter() != nil {
		t.Fatal("TUIPrompter must be nil when no TUI program is registered")
	}
}
