package tui

// NEXT15 human lane regressions for the three named NEXT14
// observations: auth duplicate capture chip, :tools dead-end
// note from main, huh forms without alt-screen.

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
)

// Auth screen: capture is bound to enter AND a (key aliases),
// but the drawn chips must show it once. Both keys stay live.
func TestNext15SessionsCaptureChipOnceKeysLive(t *testing.T) {
	st := SessionsABCState(nil, "", false)
	vis := visibleButtons(st)
	n := 0
	for _, b := range vis {
		if strings.HasPrefix(b.Label, "capture ") {
			n++
		}
	}
	if n != 1 {
		t.Fatalf("visible capture chips=%d, want 1 (buttons=%v)", n, vis)
	}
	frame := RenderShell(st, 140, 42, nil)
	if c := strings.Count(frame, "[ capture test-a ]"); c != 1 {
		t.Fatalf("rendered capture chip count=%d, want 1", c)
	}
	m := advKey(advModel(), "5") // sessions screen
	for _, key := range []string{"enter", "a"} {
		a, ok := m.registryKeyAction(key)
		if !ok || a.Action != "sessions.capture" {
			t.Fatalf("key %q -> %+v ok=%v, want sessions.capture", key, a, ok)
		}
	}
}

// :tools from main opens the setup-tools detail frame (9)
// instead of the live-hunt dead-end note; esc returns to main.
func TestNext15ToolsCommandOpensFrame(t *testing.T) {
	m := advModel().runShellCommand("tools")
	if m.Screen != "lanea" || m.LaneAFrame != 9 {
		t.Fatalf(":tools -> %s frame %d, want lanea/9 (note=%q)", m.Screen, m.LaneAFrame, m.Note)
	}
	if !strings.Contains(m.Note, "live hunt screen") {
		t.Fatalf(":tools note must still name where install/run actions live: %q", m.Note)
	}
	if frame := RenderShell(m.State(), 140, 42, nil); !strings.Contains(frame, "SETUP DETAIL TOOLS") {
		t.Fatalf("frame 9 render missing SETUP DETAIL TOOLS:\n%s", frame)
	}
	m = advKey(m, "esc")
	if m.Screen != "start" {
		t.Fatalf("esc from tools frame -> %q, want start (origin)", m.Screen)
	}
	// Other live-only commands keep the honest note.
	m = advModel().runShellCommand("validate")
	if !strings.Contains(m.Note, "live hunt screen") || m.Screen == "lanea" {
		t.Fatalf(":validate must stay a named note, got screen=%q note=%q", m.Screen, m.Note)
	}
}

// Huh forms run alt-screen via the view hook runObservedForm
// installs. The hook is applied inside runObservedForm, so
// pin the contract: a form with the same hook renders a
// tea.View with AltScreen set (huh ViewModel applies it).
func TestNext15FormViewHookAltScreen(t *testing.T) {
	if v := formViewHook(tea.NewView("x")); !v.AltScreen {
		t.Fatal("formViewHook must set AltScreen")
	}
	hook := formViewHook
	// runObservedForm must install a hook: a completed empty
	// form is a no-op in huh, so instead assert the form
	// object accepts WithViewHook without losing the keymap
	// Esc binding NEXT14 added.
	var ok bool
	form := huh.NewForm(huh.NewGroup(
		huh.NewConfirm().Title("t").Value(&ok),
	))
	form.WithKeyMap(formKeyMap())
	form.WithViewHook(hook)
	keys := formKeyMap().Quit.Keys()
	found := false
	for _, k := range keys {
		if k == "esc" {
			found = true
		}
	}
	if !found {
		t.Fatalf("form keymap quit keys %v missing esc", keys)
	}
}
