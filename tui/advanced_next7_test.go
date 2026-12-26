package tui

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func advKey(m Lane2Model, key string) Lane2Model {
	nm, _ := m.Update(tea.KeyPressMsg{Text: key})
	lm, _ := nm.(Lane2Model)
	return lm
}
func advModel() Lane2Model {
	return NewLane2Model(Lane2Data{Palette: PaletteEntries(DefaultKeymap())})
}

// 1. Overlay return: help/search/palette esc -> origin, not start/hub.
func TestAdvOverlayReturnOrigin(t *testing.T) {
	m := advKey(advModel(), "5") // sessions
	m = advKey(m, "?")
	if m.Screen != "lanea" || m.LaneAFrame != 58 {
		t.Fatalf("help: %s/%d", m.Screen, m.LaneAFrame)
	}
	if !strings.Contains(strings.Join(m.State().Pills, " "), "esc back: Sessions") {
		t.Fatalf("return pill missing: %v", m.State().Pills)
	}
	m = advKey(m, "esc")
	if m.Screen != "sessions" {
		t.Fatalf("help esc -> %q, want sessions (origin)", m.Screen)
	}
	m = advKey(m, "/")
	if m.LaneAFrame != 56 {
		t.Fatalf("search frame %d", m.LaneAFrame)
	}
	m = advKey(m, "esc")
	if m.Screen != "sessions" {
		t.Fatalf("search esc -> %q, want sessions", m.Screen)
	}
	m = advKey(m, "ctrl+k")
	if m.Screen != "palette" {
		t.Fatalf("palette %q", m.Screen)
	}
	m = advKey(m, "esc")
	if m.Screen != "sessions" {
		t.Fatalf("palette esc -> %q, want sessions", m.Screen)
	}
	// Top-level q still goes start, then quit.
	m = advKey(m, "q")
	if m.Screen != "start" || m.Quit {
		t.Fatalf("q -> %q quit=%v", m.Screen, m.Quit)
	}
	m = advKey(m, "q")
	if !m.Quit {
		t.Fatal("q on start must quit")
	}
}

// 2. Dead input feedback + tab cycle + g/G + boundary notes.
func TestAdvDeadInputFeedback(t *testing.T) {
	m := advKey(advModel(), "z")
	if !strings.Contains(m.Note, "no action on Start") {
		t.Fatalf("dead key note %q", m.Note)
	}
	m = advKey(advModel(), "tab")
	if m.Screen != "keys" || !strings.Contains(m.Note, "API keys") {
		t.Fatalf("tab -> %q note %q", m.Screen, m.Note)
	}
	m = advKey(m, "shift+tab")
	if m.Screen != "start" {
		t.Fatalf("shift+tab -> %q", m.Screen)
	}
	m = advKey(m, "G")
	if m.Sel != len(m.State().Rows)-1 || m.Note != "bottom row" {
		t.Fatalf("G sel=%d note=%q", m.Sel, m.Note)
	}
	m = advKey(m, "down")
	if !strings.Contains(m.Note, "already at the bottom") {
		t.Fatalf("boundary note %q", m.Note)
	}
	m = advKey(m, "g")
	if m.Sel != 0 {
		t.Fatalf("g sel=%d", m.Sel)
	}
	m = advKey(m, "left")
	if !strings.Contains(m.Note, "no local tab") {
		t.Fatalf("left note %q", m.Note)
	}
	// graphs left/right cycles local tabs
	m = advKey(m, "8")
	m = advKey(m, "right")
	if m.GraphTab != 1 {
		t.Fatalf("graphs right tab=%d", m.GraphTab)
	}
}

// 3. Typing editors + paste + secret refusal.
func TestAdvTypingEditorsPaste(t *testing.T) {
	m := advKey(advModel(), ":")
	for _, r := range "keys extra" {
		k := string(r)
		if r == ' ' {
			k = "space" // bubbletea Key.String() for spacebar
		}
		m = advKey(m, k)
	}
	if m.CmdInput != "keys extra" {
		t.Fatalf("space typing lost: %q", m.CmdInput)
	}
	m = advKey(m, "ctrl+w")
	if m.CmdInput != "keys " {
		t.Fatalf("ctrl+w %q", m.CmdInput)
	}
	m = advKey(m, "ctrl+u")
	if m.CmdInput != "" {
		t.Fatalf("ctrl+u %q", m.CmdInput)
	}
	// rune backspace (é is 2 bytes)
	m.CmdInput = "caf\u00e9"
	m = advKey(m, "backspace")
	if m.CmdInput != "caf" {
		t.Fatalf("rune backspace %q", m.CmdInput)
	}
	nm, _ := m.Update(tea.PasteMsg{Content: "  keys\n"})
	m = nm.(Lane2Model)
	if m.CmdInput != "cafkeys" {
		t.Fatalf("paste %q", m.CmdInput)
	}
	nm, _ = m.Update(tea.PasteMsg{Content: "sk-abcdefgh12345678"})
	m = nm.(Lane2Model)
	if strings.Contains(m.CmdInput, "sk-") || !strings.Contains(m.Note, "paste refused") {
		t.Fatalf("secret paste echoed: %q note %q", m.CmdInput, m.Note)
	}
}

// 4. Search enter opens selected result; arrows select.
func TestAdvSearchOpen(t *testing.T) {
	m := advKey(advModel(), "/")
	for _, r := range "doctor" {
		m = advKey(m, string(r))
	}
	if m.Sel != 2 {
		t.Fatalf("search sel=%d", m.Sel)
	}
	m = advKey(m, "enter")
	if m.Screen != "lanea" || m.LaneAFrame != 12 {
		t.Fatalf("search enter -> %s/%d note %q", m.Screen, m.LaneAFrame, m.Note)
	}
	m = advKey(m, "esc") // back to search (origin stack)
	if m.LaneAFrame != 56 {
		t.Fatalf("esc -> frame %d, want search 56", m.LaneAFrame)
	}
	m = advKey(m, "esc")
	if m.Screen != "start" {
		t.Fatalf("esc2 -> %q", m.Screen)
	}
}

// 5. Shell commands auth/install/report/doctor + refresh blocked honesty.
func TestAdvShellCommands(t *testing.T) {
	m := advModel().runShellCommand("auth")
	if m.Screen != "sessions" {
		t.Fatalf(":auth -> %q", m.Screen)
	}
	m = advModel().runShellCommand("install")
	if m.Screen != "setup" || !strings.Contains(m.Note, "default No") {
		t.Fatalf(":install -> %q note %q", m.Screen, m.Note)
	}
	m = advModel().runShellCommand("report")
	if m.Screen != "book" {
		t.Fatalf(":report -> %q", m.Screen)
	}
	m = advKey(advModel(), "r") // no Base in unit model
	if !strings.Contains(m.Note, "refresh BLOCKED") {
		t.Fatalf("refresh note %q", m.Note)
	}
}

// 6. Start rows report/auth openable; setup/sessions consent+mask rows.
func TestAdvStartSetupSessionsRows(t *testing.T) {
	m := advModel()
	m.Sel = 7
	m = advKey(m, "enter")
	if m.Screen != "book" {
		t.Fatalf("report row -> %q", m.Screen)
	}
	m = advModel()
	m.Sel = 8
	m = advKey(m, "enter")
	if m.Screen != "sessions" {
		t.Fatalf("auth row -> %q", m.Screen)
	}
	setup := strings.Join(SetupGatesState(nil, 0).Rows, "\n")
	if !strings.Contains(setup, "install consent") || !strings.Contains(setup, "never grants approve") {
		t.Fatal("setup consent row missing")
	}
	sess := SessionsABCState(nil, "", false)
	if !strings.Contains(strings.Join(sess.Rows, "\n"), "masked paste") {
		t.Fatal("sessions mask row missing")
	}
	found := false
	for _, b := range sess.Buttons {
		if b.Key == "enter" && b.Action == "sessions.capture" {
			found = true
		}
	}
	if !found {
		t.Fatal("sessions enter=capture button missing")
	}
}

// 7. Book honest counts + OpenReportFile validation/stub.
func TestAdvBookAndOpenFile(t *testing.T) {
	st := SessionBookState(BookInput{Present: true, Path: "/x/index.html", CaptureOn: true, BookVer: 1})
	if strings.Contains(strings.Join(st.Rows, "\n"), "0 chapters") {
		t.Fatalf("zero-chapter OK claim: %v", st.Rows)
	}
	dir := t.TempDir()
	idx := filepath.Join(dir, "index.html")
	if err := os.WriteFile(idx, []byte("<html>"), 0o644); err != nil {
		t.Fatal(err)
	}
	old := openFileFunc
	defer func() { openFileFunc = old }()
	var opened string
	openFileFunc = func(p string) error { opened = p; return nil }
	if err := OpenReportFile(idx); err != nil || opened != idx {
		t.Fatalf("open %q err %v", opened, err)
	}
	if err := OpenReportFile(filepath.Join(dir, "nope.html")); err == nil {
		t.Fatal("stale path must error, not claim opened")
	}
}

// 8. Live dead-key / refresh / sidebar feedback (no hunt run).
func TestAdvLiveFeedback(t *testing.T) {
	m := NewLiveModel(t.TempDir(), nil)
	nm, _ := m.Update(tea.KeyPressMsg{Text: "z"})
	lm := nm.(LiveModel)
	if !strings.Contains(lm.lastAction, "no action here") {
		t.Fatalf("live dead key %q", lm.lastAction)
	}
	nm, _ = lm.Update(tea.KeyPressMsg{Text: "r"})
	lm = nm.(LiveModel)
	if !strings.Contains(lm.lastAction, "refreshed from disk") {
		t.Fatalf("live refresh %q", lm.lastAction)
	}
	if lm.Detach() || lm.Stopped() {
		t.Fatal("feedback keys must never detach/stop")
	}
}
