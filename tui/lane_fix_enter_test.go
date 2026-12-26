package tui

// Lane-fix-enter (25 Dec human test FAIL 3): main-menu Enter
// was bound to the disabled resume button, palette typing
// filtered nothing (query never reached the builder), and
// ":" command mode did not exist in the shell at all.

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func laneFixKey(m Lane2Model, key string) Lane2Model {
	nm, _ := m.Update(tea.KeyPressMsg{Text: key})
	lm, _ := nm.(Lane2Model)
	return lm
}

func laneFixType(m Lane2Model, s string) Lane2Model {
	for _, r := range s {
		m = laneFixKey(m, string(r))
	}
	return m
}

func laneFixModel(sessions int) Lane2Model {
	return NewLane2Model(Lane2Data{
		Start:   StartInput{Sessions: sessions},
		Palette: PaletteEntries(DefaultKeymap()),
	})
}

// Enter on the ▸ new-hunt row (0 sessions) dispatches the
// host "new" action - the target form - not a resume note.
func TestLaneFixEnterNewHuntRowOpensTargetForm(t *testing.T) {
	m := laneFixModel(0)
	if m.Screen != "start" || m.Sel != 0 {
		t.Fatalf("start state screen=%q sel=%d", m.Screen, m.Sel)
	}
	m = laneFixKey(m, "enter")
	if m.LastAction != "new" {
		t.Fatalf("enter on new hunt: LastAction=%q note=%q, want new (target form)", m.LastAction, m.Note)
	}
	// AppModel must surface it as the host action, not resume.
	app := NewAppModel(Lane2Data{Start: StartInput{Sessions: 0}, Palette: PaletteEntries(DefaultKeymap())})
	nm, _ := app.Update(tea.KeyPressMsg{Text: "enter"})
	am, _ := nm.(AppModel)
	if am.Action != "new" {
		t.Fatalf("AppModel enter: Action=%q, want new", am.Action)
	}
}

// Enter follows the cursor: resume row blocked with 0
// sessions, opens resume with sessions, keys row navigates.
func TestLaneFixEnterFollowsSelectedRow(t *testing.T) {
	m := laneFixKey(laneFixModel(0), "down") // resume row
	m = laneFixKey(m, "enter")
	if m.LastAction != "" || !strings.Contains(m.Note, "resume is BLOCKED") {
		t.Fatalf("enter on blocked resume: LastAction=%q note=%q", m.LastAction, m.Note)
	}
	m2 := laneFixKey(laneFixModel(2), "down")
	m2 = laneFixKey(m2, "enter")
	if m2.LastAction != "resume" {
		t.Fatalf("enter on resume with sessions: LastAction=%q note=%q", m2.LastAction, m2.Note)
	}
	m3 := laneFixModel(0)
	for i := 0; i < 3; i++ {
		m3 = laneFixKey(m3, "down")
	}
	m3 = laneFixKey(m3, "enter") // API keys row
	if m3.Screen != "keys" {
		t.Fatalf("enter on keys row: screen=%q note=%q", m3.Screen, m3.Note)
	}
}

// Palette typing filters the rendered rows and the footer
// line shows the query; enter runs the selected command.
func TestLaneFixPaletteTypingFilters(t *testing.T) {
	m := laneFixModel(0)
	m = m.gotoScreen("palette")
	before := len(m.State().Rows)
	m = laneFixType(m, "keys")
	if m.PalQuery != "keys" {
		t.Fatalf("PalQuery=%q, want keys", m.PalQuery)
	}
	st := m.State()
	joined := strings.Join(st.Rows, "\n")
	if !strings.Contains(joined, "keys") || strings.Contains(joined, "validate") {
		t.Fatalf("filtered rows wrong:\n%s", joined)
	}
	if len(st.Rows) >= before {
		t.Fatalf("filter did not shrink rows: %d -> %d", before, len(st.Rows))
	}
	if !strings.Contains(st.CommandLine, "> keys") {
		t.Fatalf("palette filter line not visible: %q", st.CommandLine)
	}
	frame := RenderShell(st, 140, 44, &HitRegistry{})
	if !strings.Contains(frame, "> keys") {
		t.Fatal("rendered frame lacks the palette filter line")
	}
	m = laneFixKey(m, "enter")
	if m.Screen != "keys" {
		t.Fatalf("palette enter on keys: screen=%q note=%q", m.Screen, m.Note)
	}
	// Backspace widens the filter again; esc closes.
	m = m.gotoScreen("palette")
	m = laneFixType(m, "keyx")
	m = laneFixKey(m, "backspace")
	if m.PalQuery != "key" {
		t.Fatalf("after backspace PalQuery=%q", m.PalQuery)
	}
	m = laneFixKey(m, "esc")
	// next7: palette is an overlay - esc returns to its
	// origin (keys, where gotoScreen("palette") was called).
	if m.Screen != "keys" || m.PalQuery != "" {
		t.Fatalf("esc from palette: screen=%q query=%q, want origin keys", m.Screen, m.PalQuery)
	}
}

// ":" opens a visible command line, typing does not fire
// shell shortcuts, enter runs the command, esc cancels.
func TestLaneFixColonCommandLineVisibleAndRuns(t *testing.T) {
	m := laneFixModel(0)
	m = laneFixKey(m, ":")
	if !m.CmdMode {
		t.Fatal("':' did not open command mode")
	}
	m = laneFixType(m, "keys")
	if m.Screen != "start" || m.LastAction != "" {
		t.Fatalf("typing in cmd mode fired a shortcut: screen=%q last=%q", m.Screen, m.LastAction)
	}
	st := m.State()
	if !strings.Contains(st.CommandLine, ":keys") {
		t.Fatalf("command line not in state: %q", st.CommandLine)
	}
	frame := RenderShell(st, 140, 44, &HitRegistry{})
	if !strings.Contains(frame, ":keys") || !strings.Contains(frame, "enter run") {
		t.Fatal("rendered frame lacks the visible :keys command line")
	}
	m = laneFixKey(m, "enter")
	if m.Screen != "keys" || m.CmdMode {
		t.Fatalf(":keys enter: screen=%q cmdMode=%v note=%q", m.Screen, m.CmdMode, m.Note)
	}
	// :new reaches the host target form; esc cancels cleanly.
	m = laneFixModel(0)
	m = laneFixType(m, ":new")
	m = laneFixKey(m, "enter")
	if m.LastAction != "new" {
		t.Fatalf(":new LastAction=%q note=%q", m.LastAction, m.Note)
	}
	m = laneFixModel(0)
	m = laneFixType(m, ":bogus")
	m = laneFixKey(m, "esc")
	if m.CmdMode || m.Screen != "start" || m.LastAction != "" {
		t.Fatalf("esc cancel: cmdMode=%v screen=%q last=%q", m.CmdMode, m.Screen, m.LastAction)
	}
	// Unknown and live-only commands explain, never fake-run.
	m = laneFixType(laneFixModel(0), ":bogus")
	m = laneFixKey(m, "enter")
	if !strings.Contains(m.Note, "unknown command") {
		t.Fatalf(":bogus note=%q", m.Note)
	}
	m = laneFixType(laneFixModel(0), ":validate")
	m = laneFixKey(m, "enter")
	if !strings.Contains(m.Note, "live hunt screen") || m.LastAction != "" {
		t.Fatalf(":validate note=%q last=%q", m.Note, m.LastAction)
	}
}
