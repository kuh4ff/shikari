package tui

// NEXT16B human lane regressions: dead inputs found live in
// tmux (fresh HOME) that unit tests at Lane2 level missed
// because AppModel sits in front of Lane2Model.
//
// 1. ctrl+u clear was dead in ":" command, palette filter and
//    search: AppModel's scroll intercept consumed ctrl+u
//    (ScrollPane.HandleKey always returns true) before the
//    typing branches could clear. The cmd footer even
//    advertises "ctrl+u clear".
// 2. ctrl+p / ctrl+k inside the palette wiped the typed
//    filter (gotoScreen reset) instead of moving up /
//    keeping the filter.
// 3. m (keymap mouse.toggle, help [OK]) was a no-action note
//    in the shell; now a real toggle (View MouseMode +
//    footer meta).

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func appKey(m AppModel, key string) AppModel {
	nm, _ := m.Update(tea.KeyPressMsg{Text: key})
	am, _ := nm.(AppModel)
	return am
}

func TestNext16BCtrlUClearsTypingSurfaces(t *testing.T) {
	// ":" command mode.
	am := NewAppModel(Lane2Data{Palette: PaletteEntries(DefaultKeymap())})
	am = appKey(am, ":")
	for _, r := range "keys" {
		am = appKey(am, string(r))
	}
	if am.Lane.CmdInput != "keys" {
		t.Fatalf("cmd input=%q, want keys", am.Lane.CmdInput)
	}
	am = appKey(am, "ctrl+u")
	if !am.Lane.CmdMode || am.Lane.CmdInput != "" {
		t.Fatalf("ctrl+u in cmd mode: mode=%v input=%q, want open+empty", am.Lane.CmdMode, am.Lane.CmdInput)
	}
	// Palette filter.
	am = appKey(am, "esc")
	am = appKey(am, "ctrl+k")
	for _, r := range "doc" {
		am = appKey(am, string(r))
	}
	if am.Lane.PalQuery != "doc" {
		t.Fatalf("palette query=%q, want doc", am.Lane.PalQuery)
	}
	am = appKey(am, "ctrl+u")
	if am.Lane.Screen != "palette" || am.Lane.PalQuery != "" {
		t.Fatalf("ctrl+u in palette: screen=%q query=%q, want palette+empty", am.Lane.Screen, am.Lane.PalQuery)
	}
	// Search frame 56.
	am = appKey(am, "esc")
	am = appKey(am, "/")
	for _, r := range "doc" {
		am = appKey(am, string(r))
	}
	if am.Lane.Query != "doc" {
		t.Fatalf("search query=%q, want doc", am.Lane.Query)
	}
	am = appKey(am, "ctrl+u")
	if am.Lane.Query != "" {
		t.Fatalf("ctrl+u in search: query=%q, want empty", am.Lane.Query)
	}
	// Outside typing, ctrl+u still scrolls (no clear, no note
	// from a typing branch, screen unchanged).
	am = appKey(am, "esc")
	am = appKey(am, "ctrl+u")
	if am.Lane.Screen != "start" || am.Lane.CmdMode {
		t.Fatalf("ctrl+u on start: screen=%q cmd=%v", am.Lane.Screen, am.Lane.CmdMode)
	}
}

func TestNext16BPaletteCtrlPKKeepFilter(t *testing.T) {
	m := advKey(advModel(), "ctrl+k")
	for _, r := range "doc" {
		m = advKey(m, string(r))
	}
	m = advKey(m, "down")
	sel := m.Sel
	m = advKey(m, "ctrl+p") // up, filter kept
	if m.PalQuery != "doc" {
		t.Fatalf("ctrl+p in palette wiped filter: %q", m.PalQuery)
	}
	if sel > 0 && m.Sel != sel-1 {
		t.Fatalf("ctrl+p in palette: sel %d -> %d, want up", sel, m.Sel)
	}
	m = advKey(m, "ctrl+k") // already open, filter kept
	if m.Screen != "palette" || m.PalQuery != "doc" {
		t.Fatalf("ctrl+k in palette: screen=%q query=%q, want palette/doc", m.Screen, m.PalQuery)
	}
	// Outside the palette ctrl+p still opens it.
	m = advKey(advModel(), "ctrl+p")
	if m.Screen != "palette" {
		t.Fatalf("ctrl+p on start -> %q, want palette", m.Screen)
	}
}

func TestNext16BMouseToggle(t *testing.T) {
	am := NewAppModel(Lane2Data{Palette: PaletteEntries(DefaultKeymap())})
	if am.View().MouseMode != tea.MouseModeCellMotion {
		t.Fatalf("default MouseMode=%v, want cell motion", am.View().MouseMode)
	}
	am = appKey(am, "m")
	if !am.Lane.mouseOff {
		t.Fatal("m did not toggle mouse off")
	}
	if am.View().MouseMode == tea.MouseModeCellMotion {
		t.Fatal("mouse off but View still reports cell motion")
	}
	if frame := RenderShell(am.Lane.State(), 140, 42, nil); !strings.Contains(frame, "mouse: off") {
		t.Fatalf("footer must say mouse: off:\n%s", frame)
	}
	am = appKey(am, "m")
	if am.Lane.mouseOff || am.View().MouseMode != tea.MouseModeCellMotion {
		t.Fatal("second m must toggle mouse back on")
	}
	// Typing surfaces: m is text there, never the toggle.
	am = appKey(am, ":")
	am = appKey(am, "m")
	if am.Lane.mouseOff || am.Lane.CmdInput != "m" {
		t.Fatalf("m in cmd mode: mouseOff=%v input=%q", am.Lane.mouseOff, am.Lane.CmdInput)
	}
}

func TestNext16BHelpShellScopeRow(t *testing.T) {
	m := advKey(advModel(), "?")
	rows := strings.Join(m.State().Rows, "\n")
	if !strings.Contains(rows, "shell scope:") || !strings.Contains(rows, "live hunt screen") {
		t.Fatalf("keyboard map must scope registry rows to shell vs live:\n%s", rows)
	}
}
