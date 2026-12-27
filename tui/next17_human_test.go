package tui

// NEXT17 human lane regressions: dead/silent inputs found live
// in tmux (fresh HOME) on top of the NEXT16B 111-PASS baseline.
//
// 1. pgup/pgdn/home/end/ctrl+d/ctrl+u on a content-fit screen
//    (main) and at a scroll edge (help bottom) were silent
//    visual no-ops: AppModel consumed the key, the offset
//    clamped, no note. End also scrolled without moving the
//    selection, leaving the selected row offscreen.
// 2. Palette had no default branch: left/tab/shift+tab/
//    delete/ctrl+a/f1 (and pgdn/home/end/ctrl+d via the App
//    scroll intercept) were silent, filter kept, note empty.
//    Palette up/down at the edges clamped silently too.
// 3. Cmd/search scroll keys scrolled/clamped the pane behind
//    the typing surface silently instead of acting on it.
// 4. f/M/R/space in the shell gave a generic no-action note
//    instead of naming the live-hunt DEGRADED scope.
// 5. Backspace/ctrl+u/ctrl+w on an empty typing surface and
//    wheel/track-click on a content-fit pane were silent.

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func next17App() AppModel {
	am := NewAppModel(Lane2Data{Palette: PaletteEntries(DefaultKeymap())})
	am.Lane.width, am.Lane.height = 140, 42
	return am
}

func TestNext17ScrollClampFeedbackAndHomeEndSelection(t *testing.T) {
	am := next17App()
	// Main content fits at 140x42: pgdn must say so, not silence.
	am = appKey(am, "pgdn")
	if !strings.Contains(am.Lane.Note, "no scroll - all") {
		t.Fatalf("pgdn on fit main: note=%q", am.Lane.Note)
	}
	am = appKey(am, "pgup")
	if !strings.Contains(am.Lane.Note, "no scroll - all") {
		t.Fatalf("pgup on fit main: note=%q", am.Lane.Note)
	}
	// End moves selection to the last row (g/G parity).
	am = appKey(am, "end")
	if want := len(am.Lane.State().Rows) - 1; am.Lane.Sel != want {
		t.Fatalf("end: sel=%d want %d", am.Lane.Sel, want)
	}
	if !strings.Contains(am.Lane.Note, "end: bottom row") {
		t.Fatalf("end note=%q", am.Lane.Note)
	}
	am = appKey(am, "home")
	if am.Lane.Sel != 0 || !strings.Contains(am.Lane.Note, "home: top row") {
		t.Fatalf("home: sel=%d note=%q", am.Lane.Sel, am.Lane.Note)
	}
	// Help is long: pgdn scrolls with a lines note, end lands
	// at the bottom, a further pgdn names the clamp.
	am = appKey(am, "?")
	if am.Lane.LaneAFrame != 58 {
		t.Fatalf("help frame=%d", am.Lane.LaneAFrame)
	}
	am = appKey(am, "pgdn")
	if am.mainOffset <= 0 || !strings.Contains(am.Lane.Note, "scroll pgdn: lines") {
		t.Fatalf("help pgdn: offset=%d note=%q", am.mainOffset, am.Lane.Note)
	}
	am = appKey(am, "end")
	bottom := am.mainOffset
	if bottom <= 0 || !strings.Contains(am.Lane.Note, "end: bottom row") {
		t.Fatalf("help end: offset=%d note=%q", bottom, am.Lane.Note)
	}
	am = appKey(am, "pgdn")
	if am.mainOffset != bottom || !strings.Contains(am.Lane.Note, "already at the bottom") {
		t.Fatalf("help pgdn at bottom: offset=%d note=%q", am.mainOffset, am.Lane.Note)
	}
	am = appKey(am, "home")
	if am.mainOffset != 0 || am.Lane.Sel != 0 {
		t.Fatalf("help home: offset=%d sel=%d", am.mainOffset, am.Lane.Sel)
	}
	am = appKey(am, "pgup")
	if !strings.Contains(am.Lane.Note, "already at the top") {
		t.Fatalf("help pgup at top: note=%q", am.Lane.Note)
	}
}

func TestNext17PaletteSilentKeysAndPageMove(t *testing.T) {
	am := next17App()
	am = appKey(am, "ctrl+k")
	for _, r := range "doc" {
		am = appKey(am, string(r))
	}
	// NEXT32: left/tab/shift+tab cycle palette chips with a
	// named note; other silent keys keep type-to-filter note.
	for _, key := range []string{"left", "tab", "shift+tab"} {
		am.Lane.Note = ""
		am = appKey(am, key)
		if am.Lane.PalQuery != "doc" || !strings.Contains(am.Lane.Note, "palette chip:") {
			t.Fatalf("palette %s: query=%q note=%q", key, am.Lane.PalQuery, am.Lane.Note)
		}
	}
	for _, key := range []string{"delete", "ctrl+a", "f1"} {
		am.Lane.Note = ""
		am = appKey(am, key)
		if am.Lane.PalQuery != "doc" || !strings.Contains(am.Lane.Note, "palette is type to filter") {
			t.Fatalf("palette %s: query=%q note=%q", key, am.Lane.PalQuery, am.Lane.Note)
		}
	}
	// Back to commands chip, then page keys act on the
	// filtered selection, filter kept.
	am = appKey(am, "tab")
	am = appKey(am, "end")
	last := len(FilterPalette(am.Lane.Data.Palette, "doc")) - 1
	if last < 0 || am.Lane.Sel != last || am.Lane.PalQuery != "doc" {
		t.Fatalf("palette end: sel=%d last=%d query=%q", am.Lane.Sel, last, am.Lane.PalQuery)
	}
	am = appKey(am, "down")
	if !strings.Contains(am.Lane.Note, "already at the last command") {
		t.Fatalf("palette down at last: note=%q", am.Lane.Note)
	}
	am = appKey(am, "home")
	if am.Lane.Sel != 0 || am.Lane.PalQuery != "doc" {
		t.Fatalf("palette home: sel=%d query=%q", am.Lane.Sel, am.Lane.PalQuery)
	}
	am = appKey(am, "up")
	if !strings.Contains(am.Lane.Note, "already at the first command") {
		t.Fatalf("palette up at first: note=%q", am.Lane.Note)
	}
	am = appKey(am, "pgdn")
	if am.Lane.Sel == 0 || am.Lane.PalQuery != "doc" {
		t.Fatalf("palette pgdn: sel=%d query=%q", am.Lane.Sel, am.Lane.PalQuery)
	}
	am = appKey(am, "pgup")
	if am.Lane.Sel != 0 || am.Lane.PalQuery != "doc" {
		t.Fatalf("palette pgup: sel=%d query=%q", am.Lane.Sel, am.Lane.PalQuery)
	}
	// Empty-filter edit keys name themselves.
	am = appKey(am, "ctrl+u")
	am = appKey(am, "backspace")
	if !strings.Contains(am.Lane.Note, "filter is already empty") {
		t.Fatalf("palette backspace empty: note=%q", am.Lane.Note)
	}
}

func TestNext17CmdSearchScrollKeysOwnTypingSurface(t *testing.T) {
	am := next17App()
	am = appKey(am, ":")
	for _, r := range "keys" {
		am = appKey(am, string(r))
	}
	for _, key := range []string{"pgdn", "home", "end", "ctrl+d"} {
		am.Lane.Note = ""
		am = appKey(am, key)
		if am.Lane.CmdInput != "keys" || !strings.Contains(am.Lane.Note, "editing is backspace") {
			t.Fatalf("cmd %s: input=%q note=%q", key, am.Lane.CmdInput, am.Lane.Note)
		}
	}
	am = appKey(am, "esc")
	am = appKey(am, "/")
	for _, r := range "doc" {
		am = appKey(am, string(r))
	}
	am = appKey(am, "end")
	if am.Lane.Query != "doc" || !strings.Contains(am.Lane.Note, "search end: last result") {
		t.Fatalf("search end: query=%q note=%q", am.Lane.Query, am.Lane.Note)
	}
	am = appKey(am, "home")
	if am.Lane.Sel != 2 || am.Lane.Query != "doc" {
		t.Fatalf("search home: sel=%d query=%q", am.Lane.Sel, am.Lane.Query)
	}
	am = appKey(am, "pgdn")
	if am.Lane.Query != "doc" || am.Lane.Note == "" {
		t.Fatalf("search pgdn: query=%q note=%q", am.Lane.Query, am.Lane.Note)
	}
	am = appKey(am, "ctrl+u")
	am = appKey(am, "backspace")
	if !strings.Contains(am.Lane.Note, "query is already empty") {
		t.Fatalf("search backspace empty: note=%q", am.Lane.Note)
	}
}

func TestNext17LiveKeysDegradedNoteAndWheelFit(t *testing.T) {
	am := next17App()
	for key, want := range map[string]string{
		"f": "verbose.filter", "M": "markdown toggle", "space": "live pause",
	} {
		am = appKey(am, key)
		if !strings.Contains(am.Lane.Note, want) || !strings.Contains(am.Lane.Note, "DEGRADED in shell") {
			t.Fatalf("main %s: note=%q", key, am.Lane.Note)
		}
	}
	// R on start is the drawn resume segment (registry wins);
	// on graphs it is the live report key, named DEGRADED.
	am = appKey(am, "8")
	am = appKey(am, "R")
	if !strings.Contains(am.Lane.Note, "report generate") || !strings.Contains(am.Lane.Note, "DEGRADED in shell") {
		t.Fatalf("graphs R: note=%q", am.Lane.Note)
	}
	// Wheel on a content-fit pane names the clamp.
	am = appKey(am, "q")
	nm, _ := am.Update(tea.MouseWheelMsg{Button: tea.MouseWheelDown, X: 60, Y: 15})
	am, _ = nm.(AppModel)
	if !strings.Contains(am.Lane.Note, "wheel: no scroll - all") {
		t.Fatalf("wheel fit main: note=%q", am.Lane.Note)
	}
}
