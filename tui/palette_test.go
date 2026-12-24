// Batch 10 (cred-lane) tests — P3 palette upgrade, P5
// keymap-dispatch unification + leader sequences, and the
// DialogLayout scroll window (B4 follow-up).
package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// --- Fuzzy scoring (P3, threshold 0.7) ---

func TestFuzzyScore(t *testing.T) {
	cases := []struct {
		query, target string
		want          float64
	}{
		{"", "validate", 1},         // empty query matches everything
		{"val", "validate", 1},      // substring is a perfect match
		{"validate", "validate", 1}, // exact
		{"vld", "validate", 0.75},   // subsequence, one gap: 3/(3+0.5*2)
		{"zzz", "validate", 0},      // runes absent
		{"vta", "validate", 0},      // runes out of order
		{"keys", "keys", 1},
	}
	for _, tc := range cases {
		if got := FuzzyScore(tc.query, tc.target); got != tc.want {
			t.Fatalf("FuzzyScore(%q, %q) = %v, want %v", tc.query, tc.target, got, tc.want)
		}
	}
	if got := FuzzyScore("vld", "validate"); got < PaletteFuzzyThreshold {
		t.Fatalf("a fuzzy subsequence must clear the 0.7 threshold, got %v", got)
	}
}

// --- FilterPalette: suggested-first, threshold, settings ---

func TestFilterPaletteSuggestedFirstAndThreshold(t *testing.T) {
	entries := PaletteEntries(DefaultKeymap())
	// Empty query: every entry, suggested first.
	all := FilterPalette(entries, "")
	if len(all) != len(entries) {
		t.Fatalf("empty filter must list every entry: %d vs %d", len(all), len(entries))
	}
	if !all[0].Suggested {
		t.Fatalf("the first entry with an empty filter must be suggested, got %q", all[0].Name)
	}
	// A query no entry matches yields nothing (threshold 0.7).
	if got := FilterPalette(entries, "zzz-no-match"); len(got) != 0 {
		t.Fatalf("a no-match filter must be empty, got %d", len(got))
	}
	// "val" fuzzy-matches validate at the top.
	got := FilterPalette(entries, "val")
	if len(got) == 0 || got[0].Name != "validate" {
		t.Fatalf("filter %q must rank validate first, got %v", "val", got)
	}
	// Settings are palette options, not a separate screen.
	var settings []PaletteEntry
	for _, e := range all {
		if e.Category == "settings" {
			settings = append(settings, e)
		}
	}
	if len(settings) != 4 {
		t.Fatalf("the palette must offer 4 settings options, got %d", len(settings))
	}
	for _, e := range settings {
		if e.RunName == "" {
			t.Fatalf("settings entry %q must name a command to run", e.Name)
		}
	}
}

// --- Palette metadata: key hints come from the keymap ---

func TestPaletteEntriesCarryKeymapHints(t *testing.T) {
	km := DefaultKeymap()
	entries := PaletteEntries(km)
	byName := map[string]PaletteEntry{}
	for _, e := range entries {
		byName[e.Name] = e
	}
	if byName["keys"].Hint != "k" {
		t.Fatalf("keys row hint must be the keymap's k, got %q", byName["keys"].Hint)
	}
	if byName["help"].Hint != "?" {
		t.Fatalf("help row hint must be the keymap's ?, got %q", byName["help"].Hint)
	}
	if byName["validate"].Hint != "" {
		t.Fatalf("a command with no keymap entry must have no hint, got %q", byName["validate"].Hint)
	}
}

// --- PaletteDialog: real Buttons, disabled rows, activation ---

func TestPaletteDialogRowsAreButtons(t *testing.T) {
	entries := PaletteEntries(DefaultKeymap())
	// Disable one row: it must render disabled and never activate.
	for i := range entries {
		if entries[i].Name == "validate" {
			entries[i].Enabled = false
			entries[i].DisabledReason = "hunt running"
		}
	}
	d := NewPaletteDialog(entries, DefaultKeymap())
	frame := stripANSI(d.View(88, 30))
	if !strings.Contains(frame, "command palette") {
		t.Fatalf("the palette dialog must carry its title:\n%s", frame)
	}
	// The disabled row's label wraps across lines in an
	// 88-col box (and the box pads each line), so check the
	// two halves separately rather than one long substring.
	if !strings.Contains(frame, "validate — run shikari validate for this scan (needs a finished hunt): hunt") ||
		!strings.Contains(frame, "running]") {
		t.Fatalf("a disabled row must show its reason:\n%s", frame)
	}
	// The focused row renders as a focused Button.
	if !strings.Contains(frame, "[ ") {
		t.Fatalf("rows must render as Buttons:\n%s", frame)
	}
}

func TestPaletteDialogFilterAndActivate(t *testing.T) {
	d := NewPaletteDialog(PaletteEntries(DefaultKeymap()), DefaultKeymap())
	// Type a filter: the list narrows to the match.
	for _, r := range "val" {
		nd, _ := d.Update(tea.KeyPressMsg{Text: string(r)})
		d = nd.(*PaletteDialog)
	}
	if len(d.Filtered()) == 0 || d.Filtered()[0].Name != "validate" {
		t.Fatalf("typing %q must filter to validate, got %v", "val", d.Filtered())
	}
	// Enter activates the focused row and closes the dialog.
	nd, _ := d.Update(tea.KeyPressMsg{Text: "enter"})
	if nd != nil {
		t.Fatal("enter must close the palette dialog")
	}
	if name, ok := d.Activated(); !ok || name != "validate" {
		t.Fatalf("activated = %q (%v), want validate", name, ok)
	}
}

func TestPaletteDialogDisabledRowDoesNotActivate(t *testing.T) {
	entries := PaletteEntries(DefaultKeymap())
	for i := range entries {
		if entries[i].Name == "validate" {
			entries[i].Enabled = false
			entries[i].DisabledReason = "hunt running"
		}
	}
	d := NewPaletteDialog(entries, DefaultKeymap())
	// Move the selection onto the disabled validate row and press enter.
	for i, e := range d.Filtered() {
		if e.Name == "validate" {
			for j := 0; j < i; j++ {
				nd, _ := d.Update(tea.KeyPressMsg{Text: "down"})
				d = nd.(*PaletteDialog)
			}
			break
		}
	}
	nd, _ := d.Update(tea.KeyPressMsg{Text: "enter"})
	if nd == nil {
		t.Fatal("enter on a disabled row must NOT close the dialog")
	}
	if _, ok := d.Activated(); ok {
		t.Fatal("a disabled row must never activate")
	}
}

// --- LiveModel: palette entries honour preconditions ---

func TestLiveModelPaletteEntriesDisabledWhileRunning(t *testing.T) {
	m, _ := liveModelWithKeys(t)
	// The model is mid-run (not finished): validate/reject rows
	// must be disabled with the footer-buttons reason.
	for _, e := range m.paletteEntries() {
		if e.RunName == "validate" && (e.Enabled || e.DisabledReason != "hunt running") {
			t.Fatalf("validate must be disabled while the hunt runs, got enabled=%v reason=%q", e.Enabled, e.DisabledReason)
		}
	}
}

// --- Keymap dispatch unification (B4 follow-up) ---

func TestDispatchKeymapDisablingActuallyDisables(t *testing.T) {
	m, _ := liveModelWithKeys(t)
	if err := m.keymap.Set(CmdAppQuit, "none"); err != nil {
		t.Fatal(err)
	}
	updated, cmd := m.Update(tea.KeyPressMsg{Text: "q"})
	m = updated.(LiveModel)
	if cmd != nil {
		t.Fatal("q must do nothing when app.quit is disabled (\"none\")")
	}
	if m.quit {
		t.Fatal("q must not detach when app.quit is disabled")
	}
}

func TestDispatchKeymapStillHandlesEverydayKeys(t *testing.T) {
	m, _ := liveModelWithKeys(t)
	// "?" opens help, "k" opens Keys, "v" toggles verbose —
	// all through Matches(), not literal strings.
	updated, _ := m.Update(tea.KeyPressMsg{Text: "?"})
	m = updated.(LiveModel)
	if m.dialogs.Len() != 1 {
		t.Fatal("? must open the help dialog through the keymap")
	}
	updated, _ = m.Update(tea.KeyPressMsg{Text: "esc"})
	m = updated.(LiveModel)
	updated, _ = m.Update(tea.KeyPressMsg{Text: "v"})
	m = updated.(LiveModel)
	if !m.verbose {
		t.Fatal("v must toggle verbose through the keymap")
	}
}

// --- Leader sequences (B4 follow-up) ---

func TestLeaderSequences(t *testing.T) {
	km := DefaultKeymap()
	if id, ok := km.ResolveLeaderSequence("k"); !ok || id != CmdKeysShow {
		t.Fatalf("leader+k must resolve to keys.show, got %v (%v)", id, ok)
	}
	if id, ok := km.ResolveLeaderSequence("p"); !ok || id != CmdPaletteShow {
		t.Fatalf("leader+p must resolve to command.palette.show, got %v (%v)", id, ok)
	}
	if _, ok := km.ResolveLeaderSequence("z"); ok {
		t.Fatal("leader+z must not resolve to anything")
	}
}

func TestLiveModelLeaderOpensKeys(t *testing.T) {
	m, _ := liveModelWithKeys(t)
	updated, _ := m.Update(tea.KeyPressMsg{Text: "ctrl+x"})
	m = updated.(LiveModel)
	if !m.leaderPending {
		t.Fatal("ctrl+x must arm the leader")
	}
	updated, _ = m.Update(tea.KeyPressMsg{Text: "k"})
	m = updated.(LiveModel)
	if m.leaderPending {
		t.Fatal("the leader must disarm after the second key")
	}
	if _, ok := m.dialogs.Top().(*KeysScreen); !ok {
		t.Fatalf("leader+k must open the Keys screen, top is %T", m.dialogs.Top())
	}
}

func TestLiveModelLeaderUnknownSecondKeyCancels(t *testing.T) {
	m, _ := liveModelWithKeys(t)
	updated, _ := m.Update(tea.KeyPressMsg{Text: "ctrl+x"})
	m = updated.(LiveModel)
	updated, _ = m.Update(tea.KeyPressMsg{Text: "z"})
	m = updated.(LiveModel)
	if m.leaderPending {
		t.Fatal("an unknown second key must disarm the leader")
	}
	if m.dialogs.Len() != 0 {
		t.Fatal("an unknown leader sequence must open nothing")
	}
	if !strings.Contains(m.lastAction, "unknown leader sequence") {
		t.Fatalf("an unknown leader sequence must say so, got %q", m.lastAction)
	}
}

// --- Palette gate: dialog when on, inline when off ---

func TestPaletteGateOffKeepsInlinePalette(t *testing.T) {
	m := finishedModel(t, 2)
	m.SetRedesignedTUI(false) // explicit classic opt-out (shell is default-on)
	updated, _ := m.Update(tea.KeyPressMsg{Text: "ctrl+p"})
	m = updated.(LiveModel)
	if !m.showPalette {
		t.Fatal("with classic opt-out, ctrl+p must open the inline palette")
	}
	if m.dialogs.Len() != 0 {
		t.Fatal("with classic opt-out, ctrl+p must not push a dialog")
	}
}

func TestPaletteGateOnPushesDialogPalette(t *testing.T) {
	m := finishedModel(t, 2)
	m.SetRedesignedTUI(true)
	updated, _ := m.Update(tea.KeyPressMsg{Text: "ctrl+p"})
	m = updated.(LiveModel)
	if m.showPalette {
		t.Fatal("with the gate on, ctrl+p must not open the inline palette")
	}
	if _, ok := m.dialogs.Top().(*PaletteDialog); !ok {
		t.Fatalf("with the gate on, ctrl+p must push a PaletteDialog, got %T", m.dialogs.Top())
	}
	// Enter on the first row runs it and closes the palette
	// dialog. The first suggested row is "help", so the
	// host runs it — the help dialog opens on top of the
	// (now closed) palette.
	updated, _ = m.Update(tea.KeyPressMsg{Text: "enter"})
	m = updated.(LiveModel)
	if _, ok := m.dialogs.Top().(*PaletteDialog); ok {
		t.Fatal("activating a palette row must close the palette dialog")
	}
	if _, ok := m.dialogs.Top().(*HelpDialog); !ok {
		t.Fatalf("the first suggested row is help, so help must open after activation, got %T", m.dialogs.Top())
	}
}

// --- DialogLayout scrolling (B4 follow-up) ---

func TestDialogLayoutScrollWindow(t *testing.T) {
	body := []string{"one", "two", "three", "four", "five", "six", "seven", "eight"}
	layout := DialogLayout{
		Title:  "tall dialog",
		Body:   body,
		Footer: DialogFooter{Primary: NewButtonRow(NewButton("Close", "close"))},
	}
	// At scroll 0 the window shows the first lines and the note
	// reports line 1–N of 8.
	box, _ := layout.Render(60, 10)
	plain := stripANSI(box)
	if !strings.Contains(plain, "one") || !strings.Contains(plain, "line 1–") {
		t.Fatalf("scroll 0 must show the first lines with a line range:\n%s", plain)
	}
	// Scroll down twice: "one" leaves the window, later lines appear.
	layout.Scroll = 2
	box, _ = layout.Render(60, 10)
	plain = stripANSI(box)
	if strings.Contains(plain, "  one\n") {
		t.Fatalf("scroll 2 must move \"one\" out of the window:\n%s", plain)
	}
	if !strings.Contains(plain, "line 3–") {
		t.Fatalf("scroll 2 must report line 3–:\n%s", plain)
	}
	if !strings.Contains(plain, "Close") {
		t.Fatalf("the footer must survive scrolling:\n%s", plain)
	}
	// Scrolling past the end clamps: the last lines stay visible.
	layout.Scroll = 99
	box, _ = layout.Render(60, 10)
	plain = stripANSI(box)
	if !strings.Contains(plain, "eight") {
		t.Fatalf("an over-scroll must clamp to the last lines:\n%s", plain)
	}
}

func TestHelpDialogScrollsWithPgDn(t *testing.T) {
	d := NewHelpDialog(DefaultKeymap())
	// A short box forces a scroll window over helpLines().
	frame0 := stripANSI(d.View(60, 12))
	nd, _ := d.Update(tea.KeyPressMsg{Text: "pgdn"})
	d = nd.(*HelpDialog)
	frame1 := stripANSI(d.View(60, 12))
	if frame0 == frame1 {
		t.Fatal("pgdn must move the help dialog's body window")
	}
	if !strings.Contains(frame1, "line ") {
		t.Fatalf("a scrolled help dialog must report its line range:\n%s", frame1)
	}
	nd, _ = d.Update(tea.KeyPressMsg{Text: "pgup"})
	d = nd.(*HelpDialog)
	if stripANSI(d.View(60, 12)) != frame0 {
		t.Fatal("pgup must return the help dialog to the first window")
	}
}

func TestKeysScreenScrollsWithPgDn(t *testing.T) {
	m, _ := liveModelWithKeys(t)
	m.openKeysScreen()
	screen, ok := m.dialogs.Top().(*KeysScreen)
	if !ok {
		t.Fatalf("top dialog must be the Keys screen, got %T", m.dialogs.Top())
	}
	frame0 := stripANSI(screen.View(116, 14))
	nd, _ := screen.Update(tea.KeyPressMsg{Text: "pgdn"})
	screen = nd.(*KeysScreen)
	frame1 := stripANSI(screen.View(116, 14))
	if frame0 == frame1 {
		t.Fatal("pgdn must move the Keys screen's body window")
	}
	if !strings.Contains(frame1, "line ") {
		t.Fatalf("a scrolled Keys screen must report its line range:\n%s", frame1)
	}
}
