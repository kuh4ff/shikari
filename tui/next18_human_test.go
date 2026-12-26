package tui

// NEXT18 human lane regressions: dead/silent inputs found live
// in tmux (fresh HOME) on top of the NEXT17 172-PASS baseline,
// plus the first-key program-start swallow boundary fix.
//
// 1. First-key swallow: every dispatch is a new tea program;
//    the dying program's parser could read a chunk containing
//    its quit key AND the next screen's first key, then discard
//    the buffered key on quit. boundaryInput caps reads at one
//    byte so a program can never read past its quit key.
// 2. Inspector pane was wheel/track-only: shift/ctrl+pgup/pgdn
//    now scroll it from the keyboard, with clamp notes.
// 3. Wheel over nav/header/footer, right/middle click, and
//    scrollbar track-click at an edge were silent.
// 4. Digit jump to the already-showing screen (1 on start)
//    was a silent no-op.
// 5. Multi-byte rune typing (Hindi/emoji) in cmd/palette/
//    search hit the default note instead of typing.
// 6. Native keys screen: tab/left/slash/unknown + edge
//    up/pgup were silent.

import (
	"os"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"

	"shikari/core/keys"
)

func next18App() AppModel {
	am := NewAppModel(Lane2Data{Palette: PaletteEntries(DefaultKeymap())})
	am.Lane.width, am.Lane.height = 140, 42
	return am
}

func TestNext18BoundaryInputReadsOneByte(t *testing.T) {
	r, w, err := os.Pipe()
	if err != nil {
		t.Fatal(err)
	}
	defer r.Close()
	defer w.Close()
	if _, err := w.WriteString("q2"); err != nil {
		t.Fatal(err)
	}
	in := &boundaryInput{f: r, gen: inputGeneration.Load()}
	buf := make([]byte, 64)
	n, err := in.Read(buf)
	if err != nil || n != 1 || buf[0] != 'q' {
		t.Fatalf("first read n=%d err=%v buf=%q, want 1 byte q", n, err, buf[:n])
	}
	// The next screen's first key is still in the queue.
	n, err = in.Read(buf)
	if err != nil || n != 1 || buf[0] != '2' {
		t.Fatalf("second read n=%d err=%v buf=%q, want 1 byte 2", n, err, buf[:n])
	}
	if err := in.Close(); err != nil {
		t.Fatalf("Close must be a no-op, got %v", err)
	}
	if in.Fd() != r.Fd() || in.Name() != r.Name() {
		t.Fatal("Fd/Name must delegate to the wrapped file")
	}
}

func TestNext18InspectorKeyboardScroll(t *testing.T) {
	am := next18App()
	am = appKey(am, "shift+pgdn")
	if !strings.Contains(am.Lane.Note, "inspector") {
		t.Fatalf("shift+pgdn note=%q, want inspector scroll feedback", am.Lane.Note)
	}
	down := am.inspOffset
	am = appKey(am, "shift+end")
	if am.inspOffset < down || !strings.Contains(am.Lane.Note, "inspector") {
		t.Fatalf("shift+end offset=%d note=%q", am.inspOffset, am.Lane.Note)
	}
	am = appKey(am, "shift+pgdn")
	if !strings.Contains(am.Lane.Note, "already at the bottom") &&
		!strings.Contains(am.Lane.Note, "no scroll - all") {
		t.Fatalf("shift+pgdn at bottom note=%q", am.Lane.Note)
	}
	am = appKey(am, "ctrl+pgup")
	if !strings.Contains(am.Lane.Note, "inspector") {
		t.Fatalf("ctrl+pgup note=%q", am.Lane.Note)
	}
	am = appKey(am, "shift+home")
	if am.inspOffset != 0 {
		t.Fatalf("shift+home offset=%d, want 0", am.inspOffset)
	}
	// Typing surface keeps the key: palette default note names it.
	am = appKey(am, "ctrl+k")
	am = appKey(am, "shift+pgdn")
	if !strings.Contains(am.Lane.Note, "palette is type to filter") {
		t.Fatalf("palette shift+pgdn note=%q", am.Lane.Note)
	}
}

func TestNext18WheelElsewhereAndNonLeftClickNote(t *testing.T) {
	am := next18App()
	nm, _ := am.Update(tea.MouseWheelMsg{X: 10, Y: 15, Button: tea.MouseWheelDown})
	am = nm.(AppModel)
	if !strings.Contains(am.Lane.Note, "wheel: nothing to scroll there") {
		t.Fatalf("wheel over nav note=%q", am.Lane.Note)
	}
	nm, _ = am.Update(tea.MouseClickMsg{X: 60, Y: 15, Button: tea.MouseRight})
	am = nm.(AppModel)
	if !strings.Contains(am.Lane.Note, "click right: no action") {
		t.Fatalf("right click note=%q", am.Lane.Note)
	}
	nm, _ = am.Update(tea.MouseClickMsg{X: 60, Y: 15, Button: tea.MouseMiddle})
	am = nm.(AppModel)
	if !strings.Contains(am.Lane.Note, "click middle: no action") {
		t.Fatalf("middle click note=%q", am.Lane.Note)
	}
}

func TestNext18GotoSameScreenNoteAndUnicodeTyping(t *testing.T) {
	am := next18App()
	am = appKey(am, "1") // already on start
	if !strings.Contains(am.Lane.Note, "already on") {
		t.Fatalf("1 on start note=%q", am.Lane.Note)
	}
	// Cmd mode: Hindi rune types, backspace removes one rune.
	am = appKey(am, ":")
	am = appKey(am, "ह")
	am = appKey(am, "😀")
	if am.Lane.CmdInput != "ह😀" {
		t.Fatalf("cmd unicode input=%q", am.Lane.CmdInput)
	}
	am = appKey(am, "backspace")
	if am.Lane.CmdInput != "ह" {
		t.Fatalf("cmd unicode backspace=%q", am.Lane.CmdInput)
	}
	am = appKey(am, "esc")
	// Palette + search unicode filters type too.
	am = appKey(am, "ctrl+k")
	am = appKey(am, "ह")
	if am.Lane.PalQuery != "ह" {
		t.Fatalf("palette unicode query=%q note=%q", am.Lane.PalQuery, am.Lane.Note)
	}
	am = appKey(am, "esc")
	am = appKey(am, "/")
	am = appKey(am, "😀")
	if am.Lane.Query != "😀" {
		t.Fatalf("search unicode query=%q note=%q", am.Lane.Query, am.Lane.Note)
	}
}

func TestNext18KeysScreenDeadKeysNote(t *testing.T) {
	st := keys.NewStore(keys.DefaultPath(t.TempDir()))
	screen := NewKeysScreen(st, nil, nil, DefaultKeymap())
	for _, key := range []string{"tab", "left", "/", "z", "f1"} {
		// tab moves to footer zone first; press again there.
		_, _ = screen.Update(tea.KeyPressMsg{Text: key})
		if key == "tab" {
			_, _ = screen.Update(tea.KeyPressMsg{Text: "left"})
			_, _ = screen.Update(tea.KeyPressMsg{Text: "z"})
			if !strings.Contains(screen.Note(), "footer focus") {
				t.Fatalf("keys footer z note=%q", screen.Note())
			}
			_, _ = screen.Update(tea.KeyPressMsg{Text: "tab"}) // back to rows
			continue
		}
		if !strings.Contains(screen.Note(), "no action on keys") {
			t.Fatalf("keys %s note=%q", key, screen.Note())
		}
	}
	_, _ = screen.Update(tea.KeyPressMsg{Text: "up"})
	if !strings.Contains(screen.Note(), "already at the first key row") {
		t.Fatalf("keys up at top note=%q", screen.Note())
	}
	_, _ = screen.Update(tea.KeyPressMsg{Text: "pgup"})
	if !strings.Contains(screen.Note(), "already at the top") {
		t.Fatalf("keys pgup at top note=%q", screen.Note())
	}
}
