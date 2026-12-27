package tui

// NEXT19 human lane regressions: dead/silent/wrong-feedback
// inputs found live in tmux (fresh HOME) beyond the NEXT18
// 242 distinct-input baseline.
//
// 1. Tab clicks on start/keys/luna/setup/sessions/windows/
//    palette/book were silent, marker never moved.
// 2. All-screens Left moved the group tab FORWARD.
// 3. Empty/whitespace paste silent; large paste truncated
//    silently; multiline paste flattened silently.
// 4. ZWJ/combining grapheme typing hit the dead-key note;
//    backspace deleted half a grapheme cluster.
// 5. :mouse claimed live-only while m toggles in the shell;
//    :scope/:oast/:export/:hunter/:reportgen dead-noted
//    although a dedicated frame/book exists; a shell arg
//    (":keys foo") was dropped silently.
// 6. Host guidance printed between shell exits was hidden
//    by alt-screen re-entry (InitialNote now carries it).
// 7. Credential popup signup-row / paste-field named keys
//    and empty backspace/ctrl+u were silent.

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

func next19Model(screen string) Lane2Model {
	m := NewLane2Model(Lane2Data{Palette: PaletteEntries(DefaultKeymap())})
	m.Screen = screen
	m.width, m.height = 140, 42
	return m
}

func TestNext19TabClickSelectsAndNotes(t *testing.T) {
	for _, screen := range []string{"start", "keys", "luna", "setup", "sessions", "windows", "palette", "book"} {
		m := next19Model(screen)
		tabs := m.State().Tabs
		if len(tabs) < 2 {
			t.Fatalf("%s: tabs=%v, want >=2", screen, tabs)
		}
		m = m.Dispatch("tab:1")
		if m.shellTab != 1 || m.State().ActiveTab != 1 {
			t.Fatalf("%s: shellTab=%d active=%d, want 1/1", screen, m.shellTab, m.State().ActiveTab)
		}
		// NEXT32: palette chip click names the chip instead.
		want := "tab: " + tabs[1]
		if screen == "palette" {
			want = "palette chip: " + tabs[1]
		}
		if !strings.Contains(m.Note, want) {
			t.Fatalf("%s: note=%q, want tab selection named", screen, m.Note)
		}
	}
}

func TestNext19LaneaLeftGoesPrevious(t *testing.T) {
	m := next19Model("lanea")
	m.LaneATab = 0
	nm, _ := m.Update(tea.KeyPressMsg{Code: tea.KeyLeft})
	m = nm.(Lane2Model)
	if m.LaneATab != len(LaneAHubTabs)-1 {
		t.Fatalf("left from all: LaneATab=%d, want %d (wrap previous)", m.LaneATab, len(LaneAHubTabs)-1)
	}
	nm, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyRight})
	m = nm.(Lane2Model)
	if m.LaneATab != 0 {
		t.Fatalf("right back: LaneATab=%d, want 0", m.LaneATab)
	}
	// shift+tab is previous group, not a screen cycle.
	m.LaneATab = 2
	nm, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyTab, Mod: tea.ModShift})
	m = nm.(Lane2Model)
	if m.Screen != "lanea" || m.LaneATab != 1 {
		t.Fatalf("shift+tab: screen=%s tab=%d, want lanea/1", m.Screen, m.LaneATab)
	}
}

func TestNext19PasteFeedback(t *testing.T) {
	m := next19Model("palette")
	nm, _ := m.Update(tea.PasteMsg{Content: "   "})
	m = nm.(Lane2Model)
	if !strings.Contains(m.Note, "nothing to insert") {
		t.Fatalf("whitespace paste note=%q", m.Note)
	}
	nm, _ = m.Update(tea.PasteMsg{Content: strings.Repeat("a", 400)})
	m = nm.(Lane2Model)
	if len([]rune(m.PalQuery)) != 256 || !strings.Contains(m.Note, "paste truncated: 400") {
		t.Fatalf("large paste len=%d note=%q", len([]rune(m.PalQuery)), m.Note)
	}
	m2 := next19Model("palette")
	nm, _ = m2.Update(tea.PasteMsg{Content: "doc\nkeys"})
	m2 = nm.(Lane2Model)
	if m2.PalQuery != "doc keys" || !strings.Contains(m2.Note, "flattened") {
		t.Fatalf("multiline paste query=%q note=%q", m2.PalQuery, m2.Note)
	}
}

func TestNext19GraphemeTypingAndBackspace(t *testing.T) {
	family := "👨\u200d👩\u200d👧"
	if !isPrintableKey(family) || !isPrintableKey("e\u0301") || !isPrintableKey("🇮🇳") {
		t.Fatal("grapheme cluster must type, not dead-key note")
	}
	if isPrintableKey("enter") || isPrintableKey("ctrl+a") || isPrintableKey("f1") {
		t.Fatal("named key must never type")
	}
	if got := deleteLastCluster("x" + family); got != "x" {
		t.Fatalf("family backspace=%q, want x", got)
	}
	if got := deleteLastCluster("cafe\u0301"); got != "caf" {
		t.Fatalf("combining backspace=%q, want caf", got)
	}
	if got := deleteLastCluster("a🇮🇳"); got != "a" {
		t.Fatalf("flag backspace=%q, want a", got)
	}
	// Live path: cmd mode accepts the cluster as one key.
	m := next19Model("start")
	m.CmdMode = true
	nm, _ := m.Update(tea.KeyPressMsg{Text: family})
	m = nm.(Lane2Model)
	if m.CmdInput != family {
		t.Fatalf("cmd input=%q, want family cluster", m.CmdInput)
	}
}

func TestNext19ColonMouseFramesAndArg(t *testing.T) {
	m := next19Model("start")
	m = m.runShellCommand("mouse")
	if !m.mouseOff || !strings.Contains(m.Note, "mouse off") {
		t.Fatalf(":mouse mouseOff=%v note=%q", m.mouseOff, m.Note)
	}
	for cmd, frame := range map[string]int{"scope": 20, "oast": 42, "export": 53, "hunter": 41} {
		mm := next19Model("start").runShellCommand(cmd)
		if mm.Screen != "lanea" || mm.LaneAFrame != frame {
			t.Fatalf(":%s screen=%s frame=%d, want lanea/%d", cmd, mm.Screen, mm.LaneAFrame, frame)
		}
	}
	mm := next19Model("start").runShellCommand("reportgen")
	if mm.Screen != "book" || !strings.Contains(mm.Note, "nothing generated here") {
		t.Fatalf(":reportgen screen=%s note=%q", mm.Screen, mm.Note)
	}
	mm = next19Model("start").runShellCommand("keys foo")
	if mm.Screen != "keys" || !strings.Contains(mm.Note, `"foo" ignored`) {
		t.Fatalf(":keys foo screen=%s note=%q", mm.Screen, mm.Note)
	}
}

func TestNext19LiveFooterNoteVisibleAndCtrlK(t *testing.T) {
	m := NewLiveModel(t.TempDir(), nil)
	m.width, m.height = 140, 42
	m.lastAction = "key z: no action here — ? help, ctrl+p palette, : commands, q detach/back"
	if line := m.footerBandLine(); !strings.Contains(line, "key z: no action") {
		t.Fatalf("footer note shed at 140 cols: %q", line)
	}
	if !DefaultKeymap().Matches(CmdPaletteShow, "ctrl+k") {
		t.Fatal("footer advertises ctrl+k palette; binding must match")
	}
	d := NewHelpDialog(DefaultKeymap())
	nd, _ := d.Update(tea.KeyPressMsg{Code: 'z', Text: "z"})
	if hd := nd.(*HelpDialog); !strings.Contains(hd.Title(), "key z") {
		t.Fatalf("help unknown-key title=%q", hd.Title())
	}
}

func TestNext19InitialNoteShown(t *testing.T) {
	m := NewLane2Model(Lane2Data{InitialNote: "luna guidance here"})
	if m.Note != "luna guidance here" {
		t.Fatalf("note=%q", m.Note)
	}
	if !strings.Contains(m.State().InspectorMD, "luna guidance") &&
		!strings.Contains(NewAppModel(Lane2Data{InitialNote: "luna guidance here"}).windowedState().InspectorMD, "luna guidance") {
		t.Fatal("initial note must render in the inspector")
	}
}

// NEXT19: embedded newline in panel content must not grow the
// panel past its declared height (footer/feedback shed bug).
func TestNext19PanelEmbeddedNewlineExactHeight(t *testing.T) {
	lines := []string{"a\nb", "c\nd\ne", "f"}
	box := panelBoxShell("NAV", true, 40, 10, lines, 3)
	if got := len(strings.Split(box, "\n")); got != 10 {
		t.Fatalf("panelBoxShell lines=%d want 10", got)
	}
	box2 := panelBox("NAV", true, 40, 10, lines)
	if got := len(strings.Split(box2, "\n")); got != 10 {
		t.Fatalf("panelBox lines=%d want 10", got)
	}
}

// NEXT19: results dashboard dead keys must note, never silent.
func TestNext19DashboardDeadKeyNotes(t *testing.T) {
	for key, want := range map[string]string{
		"z": "no action", "r": "refreshed from disk",
		"esc": "already at the results", "enter": "nothing selected",
	} {
		m := NewDashboardModel(t.TempDir())
		var msg tea.KeyPressMsg
		if key == "esc" || key == "enter" {
			code := tea.KeyEscape
			if key == "enter" {
				code = tea.KeyEnter
			}
			msg = tea.KeyPressMsg{Code: code}
		} else {
			msg = tea.KeyPressMsg{Text: key}
		}
		nm, _ := m.Update(msg)
		if got := nm.(DashboardModel).note; !strings.Contains(got, want) {
			t.Fatalf("key %s note=%q want contains %q", key, got, want)
		}
	}
	m := NewDashboardModel(t.TempDir())
	nm, _ := m.Update(tea.KeyPressMsg{Code: tea.KeyDown})
	if got := nm.(DashboardModel).note; !strings.Contains(got, "already at the bottom") {
		t.Fatalf("down empty note=%q", got)
	}
}
