package tui

// Lane-C nav-truth tests (17 Dec 2026): one primary nav whose
// printed keys are the keys that jump, footer/button hints
// generated from the same registry the key handler dispatches
// through, breadcrumb levels clickable, spacing scale pinned
// at 80/120/150/200, markdown inspector rhythm. Each test
// pins a defect where the drawn hint lied about behaviour.

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

func navKey(t *testing.T, m Lane2Model, key string) Lane2Model {
	t.Helper()
	nm, _ := m.Update(tea.KeyPressMsg{Text: key})
	lm, ok := nm.(Lane2Model)
	if !ok {
		t.Fatalf("key %q: model type %T", key, nm)
	}
	return lm
}

func TestNavTruthSidebarPrintedKeysJump(t *testing.T) {
	items := lane2Sidebar("targets")
	want := []string{"1", "2", "3", "4", "5", "6", "7", "8", "9", "0", "T"}
	if len(items) != len(want) {
		t.Fatalf("sidebar items %d want %d", len(items), len(want))
	}
	active := 0
	for i, it := range items {
		if it.Key != want[i] {
			t.Fatalf("item %d (%s) printed key %q want %q", i, it.Label, it.Key, want[i])
		}
		if it.Active {
			active++
		}
	}
	if active != 1 {
		t.Fatalf("exactly one primary nav selected, got %d", active)
	}
	// The rail prints the real keys, labels one column.
	st := lane2Base("targets", "example.test", nil)
	frame := stripANSI(RenderShell(st, 150, 44, &HitRegistry{}))
	if !strings.Contains(frame, " 0  All screens") || !strings.Contains(frame, " T  Targets") {
		t.Fatalf("rail does not print 0/T jump keys:\n%s", frame)
	}
	if strings.Contains(frame, " 10  All screens") || strings.Contains(frame, " 11  Targets") {
		t.Fatal("rail still prints fake 10/11 keys")
	}
	// Pressing the printed key lands on that screen.
	m := NewLane2Model(Lane2Data{})
	for i, d := range Lane2Screens() {
		m = navKey(t, m, want[i])
		if m.Screen != d.ID {
			t.Fatalf("printed key %q: screen %q want %q", want[i], m.Screen, d.ID)
		}
	}
}

func TestNavTruthFooterHintsDispatchSameAction(t *testing.T) {
	for _, d := range Lane2Screens() {
		m := NewLane2Model(Lane2Data{})
		m.Screen = d.ID
		for _, a := range m.State().Footer {
			byKey := navKey(t, m, a.Key)
			byClick := m.Dispatch(a.Action)
			if byKey.Screen != byClick.Screen || byKey.Quit != byClick.Quit ||
				byKey.Verbose != byClick.Verbose || byKey.LaneAFrame != byClick.LaneAFrame {
				t.Fatalf("screen %s footer [%s] %s: key=(%s,q=%v,v=%v,f=%d) click=(%s,q=%v,v=%v,f=%d)",
					d.ID, a.Key, a.Label, byKey.Screen, byKey.Quit, byKey.Verbose, byKey.LaneAFrame,
					byClick.Screen, byClick.Quit, byClick.Verbose, byClick.LaneAFrame)
			}
		}
	}
	// q label truth: quit only on start, back elsewhere.
	// Start footer [enter] is live since the lane-fix-enter
	// repair: it opens the selected row (new hunt first),
	// it is not the old dead [enter open] segment.
	start := NewLane2Model(Lane2Data{})
	enterLive := false
	for _, a := range start.State().Footer {
		if a.Key == "enter" && a.Action == "open.selected" && a.Enabled {
			enterLive = true
		}
		if a.Key == "q" && a.Label != "quit" {
			t.Fatalf("start footer q label %q want quit", a.Label)
		}
	}
	if !enterLive {
		t.Fatal("start footer lacks live [enter] open selected segment")
	}
	keys := NewLane2Model(Lane2Data{})
	keys.Screen = "keys"
	for _, a := range keys.State().Footer {
		if a.Key == "q" && a.Label != "back" {
			t.Fatalf("keys footer q label %q want back", a.Label)
		}
	}
}

func TestNavTruthHelpSearchKeysLive(t *testing.T) {
	m := NewLane2Model(Lane2Data{})
	m = navKey(t, m, "?")
	if m.Screen != "lanea" || m.LaneAFrame != 58 {
		t.Fatalf("? help: screen %q frame %d want lanea/58", m.Screen, m.LaneAFrame)
	}
	m = NewLane2Model(Lane2Data{})
	m = navKey(t, m, "/")
	if m.Screen != "lanea" || m.LaneAFrame != 56 {
		t.Fatalf("/ search: screen %q frame %d want lanea/56", m.Screen, m.LaneAFrame)
	}
}

func TestNavTruthButtonKeyParity(t *testing.T) {
	// Lane-A [enter] button: enter runs the button action,
	// not the next-steps tab (click != key defect).
	m := NewLane2Model(Lane2Data{})
	m.Screen, m.LaneAFrame = "lanea", 3
	m = navKey(t, m, "enter")
	if m.LastAction != "setup.fix" || m.LaneATab != 0 {
		t.Fatalf("lanea3 enter: last=%q tab=%d want setup.fix/0", m.LastAction, m.LaneATab)
	}
	// Keys screen buttons keep their keys.
	m = NewLane2Model(Lane2Data{Keys: []KeyRow{{Name: "pdcp"}}})
	m.Screen = "keys"
	m = navKey(t, m, "a")
	if m.LastAction != "keys.add" {
		t.Fatalf("keys a: last=%q want keys.add", m.LastAction)
	}
	// Start s/K dispatch the same host actions as clicking.
	m = NewLane2Model(Lane2Data{})
	if got := navKey(t, m, "s"); got.LastAction != "setup" {
		t.Fatalf("start s: last=%q want setup", got.LastAction)
	}
	if got := navKey(t, m, "K"); got.LastAction != "keys.add" {
		t.Fatalf("start K: last=%q want keys.add", got.LastAction)
	}
	// Enter opens the selected row (new hunt -> host target
	// form), even with resume blocked; the disabled resume
	// chip key R explains, never dispatches.
	m = navKey(t, m, "enter")
	if m.LastAction != "new" {
		t.Fatalf("enter on new hunt row: last=%q note=%q want new", m.LastAction, m.Note)
	}
	m = NewLane2Model(Lane2Data{})
	m = navKey(t, m, "R")
	if m.LastAction == "resume" || !strings.Contains(m.Note, "BLOCKED") {
		t.Fatalf("disabled resume R: last=%q note=%q", m.LastAction, m.Note)
	}
	// Disabled esc segment never traps global back.
	m = NewLane2Model(Lane2Data{})
	m.Screen = "windows"
	nm, _ := m.Update(tea.KeyPressMsg{Code: tea.KeyEscape})
	if got := nm.(Lane2Model); got.Screen != "start" {
		t.Fatalf("windows esc trapped by disabled button: screen %q", got.Screen)
	}
}

func TestNavTruthBreadcrumbLevelsClickable(t *testing.T) {
	m := NewLane2Model(Lane2Data{})
	m.Screen, m.LaneAFrame = "lanea", 3
	st := m.State()
	reg := &HitRegistry{}
	frame := stripANSI(RenderShell(st, 150, 44, reg))
	if !strings.Contains(frame, "Home > All screens >") {
		t.Fatalf("breadcrumb missing middle level:\n%s", frame)
	}
	if strings.Contains(frame, "/60") {
		t.Fatal("frame n/60 deck counter still rendered")
	}
	var home, mid bool
	for _, r := range reg.Regions() {
		if r.ID == "crumb:home" && r.Action == "nav.start" {
			home = true
		}
		if r.ID == "crumb:mid" && r.Action == "lanea.hub" {
			mid = true
		}
	}
	if !home || !mid {
		t.Fatalf("breadcrumb regions home=%v mid=%v", home, mid)
	}
}

func TestSpacingScaleWidthsAndChipGaps(t *testing.T) {
	m := NewLane2Model(Lane2Data{})
	m.Screen = "lanea" // hub: tabs + buttons + footer + sidebar
	st := m.State()
	for _, w := range []int{80, 120, 150, 200} {
		h := 24
		if w >= 120 {
			h = 44
		}
		frame := RenderShell(st, w, h, &HitRegistry{})
		plain := stripANSI(frame)
		lines := strings.Split(plain, "\n")
		if len(lines) != h {
			t.Fatalf("w=%d rows %d want %d", w, len(lines), h)
		}
		for i, ln := range lines {
			if got := lipgloss.Width(ln); got != w {
				t.Fatalf("w=%d row %d width %d: %q", w, i, got, ln)
			}
		}
		if strings.Contains(plain, "][") {
			t.Fatalf("w=%d chipka chips ][ present:\n%s", w, plain)
		}
		if w >= 120 && !strings.Contains(plain, "]  [") {
			t.Fatalf("w=%d no 2-col chip gap found:\n%s", w, plain)
		}
		if !strings.Contains(plain, "[ctrl+k] palette") {
			t.Fatalf("w=%d footer registry segment missing:\n%s", w, plain)
		}
	}
	// Nav strip (<100) chips keep the 2-col gap too.
	st2 := lane2Base("targets", "example.test", nil)
	strip := stripANSI(RenderShell(st2, 80, 24, &HitRegistry{}))
	for _, ln := range strings.Split(strip, "\n") {
		if strings.Contains(ln, "][") {
			t.Fatalf("nav strip chipka: %q", ln)
		}
	}
}

func TestMarkdownInspectorRhythmInShell(t *testing.T) {
	st := lane1State()
	st.InspectorMD = "# Finding\n\n**Severity** high\n\n- one\n- two\n"
	frame := stripANSI(RenderShell(st, 150, 44, &HitRegistry{}))
	lines := strings.Split(frame, "\n")
	// Inspector pane starts at x=110 (26+84); heading row,
	// exactly one blank, then body. No double blank anywhere
	// inside the inspector column band.
	var insp []string
	for _, ln := range lines {
		r := []rune(ln)
		if len(r) > 112 {
			insp = append(insp, strings.TrimRight(string(r[112:]), " "))
		}
	}
	joined := strings.Join(insp, "\n")
	if !strings.Contains(joined, "Finding") || !strings.Contains(joined, "Severity") {
		t.Fatalf("inspector markdown missing:\n%s", joined)
	}
	if strings.Contains(joined, "\n\n\n") {
		t.Fatalf("inspector double-blank rhythm:\n%q", joined)
	}
}
