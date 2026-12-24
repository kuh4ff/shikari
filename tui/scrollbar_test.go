package tui

import (
	"fmt"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

func scrollLines(n int) []string {
	out := make([]string, n)
	for i := range out {
		out[i] = fmt.Sprintf("line %03d finding detail text", i)
	}
	return out
}

func scrollPaneAt(w, h, n int) *ScrollPane {
	p := NewScrollPane("main", "Findings", scrollLines(n))
	p.Rect = HitRect{X: 24, Y: 2, W: w, H: h}
	p.Focused = true
	return p
}

// Visible thumb on every pane, exact alignment at all sizes.
func TestScrollbarAlignmentSizes(t *testing.T) {
	for _, sz := range [][2]int{{56, 20}, {96, 32}, {84, 40}, {120, 46}, {20, 5}, {10, 3}} {
		p := scrollPaneAt(sz[0], sz[1], 200)
		reg := &HitRegistry{}
		lines := p.Render(reg)
		if len(lines) != sz[1] {
			t.Fatalf("%v: %d lines, want %d", sz, len(lines), sz[1])
		}
		thumbCells := 0
		for i, ln := range lines {
			if lipgloss.Width(ln) != sz[0] {
				t.Fatalf("%v line %d width %d:\n%q", sz, i, lipgloss.Width(ln), ln)
			}
			plain := []rune(stripANSI(ln))
			last := plain[len(plain)-1]
			if last != '█' && last != '│' {
				t.Fatalf("%v line %d: scrollbar cell %q, want thumb/track", sz, i, last)
			}
			if last == '█' {
				thumbCells++
			}
		}
		if thumbCells < 1 {
			t.Fatalf("%v: no visible thumb", sz)
		}
		if missing := AuditClickCoverage(reg, []string{"main.scroll.thumb", "main.scroll.track", "main.row.0"}); len(missing) > 0 {
			t.Fatalf("%v: missing hit regions %v", sz, missing)
		}
	}
	// All fits: scrollbar column still drawn (dim full thumb).
	p := scrollPaneAt(40, 10, 3)
	for i, ln := range p.Render(&HitRegistry{}) {
		if plain := []rune(stripANSI(ln)); plain[len(plain)-1] != '░' {
			t.Fatalf("fits line %d: want dim full thumb, got %q", i, plain)
		}
	}
	if p.Scrollable() {
		t.Fatal("3 lines in 10 rows must not be scrollable")
	}
}

// Mouse sim: wheel, drag thumb, click track jump, row click.
func TestScrollbarMouseSim(t *testing.T) {
	p := scrollPaneAt(60, 20, 200) // max offset 180
	barX := p.Rect.X + p.Rect.W - 1

	// Wheel down/up inside pane; outside ignored.
	if ok, _ := p.HandleMouse(tea.MouseWheelMsg{X: 30, Y: 5, Button: tea.MouseWheelDown}); !ok || p.Offset != 3 {
		t.Fatalf("wheel down: ok=%v offset=%d", ok, p.Offset)
	}
	p.HandleMouse(tea.MouseWheelMsg{X: 30, Y: 5, Button: tea.MouseWheelUp})
	if p.Offset != 0 {
		t.Fatalf("wheel up offset=%d", p.Offset)
	}
	if ok, _ := p.HandleMouse(tea.MouseWheelMsg{X: 0, Y: 0, Button: tea.MouseWheelDown}); ok {
		t.Fatal("wheel outside pane must not be consumed")
	}

	// Drag thumb to bottom -> max offset; release ends drag.
	top, _ := p.Thumb()
	if ok, _ := p.HandleMouse(tea.MouseClickMsg{X: barX, Y: p.Rect.Y + top, Button: tea.MouseLeft}); !ok || !p.Dragging() {
		t.Fatal("thumb click must start drag")
	}
	p.HandleMouse(tea.MouseMotionMsg{X: barX, Y: p.Rect.Y + p.Rect.H - 1, Button: tea.MouseLeft})
	if p.Offset != p.MaxOffset() {
		t.Fatalf("drag to bottom offset=%d want %d", p.Offset, p.MaxOffset())
	}
	p.HandleMouse(tea.MouseReleaseMsg{X: barX, Y: 30, Button: tea.MouseLeft})
	if p.Dragging() {
		t.Fatal("release must end drag")
	}
	// Motion after release does not scroll.
	p.HandleMouse(tea.MouseMotionMsg{X: barX, Y: p.Rect.Y, Button: tea.MouseLeft})
	if p.Offset != p.MaxOffset() {
		t.Fatal("motion after release moved offset")
	}

	// Click track near top jumps back near start.
	p.HandleMouse(tea.MouseClickMsg{X: barX, Y: p.Rect.Y, Button: tea.MouseLeft})
	if p.Offset != 0 {
		t.Fatalf("click track top offset=%d want 0", p.Offset)
	}
	p.HandleMouse(tea.MouseReleaseMsg{X: barX, Y: p.Rect.Y, Button: tea.MouseLeft})
	// Click track middle jumps ~halfway.
	p.HandleMouse(tea.MouseClickMsg{X: barX, Y: p.Rect.Y + 10, Button: tea.MouseLeft})
	if p.Offset < 70 || p.Offset > 110 {
		t.Fatalf("click track middle offset=%d, want ~90", p.Offset)
	}
	p.HandleMouse(tea.MouseReleaseMsg{X: barX, Y: p.Rect.Y + 10, Button: tea.MouseLeft})

	// Row click selects + reports action; hover tracks row/bar.
	off := p.Offset
	ok, action := p.HandleMouse(tea.MouseClickMsg{X: 30, Y: p.Rect.Y + 2, Button: tea.MouseLeft})
	if !ok || p.Selected != off+2 || action != fmt.Sprintf("main.row.%d", off+2) {
		t.Fatalf("row click ok=%v sel=%d action=%q", ok, p.Selected, action)
	}
	p.HandleMouse(tea.MouseMotionMsg{X: 30, Y: p.Rect.Y + 3})
	if p.HoverRow != off+3 || p.Hint() == "" {
		t.Fatalf("hover row=%d hint=%q", p.HoverRow, p.Hint())
	}
	p.HandleMouse(tea.MouseMotionMsg{X: barX, Y: p.Rect.Y + 3})
	if !p.HoverBar || !strings.Contains(p.Hint(), "drag thumb") {
		t.Fatalf("hover bar=%v hint=%q", p.HoverBar, p.Hint())
	}
}

// Keyboard: pgup/pgdn/home/end/arrows, selection follows.
func TestScrollbarKeys(t *testing.T) {
	p := scrollPaneAt(60, 20, 200)
	p.HandleKey("pgdn")
	if p.Offset != 19 {
		t.Fatalf("pgdn offset=%d want 19", p.Offset)
	}
	p.HandleKey("pgup")
	if p.Offset != 0 {
		t.Fatalf("pgup offset=%d", p.Offset)
	}
	p.HandleKey("end")
	if p.Offset != p.MaxOffset() || p.Selected != 199 {
		t.Fatalf("end offset=%d sel=%d", p.Offset, p.Selected)
	}
	p.HandleKey("home")
	if p.Offset != 0 || p.Selected != 0 {
		t.Fatalf("home offset=%d sel=%d", p.Offset, p.Selected)
	}
	for i := 0; i < 25; i++ {
		p.HandleKey("down")
	}
	if p.Selected != 25 || p.Offset > 25 || 25 >= p.Offset+20 {
		t.Fatalf("down x25 sel=%d offset=%d (selection must stay visible)", p.Selected, p.Offset)
	}
	if p.HandleKey("x") {
		t.Fatal("unbound key must not be consumed")
	}
}

// Resize redraw: re-clamp, selection visible, drag cancelled,
// exact alignment at the new size.
func TestScrollbarResize(t *testing.T) {
	p := scrollPaneAt(60, 20, 200)
	p.Offset, p.Selected = 180, 199
	p.dragging = true
	p.Resize(HitRect{X: 0, Y: 0, W: 80, H: 40})
	if p.Dragging() {
		t.Fatal("resize must cancel drag")
	}
	if p.Offset != 160 { // 200-40
		t.Fatalf("resize offset=%d want 160", p.Offset)
	}
	for i, ln := range p.Render(&HitRegistry{}) {
		if lipgloss.Width(ln) != 80 {
			t.Fatalf("resized line %d width %d", i, lipgloss.Width(ln))
		}
	}
	p.Resize(HitRect{X: 0, Y: 0, W: 30, H: 5})
	if p.Selected < p.Offset || p.Selected >= p.Offset+5 {
		t.Fatalf("selection %d not visible at offset %d h5", p.Selected, p.Offset)
	}
}

// Empty state, focus ring, tooltip, tab bar, slider.
func TestClickableSmallThings(t *testing.T) {
	p := NewScrollPane("insp", "Inspector", nil)
	p.Rect = HitRect{X: 0, Y: 0, W: 50, H: 12}
	reg := &HitRegistry{}
	lines := p.Render(reg)
	joined := stripANSI(strings.Join(lines, "\n"))
	if !strings.Contains(joined, "nothing here yet") || !strings.Contains(joined, "[ r ] refresh") {
		t.Fatalf("empty state missing:\n%s", joined)
	}
	if missing := AuditClickCoverage(reg, []string{"insp.empty.refresh"}); len(missing) > 0 {
		t.Fatalf("empty refresh not clickable: %v", missing)
	}
	if ok, action := p.HandleMouse(tea.MouseClickMsg{X: 5, Y: 5, Button: tea.MouseLeft}); !ok || action != "insp.empty.refresh" {
		t.Fatalf("empty click ok=%v action=%q", ok, action)
	}
	for i, ln := range lines {
		if lipgloss.Width(ln) != 50 {
			t.Fatalf("empty line %d width %d", i, lipgloss.Width(ln))
		}
	}

	ring := RenderFocusRing("Findings", []string{"a", strings.Repeat("x", 200)}, 40, true, false)
	if len(ring) != 4 {
		t.Fatalf("ring rows=%d", len(ring))
	}
	for i, ln := range ring {
		if lipgloss.Width(ln) != 40 {
			t.Fatalf("ring line %d width %d: %q", i, lipgloss.Width(ln), stripANSI(ln))
		}
	}
	if !strings.Contains(stripANSI(ring[0]), "> Findings") {
		t.Fatalf("focused ring title: %q", stripANSI(ring[0]))
	}
	if lipgloss.Width(RenderTooltip("drag thumb", 40)) != 40 ||
		lipgloss.Width(RenderTooltip("", 40)) != 40 {
		t.Fatal("tooltip must be exact width, even empty")
	}

	// Tab bar: every shown tab clickable, overflow marker too.
	reg = &HitRegistry{}
	bar := RenderTabBar([]string{"findings", "timeline", "hunters", "theme", "help"}, 0, 1, 0, 0, 30, reg)
	if lipgloss.Width(bar) != 30 {
		t.Fatalf("tab bar width %d", lipgloss.Width(bar))
	}
	if missing := AuditClickCoverage(reg, []string{"tab.0", "tab.1", "tab.next"}); len(missing) > 0 {
		t.Fatalf("tab bar missing %v (regions=%v)", missing, reg.Regions())
	}
	reg = &HitRegistry{}
	RenderTabBar([]string{"findings", "timeline", "hunters", "theme", "help"}, 2, -1, 0, 0, 120, reg)
	if missing := AuditClickCoverage(reg, []string{"tab.0", "tab.1", "tab.2", "tab.3", "tab.4"}); len(missing) > 0 {
		t.Fatalf("wide tab bar missing %v", missing)
	}

	// Slider: click jump, drag, keys, wheel, hit region.
	s := &Slider{ID: "rate", Label: "rate/s", Value: 5, Min: 1, Max: 50, Step: 1}
	reg = &HitRegistry{}
	line := s.Render(0, 3, 20, 60, reg)
	if lipgloss.Width(line) != 60 || !strings.Contains(stripANSI(line), "rate/s") {
		t.Fatalf("slider line %q", stripANSI(line))
	}
	if missing := AuditClickCoverage(reg, []string{"rate.slider"}); len(missing) > 0 {
		t.Fatalf("slider not clickable %v", missing)
	}
	s.HandleMouse(tea.MouseClickMsg{X: s.Rect.X + s.Rect.W - 1, Y: 3, Button: tea.MouseLeft})
	if s.Value != 50 {
		t.Fatalf("slider click end value=%d want 50", s.Value)
	}
	s.HandleMouse(tea.MouseMotionMsg{X: s.Rect.X, Y: 3, Button: tea.MouseLeft})
	if s.Value != 1 {
		t.Fatalf("slider drag start value=%d want 1", s.Value)
	}
	s.HandleMouse(tea.MouseReleaseMsg{X: s.Rect.X, Y: 3, Button: tea.MouseLeft})
	s.HandleKey("right")
	if s.Value != 2 {
		t.Fatalf("slider key value=%d want 2", s.Value)
	}
}

// Clipboard redaction + search highlight/jump + checklist.
func TestScrollbarCopySearchChecklist(t *testing.T) {
	if got := CopyText("GET /x Authorization: Bearer abc.def-123 cookie=session99 ok"); strings.Contains(got, "abc.def") || strings.Contains(got, "session99") {
		t.Fatalf("copy must redact secrets: %q", got)
	}
	p := scrollPaneAt(60, 10, 50)
	p.Lines[7] = "SSRF candidate here"
	p.Lines[30] = "another ssrf signal"
	p.Query = "ssrf"
	if p.MatchCount() != 2 {
		t.Fatalf("match count=%d", p.MatchCount())
	}
	if !p.NextMatch(1) || p.Selected != 7 {
		t.Fatalf("next match sel=%d", p.Selected)
	}
	if !p.NextMatch(1) || p.Selected != 30 || p.Offset > 30 || 30 >= p.Offset+10 {
		t.Fatalf("next match2 sel=%d offset=%d", p.Selected, p.Offset)
	}
	if !p.NextMatch(1) || p.Selected != 7 {
		t.Fatalf("match must wrap, sel=%d", p.Selected)
	}
	if hl := HighlightQuery("a SSRF b", "ssrf"); stripANSI(hl) != "a SSRF b" || hl == "a SSRF b" {
		t.Fatalf("highlight must mark match, keep text: %q", hl)
	}
	p.Selected = 7
	if p.CopySelectedCmd() == nil || p.CopyVisibleCmd() == nil {
		t.Fatal("copy cmds must exist with selection/content")
	}
	empty := NewScrollPane("e", "E", nil)
	if empty.CopySelectedCmd() != nil || empty.CopyVisibleCmd() != nil {
		t.Fatal("empty pane copy must be nil (caller explains)")
	}
	checks := ClickableChecklist()
	if len(checks) < 12 {
		t.Fatalf("checklist surfaces=%d", len(checks))
	}
	for _, c := range checks {
		if len(c.Must) == 0 {
			t.Fatalf("surface %q has no contract", c.Surface)
		}
	}
	if missing := AuditClickCoverage(&HitRegistry{}, []string{"tab.0"}); len(missing) != 1 {
		t.Fatalf("audit must report missing, got %v", missing)
	}
}

// Every shell screen gains visible scrollbars via overlay,
// frame alignment unchanged, thumb/track clickable.
func TestOverlayScrollbarsOnShell(t *testing.T) {
	st := lane1State()
	st.Rows = scrollLines(100)
	for _, wh := range [][2]int{{80, 24}, {120, 36}, {150, 44}, {200, 50}} {
		reg := &HitRegistry{}
		frame := RenderShell(st, wh[0], wh[1], reg)
		out := OverlayScrollbars(frame, st, wh[0], wh[1], 40, 0, reg)
		lines := strings.Split(out, "\n")
		if len(lines) != wh[1] {
			t.Fatalf("%v: %d lines", wh, len(lines))
		}
		for i, ln := range lines {
			if lipgloss.Width(ln) != wh[0] {
				t.Fatalf("%v line %d width %d", wh, i, lipgloss.Width(ln))
			}
		}
		if !strings.Contains(stripANSI(out), "█") {
			t.Fatalf("%v: no scrollbar thumb in frame", wh)
		}
		if missing := AuditClickCoverage(reg, []string{"main.scroll.thumb", "main.scroll.track"}); len(missing) > 0 {
			t.Fatalf("%v: overlay missing %v", wh, missing)
		}
		// Mouse sim on the matching pane: wheel + drag work.
		main, _ := ShellPanes(st, wh[0], wh[1], 40, 0)
		before := main.Offset
		main.HandleMouse(tea.MouseWheelMsg{X: main.Rect.X + 2, Y: main.Rect.Y + 1, Button: tea.MouseWheelDown})
		if main.Offset != before+3 {
			t.Fatalf("%v: shell pane wheel offset %d -> %d", wh, before, main.Offset)
		}
	}
}
