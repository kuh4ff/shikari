package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// Plan/86 narrow-terminal rules: width <= 84 turns the right
// sidebar into a drawer (closed until `s` toggles it).
func TestLayoutNarrowDrawer(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModel(dir, nil)
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 80, Height: 40})
	m = updated.(LiveModel)
	if got := stripANSI(m.View().Content); strings.Contains(got, "SESSION") {
		t.Fatalf("narrow view must hide the sidebar drawer:\n%s", got)
	}
	updated, _ = m.Update(tea.KeyPressMsg{Text: "s"})
	m = updated.(LiveModel)
	if got := m.View().Content; !strings.Contains(got, "SESSION") {
		t.Fatalf("s must open the sidebar drawer:\n%s", got)
	}
	updated, _ = m.Update(tea.KeyPressMsg{Text: "s"})
	m = updated.(LiveModel)
	if got := m.View().Content; strings.Contains(got, "SESSION") {
		t.Fatalf("s again must close the sidebar drawer:\n%s", got)
	}
}

// Plan/86 narrow-terminal rules: height <= 30 collapses
// unfocused panels to 1-row title bars (the focused left rail
// keeps its content).
func TestLayoutCollapseUnfocused(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModel(dir, nil)
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 120, Height: 24})
	m = updated.(LiveModel)
	got := m.View().Content
	if !strings.Contains(got, "PHASES/TOOLS") || !strings.Contains(got, "discover") {
		t.Fatalf("focused left rail must keep its content:\n%s", got)
	}
	if strings.Contains(got, "[CONFIRMED]") {
		t.Fatalf("unfocused center must collapse to its title bar:\n%s", got)
	}
	if strings.Contains(got, "Target   ") {
		t.Fatalf("unfocused sidebar must collapse to its title bar:\n%s", got)
	}
}

// Plan/86 narrow-terminal rules: below the minimum size the
// layout never garbles — it shows an explicit too-small screen.
func TestLayoutTooSmall(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModel(dir, nil)
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 50, Height: 10})
	m = updated.(LiveModel)
	if got := m.View().Content; !strings.Contains(got, "too small — need at least 60x16, have 50x10") {
		t.Fatalf("too-small screen must state needed vs actual size:\n%s", got)
	}
}

// Plan/86 follow-up §2: the tool inspector — Enter on a tool
// opens it in the center (exact command, exit code, duration,
// live-output tail area, templates/rules + findings placeholders),
// Esc goes one level back.
func TestToolInspector(t *testing.T) {
	dir := fixtureDir(t)
	writeLive83Events(t, dir)
	m := NewLiveModel(dir, nil)
	updated, _ := m.Update(tea.KeyPressMsg{Text: "enter"})
	m = updated.(LiveModel)
	got := stripANSI(m.View().Content)
	for _, want := range []string{
		"tools > nmap",
		"command:", "nmap -sV example.test",
		"status: DONE · exit=0 · 900ms",
		"live output (stdout/stderr tail):",
		// Phase 2 wires the inspector: the fixture tools
		// streamed no output (no raw file), nmap is not a
		// template-driven tool, and no finding maps to it.
		"no output captured for this run yet",
		"findings mapped: none recorded for this run",
	} {
		if !strings.Contains(got, want) {
			t.Fatalf("tool inspector missing %q:\n%s", want, got)
		}
	}
	// The templates line (68 chars) is longer than the center
	// panel (62), so it wraps — the view carries its first
	// wrapped segment; the full string is the data, checked
	// directly so a wrap never silently loses it.
	if !strings.Contains(got, "templates/rules loaded: n/a for nmap") {
		t.Fatalf("tool inspector must show the templates line:\n%s", got)
	}
	if line := m.toolTemplatesLine("nmap"); line != "templates/rules loaded: n/a for nmap — not a template-driven tool" {
		t.Fatalf("nmap templates line must be the full string, got %q", line)
	}
	// Down switches the inspector to the next tool (katana).
	updated, _ = m.Update(tea.KeyPressMsg{Text: "down"})
	m = updated.(LiveModel)
	if got := stripANSI(m.View().Content); !strings.Contains(got, "tools > katana") || !strings.Contains(got, "command:") || !strings.Contains(got, "katana -u https://example.test") {
		t.Fatalf("down must switch the inspector to katana:\n%s", got)
	}
	updated, _ = m.Update(tea.KeyPressMsg{Text: "esc"})
	m = updated.(LiveModel)
	if got := m.View().Content; strings.Contains(got, "tools > katana") || !strings.Contains(got, "[CONFIRMED]") {
		t.Fatalf("esc must go back to the findings table:\n%s", got)
	}
}
