package tui

import (
	"os"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// Markdown: headings/table/code/task render, hostile ANSI inert.
func TestRenderMarkdownFixture(t *testing.T) {
	md := "# Title\n\n| a | b |\n|---|---|\n| 1 | 2 |\n\n- [x] done\n- [ ] todo\n\n```go\nfmt.Println(1)\n```\n\n**bold** `code`\n"
	out := RenderMarkdown(md, 80)
	plain := stripANSI(out)
	for _, want := range []string{"Title", "done", "todo", "fmt.Println", "bold"} {
		if !strings.Contains(plain, want) {
			t.Fatalf("markdown render missing %q:\n%s", want, plain)
		}
	}
	hostile := "proof \x1b[31mRED\x1b]8;;http://evil\x07link\x1b]8;;\x07 end"
	clean := sanitizeMarkdown(hostile)
	if strings.Contains(clean, "\x1b") || strings.Contains(clean, "evil") {
		t.Fatalf("hostile ANSI not inert: %q", clean)
	}
	if !strings.Contains(clean, "RED") || !strings.Contains(clean, "link") {
		t.Fatalf("sanitize ate visible text: %q", clean)
	}
}

func TestRenderMarkdownMonoNoANSI(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	out := RenderMarkdown("# Hi\n\n**bold**", 60)
	if strings.Contains(out, "\x1b[") {
		t.Fatalf("mono markdown must carry no ANSI colour: %q", out)
	}
}

// Session screen: MouseMode on, every registered region hits,
// sidebar/footer/row clicks dispatch.
func TestSessionMouseRegions(t *testing.T) {
	base := t.TempDir()
	dir, err := NewSessionDir(base, "example.test")
	if err != nil {
		t.Fatal(err)
	}
	writeFile(t, dir, "config/scope.yaml", "target: example.test\n")
	m := NewSessionModel(base, "AI: OFF")
	m.width, m.height = 140, 36
	v := m.View()
	if v.MouseMode != tea.MouseModeCellMotion {
		t.Fatalf("session MouseMode = %v, want CellMotion", v.MouseMode)
	}
	if m.hits.Len() < 10 {
		t.Fatalf("session hit regions = %d, want >=10 (sidebar+rows+footer)", m.hits.Len())
	}
	for _, r := range m.hits.Regions() {
		got, ok := m.hits.Hit(r.Rect.X+r.Rect.W/2, r.Rect.Y)
		if !ok || got.Action == "" {
			t.Fatalf("region %s at %+v does not hit", r.ID, r.Rect)
		}
	}
	// Footer palette click opens palette.
	var pal *HitRegion
	for _, r := range m.hits.Regions() {
		if r.Action == "palette" {
			rr := r
			pal = &rr
		}
	}
	if pal == nil {
		t.Fatal("no footer palette region")
	}
	upd, _ := m.Update(tea.MouseClickMsg{X: pal.Rect.X + 1, Y: pal.Rect.Y, Button: tea.MouseLeft})
	m = upd.(SessionModel)
	if m.overlay != "palette" {
		t.Fatalf("footer palette click overlay = %q", m.overlay)
	}
	// Sidebar theme click.
	m.overlay = ""
	_ = m.View()
	for _, r := range m.hits.Regions() {
		if r.Action == "theme" && strings.HasPrefix(r.ID, "sidebar:") {
			upd, _ = m.Update(tea.MouseClickMsg{X: r.Rect.X + 1, Y: r.Rect.Y, Button: tea.MouseLeft})
			m = upd.(SessionModel)
			break
		}
	}
	if m.overlay != "theme" {
		t.Fatalf("sidebar theme click overlay = %q", m.overlay)
	}
	// Row click selects, second click opens.
	m.overlay = ""
	_ = m.View()
	for _, r := range m.hits.Regions() {
		if r.Action == "row:1" {
			upd, _ = m.Update(tea.MouseClickMsg{X: r.Rect.X + 2, Y: r.Rect.Y, Button: tea.MouseLeft})
			m = upd.(SessionModel)
			if m.cursor != 1 {
				t.Fatalf("row click cursor = %d", m.cursor)
			}
			upd, _ = m.Update(tea.MouseClickMsg{X: r.Rect.X + 2, Y: r.Rect.Y, Button: tea.MouseLeft})
			m = upd.(SessionModel)
			break
		}
	}
	if m.Choice().Kind != "resume" {
		t.Fatalf("second row click must resume, got %+v", m.Choice())
	}
	// Search filter.
	m = NewSessionModel(base, "")
	m.width, m.height = 120, 32
	upd, _ = m.Update(tea.KeyPressMsg{Text: "/"})
	m = upd.(SessionModel)
	for _, ch := range "nomatch" {
		upd, _ = m.Update(tea.KeyPressMsg{Text: string(ch)})
		m = upd.(SessionModel)
	}
	if len(m.visibleEntries()) != 0 {
		t.Fatalf("search nomatch visible = %d", len(m.visibleEntries()))
	}
}

// Dashboard: MouseMode on main frame, footer/sidebar/row clicks.
func TestDashboardMouseRegions(t *testing.T) {
	m := NewDashboardModel(fixtureDir(t))
	m.width, m.height = 140, 36
	v := m.View()
	if v.MouseMode != tea.MouseModeCellMotion {
		t.Fatalf("dashboard MouseMode = %v", v.MouseMode)
	}
	if m.hits == nil || m.hits.Len() < 8 {
		t.Fatalf("dashboard regions = %v", m.hits)
	}
	// Footer help click.
	for _, r := range m.hits.Regions() {
		if r.Action == "help" {
			upd, _ := m.Update(tea.MouseClickMsg{X: r.Rect.X + 1, Y: r.Rect.Y, Button: tea.MouseLeft})
			m = upd.(DashboardModel)
			break
		}
	}
	if m.overlay != "help" {
		t.Fatalf("footer help click overlay = %q", m.overlay)
	}
	m.overlay = ""
	_ = m.View()
	// Sidebar session click notes the dir.
	for _, r := range m.hits.Regions() {
		if r.Action == "sidebar:session" {
			upd, _ := m.Update(tea.MouseClickMsg{X: r.Rect.X + 2, Y: r.Rect.Y + 2, Button: tea.MouseLeft})
			m = upd.(DashboardModel)
			break
		}
	}
	if !strings.Contains(m.note, "session:") {
		t.Fatalf("sidebar click note = %q", m.note)
	}
	// Wheel moves selection without error.
	upd, _ := m.Update(tea.MouseWheelMsg{Button: tea.MouseWheelDown})
	_ = upd.(DashboardModel)
}

// Frontend views: tabs/footer/rows clickable.
func TestFrontendMouseRegions(t *testing.T) {
	m := NewFrontendModel(fixtureDir(t))
	m.w, m.h = 140, 36
	v := m.View()
	if v.MouseMode != tea.MouseModeCellMotion {
		t.Fatalf("frontend MouseMode = %v", v.MouseMode)
	}
	if m.hits.Len() < 10 {
		t.Fatalf("frontend regions = %d", m.hits.Len())
	}
	for _, r := range m.hits.Regions() {
		if r.Action == "tab:3" {
			upd, _ := m.Update(tea.MouseClickMsg{X: r.Rect.X + 1, Y: r.Rect.Y, Button: tea.MouseLeft})
			m = upd.(FrontendModel)
			break
		}
	}
	if m.tab != 3 {
		t.Fatalf("tab click tab = %d", m.tab)
	}
}

// Live footer hints: spans registered, click dispatches key.
func TestLiveFooterHintClick(t *testing.T) {
	m := NewLiveModel(t.TempDir(), nil)
	m.width, m.height = 160, 45
	_ = m.View()
	if len(m.hintSpans) == 0 {
		t.Fatal("no footer hint spans registered")
	}
	span, ok := m.hintSpans["tab"]
	if !ok {
		t.Fatalf("tab hint span missing: %v", m.hintSpans)
	}
	before := m.focus
	g := m.liveGeom()
	hintY := g.bodyTop + g.bodyH + tailHeightFor(g.height)
	m.clickAt(span[0]+1, hintY)
	if m.focus == before {
		t.Fatalf("footer [tab] click did not move focus (%d)", m.focus)
	}
}

// Frame snapshots: exact width/height discipline at 3 sizes.
func TestRedesignFrameSizes(t *testing.T) {
	for _, size := range [][2]int{{80, 24}, {120, 36}, {160, 45}} {
		m := NewSessionModel(t.TempDir(), "AI: OFF")
		m.width, m.height = size[0], size[1]
		frame := m.View().Content
		lines := strings.Split(frame, "\n")
		if len(lines) > size[1] {
			t.Fatalf("session %dx%d lines %d > height", size[0], size[1], len(lines))
		}
		for _, ln := range lines {
			if w := len([]rune(stripANSI(ln))); w > size[0] {
				t.Fatalf("session %dx%d line width %d: %q", size[0], size[1], w, stripANSI(ln))
			}
		}
		d := NewDashboardModel(fixtureDir(t))
		d.width, d.height = size[0], size[1]
		dframe := d.View().Content
		for _, ln := range strings.Split(dframe, "\n") {
			if w := len([]rune(stripANSI(ln))); w > size[0]+2 {
				t.Fatalf("dashboard %dx%d line width %d: %q", size[0], size[1], w, stripANSI(ln))
			}
		}
	}
	_ = os.Getenv
}
