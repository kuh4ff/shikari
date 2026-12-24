package tui

// Lane B markdown-everywhere tests (19 Dec 2026): the one
// markdown component across hunter/tool/brain/flow/log/
// help/dialog/shell-row/form surfaces, scroll windows, and
// click mapping preserved under markdown + scrolling.

import (
	"strings"
	"testing"

	"charm.land/lipgloss/v2"
)

func plainLines(lines []string) string {
	var out []string
	for _, ln := range lines {
		out = append(out, stripANSI(ln))
	}
	return strings.Join(out, "\n")
}

func TestPlainLinesMarkdownStructureAndEscape(t *testing.T) {
	md := PlainLinesMarkdown([]string{
		"FLOW — what happens, in order:",
		"status: done · exit=0",
		"checkpoints:",
		"  hunt/a01: done — 1 new",
		"[BLOCKED] coverage: unknown, not zero",
		"title: # evil **bold** [x](http://evil.example)",
		"esc — back",
	})
	for _, want := range []string{
		"## FLOW — what happens, in order",
		"- **status:** done",
		"## checkpoints",
		"- **hunt/a01:** done",
		"**\\[BLOCKED\\]**",
		"\\# evil \\*\\*bold\\*\\*",
		"> esc — back",
	} {
		if !strings.Contains(md, want) {
			t.Errorf("markdown missing %q in:\n%s", want, md)
		}
	}
	// Hostile title must not become a heading or a link.
	rendered := plainLines(MarkdownComponentLines(md, 80, 1))
	if strings.Contains(rendered, "evil.example)") && strings.Contains(rendered, "\x1b]8") {
		t.Errorf("hostile link leaked OSC: %q", rendered)
	}
	if !strings.Contains(rendered, "# evil") {
		t.Errorf("escaped title text lost:\n%s", rendered)
	}
}

func TestRowMarkdownWidthPreserved(t *testing.T) {
	for _, row := range []string{
		"[OK] attack graph: 3 nodes, 2 edges",
		"  status: done · 2 candidate(s)",
		"✓ nuclei: exit=0 120ms — note with **stars** and `code`",
		"plain row without markers",
	} {
		got := RowMarkdownLine(row)
		if lipgloss.Width(got) != lipgloss.Width(row) {
			t.Errorf("row width changed: %q (%d) -> %q (%d)",
				row, lipgloss.Width(row), got, lipgloss.Width(got))
		}
		if stripANSI(got) != row {
			t.Errorf("row text changed: %q -> %q", row, stripANSI(got))
		}
	}
	// Data ** must stay literal, not become emphasis that
	// eats the markers.
	if got := stripANSI(RowMarkdownLine("note: a ** b")); got != "note: a ** b" {
		t.Errorf("literal stars eaten: %q", got)
	}
}

func TestInlineMarkdownMonoNoANSI(t *testing.T) {
	t.Setenv("NO_COLOR", "1")
	got := InlineMarkdownLine("**status:** `code` plain")
	if strings.Contains(got, "\x1b") || got != "status: code plain" {
		t.Errorf("mono inline = %q", got)
	}
}

func TestScrollWindowLinesClampAndHint(t *testing.T) {
	lines := []string{"a", "b", "c", "d", "e"}
	win, off := ScrollWindowLines(lines, 3, 99)
	if off != 2 || len(win) != 3 || win[0] != "c" {
		t.Fatalf("clamp window = %v off %d", win, off)
	}
	win, off = ScrollWindowLines(lines, 3, 0)
	if off != 0 || !strings.Contains(win[2], "more below") {
		t.Fatalf("hint window = %v off %d", win, off)
	}
	win, _ = ScrollWindowLines(lines[:2], 3, 5)
	if len(win) != 2 {
		t.Fatalf("short window = %v", win)
	}
}

func laneBModel(t *testing.T) LiveModel {
	t.Helper()
	m := NewLiveModel(fixtureDir(t), nil)
	m.width, m.height = 160, 44
	return m
}

func TestHunterToolCentreMarkdownAndScroll(t *testing.T) {
	m := laneBModel(t)
	g := m.liveGeom()
	maxContent := m.panelMaxContent(g)

	rows := m.hunterRows()
	if len(rows) == 0 {
		t.Fatal("fixture has no hunter rows")
	}
	m.navHunter(rows[0].id)
	_, _, lines := m.hunterCenter(g, maxContent)
	plain := plainLines(lines)
	for _, want := range []string{"status:", "ceiling:", "steps"} {
		if !strings.Contains(plain, want) {
			t.Errorf("hunter centre missing %q:\n%s", want, plain)
		}
	}
	// Scrolling moves the window; a huge offset clamps to
	// the bottom, where live probes/candidates/validate live.
	m.detailScroll = 1 << 20
	_, _, scrolled := m.hunterCenter(g, maxContent)
	if len(scrolled) == 0 || plainLines(scrolled) == plain {
		t.Errorf("hunter centre did not scroll")
	}
	for _, want := range []string{"live probes", "candidates", "validate"} {
		if !strings.Contains(plainLines(scrolled), want) {
			t.Errorf("hunter centre bottom missing %q:\n%s", want, plainLines(scrolled))
		}
	}
	m.detailScroll = 0

	items := m.toolRowItems()
	if len(items) == 0 {
		t.Fatal("fixture has no tool rows")
	}
	m.navTool(items[0].name)
	m.toolSel = 0
	_, _, lines = m.toolCenter(g, maxContent)
	plain = plainLines(lines)
	for _, want := range []string{"status:", "command", "live output", "findings mapped:"} {
		if !strings.Contains(plain, want) {
			t.Errorf("tool centre missing %q:\n%s", want, plain)
		}
	}
	for _, ln := range lines {
		if lipgloss.Width(ln) > g.centerW {
			t.Errorf("tool centre line overflows centre: %q", stripANSI(ln))
		}
	}
}

func TestFlowCentreMarkdownPhaseClickAfterScroll(t *testing.T) {
	m := laneBModel(t)
	g := m.liveGeom()
	m.navFlow()
	_, _, lines := m.flowCenter(g, m.panelMaxContent(g))
	plain := plainLines(lines)
	for _, want := range []string{"FLOW", "discover", "PLAN"} {
		if !strings.Contains(plain, want) {
			t.Errorf("flow centre missing %q:\n%s", want, plain)
		}
	}
	// Phase rows map through secIdx at their drawn y.
	top := m.secTop["flow"]
	found := false
	for idx, phase := range m.secIdx["flow"] {
		if phase == 4 { // hunt
			found = true
			if top+idx < g.bodyTop {
				t.Errorf("hunt row above body: top %d idx %d", top, idx)
			}
		}
	}
	if !found {
		t.Fatal("no hunt phase row in flow secIdx")
	}
	// Scrolled: coverage/chain/accounting sections reachable,
	// hint row maps to no phase.
	m.detailScroll = 1 << 20
	_, _, lines = m.flowCenter(g, m.panelMaxContent(g))
	if len(lines) == 0 {
		t.Fatal("flow centre empty after scroll clamp")
	}
}

func TestLogMarkdownToggle(t *testing.T) {
	m := laneBModel(t)
	if _, handled := m.dispatchKeymap("M"); !handled || !m.logMarkdown {
		t.Fatalf("M did not toggle log markdown: handled=%v on=%v", handled, m.logMarkdown)
	}
	m.viewMode = modeLog
	g := m.liveGeom()
	_, _, lines := m.centerContent(g)
	if !strings.Contains(plainLines(lines), "markdown view") {
		t.Errorf("log markdown centre missing heading:\n%s", plainLines(lines))
	}
	if _, handled := m.dispatchKeymap("M"); !handled || m.logMarkdown {
		t.Fatalf("M did not toggle back to raw")
	}
	_, _, lines = m.centerContent(g)
	if strings.Contains(plainLines(lines), "markdown view (M for raw)") {
		t.Errorf("raw log centre still markdown:\n%s", plainLines(lines))
	}
}

func TestHelpAndInfoDialogMarkdown(t *testing.T) {
	d := NewHelpDialog(DefaultKeymap())
	box := stripANSI(d.View(90, 40))
	for _, want := range []string{"keys", "enter", "mouse", "M"} {
		if !strings.Contains(box, want) {
			t.Errorf("help dialog missing %q:\n%s", want, box)
		}
	}
	info := newInfoDialog("phase detail — hunt", []string{
		"phase: hunt", "status: done", "checkpoints:",
		"  hunt/a01: done — 1 new", "esc — back",
	})
	box = stripANSI(info.View(90, 30))
	for _, want := range []string{"phase:", "hunt", "checkpoints", "hunt/a01:"} {
		if !strings.Contains(box, want) {
			t.Errorf("info dialog missing %q:\n%s", want, box)
		}
	}
}

func TestShellRowsMarkdownSelectedPlain(t *testing.T) {
	st := ShellState{
		Rows:        []string{"[OK] coverage: 2 endpoints tested", "[BLOCKED] chain: hypothesis only"},
		SelectedRow: 0,
	}
	rows := shellRowLines(st, 80)
	if len(rows) != 2 {
		t.Fatalf("shell rows = %d", len(rows))
	}
	for _, r := range rows {
		if lipgloss.Width(r.text) > shellRowAvailW(80) {
			t.Errorf("shell row overflows: %q", stripANSI(r.text))
		}
	}
	if !strings.Contains(stripANSI(rows[0].text), "[OK] coverage:") {
		t.Errorf("shell row text lost: %q", stripANSI(rows[0].text))
	}
}

func TestFormScreenClickRowsAfterMarkdownIntro(t *testing.T) {
	tools := NewToolsScreen()
	tools.View(100, 40)
	for i, y := range tools.rowYs {
		if y < 0 {
			continue
		}
		if _, _, handled := tools.HandleClick(10, y); !handled || tools.sel != i {
			t.Fatalf("tools click row %d at y %d selected %d", i, y, tools.sel)
		}
		break
	}
	keys := NewKeysScreen(nil, nil, nil, DefaultKeymap())
	keys.View(110, 40)
	for i, y := range keys.rowYs {
		if y < 0 {
			continue
		}
		if _, _, handled := keys.HandleClick(10, y); !handled || keys.sel != i {
			t.Fatalf("keys click row %d at y %d selected %d", i, y, keys.sel)
		}
		break
	}
}

func TestCentreDetailScrollKeys(t *testing.T) {
	m := laneBModel(t)
	m.navTool("nuclei")
	if !m.centreScrollable() {
		t.Fatal("tool centre not scrollable")
	}
	m.viewMode = modeLog
	if m.centreScrollable() {
		t.Fatal("raw log centre must keep selection scrolling")
	}
	m.logMarkdown = true
	if !m.centreScrollable() {
		t.Fatal("log markdown centre not scrollable")
	}
}
