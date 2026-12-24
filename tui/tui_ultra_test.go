package tui

// Ultra lane regression tests (17 Dec 2026): markdown
// rendering, spacing chipka, nav alignment, animation,
// animated flow nodes, dynamic windows. Each test pins one
// distinct defect found in the audit.

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

func ultraSidebar(active int) []SidebarItem {
	var items []SidebarItem
	for _, d := range Lane2Screens() {
		items = append(items, SidebarItem{
			Num: len(items) + 1, Label: d.Short, Action: d.Action,
			Active: len(items)+1 == active,
		})
	}
	return items
}

func TestUltraMarkdownWidthCapAndWrap(t *testing.T) {
	long := strings.Repeat("x", 300)
	out := RenderMarkdown("# T\n\n```\n"+long+"\n```\n\n"+strings.Repeat("word ", 60), 200)
	for _, ln := range strings.Split(out, "\n") {
		if w := lipgloss.Width(ln); w > 100 {
			t.Fatalf("markdown line %d cells > 100 cap: %q", w, stripANSI(ln))
		}
	}
	if !strings.Contains(stripANSI(out), strings.Repeat("x", 50)) {
		t.Fatal("long code line tail lost instead of wrapped")
	}
	lines := strings.Split(out, "\n")
	if strings.TrimSpace(stripANSI(lines[0])) == "" || strings.TrimSpace(stripANSI(lines[len(lines)-1])) == "" {
		t.Fatal("leading/trailing blank lines not trimmed")
	}
	if strings.Contains(out, "\n\n\n") {
		t.Fatal("double blank rhythm remains")
	}
}

func TestUltraFindingMarkdownInjection(t *testing.T) {
	md := FindingMarkdown("F1", "title\n# injected", "CANDIDATE", "high", "m", "c", "o", "cwe",
		"https://x.test/`tick`", "proof\n```\n# escaped\n```", "")
	if strings.Contains(md, "\n# injected") {
		t.Fatal("title newline injected a heading")
	}
	if !strings.Contains(md, "````") {
		t.Fatal("proof fence not lengthened past inner ``` run")
	}
	if strings.Contains(md, "`https://x.test/`") {
		t.Fatal("url backtick broke code span")
	}
	help := HelpMarkdown("s", [][2]string{{"a|b", "x | y\nz"}})
	if strings.Contains(help, "| x | y") {
		t.Fatal("help table cell pipe not escaped")
	}
}

func TestUltraNavLabelColumnAligns(t *testing.T) {
	st := lane1State()
	st.Sidebar = ultraSidebar(1)
	frame := stripANSI(RenderShell(st, 150, 44, &HitRegistry{}))
	var cols []int
	for _, ln := range strings.Split(frame, "\n") {
		runes := []rune(ln)
		for _, label := range []string{"Start", "Targets", "All screens"} {
			if i := strings.Index(ln, label); i >= 0 {
				col := len([]rune(ln[:i])) // cells, not bytes (marker is 3 bytes)
				if col < 26 && len(runes) > col {
					cols = append(cols, col)
				}
			}
		}
	}
	if len(cols) != 3 {
		t.Fatalf("nav labels found %v, want 3", cols)
	}
	for _, c := range cols {
		if c != cols[0] {
			t.Fatalf("nav label columns misaligned (chipka): %v", cols)
		}
	}
}

func TestUltraNavStripKeepsActiveReachable(t *testing.T) {
	st := lane1State()
	st.Sidebar = ultraSidebar(11) // Targets, long active label at 80 cols
	reg := &HitRegistry{}
	frame := stripANSI(RenderShell(st, 80, 24, reg))
	if !strings.Contains(frame, "Targets") {
		t.Fatalf("active nav item dropped from strip:\n%s", frame)
	}
	found := false
	for _, r := range reg.Regions() {
		if r.Action == "nav.targets" {
			found = true
		}
	}
	if !found {
		t.Fatal("active nav item has no hit region at 80 cols")
	}
}

func TestUltraSidebarWindowKeepsActive(t *testing.T) {
	st := lane1State()
	st.Sidebar = ultraSidebar(11)
	frame := stripANSI(RenderShell(st, 150, 24, &HitRegistry{})) // short pane
	if !strings.Contains(frame, "Targets") {
		t.Fatalf("active sidebar item windowed out:\n%s", frame)
	}
}

func TestUltraHeaderPillsShedWhole(t *testing.T) {
	st := lane1State()
	st.Target = "very-long-target-hostname.example.test"
	st.Pills = []string{"scope ok", "OAST up", "AI OFF", "rate 5/s", "sessions 2"}
	frame := stripANSI(RenderShell(st, 80, 24, &HitRegistry{}))
	head := strings.Split(frame, "\n")[0]
	if strings.Contains(head, "[scope o") && !strings.Contains(head, "[scope ok]") {
		t.Fatalf("pill cut mid-word against chip: %q", head)
	}
	for _, p := range st.Pills {
		if i := strings.Index(head, "["); i >= 0 && strings.Contains(head, p[:4]) && !strings.Contains(head, "["+p+"]") {
			t.Fatalf("partial pill %q in header: %q", p, head)
		}
	}
}

func TestUltraShellTickAdvancesFrame(t *testing.T) {
	t.Setenv("SHIKARI_REDUCED_MOTION", "")
	m := NewLane2Model(Lane2Data{})
	if m.Init() == nil {
		t.Fatal("shell Init must start the animation tick")
	}
	nm, cmd := m.Update(shellTickMsg{})
	lm := nm.(Lane2Model)
	if lm.frame != 1 || cmd == nil {
		t.Fatalf("tick did not advance/re-arm: frame=%d cmd=%v", lm.frame, cmd)
	}
	if lm.State().Frame != 1 {
		t.Fatal("State().Frame does not carry the tick frame")
	}
	app := NewAppModel(Lane2Data{})
	if app.Init() == nil {
		t.Fatal("app shell Init must start the animation tick")
	}
}

func TestUltraReducedMotionNoTick(t *testing.T) {
	t.Setenv("SHIKARI_REDUCED_MOTION", "1")
	if shellTickCmd() != nil {
		t.Fatal("reduced motion must not tick")
	}
}

func TestUltraPipelineAnimatedNodes(t *testing.T) {
	phases := []string{"discover", "hunt", "validate"}
	a := PipelineFrame(phases, 1, 0, 80, false)
	b := PipelineFrame(phases, 1, 2, 80, false)
	if a == b {
		t.Fatalf("flow nodes not animated: %q == %q", a, b)
	}
	if PipelineFrame(phases, 1, 0, 80, true) != PipelineFrame(phases, 1, 9, 80, true) {
		t.Fatal("reduced motion pipeline must be static")
	}
	// Wired into the shell heading row only with real state.
	st := lane1State()
	st.ShowPipeline = true
	st.PhaseStatus = []string{"done", "running", "unknown", "unknown"}
	frame := stripANSI(RenderShell(st, 150, 44, &HitRegistry{}))
	if !strings.Contains(frame, "HUNT") || !strings.Contains(frame, "✓ recon") {
		t.Fatalf("pipeline not drawn on heading row:\n%s", frame)
	}
	st.ShowPipeline = false
	frame = stripANSI(RenderShell(st, 150, 44, &HitRegistry{}))
	if strings.Contains(frame, "✓ recon") {
		t.Fatal("pipeline drawn without real phase state (fake flow)")
	}
}

func TestUltraGraphsFlowsPipelineState(t *testing.T) {
	st := GraphsFlowsState(GraphFlowInput{
		PhaseStatus: []string{"done", "done", "running"},
	}, 1)
	if !st.ShowPipeline || st.ActivePhase != 2 {
		t.Fatalf("flows pipeline state show=%v active=%d want true/2", st.ShowPipeline, st.ActivePhase)
	}
}

func TestUltraDynamicDockHeight(t *testing.T) {
	short := SolveShellLayout(120, 36)
	tall := SolveShellLayout(120, 50)
	if short.Inspector.H != 10 {
		t.Fatalf("120x36 dock=%d want 10 (design)", short.Inspector.H)
	}
	if tall.Inspector.H != 12 {
		t.Fatalf("120x50 dock=%d want 12 (cap, was fixed 10)", tall.Inspector.H)
	}
	if short.Main.H+short.Inspector.H != 30 || tall.Main.H+tall.Inspector.H != 44 {
		t.Fatal("main+dock must tile body height")
	}
}

func TestUltraResizeKeepsScroll(t *testing.T) {
	app := NewAppModel(Lane2Data{})
	app.mainOffset, app.inspOffset = 7, 3
	nm, _ := app.Update(tea.WindowSizeMsg{Width: 120, Height: 36})
	got := nm.(AppModel)
	if got.mainOffset != 7 || got.inspOffset != 3 {
		t.Fatalf("resize reset scroll: main=%d insp=%d want 7/3", got.mainOffset, got.inspOffset)
	}
}

func TestUltraStepperEllipsis(t *testing.T) {
	s := AnimatedStepper([]string{"discover", "fingerprint", "validate"}, 1,
		map[string]bool{"discover": true}, 0.5, 20, false)
	if lipgloss.Width(s) > 20 {
		t.Fatalf("stepper %d cells > width: %q", lipgloss.Width(s), s)
	}
}
