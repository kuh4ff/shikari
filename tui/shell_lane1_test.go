package tui

import (
	"strings"
	"testing"

	"charm.land/lipgloss/v2"
)

func lane1State() ShellState {
	return ShellState{
		Title: "SHIKARI", Target: "example.test", ScreenTitle: "Live hunt",
		Pills: []string{"scope ok", "OAST up", "AI OFF"},
		Sidebar: []SidebarItem{
			{Num: 1, Label: "Dashboard", Action: "nav.dashboard", Active: true},
			{Num: 2, Label: "Hunt", Action: "nav.hunt"},
			{Num: 3, Label: "Findings", Action: "nav.findings", Badge: "3"},
			{Num: 4, Label: "Tools", Action: "nav.tools"},
			{Num: 5, Label: "Sessions", Action: "nav.sessions"},
			{Num: 6, Label: "Setup", Action: "nav.setup"},
		},
		Tabs: []string{"live", "findings", "tools"}, ActiveTab: 0,
		Rows:        []string{"idor hunter running", "xss candidate", "ssrf checking"},
		SelectedRow: 1,
		Buttons: []FooterAction{
			{Key: "r", Label: "run", Action: "run", Enabled: true},
			{Key: "p", Label: "pause", Action: "pause", Enabled: true},
			{Key: "x", Label: "stop", Action: "stop", Enabled: false},
		},
		InspectorMD: "# Finding\n\n**Severity** high\n\n```\nGET /api?id=1\n```\n",
		Footer: []FooterAction{
			{Key: "enter", Label: "open", Action: "open", Enabled: true},
			{Key: "v", Label: "verbose", Action: "verbose.cycle", Enabled: true},
			{Key: "ctrl+k", Label: "palette", Action: "palette", Enabled: true},
			{Key: "q", Label: "quit", Action: "quit", Enabled: true},
		},
		Phases: []string{"recon", "hunt", "validate", "report"}, ActivePhase: 1,
		Verbose: VerboseV2, Frame: 3,
	}
}

func TestLane1TokensMutedProduction(t *testing.T) {
	tok := MutedProductionTokens()
	for name, hex := range map[string]string{
		"Bg": tok.Bg, "Text": tok.Text, "Muted": tok.Muted, "Accent": tok.Accent,
		"Success": tok.Success, "Warn": tok.Warn, "Fail": tok.Fail, "Border": tok.Border,
	} {
		if len(hex) != 7 || hex[0] != '#' {
			t.Fatalf("token %s = %q, want #rrggbb", name, hex)
		}
	}
	if tok.Bg != "#0d1117" || tok.Text != "#e6edf3" || tok.Muted != "#8b949e" {
		t.Fatalf("muted ramp drifted: %+v", tok)
	}
	if MonoShellTokens() != (ShellTokens{}) {
		t.Fatal("mono tokens must all be empty (NO_COLOR)")
	}
}

func TestLane1LayoutPartition(t *testing.T) {
	// Exact-design geometry: 80 single pane + nav strip,
	// 120 nav24/main96 + inspector dock, 150 26/84/40,
	// 200 26/118/56; header/footer 3 rows (1 when h<30).
	cases := []struct {
		w, h                int
		side, main, insp    int
		headH, footH, mainH int
		showInsp, navStrip  bool
	}{
		{80, 24, 80, 80, 0, 1, 1, 21, false, true},
		{120, 36, 24, 96, 96, 3, 3, 20, true, false},
		{150, 44, 26, 84, 40, 3, 3, 38, true, false},
		{200, 50, 26, 118, 56, 3, 3, 44, true, false},
	}
	for _, c := range cases {
		l := SolveShellLayout(c.w, c.h)
		if l.Sidebar.W != c.side || l.Main.W != c.main || l.Inspector.W != c.insp {
			t.Fatalf("%dx%d panes side=%d main=%d insp=%d want %d/%d/%d", c.w, c.h, l.Sidebar.W, l.Main.W, l.Inspector.W, c.side, c.main, c.insp)
		}
		if l.Header.H != c.headH || l.Footer.H != c.footH || l.Main.H != c.mainH {
			t.Fatalf("%dx%d rows head=%d main=%d foot=%d want %d/%d/%d", c.w, c.h, l.Header.H, l.Main.H, l.Footer.H, c.headH, c.mainH, c.footH)
		}
		if l.ShowInspector != c.showInsp || l.NavStrip != c.navStrip {
			t.Fatalf("%dx%d insp=%v strip=%v want %v/%v", c.w, c.h, l.ShowInspector, l.NavStrip, c.showInsp, c.navStrip)
		}
		if c.w >= 150 && l.Sidebar.W+l.Main.W+l.Inspector.W != c.w {
			t.Fatalf("%d: columns do not tile width", c.w)
		}
		if l.Footer.Y+l.Footer.H != c.h || l.Header.Y != 0 {
			t.Fatalf("%dx%d header/footer do not tile height: %+v", c.w, c.h, l)
		}
	}
}

func TestLane1ExactDesignStructure(t *testing.T) {
	frame := stripANSI(RenderShell(lane1State(), 150, 44, &HitRegistry{}))
	lines := strings.Split(frame, "\n")
	if len(lines) != 44 {
		t.Fatalf("lines=%d want 44", len(lines))
	}
	for i, ln := range lines {
		if lipgloss.Width(ln) != 150 {
			t.Fatalf("line %d width %d", i, lipgloss.Width(ln))
		}
	}
	// Borders at design columns on a body row.
	body := []rune(lines[10])
	for _, col := range []int{0, 25, 26, 109, 110, 149} {
		if body[col] != '│' {
			t.Fatalf("body col %d = %q want border", col, body[col])
		}
	}
	if !strings.HasPrefix(lines[3], "┌─ NAV ") {
		t.Fatalf("nav title not in border: %q", lines[3][:30])
	}
	if !strings.Contains(lines[3], "┌─ LIVE HUNT ") || !strings.Contains(lines[3], "┌─ INSPECTOR ") {
		t.Fatalf("pane titles missing: %q", lines[3])
	}
	// Hint is generated from the footer registry (lane D single
	// nav system), in registry order, not hand-written.
	if !strings.Contains(lines[40], "└─hint: enter open  v verbose  ctrl+k palette  q quit") {
		t.Fatalf("hint line missing in main bottom border: %q", lines[40])
	}
	if !strings.Contains(lines[1], "SHIKARI") || !strings.Contains(lines[42], "[enter] open") {
		t.Fatalf("header/footer content rows wrong: %q / %q", lines[1], lines[42])
	}
	// Breadcrumb + heading inside main, borders intact.
	if !strings.Contains(lines[4], "Home > Live hunt") {
		t.Fatalf("breadcrumb missing: %q", lines[4])
	}
	if r := []rune(lines[4]); r[109] != '│' || r[110] != '│' {
		t.Fatalf("breadcrumb crossed pane border: %q", lines[4])
	}
}

func TestLane1FrameAlignmentAndMouseSimEveryRegion(t *testing.T) {
	for _, wh := range [][2]int{{80, 24}, {120, 36}, {150, 44}, {200, 50}} {
		reg := &HitRegistry{}
		frame := RenderShell(lane1State(), wh[0], wh[1], reg)
		lines := strings.Split(frame, "\n")
		if len(lines) != wh[1] {
			t.Fatalf("%dx%d: %d lines", wh[0], wh[1], len(lines))
		}
		for i, ln := range lines {
			if got := lipgloss.Width(ln); got != wh[0] {
				t.Fatalf("%dx%d line %d width %d != %d: %q", wh[0], wh[1], i, got, wh[0], stripANSI(ln))
			}
		}
		kinds := map[string]int{}
		for _, r := range reg.Regions() {
			kinds[strings.SplitN(r.ID, ":", 2)[0]]++
			// Mouse sim: center + all four corners must resolve
			// to exactly this region (no overlap, no dead zone).
			pts := [][2]int{
				{r.Rect.X + r.Rect.W/2, r.Rect.Y + r.Rect.H/2},
				{r.Rect.X, r.Rect.Y},
				{r.Rect.X + r.Rect.W - 1, r.Rect.Y},
				{r.Rect.X, r.Rect.Y + r.Rect.H - 1},
				{r.Rect.X + r.Rect.W - 1, r.Rect.Y + r.Rect.H - 1},
			}
			for _, p := range pts {
				got, ok := reg.Hit(p[0], p[1])
				if !ok || got.ID != r.ID || got.Action == "" {
					t.Fatalf("%dx%d region %s click (%d,%d) -> %+v ok=%v", wh[0], wh[1], r.ID, p[0], p[1], got, ok)
				}
			}
		}
		for _, kind := range []string{"sidebar", "tab", "row", "button", "footer"} {
			if kinds[kind] == 0 {
				t.Fatalf("%dx%d: no %s hit regions (kinds=%v)", wh[0], wh[1], kind, kinds)
			}
		}
		if wh[0] >= 100 && kinds["button"] < 5 {
			t.Fatalf("%dx%d: inspector buttons missing, button regions=%d", wh[0], wh[1], kinds["button"])
		}
		t.Logf("%dx%d regions=%d kinds=%v", wh[0], wh[1], reg.Len(), kinds)
	}
}

func TestLane1InspectorMarkdownAndHostile(t *testing.T) {
	st := lane1State()
	st.InspectorMD = "# Finding\n\nproof \x1b[31mRED\x1b]8;;http://evil.example\x07link\x1b]8;;\x07\n"
	frame := RenderShell(st, 150, 44, &HitRegistry{})
	if strings.Contains(frame, "evil.example") || strings.Contains(frame, "\x1b]8") {
		t.Fatal("hostile markdown OSC8/URL leaked into shell frame")
	}
	plain := stripANSI(frame)
	for _, want := range []string{"Finding", "RED", "SHIKARI", "example.test", "V2", "HUNT"} {
		if !strings.Contains(plain, want) {
			t.Fatalf("frame missing %q", want)
		}
	}
}

func TestLane1BrailleGlobePipelineCounters(t *testing.T) {
	g0 := BrailleGlobe(0, 10, 3, false)
	g5 := BrailleGlobe(5, 10, 3, false)
	if len(g0) != 3 || lipgloss.Width(g0[0]) != 10 {
		t.Fatalf("globe dims %d lines width %d", len(g0), lipgloss.Width(g0[0]))
	}
	if strings.Join(g0, "") == strings.Join(g5, "") {
		t.Fatal("globe does not rotate between frames")
	}
	for _, r := range strings.Join(g0, "") {
		if r < 0x2800 || r > 0x28FF {
			t.Fatalf("globe rune %U not braille", r)
		}
	}
	if strings.Join(BrailleGlobe(9, 10, 3, true), "") != strings.Join(g0, "") {
		t.Fatal("reduced-motion globe must be static frame 0")
	}
	phases := []string{"recon", "hunt", "validate"}
	p0 := PipelineFrame(phases, 1, 0, 80, false)
	p2 := PipelineFrame(phases, 1, 2, 80, false)
	if p0 == p2 || !strings.Contains(p0, "✓ recon") || !strings.Contains(p0, "▸ HUNT") {
		t.Fatalf("pipeline animation/labels wrong: %q vs %q", p0, p2)
	}
	if PipelineFrame(phases, 1, 7, 80, true) != p0 {
		t.Fatal("reduced pipeline must be static")
	}
	c := NewAnimatedCounter()
	c.Set(100)
	for i := 0; i < 200; i++ {
		c.Step(0.05)
		if c.Value() > 100 {
			t.Fatalf("counter overshot truth: %d", c.Value())
		}
	}
	if c.Value() != 100 {
		t.Fatalf("counter settled at %d, want 100", c.Value())
	}
}

func TestLane1VerboseV0V3(t *testing.T) {
	lines := []VerboseLine{
		{VerboseV0, "scan done"},
		{VerboseV1, "hunter started"},
		{VerboseV2, "GET /api 200"},
		{VerboseV3, "Authorization: Bearer abc.def token=xyz123 raw"},
	}
	for lvl, want := range map[VerboseLevel]int{VerboseV0: 1, VerboseV1: 2, VerboseV2: 3, VerboseV3: 4} {
		if got := len(FilterVerbose(lines, lvl)); got != want {
			t.Fatalf("%s shows %d lines, want %d", lvl, got, want)
		}
	}
	raw := FilterVerbose(lines, VerboseV3)[3]
	if strings.Contains(raw, "abc.def") || strings.Contains(raw, "xyz123") {
		t.Fatalf("V3 leaked secret: %q", raw)
	}
	if VerboseV3.Cycle() != VerboseV0 || VerboseV0.String() != "V0" {
		t.Fatal("verbose cycle/string broken")
	}
	if v, ok := ParseVerboseLevel("v2"); !ok || v != VerboseV2 {
		t.Fatalf("ParseVerboseLevel v2 = %v %v", v, ok)
	}
}
