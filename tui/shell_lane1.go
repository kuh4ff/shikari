package tui

// Lane-1 shell (additive, side candidate): muted production
// design tokens, header/sidebar/main/inspector/footer layout
// solver, braille-globe + pipeline animation, verbose V0-V3,
// and a full-frame renderer that registers EVERY clickable
// region (sidebar, tabs, rows, buttons, inspector, footer)
// in the shared HitRegistry. Existing screens are untouched;
// this shell is the composition contract they migrate onto.

import (
	"fmt"
	"math"
	"regexp"
	"strings"

	"charm.land/lipgloss/v2"
)

// ShellTokens are the muted production design tokens. Colour
// is reinforcement only: every state also carries a word/glyph.
type ShellTokens struct {
	Bg, Surface, Surface2          string
	Text, Muted, Border, Focus     string
	Accent, Success, Warn, Fail    string
	Info, Selection, SelectionText string
}

// MutedProductionTokens: GitHub-dark-class muted ramp (the
// approved exact-frame mockup palette), no neon/cartoon hues.
func MutedProductionTokens() ShellTokens {
	return ShellTokens{
		Bg: "#0d1117", Surface: "#161b22", Surface2: "#21262d",
		Text: "#e6edf3", Muted: "#8b949e", Border: "#30363d", Focus: "#58a6ff",
		Accent: "#39c5cf", Success: "#3fb950", Warn: "#d29922", Fail: "#f85149",
		Info: "#58a6ff", Selection: "#1f6feb", SelectionText: "#ffffff",
	}
}

// MonoShellTokens: NO_COLOR contract, every token empty.
func MonoShellTokens() ShellTokens { return ShellTokens{} }

func (t ShellTokens) style(hex string, bold bool) lipgloss.Style {
	s := lipgloss.NewStyle()
	if hex == "" {
		return s
	}
	s = s.Foreground(lipgloss.Color(hex))
	if bold {
		s = s.Bold(true)
	}
	return s
}

// ShellLayout is the exact cell partition of one frame.
type ShellLayout struct {
	W, H          int
	Header        HitRect
	Sidebar       HitRect
	Main          HitRect
	Inspector     HitRect
	Footer        HitRect
	ShowInspector bool
	NavStrip      bool // <100 cols: sidebar collapses to a 1-row tab strip
}

// SolveShellLayout partitions w x h exactly per the approved
// exact design (tui-exact/full.html 150x44): header/footer
// bordered bands 3 rows (1 row when h<30), body panes abut
// with no gutter. 150 = nav 26 / main 84 / inspector 40;
// 200 = 26/118/56 (surplus splits main:inspector ~2:1, nav
// fixed); 120 = nav 24 / main 96 with the inspector docked
// under main (h=10); <100 = single pane, nav is a 1-row tab
// strip, inspector hidden (overlay is a model concern).
func SolveShellLayout(w, h int) ShellLayout {
	if w < 40 {
		w = 40
	}
	if h < 10 {
		h = 10
	}
	headH, footH := 3, 3
	if h < 30 {
		headH, footH = 1, 1
	}
	bodyY, bodyH := headH, h-headH-footH
	l := ShellLayout{W: w, H: h}
	l.Header = HitRect{X: 0, Y: 0, W: w, H: headH}
	l.Footer = HitRect{X: 0, Y: h - footH, W: w, H: footH}
	switch {
	case w < 100:
		l.NavStrip = true
		l.Sidebar = HitRect{X: 0, Y: bodyY, W: w, H: 1}
		l.Main = HitRect{X: 0, Y: bodyY + 1, W: w, H: bodyH - 1}
	case w < 150:
		// Dynamic dock: a third of the body, clamped 8..12
		// (design cap 12). Fixed 10 wasted tall terminals
		// and starved short ones.
		inspH := bodyH / 3
		if inspH < 8 {
			inspH = 8
		}
		if inspH > 12 {
			inspH = 12
		}
		if inspH > bodyH-6 {
			inspH = bodyH - 6
		}
		if inspH < 3 {
			inspH = 3
		}
		l.ShowInspector = true
		l.Sidebar = HitRect{X: 0, Y: bodyY, W: 24, H: bodyH}
		l.Main = HitRect{X: 24, Y: bodyY, W: w - 24, H: bodyH - inspH}
		l.Inspector = HitRect{X: 24, Y: bodyY + bodyH - inspH, W: w - 24, H: inspH}
	default:
		inspW := 40 + (w-150)/3
		if inspW > 64 {
			inspW = 64
		}
		l.ShowInspector = true
		l.Sidebar = HitRect{X: 0, Y: bodyY, W: 26, H: bodyH}
		l.Main = HitRect{X: 26, Y: bodyY, W: w - 26 - inspW, H: bodyH}
		l.Inspector = HitRect{X: w - inspW, Y: bodyY, W: inspW, H: bodyH}
	}
	return l
}

// VerboseLevel V0 summary, V1 events, V2 requests, V3 raw.
type VerboseLevel int

const (
	VerboseV0 VerboseLevel = iota
	VerboseV1
	VerboseV2
	VerboseV3
)

func (v VerboseLevel) String() string {
	if v < VerboseV0 || v > VerboseV3 {
		return "V0"
	}
	return fmt.Sprintf("V%d", int(v))
}

// Cycle advances V0->V1->V2->V3->V0 (the [v] key / chip).
func (v VerboseLevel) Cycle() VerboseLevel { return (v + 1) % 4 }

// ParseVerboseLevel accepts "v2"/"2"/"V3"; invalid = V0,false.
func ParseVerboseLevel(s string) (VerboseLevel, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	s = strings.TrimPrefix(s, "v")
	if len(s) == 1 && s[0] >= '0' && s[0] <= '3' {
		return VerboseLevel(s[0] - '0'), true
	}
	return VerboseV0, false
}

// VerboseLine is one stream line tagged with its minimum level.
type VerboseLine struct {
	Level VerboseLevel
	Text  string
}

// FilterVerbose returns lines visible at level (cumulative),
// redacted at every level: raw never means secrets on screen.
func FilterVerbose(lines []VerboseLine, level VerboseLevel) []string {
	var out []string
	for _, ln := range lines {
		if ln.Level <= level {
			out = append(out, RedactVerboseLine(ln.Text))
		}
	}
	return out
}

var verboseSecretRe = regexp.MustCompile(`(?i)(authorization|cookie|api[_-]?key|token|password|secret)(\s*[:=]\s*|\s+)([^\s;]+)`)

// RedactVerboseLine masks credential values, keeps the label.
func RedactVerboseLine(s string) string {
	s = regexp.MustCompile(`(?i)Bearer\s+[A-Za-z0-9._\-]+`).ReplaceAllString(s, "Bearer [redacted]")
	s = verboseSecretRe.ReplaceAllString(s, "${1}${2}[redacted]")
	return s
}

// BrailleGlobe renders a rotating wireframe globe in braille
// cells (2x4 dots per cell). Pure in (frame,size): exact
// wCells x hCells, deterministic, reduced motion = frame 0.
func BrailleGlobe(frame, wCells, hCells int, reduced bool) []string {
	if wCells < 1 {
		wCells = 1
	}
	if hCells < 1 {
		hCells = 1
	}
	if reduced {
		frame = 0
	}
	dotW, dotH := wCells*2, hCells*4
	dots := make([]bool, dotW*dotH)
	rot := float64(frame) * 0.18
	rx := float64(dotW-1) / 2
	ry := float64(dotH-1) / 2
	plot := func(x, y float64) {
		ix := int(math.Round(rx + x*rx))
		iy := int(math.Round(ry - y*ry))
		if ix >= 0 && ix < dotW && iy >= 0 && iy < dotH {
			dots[iy*dotW+ix] = true
		}
	}
	for latDeg := -75; latDeg <= 75; latDeg += 15 {
		lat := float64(latDeg) * math.Pi / 180
		for lonDeg := 0; lonDeg < 360; lonDeg += 6 {
			lon := float64(lonDeg)*math.Pi/180 + rot
			if math.Cos(lat)*math.Cos(lon) <= 0 {
				continue // back face
			}
			plot(math.Cos(lat)*math.Sin(lon), math.Sin(lat))
		}
	}
	for lonDeg := 0; lonDeg < 360; lonDeg += 30 {
		for latDeg := -90; latDeg <= 90; latDeg += 4 {
			lat := float64(latDeg) * math.Pi / 180
			lon := float64(lonDeg)*math.Pi/180 + rot
			if math.Cos(lat)*math.Cos(lon) <= 0 {
				continue
			}
			plot(math.Cos(lat)*math.Sin(lon), math.Sin(lat))
		}
	}
	bits := [2][4]rune{{0x01, 0x02, 0x04, 0x40}, {0x08, 0x10, 0x20, 0x80}}
	lines := make([]string, hCells)
	for cy := 0; cy < hCells; cy++ {
		var b strings.Builder
		for cx := 0; cx < wCells; cx++ {
			var cell rune = 0x2800
			for dx := 0; dx < 2; dx++ {
				for dy := 0; dy < 4; dy++ {
					if dots[(cy*4+dy)*dotW+cx*2+dx] {
						cell += bits[dx][dy]
					}
				}
			}
			b.WriteRune(cell)
		}
		lines[cy] = b.String()
	}
	return lines
}

// PipelineNode is one flow node's span inside a PipelineFrame
// string (X/W in cells from the frame's first cell), so the
// shell can register a click region exactly over the drawn
// node. Flow nodes were display-only: drawn like controls,
// dead under the mouse (lane D fix).
type PipelineNode struct {
	Phase int
	X, W  int
	Label string
}

// PipelineFrame renders the phase pipeline with a flow dot
// travelling the active connector; width-capped, reduced =
// static. Done phases check, active is upper-case with marker.
func PipelineFrame(phases []string, activeIdx int, frame, width int, reduced bool) string {
	s, _ := PipelineFrameNodes(phases, activeIdx, frame, width, reduced)
	return s
}

// PipelineFrameNodes is PipelineFrame plus node spans. It
// derives a status array from activeIdx (before=done,
// active=running, after=unknown) for legacy callers; the shell
// itself renders PipelineStatusNodes from the real per-phase
// status array so skipped/failed/unknown never read done/queued.
func PipelineFrameNodes(phases []string, activeIdx int, frame, width int, reduced bool) (string, []PipelineNode) {
	statuses := make([]string, len(phases))
	for i := range phases {
		switch {
		case i < activeIdx:
			statuses[i] = "done"
		case i == activeIdx:
			statuses[i] = "running"
		default:
			statuses[i] = "unknown"
		}
	}
	return PipelineStatusNodes(phases, statuses, frame, width, reduced)
}

// PipelineStatusNodes renders flow nodes from the per-phase
// status array (fixwave lane D P1-2): each node carries its
// own glyph (done check / running pulse / skipped dash /
// failed cross / unknown ?), only a running node pulses, and
// the travelling dot only crosses into a running node. No
// status record = unknown node, never done, never pulsing.
func PipelineStatusNodes(phases, statuses []string, frame, width int, reduced bool) (string, []PipelineNode) {
	if len(phases) == 0 || width < 10 {
		return "", nil
	}
	statusOf := func(i int) string {
		if i < len(statuses) {
			switch statuses[i] {
			case "done", "running", "skipped", "failed", "interrupted":
				return statuses[i]
			}
		}
		return "unknown"
	}
	activeIdx := -1
	for i := range phases {
		if statusOf(i) == "running" {
			activeIdx = i
			break
		}
	}
	if reduced {
		frame = 0
	}
	build := func(abbrev bool) (string, []PipelineNode) {
		var parts []string
		var nodes []PipelineNode
		x := 0
		addPart := func(s string, phase int) {
			if len(parts) > 0 {
				x++ // single-space join between node/connector
			}
			if phase >= 0 {
				nodes = append(nodes, PipelineNode{Phase: phase, X: x, W: lipgloss.Width(s), Label: phases[phase]})
			}
			parts = append(parts, s)
			x += lipgloss.Width(s)
		}
		for i, ph := range phases {
			if i > 0 {
				n := 4
				if abbrev {
					n = 2
				}
				conn := []rune(strings.Repeat("─", n))
				switch {
				case statusOf(i) == "done" || statusOf(i-1) == "done":
					conn = []rune(strings.Repeat("━", n))
				case activeIdx >= 0 && (i == activeIdx || i == activeIdx+1):
					pos := frame % n
					conn[pos] = '●'
					for j := 0; j < pos; j++ {
						conn[j] = '━'
					}
				}
				addPart(string(conn), -1)
			}
			st := statusOf(i)
			switch {
			case st == "running":
				marker := "▸"
				if !reduced && (frame/2)%2 == 1 {
					marker = "▹" // running node pulses, width-stable
				}
				addPart(marker+" "+strings.ToUpper(ph), i)
			case abbrev && st == "unknown" && i != activeIdx+1:
				addPart(phaseStatusGlyph(st), i)
			case abbrev && st != "unknown":
				addPart(phaseStatusGlyph(st), i)
			default:
				addPart(phaseStatusGlyph(st)+" "+ph, i)
			}
		}
		return strings.Join(parts, " "), nodes
	}
	// 7 real phases never fit a main pane at full labels:
	// shed done/queued labels (rows below name them), keep
	// the active node + next phase whole, never ellipsize
	// a phase name mid-word.
	if full, nodes := build(false); lipgloss.Width(full) <= width {
		return full, nodes
	}
	abbrev, nodes := build(true)
	if lipgloss.Width(abbrev) <= width {
		return abbrev, nodes
	}
	// Truncated frame: keep only nodes fully inside the cut, so
	// a registered click region never extends past drawn cells.
	cut := truncate(abbrev, width)
	kept := nodes[:0]
	for _, n := range nodes {
		if n.X+n.W <= lipgloss.Width(cut) {
			kept = append(kept, n)
		}
	}
	return cut, kept
}

// ShellState is everything one shell frame draws.
type ShellState struct {
	Title, Target    string
	ScreenTitle      string   // main pane title/heading; "" derives from Target
	Breadcrumb       []string // segments after Home; "" derives [title]
	BreadcrumbAction string   // click action for the first segment ("" = not clickable)
	MainOffset       int      // display-line scroll offset (wrapped rows)
	InspOffset       int
	Pills            []string
	Sidebar          []SidebarItem
	Tabs             []string
	ActiveTab        int
	Rows             []string
	SelectedRow      int
	Buttons          []FooterAction // main-pane button chips
	InspectorMD      string
	Footer           []FooterAction
	CommandLine      string // visible ":"/palette input line; replaces footer actions while typing
	Phases           []string
	ActivePhase      int
	PhaseStatus      []string // per-Phases status array: done|running|skipped|failed|unknown ("" = unknown)
	ShowPipeline     bool     // draw animated flow nodes on the heading row (real phase state only)
	Verbose          VerboseLevel
	Frame            int
	Reduced          bool
	Hover            string
	Pressed          string
	MouseOff         bool // m toggled the mouse off; footer says so
}

func padVisible(s string, w int) string {
	if w <= 0 {
		return ""
	}
	s = truncateVisible(s, w)
	if gap := w - lipgloss.Width(s); gap > 0 {
		s += strings.Repeat(" ", gap)
	}
	return s
}

// shellScreenTitle is the main-pane title: explicit
// ScreenTitle, else Target, never the SHIKARI wordmark.
func shellScreenTitle(st ShellState) string {
	if st.ScreenTitle != "" {
		return st.ScreenTitle
	}
	if st.Target != "" {
		return st.Target
	}
	return "Dashboard"
}

// shellRowLine is one display line of a (possibly wrapped) row.
type shellRowLine struct {
	text  string
	row   int
	first bool
}

// shellRowAvailW is the text width for row bodies: pane x=6
// indent, 1 blank col + gutter + scrollbar inside the border.
func shellRowAvailW(mainW int) int {
	if w := mainW - 9; w > 10 {
		return w
	}
	return 10
}

// shellRowLines wraps every row to the pane text width so a
// long honest row is never silently cut at the border; the
// continuation lines belong to the same row/selection.
//
// Lane B: each wrapped segment renders through the row form
// of the markdown component ([LABEL] / key: bold, `code`
// spans) — every shell screen's main rows (graphs/coverage/
// accounting/chain, start, sessions, palette, book...) get
// markdown emphasis with visible width, wrapping and the
// row click mapping unchanged.
func shellRowLines(st ShellState, mainW int) []shellRowLine {
	avail := shellRowAvailW(mainW)
	var out []shellRowLine
	for i, r := range st.Rows {
		if r == "" {
			out = append(out, shellRowLine{"", i, true})
			continue
		}
		for j, ln := range wrapLine(stripANSI(r), avail) {
			out = append(out, shellRowLine{RowMarkdownLine(ln), i, j == 0})
		}
	}
	return out
}

// shellChromeRows counts main-pane inner rows above the list:
// breadcrumb, heading, blank, tab rows, button rows, blank.
func shellChromeRows(st ShellState, mainW int) (tabs, buttons, total int) {
	tabs = len(shellWrapGroups(tabSegWidths(st), mainW-7))
	buttons = len(shellWrapGroups(buttonSegWidths(st), mainW-7))
	total = 3 + tabs + buttons
	if tabs+buttons > 0 {
		total++ // blank row before the list
	}
	return tabs, buttons, total
}

func tabSegWidths(st ShellState) []int {
	var ws []int
	for i, tab := range st.Tabs {
		label := tab
		if i == st.ActiveTab {
			label = "▸" + tab
		}
		ws = append(ws, lipgloss.Width(chipText(label)))
	}
	return ws
}

// visibleButtons dedups button chips for drawing: a chip shows
// only its label, so two FooterActions with the same label +
// action (key aliases, e.g. sessions capture on enter AND a)
// drew two identical chips side by side (NEXT14 human lane:
// "[ capture test-a ]  [ capture test-a ]"). The alias keys
// stay live in the registry (registryKeyAction reads
// st.Buttons, not the drawn chips); only the duplicate chip
// is dropped.
func visibleButtons(st ShellState) []FooterAction {
	seen := map[string]bool{}
	var out []FooterAction
	for _, b := range st.Buttons {
		k := b.Action + "\x00" + b.Label
		if seen[k] {
			continue
		}
		seen[k] = true
		out = append(out, b)
	}
	return out
}

func buttonSegWidths(st ShellState) []int {
	var ws []int
	for _, b := range visibleButtons(st) {
		ws = append(ws, lipgloss.Width("[ "+b.Label+" ]"))
	}
	return ws
}

// shellWrapGroups packs segment indices into rows of avail
// width with a 2-col gap; a segment wider than avail gets its
// own row (truncated at render, never half-drawn silently:
// the chip label itself is ellipsised by padVisible).
func shellWrapGroups(widths []int, avail int) [][]int {
	if avail < 10 {
		avail = 10
	}
	var groups [][]int
	var cur []int
	used := 0
	for i, w := range widths {
		add := w
		if len(cur) > 0 {
			add += 2
		}
		if len(cur) > 0 && used+add > avail {
			groups = append(groups, cur)
			cur, used = nil, 0
			add = w
		}
		cur = append(cur, i)
		used += add
	}
	if len(cur) > 0 {
		groups = append(groups, cur)
	}
	return groups
}

// shellMainViewport is the list area inside the main border.
func shellMainViewport(st ShellState, l ShellLayout) HitRect {
	_, _, chrome := shellChromeRows(st, l.Main.W)
	h := l.Main.H - 2 - chrome
	if h < 1 {
		h = 1
	}
	return HitRect{X: l.Main.X + 1, Y: l.Main.Y + 1 + chrome, W: l.Main.W - 2, H: h}
}

// shellInspViewport is the markdown area inside the inspector
// border (above the copy/open chip row when present).
func shellInspViewport(st ShellState, l ShellLayout) HitRect {
	h := l.Inspector.H - 2
	if st.InspectorMD != "" && h > 2 {
		h-- // chip row
	}
	if h < 1 {
		h = 1
	}
	return HitRect{X: l.Inspector.X + 1, Y: l.Inspector.Y + 1, W: l.Inspector.W - 2, H: h}
}

func shellBorderTop(title string, w int, tok ShellTokens) string {
	if w < 4 {
		return strings.Repeat("─", w)
	}
	if title == "" {
		return tok.style(tok.Border, false).Render("┌" + strings.Repeat("─", w-2) + "┐")
	}
	t := truncate(strings.ToUpper(title), w-6)
	head := "┌─ " + t + " "
	return tok.style(tok.Border, false).Render(head + strings.Repeat("─", w-lipgloss.Width(head)-1) + "┐")
}

func shellBorderBottom(hint string, w int, tok ShellTokens) string {
	if w < 4 {
		return strings.Repeat("─", w)
	}
	if hint == "" {
		return tok.style(tok.Border, false).Render("└" + strings.Repeat("─", w-2) + "┘")
	}
	head := "└─hint: " + truncate(hint, w-10) + " "
	return tok.style(tok.Border, false).Render(head + strings.Repeat("─", w-lipgloss.Width(head)-1) + "┘")
}

func shellBoxRow(content string, w int, tok ShellTokens) string {
	if w < 2 {
		return padVisible(content, w)
	}
	b := tok.style(tok.Border, false).Render("│")
	return b + padVisible(content, w-2) + b
}

// RenderShell draws one exact w x h frame in the approved
// design structure (bordered header/footer bands, NAV / main
// / INSPECTOR panes with titles in the top border, hint line
// in the main bottom border) and registers every clickable
// region in reg (reset first). Regions never overlap, so a
// click resolves to exactly the element drawn there.
func RenderShell(st ShellState, w, h int, reg *HitRegistry) string {
	l := SolveShellLayout(w, h)
	w, h = l.W, l.H
	if reg != nil {
		reg.Reset()
	}
	tok := MutedProductionTokens()
	if activePalette().Name == "mono" {
		tok = MonoShellTokens()
	}
	lines := make([]string, h)
	for i := range lines {
		lines[i] = strings.Repeat(" ", w)
	}
	title := shellScreenTitle(st)
	// Header band: bordered when 3 rows, plain line when 1.
	globe := BrailleGlobe(st.Frame, 6, 1, st.Reduced)[0]
	chipW := chipLabelW(st.Verbose)
	chipX := w - 2 - 6 - 1 - chipW
	headY := 0
	if l.Header.H == 3 {
		lines[0] = shellBorderTop("", w, tok)
		lines[2] = shellBorderBottom("", w, tok)
		headY = 1
	}
	chip, _ := RenderButtonChip(st.Verbose.String(), "verbose.cycle", "", true, chipX, headY, st.Hover, st.Pressed, reg)
	// Pills shed whole from the right when the header is
	// narrow: padVisible used to cut a pill mid-word and
	// chipka it against the verbose chip.
	headAvail := chipX - 1
	headPlain := " SHIKARI  " + st.Target
	pills := st.Pills
	for len(pills) > 0 && lipgloss.Width(headPlain)+len(pills)*0+sumPillW(pills) > headAvail {
		pills = pills[:len(pills)-1]
	}
	target := st.Target
	if over := lipgloss.Width(" SHIKARI  "+target) + sumPillW(pills) - headAvail; over > 0 {
		target = truncateMiddle(target, lipgloss.Width(target)-over)
	}
	head := " " + tok.style(tok.Accent, true).Render("SHIKARI") + "  " +
		tok.style(tok.Text, false).Render(target)
	for _, p := range pills {
		head += "  " + tok.style(tok.Accent, false).Render("["+p+"]")
	}
	headContent := padVisible(head, chipX-1) + chip + " " + tok.style(tok.Accent, false).Render(globe)
	if l.Header.H == 3 {
		lines[headY] = shellBoxRow(headContent, w, tok)
	} else {
		lines[headY] = padVisible(headContent, w)
	}
	// Sidebar / nav strip.
	if l.NavStrip {
		lines[l.Sidebar.Y] = padVisible(shellNavStrip(st, l, tok, reg), w)
	} else {
		side := shellSidebarLines(st, l, tok, reg)
		for row := 0; row < l.Sidebar.H; row++ {
			y := l.Sidebar.Y + row
			switch {
			case row == 0:
				lines[y] = shellBorderTop("NAV", l.Sidebar.W, tok) + lines[y][l.Sidebar.W:]
			case row == l.Sidebar.H-1:
				lines[y] = shellBorderBottom("", l.Sidebar.W, tok) + lines[y][l.Sidebar.W:]
			default:
				seg := ""
				if row-1 < len(side) {
					seg = side[row-1]
				}
				lines[y] = shellBoxRow(seg, l.Sidebar.W, tok) + lines[y][l.Sidebar.W:]
			}
		}
	}
	// Main pane.
	shellRenderMain(st, l, tok, reg, lines, title)
	// Inspector pane.
	if l.ShowInspector {
		shellRenderInspector(st, l, tok, reg, lines)
	}
	// Footer band.
	footY := l.Footer.Y
	if l.Footer.H == 3 {
		lines[footY] = shellBorderTop("", w, tok)
		lines[footY+2] = shellBorderBottom("", w, tok)
		footY++
	}
	meta := ""
	if w >= 120 {
		meta = "mouse: on"
		if st.MouseOff {
			meta = "mouse: off"
		}
	}
	avail := w - 4
	if meta != "" {
		avail -= lipgloss.Width(meta) + 2
	}
	foot := ""
	if st.CommandLine != "" {
		// Typing mode (":" command / palette filter): the
		// input line itself is the footer, cursor included,
		// so the mode is never blind. Footer actions are
		// neither drawn nor registered this frame - a click
		// cannot fire a shortcut the user is typing over.
		foot = " " + tok.style(tok.Accent, true).Render(truncate(st.CommandLine, avail))
		meta = ""
	} else {
		foot = " " + RenderFooterActionsAt(st.Footer, avail, footY, 2, st.Hover, st.Pressed, reg)
	}
	if meta != "" {
		foot = padVisible(foot, w-3-lipgloss.Width(meta)) + tok.style(tok.Muted, false).Render(meta)
	}
	if l.Footer.H == 3 {
		lines[footY] = shellBoxRow(foot, w, tok)
	} else {
		lines[footY] = padVisible(foot, w)
	}
	for i := range lines {
		lines[i] = padVisible(lines[i], w)
	}
	return strings.Join(lines, "\n")
}

// shellNavStrip is the <100-col sidebar: numbered items on
// one row, each still a registered click region.
func shellNavStrip(st ShellState, l ShellLayout, tok ShellTokens, reg *HitRegistry) string {
	// <100 cols: numbered chips for every screen (design
	// tab strip), active chip carries its label, so no
	// screen becomes unreachable at narrow width.
	// Window around the active item when the strip overflows:
	// the old break silently dropped trailing screens (10/11
	// unreachable by click at 80 cols with a long active
	// label). Overflow markers show more exists each side.
	segs := make([]string, len(st.Sidebar))
	active := 0
	for i, it := range st.Sidebar {
		segs[i] = "[" + sidebarKeyLabel(it) + "]"
		if it.Active {
			segs[i] = "[▸" + sidebarKeyLabel(it) + " " + it.Label + "]"
			active = i
		}
	}
	avail := l.W - 2
	start, end := 0, len(segs)
	widthOf := func(a, b int) int {
		n := 0
		for i := a; i < b; i++ {
			n += lipgloss.Width(segs[i]) + 2 // 2-col chip gap (spacing scale)
		}
		return n
	}
	for widthOf(start, end) > avail && (start < active || end > active+1) {
		// shed the side farther from active first
		if active-start > end-active-1 && start < active {
			start++
		} else if end > active+1 {
			end--
		} else {
			start++
		}
	}
	x := 1
	var parts []string
	if start > 0 {
		parts = append(parts, tok.style(tok.Muted, false).Render("‹"))
		x += 3
	}
	for i := start; i < end; i++ {
		it := st.Sidebar[i]
		seg, segW := segs[i], lipgloss.Width(segs[i])
		if reg != nil {
			reg.Add("sidebar:"+it.Action, it.Label, it.Action, HitRect{X: x, Y: l.Sidebar.Y, W: segW, H: 1}, true)
		}
		style := tok.style(tok.Text, false)
		if it.Active {
			style = tok.style(tok.Focus, true)
		}
		parts = append(parts, style.Render(seg))
		x += segW + 2
	}
	if end < len(segs) {
		parts = append(parts, tok.style(tok.Muted, false).Render("›"))
	}
	return " " + strings.Join(parts, "  ")
}

// shellSidebarLines renders nav items at 2-row pitch when the
// pane is tall enough (exact design), else 1-row pitch, with
// a blank first inner row and a verbose footer block.
func shellSidebarLines(st ShellState, l ShellLayout, tok ShellTokens, reg *HitRegistry) []string {
	innerH := l.Sidebar.H - 2
	innerW := l.Sidebar.W - 2
	pitch := 1
	if 1+len(st.Sidebar)*2+3 <= innerH {
		pitch = 2
	}
	lines := make([]string, innerH)
	y0 := l.Sidebar.Y + 1
	// Dynamic window: when items overflow the pane height the
	// old break dropped the tail (active could be invisible).
	// Window keeps the active item on screen.
	items := st.Sidebar
	maxItems := (innerH - 1) / pitch
	if maxItems < 1 {
		maxItems = 1
	}
	if len(items) > maxItems {
		active := 0
		for i, it := range items {
			if it.Active {
				active = i
			}
		}
		start := active - maxItems/2
		if start < 0 {
			start = 0
		}
		if start+maxItems > len(items) {
			start = len(items) - maxItems
		}
		items = items[start : start+maxItems]
	}
	for i, it := range items {
		row := 1 + i*pitch
		if row >= innerH {
			break
		}
		label := it.Label
		if it.Badge != "" {
			label += "  " + it.Badge
		}
		// Num right-aligned in 2 cells so labels share one
		// column (10/11 used to push their labels 1 col
		// right of 1-9: visible chipka misalignment).
		num := sidebarKeyLabel(it)
		if len(num) < 2 {
			num = " " + num
		}
		text := " " + num + "  " + label
		if reg != nil {
			reg.Add("sidebar:"+it.Action, it.Label, it.Action,
				HitRect{X: l.Sidebar.X + 1, Y: y0 + row, W: innerW, H: 1}, true)
		}
		text = truncate(text, innerW)
		switch {
		case it.Active:
			// Selection background across the full inner
			// width (design .sel), marker in the pad cell
			// so the number column does not shift.
			sel := padVisible("▸"+strings.TrimPrefix(text, " "), innerW)
			if tok.Selection != "" {
				lines[row] = lipgloss.NewStyle().Background(lipgloss.Color(tok.Selection)).
					Foreground(lipgloss.Color(tok.SelectionText)).Bold(true).Render(sel)
			} else {
				lines[row] = tok.style(tok.Focus, true).Render(sel)
			}
		case st.Hover == it.Action:
			lines[row] = tok.style(tok.Text, true).Underline(true).Render(text)
		default:
			lines[row] = tok.style(tok.Text, false).Render(text)
		}
	}
	// Context block after the nav items (design journey/
	// surface area): current screen + verbose state. Labels
	// only; the header chip is the clickable verbose control.
	ctx := 1 + len(items)*pitch + 1
	if ctx+4 <= innerH {
		lines[ctx] = tok.style(tok.Muted, false).Render(truncate(" SCREEN", innerW))
		lines[ctx+1] = tok.style(tok.Accent, false).Render(truncate(" ▸ "+shellScreenTitle(st), innerW))
		lines[ctx+3] = tok.style(tok.Muted, false).Render(truncate(" VERBOSE "+st.Verbose.String()+" [v]", innerW))
	}
	return lines
}

func shellRenderMain(st ShellState, l ShellLayout, tok ShellTokens, reg *HitRegistry, lines []string, title string) {
	m := l.Main
	innerW := m.W - 2
	put := func(row int, content string) {
		y := m.Y + row
		if y < 0 || y >= len(lines) {
			return
		}
		seg := shellBoxRow(content, m.W, tok)
		lines[y] = shellPrefixCells(lines[y], m.X) + seg + stripSuffixCells(lines[y], m.X+m.W)
	}
	put(0, "") // placeholder, replaced by border below
	lines[m.Y] = shellPrefixCells(lines[m.Y], m.X) + shellBorderTop(title, m.W, tok) + stripSuffixCells(lines[m.Y], m.X+m.W)
	// Border hint generated from the footer registry, never a
	// hand-written second copy (it used to hard-code esc/q and
	// could drift from the keys that actually dispatch).
	hint := footerHintText(st.Footer, m.W-10)
	if hint == "" {
		hint = "ctrl+k palette  ? help"
	}
	lines[m.Y+m.H-1] = shellPrefixCells(lines[m.Y+m.H-1], m.X) + shellBorderBottom(hint, m.W, tok) + stripSuffixCells(lines[m.Y+m.H-1], m.X+m.W)
	for r := 1; r < m.H-1; r++ {
		put(r, "")
	}
	row := 1
	// Breadcrumb stays inside the pane (mockup overflow defect
	// is not reproduced): segments shed from the right.
	// Breadcrumb: pill segments shed whole from the right,
	// the screen name is never truncated mid-word.
	segs := st.Breadcrumb
	if len(segs) == 0 {
		segs = []string{title}
	}
	crumb := " Home > " + strings.Join(segs, " > ")
	if reg != nil {
		// Breadcrumb segments are nav, not decoration: Home
		// jumps to start, the middle segment (when the state
		// names an action) jumps to that level. Same ActionIDs
		// as sidebar/footer, so click truth = key truth.
		reg.Add("crumb:home", "Home", "nav.start",
			HitRect{X: m.X + 2, Y: m.Y + row, W: 4, H: 1}, true)
		if len(segs) > 1 && st.BreadcrumbAction != "" && lipgloss.Width(crumb) <= innerW {
			reg.Add("crumb:mid", segs[0], st.BreadcrumbAction,
				HitRect{X: m.X + 9, Y: m.Y + row, W: lipgloss.Width(segs[0]), H: 1}, true)
		}
	}
	pills := st.Pills
	for len(pills) > 0 && lipgloss.Width(crumb+"   |   "+strings.Join(pills, " · ")) > innerW {
		pills = pills[:len(pills)-1]
	}
	if len(pills) > 0 {
		crumb += "   |   " + strings.Join(pills, " · ")
	}
	put(row, tok.style(tok.Muted, false).Render(truncate(crumb, innerW)))
	row++
	// Heading at pane x=4; animated flow nodes right-aligned
	// on the same row when real phase state exists and the
	// whole pipeline fits with a 2-col gap (never chipka).
	headingText := strings.ToUpper(title)
	heading := "   " + tok.style(tok.Text, true).Render(truncate(headingText, innerW-6))
	if st.ShowPipeline && len(st.Phases) > 0 {
		pipe, nodes := PipelineStatusNodes(st.Phases, st.PhaseStatus, st.Frame, innerW-20, st.Reduced)
		if pipe != "" && lipgloss.Width(pipe) <= innerW-16 {
			// Heading truncates (full title is in the pane
			// border + breadcrumb) so flow nodes are never
			// squeezed out by a long screen title.
			headAvail := innerW - 1 - lipgloss.Width(pipe) - 2 - 3
			heading = "   " + tok.style(tok.Text, true).Render(truncate(headingText, headAvail))
			heading = padVisible(heading, innerW-1-lipgloss.Width(pipe)) +
				tok.style(tok.Accent, false).Render(pipe)
			// Flow nodes are controls, not decoration: register
			// one hit region per drawn node (phase.N, same
			// ActionID the model dispatches for keyboard/row).
			if reg != nil {
				pipeX := m.X + innerW - lipgloss.Width(pipe)
				for _, n := range nodes {
					reg.Add(fmt.Sprintf("phase:%d", n.Phase), n.Label,
						fmt.Sprintf("phase.%d", n.Phase),
						HitRect{X: pipeX + n.X, Y: m.Y + row, W: n.W, H: 1}, true)
				}
			}
		}
	}
	put(row, heading)
	row += 2 // blank row
	// Tabs, wrapping instead of dropping.
	for _, group := range shellWrapGroups(tabSegWidths(st), m.W-7) {
		x := m.X + 4
		var parts []string
		for _, i := range group {
			tab := st.Tabs[i]
			label := tab
			if i == st.ActiveTab {
				label = "▸" + tab
			}
			seg := chipText(label)
			segW := lipgloss.Width(seg)
			if reg != nil {
				reg.Add(fmt.Sprintf("tab:%d", i), tab, fmt.Sprintf("tab.%d", i),
					HitRect{X: x, Y: m.Y + row, W: segW, H: 1}, true)
			}
			style := tok.style(tok.Muted, false)
			if i == st.ActiveTab {
				style = tok.style(tok.Focus, true)
			}
			parts = append(parts, style.Render(seg))
			x += segW + 2
		}
		put(row, "   "+joinChips(parts))
		row++
	}
	// Buttons, wrapping with 2-col gap, never dropped
	// (identical alias chips deduped by visibleButtons).
	visButtons := visibleButtons(st)
	for _, group := range shellWrapGroups(buttonSegWidths(st), m.W-7) {
		x := m.X + 4
		var parts []string
		for _, i := range group {
			b := visButtons[i]
			chip, cw := RenderButtonChip(b.Label, b.Action, "", b.Enabled, x, m.Y+row, st.Hover, st.Pressed, reg)
			parts = append(parts, chip)
			x += cw + 2
		}
		put(row, "   "+joinChips(parts))
		row++
	}
	if len(st.Tabs)+len(st.Buttons) > 0 {
		row++ // blank before list
	}
	// List rows (wrapped display lines, scrolled by offset).
	vp := shellMainViewport(st, l)
	display := shellRowLines(st, m.W)
	offset := st.MainOffset
	if offset > len(display)-vp.H {
		offset = len(display) - vp.H
	}
	if offset < 0 {
		offset = 0
	}
	if len(display) == 0 {
		put(row, "     "+tok.style(tok.Muted, false).Render("no rows yet - run a hunt or press r"))
		return
	}
	for i := 0; i < vp.H && offset+i < len(display); i++ {
		dl := display[offset+i]
		y := m.Y + row + i
		if reg != nil && dl.text != "" {
			reg.Add(fmt.Sprintf("row:%d", dl.row), st.Rows[dl.row], fmt.Sprintf("row.%d", dl.row),
				HitRect{X: m.X + 4, Y: y, W: m.W - 7, H: 1}, true)
		}
		marker := "     "
		style := tok.style(tok.Text, false)
		if dl.row == st.SelectedRow {
			style = tok.style(tok.Focus, true)
			if dl.first {
				marker = "   ▸ "
			} else {
				marker = "     "
			}
		} else if dl.first {
			marker = "     "
		} else {
			marker = "     "
		}
		text := dl.text
		if dl.row == st.SelectedRow {
			// Selected row stays unchipped plain so inner
			// markdown resets cannot cancel the focus style
			// (same rule as findingRow).
			text = stripANSI(text)
		}
		put(row+i, style.Render(marker+text))
	}
}

func shellRenderInspector(st ShellState, l ShellLayout, tok ShellTokens, reg *HitRegistry, lines []string) {
	ins := l.Inspector
	put := func(row int, content string) {
		y := ins.Y + row
		if y < 0 || y >= len(lines) {
			return
		}
		lines[y] = shellPrefixCells(lines[y], ins.X) + shellBoxRow(content, ins.W, tok) + stripSuffixCells(lines[y], ins.X+ins.W)
	}
	lines[ins.Y] = shellPrefixCells(lines[ins.Y], ins.X) + shellBorderTop("INSPECTOR", ins.W, tok) + stripSuffixCells(lines[ins.Y], ins.X+ins.W)
	lines[ins.Y+ins.H-1] = shellPrefixCells(lines[ins.Y+ins.H-1], ins.X) + shellBorderBottom("", ins.W, tok) + stripSuffixCells(lines[ins.Y+ins.H-1], ins.X+ins.W)
	for r := 1; r < ins.H-1; r++ {
		put(r, "")
	}
	vp := shellInspViewport(st, l)
	mdLines := shellInspectorLines(st, l)
	offset := st.InspOffset
	if offset > len(mdLines)-vp.H {
		offset = len(mdLines) - vp.H
	}
	if offset < 0 {
		offset = 0
	}
	if len(mdLines) == 0 {
		put(1, " "+tok.style(tok.Muted, false).Render(truncate("select a row to inspect it", ins.W-4)))
		return
	}
	for i := 0; i < vp.H && offset+i < len(mdLines); i++ {
		put(1+i, mdLines[offset+i])
	}
	// Copy/open chips pinned to the last inner row.
	chipY := ins.Y + ins.H - 2
	copyChip, cw := RenderButtonChip("copy proof", "inspector.copy", "", true, ins.X+2, chipY, st.Hover, st.Pressed, reg)
	openChip, _ := RenderButtonChip("open", "inspector.open", "", true, ins.X+2+cw+2, chipY, st.Hover, st.Pressed, reg)
	put(ins.H-2, " "+copyChip+"  "+openChip)
}

// shellPrefixCells returns the first x visible cells of a
// styled line, preserving ANSI sequences and never adding an
// ellipsis (splicing a pane segment must not eat a border).
func shellPrefixCells(line string, x int) string {
	if x <= 0 {
		return ""
	}
	var b strings.Builder
	visible := 0
	inEsc := false
	for _, r := range line {
		if visible >= x && !inEsc {
			break
		}
		b.WriteRune(r)
		switch {
		case r == '\x1b':
			inEsc = true
		case inEsc && ((r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z')):
			inEsc = false
		case !inEsc:
			visible++
		}
	}
	for visible < x {
		b.WriteByte(' ')
		visible++
	}
	return b.String()
}

// stripSuffixCells returns the plain cells of line from col x
// onward (used to splice a pane segment into a frame row
// without disturbing neighbouring panes).
func stripSuffixCells(line string, x int) string {
	plain := []rune(stripANSI(line))
	if x >= len(plain) {
		return ""
	}
	if x < 0 {
		x = 0
	}
	return string(plain[x:])
}

func chipLabelW(v VerboseLevel) int { return len("[ " + v.String() + " ]") }

// sumPillW is the header width of pills incl. 2-col gaps.
func sumPillW(pills []string) int {
	n := 0
	for _, p := range pills {
		n += 2 + lipgloss.Width("["+p+"]")
	}
	return n
}

// shellInspectorLines renders inspector markdown trimmed of
// leading/trailing blank lines (glamour emits both; they read
// as misalignment against the pane title).
func shellInspectorLines(st ShellState, l ShellLayout) []string {
	if st.InspectorMD == "" || !l.ShowInspector {
		return nil
	}
	// One markdown component, indent 1 inside the box so text
	// lands at pane x=2 with the scale right gutter.
	return MarkdownComponentLines(st.InspectorMD, l.Inspector.W-2, 1)
}
