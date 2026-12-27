package tui

import (
	"fmt"
	"path/filepath"
	"strings"

	"charm.land/bubbles/v2/list"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"shikari/core"
)

// findingItem adapts a Candidate to the bubbles list
// (DefaultDelegate needs Title/Description/FilterValue).
// Status is one of "CONFIRMED", "candidate", "rejected" — the
// results view NEVER mixes them without the label (plan/81): a
// candidate shown without its label reads as a finding.
type findingItem struct {
	c      core.Candidate
	status string
}

func (i findingItem) FilterValue() string { return i.c.ID + " " + i.c.Title + " " + i.c.Module }
func (i findingItem) Title() string {
	return fmt.Sprintf("[%s] [%s] %s — %s", i.status, i.c.Severity, i.c.ID, i.c.Title)
}
func (i findingItem) Description() string { return i.c.Module + " | " + i.c.URL }

// DashboardModel is the results screen: the same 3-column layout
// as the live screen (left rail: phases/tools/hunters; center:
// findings list with / filter, or a finding's detail; right
// sidebar: session). Enter opens a finding's detail, Esc goes
// back, Tab cycles panels, r refreshes, q quits.
type DashboardModel struct {
	dir          string
	sum          Summary
	list         list.Model
	width        int
	height       int
	focus        int // 0 = left rail, 1 = findings list
	detail       *core.Candidate
	detailStatus string
	sidebarOpen  bool
	crumbs       []string
	quit         bool
	// wave7-B overlays: "" | help | theme | palette
	overlay string
	themeIx int
	palQ    string
	palSel  int
	note    string
	scroll  int
	// Exact-shell re-skin default-on (dashboard_shell.go);
	// explicit redesigned_tui: false keeps classic panels.
	redesigned bool
	hits       *HitRegistry
	hover      string
	pressed    string
}

func NewDashboardModel(dir string) DashboardModel {
	sum := LoadSummary(dir)
	items := dashboardItems(sum)
	delegate := list.NewDefaultDelegate()
	l := list.New(items, delegate, 80, 20)
	l.Title = listTitle(sum)
	l.SetShowStatusBar(true)
	l.SetShowHelp(true)
	// The panel title carries the Results title (plan/86 §1),
	// so the list's own title is hidden.
	l.SetShowTitle(false)
	// Zero size: the layout defaults to the wide 120x40 geometry
	// (a fixed 80x24 here would trip the narrow-terminal drawer
	// and truncate the findings table).
	// Shell gate: session dir first, then its parent (the
	// base dir a live hunt read) — default ON either way.
	cfg, err := LoadExperimentalConfigForLive(filepath.Dir(dir), dir)
	redesigned := err != nil || cfg.RedesignedTUIEnabled()
	return DashboardModel{dir: dir, sum: sum, list: l, sidebarOpen: true, crumbs: []string{"results"}, hits: &HitRegistry{}, redesigned: redesigned}
}

func listTitle(sum Summary) string {
	// NEXT27-FE: Candidates = unconfirmed partition, never
	// the universe double-counting confirmed/rejected.
	return fmt.Sprintf("Results — Confirmed (%d) · Candidates (%d) · Rejected (%d)",
		len(sum.Findings), sum.CandidatesUnconfirmed, len(sum.RejectedArr))
}

// dashboardItems lists confirmed findings first, then
// unconfirmed candidates, then rejected rows — each labelled,
// never mixed, never double-listed (plan/81 + NEXT27-FE:
// candidates.json is the universe, confirmed/rejected are
// subsets of it).
func dashboardItems(sum Summary) []list.Item {
	decided := map[string]bool{}
	for _, c := range sum.Findings {
		decided[c.ID] = true
	}
	for _, r := range sum.RejectedArr {
		decided[r.ID] = true
	}
	items := make([]list.Item, 0, len(sum.Findings)+sum.CandidatesUnconfirmed+len(sum.RejectedArr))
	for _, c := range sum.Findings {
		items = append(items, findingItem{c: c, status: "CONFIRMED"})
	}
	for _, c := range sum.CandidatesArr {
		if decided[c.ID] {
			continue
		}
		items = append(items, findingItem{c: c, status: "candidate"})
	}
	for _, r := range sum.RejectedArr {
		items = append(items, findingItem{
			c:      core.Candidate{ID: r.ID, Title: "rejected — " + r.Reason},
			status: "rejected",
		})
	}
	return items
}

func (m DashboardModel) refresh() DashboardModel {
	m.sum = LoadSummary(m.dir)
	m.list.Title = listTitle(m.sum)
	m.list.SetItems(dashboardItems(m.sum))
	return m
}

func (m DashboardModel) Init() tea.Cmd { return nil }

func (m DashboardModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		prevW := m.width
		m.width, m.height = msg.Width, msg.Height
		if prevW == 0 || (prevW <= narrowWidth) != (msg.Width <= narrowWidth) {
			m.sidebarOpen = msg.Width > narrowWidth
		}
		m.list.SetSize(m.width, m.height)
		return m, nil
	case tea.MouseClickMsg, tea.MouseReleaseMsg, tea.MouseMotionMsg, tea.MouseWheelMsg:
		if nm, cmd, handled := m.dashboardMouse(msg); handled {
			return nm, cmd
		}
		return m, nil
	case tea.KeyPressMsg:
		// While the findings list filter is being typed,
		// printable keys (q, r, T, y...) are filter text,
		// not commands - q used to quit mid-filter.
		if m.detail == nil && m.overlay == "" && m.list.FilterState() == list.Filtering {
			var cmd tea.Cmd
			m.list, cmd = m.list.Update(msg)
			return m, cmd
		}
		if m.overlay != "" {
			return m.dashboardOverlayKey(msg.String())
		}
		if IsPaletteKey(msg.String()) {
			m.overlay, m.palQ, m.palSel = "palette", "", 0
			return m, nil
		}
		switch msg.String() {
		case "?":
			m.overlay = "help"
			return m, nil
		case "T":
			m.overlay = "theme"
			return m, nil
		case "y", "Y":
			if sel, ok := m.list.SelectedItem().(findingItem); ok {
				m.note = CopyToast
				if msg.String() == "Y" {
					return m, CopyCmd(sel.c.URL)
				}
				return m, CopyCmd(FindingCopyText(sel.c, sel.status))
			}
			m.note = "nothing selected to copy"
			return m, nil
		case "q", "ctrl+c":
			m.quit = true
			return m, tea.Quit
		case "tab":
			m.focus = (m.focus + 1) % 2
			m.note = "focus: " + []string{"[1] Stats panel", "[2] Findings panel"}[m.focus] + " (tab switches)"
			return m, nil
		case "1":
			if m.focus == 0 {
				m.note = "already on [1] Stats panel — 2/tab for Findings, q quit"
			} else {
				m.focus = 0
				m.note = "focus: [1] Stats panel (2/tab for Findings)"
			}
			return m, nil
		case "2":
			if m.focus == 1 {
				m.note = "already on [2] Findings panel — 1/tab for Stats, q quit"
			} else {
				m.focus = 1
				m.note = "focus: [2] Findings panel (1/tab for Stats)"
			}
			return m, nil
		case "s":
			// Sidebar drawer toggle; in wide mode the sidebar
			// is always visible, so the key is a no-op there.
			if g := m.dashboardGeom(); g.sidebarDrawer {
				m.sidebarOpen = !m.sidebarOpen
			} else {
				m.note = "s: sidebar is always visible at this width — tab switches panels"
			}
			return m, nil
		case "r":
			if m.detail == nil {
				m = m.refresh()
				m.note = "refreshed from disk"
			} else {
				m.note = "r: refresh is unavailable in detail — esc back, then r refreshes"
			}
			return m, nil
		case "esc":
			if m.detail != nil {
				m.detail = nil
				m.crumbs = []string{"results"}
			} else {
				m.note = "esc: already at the results list — q quits, tab switches panels"
			}
			return m, nil
		case "enter":
			if m.detail == nil {
				if sel, ok := m.list.SelectedItem().(findingItem); ok {
					c := sel.c
					m.detail = &c
					m.detailStatus = sel.status
					m.scroll = 0 // never inherit a stale offset
					m.crumbs = []string{"results", c.ID}
				} else {
					m.note = "enter: nothing selected to open — no findings in this run"
				}
			} else {
				m.note = "enter: already in detail — esc back to the results list"
			}
			return m, nil
		case "down", "j":
			if m.detail != nil {
				m.scroll++
				return m, nil
			}
		case "up", "k":
			if m.detail != nil {
				if m.scroll > 0 {
					m.scroll--
				}
				return m, nil
			}
		case "pgdn", "pgdown":
			if m.detail != nil {
				m.scroll += 10
				return m, nil
			}
		case "pgup":
			if m.detail != nil {
				m.scroll -= 10
				if m.scroll < 0 {
					m.scroll = 0
				}
				return m, nil
			}
		case "home":
			if m.detail != nil {
				m.scroll = 0
				return m, nil
			}
		}
	}
	if m.detail == nil {
		if km, ok := msg.(tea.KeyPressMsg); ok {
			switch km.String() {
			case "down", "j", "up", "k", "pgdn", "pgdown", "pgup", "home", "end", "g", "G", "/", "esc":
				before := m.list.Index()
				var cmd tea.Cmd
				m.list, cmd = m.list.Update(msg)
				if m.list.Index() == before && km.String() != "/" {
					if km.String() == "up" || km.String() == "k" || km.String() == "home" || km.String() == "g" {
						m.note = "already at the top row here — down moves, tab next panel, ? help"
					} else {
						m.note = "already at the bottom row here — up moves, tab next panel, ? help"
					}
				}
				return m, cmd
			default:
				m.note = "key " + km.String() + ": no action here — ? help, ctrl+k palette, r refresh, q quit"
				return m, nil
			}
		}
		var cmd tea.Cmd
		m.list, cmd = m.list.Update(msg)
		return m, cmd
	}
	if km, ok := msg.(tea.KeyPressMsg); ok {
		m.note = "key " + km.String() + ": no action in detail — esc back, ? help, q quit"
	}
	return m, nil
}

// dashboardRailLines is the results screen's left rail: the phase
// checklist, the tools that ran (checkpoint record), and the
// per-hunter candidate counts.
func (m DashboardModel) dashboardRailLines() []string {
	lines := phaseLinesFor(m.sum, m.dir)
	lines = append(lines, "tools that ran:")
	for _, it := range checkpointToolItems(m.sum.Checkpoints, m.sum.RunDead) {
		lines = append(lines, "  "+toolRowLine(it))
	}
	if len(m.sum.PerHunter) > 0 {
		lines = append(lines, "per-hunter candidates:")
		for _, line := range m.sum.SortedHunterCounts() {
			lines = append(lines, line)
		}
	}
	// Lane B: row markdown emphasis, width/clicks unchanged.
	for i := range lines {
		lines[i] = RowMarkdownLine(lines[i])
	}
	return lines
}

// dashboardSessionLines is the results screen's right sidebar.
func (m DashboardModel) dashboardSessionLines() []string {
	s := m.sum
	var lines []string
	target := s.Target
	if target == "" {
		target = m.dir
	}
	lines = append(lines, "Target   "+target)
	// Short lines, as in the live sidebar: the sidebar is 30
	// cols, so one long counts line would truncate mid-number.
	lines = append(lines, fmt.Sprintf("endpoints: %d   candidates: %d", s.Endpoints, s.Candidates))
	lines = append(lines, fmt.Sprintf("confirmed: %d   rejected: %d", s.Confirmed, s.Rejected))
	lines = append(lines, fmt.Sprintf("params %d · forms %d · roles %d", s.Params, s.Forms, s.RolesMeasured))
	lines = append(lines, fmt.Sprintf("graph: %d nodes, %d edges", s.GraphNodes, s.GraphEdges))
	lines = append(lines, fmt.Sprintf("tools run: %d, missing: %d", s.ToolsRun, s.ToolsMissing))
	lines = append(lines, "payable: 0 claimed (confirmed != payable)")
	if s.RunDead {
		lines = append(lines, fmt.Sprintf("INTERRUPTED: hunt pid %d died mid-run", s.RunDeadPID))
		lines = append(lines, "partial results only - nothing is running")
		lines = append(lines, "resume: shikari resume --run <dir> --safe")
	}
	if s.AutoTargets >= 0 {
		lines = append(lines, fmt.Sprintf("auto: %d target(s), %d done, %d failed", s.AutoTargets, s.AutoDone, s.AutoFailed))
	}
	if len(s.Checkpoints) > 0 {
		last := s.Checkpoints[len(s.Checkpoints)-1]
		status := last.Status
		if status == "running" && s.RunDead {
			status = "interrupted (never closed)"
		}
		lines = append(lines, fmt.Sprintf("last checkpoint: %s/%s %s", last.Step, last.Item, status))
	}
	if s.CoverageNote != "" {
		lines = append(lines, "coverage: "+s.CoverageNote)
	}
	for i := range lines {
		lines[i] = RowMarkdownLine(lines[i])
	}
	return lines
}

// dashboardHeaderLine is the results screen's header row.
func (m DashboardModel) dashboardHeaderLine() string {
	target := m.sum.Target
	if target == "" {
		target = m.dir
	}
	if m.dashboardShell() {
		// Shell dedupe: panel chips live in the summary
		// strip, the header carries brand/target/session.
		return fmt.Sprintf("SHIKARI — target: %s — RESULTS — session %s",
			truncateMiddle(target, 34), filepath.Base(m.dir))
	}
	return fmt.Sprintf("SHIKARI — target: %s — session %s — [1]Stats [2]Findings",
		target, filepath.Base(m.dir))
}

// dashboardFooterLine is the results screen's options line,
// generated from the focused panel's real keybindings.
func (m DashboardModel) dashboardFooterLine() string {
	if m.note != "" {
		return m.note
	}
	if m.detail != nil {
		return "[esc] back   [y] copy finding   [Y] copy URL   [?] help   [ctrl+k] palette   [q] quit"
	}
	return "[tab] panels   [enter] detail   [/] filter   [y/Y] copy   [?] help   [T] theme   [ctrl+k] palette   [r] refresh   [q] quit"
}

// dashboardOverlayKey drives help/theme/palette overlays.
func (m DashboardModel) dashboardOverlayKey(key string) (tea.Model, tea.Cmd) {
	if key == "ctrl+c" {
		// Never swallow ctrl+c in an overlay (dead key).
		m.quit = true
		return m, tea.Quit
	}
	switch m.overlay {
	case "help":
		if key == "esc" || key == "?" || key == "q" {
			m.overlay = ""
		} else {
			m.note = "key " + key + ": help is read-only here - esc/?/q back to results"
		}
	case "theme":
		switch key {
		case "esc", "T":
			m.overlay = ""
		case "up", "k":
			if m.themeIx > 0 {
				m.themeIx--
			} else {
				m.note = "theme: already at the first theme - down/j move, enter applies, esc back"
			}
		case "down", "j":
			if m.themeIx < len(ThemeNames)-1 {
				m.themeIx++
			} else {
				m.note = "theme: already at the last theme - up/k move, enter applies, esc back"
			}
		case "enter":
			m.note = "theme applied: " + ApplyTheme(ThemeNames[m.themeIx])
			m.overlay = ""
		default:
			m.note = "key " + key + ": no action in theme picker - up/down preview, enter applies, esc/T back"
		}
	case "palette":
		rows := FilterPaletteRows([]PaletteRow{
			{ID: "help", Title: "help overlay", Hint: "?", Enabled: true},
			{ID: "theme", Title: "theme switcher (live preview)", Hint: "T", Enabled: true},
			{ID: "copy", Title: "copy selected finding (OSC52)", Hint: "y", Enabled: m.list.SelectedItem() != nil},
			{ID: "copyurl", Title: "copy selected URL (OSC52)", Hint: "Y", Enabled: m.list.SelectedItem() != nil},
			{ID: "refresh", Title: "refresh results", Hint: "r", Enabled: true},
			{ID: "quit", Title: "quit dashboard", Hint: "q", Enabled: true},
		}, m.palQ)
		switch key {
		case "esc":
			m.overlay = ""
		case "up":
			if m.palSel > 0 {
				m.palSel--
			} else {
				m.note = "palette: already at the first command - type to filter, enter runs, esc closes"
			}
		case "down":
			if m.palSel < len(rows)-1 {
				m.palSel++
			} else {
				m.note = "palette: already at the last command - enter runs it, esc closes"
			}
		case "backspace":
			if r := []rune(m.palQ); len(r) > 0 {
				m.palQ = string(r[:len(r)-1])
			}
			m.palSel = 0
		case "enter":
			m.overlay = ""
			if m.palSel < len(rows) && rows[m.palSel].Enabled {
				switch rows[m.palSel].ID {
				case "help":
					m.overlay = "help"
				case "theme":
					m.overlay = "theme"
				case "refresh":
					m = m.refresh()
				case "quit":
					m.quit = true
					return m, tea.Quit
				case "copy", "copyurl":
					if sel, ok := m.list.SelectedItem().(findingItem); ok {
						m.note = CopyToast
						if rows[m.palSel].ID == "copyurl" {
							return m, CopyCmd(sel.c.URL)
						}
						return m, CopyCmd(FindingCopyText(sel.c, sel.status))
					}
				}
			}
		default:
			if key == "space" {
				key = " "
			}
			if len([]rune(key)) == 1 {
				m.palQ += key
				m.palSel = 0
			} else {
				m.note = "key " + key + ": palette is type to filter / up/down select / enter run / esc close"
			}
		}
	}
	return m, nil
}

func (m DashboardModel) detailBlock() string {
	// Wave7-B: status-first detail + wrapped evidence rendering.
	w := m.width
	if w <= 0 {
		w = 100
	}
	h := m.height
	if h <= 0 {
		h = 32
	}
	return RenderFindingDetail(*m.detail, m.detailStatus, EvidenceNotes(m.dir, m.detail.ID), m.scroll, w-34, h-6)
}

func (m DashboardModel) View() tea.View {
	ensureHits(&m.hits)
	m.hits.Reset()
	g := m.dashboardGeom()
	if g.tooSmall {
		v := tea.NewView(tooSmallView(m.width, m.height))
		v.AltScreen = true
		v.MouseMode = tea.MouseModeCellMotion
		v.ReportFocus = true
		return v
	}
	if m.overlay != "" {
		var body string
		switch m.overlay {
		case "help":
			body = RenderHelpOverlay("dashboard", g.width, g.height-2)
		case "theme":
			body = RenderThemeSwitcher(activePalette().Name, m.themeIx, g.width, g.height-2)
		case "palette":
			body = RenderPalette(FilterPaletteRows([]PaletteRow{
				{ID: "help", Title: "help overlay", Hint: "?", Enabled: true},
				{ID: "theme", Title: "theme switcher (live preview)", Hint: "T", Enabled: true},
				{ID: "copy", Title: "copy selected finding (OSC52)", Hint: "y", Enabled: m.list.SelectedItem() != nil},
				{ID: "copyurl", Title: "copy selected URL (OSC52)", Hint: "Y", Enabled: m.list.SelectedItem() != nil},
				{ID: "refresh", Title: "refresh results", Hint: "r", Enabled: true},
				{ID: "quit", Title: "quit dashboard", Hint: "q", Enabled: true},
			}, m.palQ), m.palQ, m.palSel, g.width, g.height-2)
		}
		// Overlay rows are clickable: palette rows start at
		// line 2, theme rows at line 1 of the overlay body.
		switch m.overlay {
		case "palette":
			rows := FilterPaletteRows([]PaletteRow{
				{ID: "help", Title: "help overlay", Hint: "?", Enabled: true},
				{ID: "theme", Title: "theme switcher (live preview)", Hint: "T", Enabled: true},
				{ID: "copy", Title: "copy selected finding (OSC52)", Hint: "y", Enabled: m.list.SelectedItem() != nil},
				{ID: "copyurl", Title: "copy selected URL (OSC52)", Hint: "Y", Enabled: m.list.SelectedItem() != nil},
				{ID: "refresh", Title: "refresh results", Hint: "r", Enabled: true},
				{ID: "quit", Title: "quit dashboard", Hint: "q", Enabled: true},
			}, m.palQ)
			for i, r := range rows {
				m.hits.Add("palette:"+r.ID, r.Title, "palette:"+r.ID, HitRect{X: 0, Y: 2 + i, W: g.width, H: 1}, r.Enabled)
			}
		case "theme":
			for i, name := range ThemeNames {
				m.hits.Add("theme:"+hitItoa(i), name, "theme:"+hitItoa(i), HitRect{X: 0, Y: 1 + i, W: g.width, H: 1}, true)
			}
		}
		footer := RenderFooterActions(m.dashboardFooterActions(), g.width, g.height-1, m.hover, m.pressed, m.hits)
		if m.note != "" {
			footer = dimStyle.Render(truncate(m.note, g.width))
		}
		v := tea.NewView(body + "\n" + footer)
		v.AltScreen = true
		v.MouseMode = tea.MouseModeCellMotion
		v.ReportFocus = true
		return v
	}
	header := truncate(m.dashboardHeaderLine(), g.width)
	crumbs := crumbsRow(m.crumbs, g.width)
	shell := m.dashboardShell()
	leftFocused := m.focus == 0 && m.detail == nil
	leftLines := m.dashboardRailLines()
	if g.collapseUnfocused && !leftFocused {
		leftLines = nil
	}
	centerFocused := m.focus == 1 || m.detail != nil
	var centerTitle string
	var centerLines []string
	centerTotal := 0
	if m.detail != nil {
		centerTitle = "▸ finding: " + m.detail.ID
		if shell {
			centerTitle = "MAIN · FINDING " + m.detail.ID + " [" + m.detailStatus + "]"
		}
		centerLines = strings.Split(strings.TrimRight(m.detailBlock(), "\n"), "\n")
		centerTotal = len(centerLines)
	} else if shell && len(dashboardItems(m.sum)) == 0 {
		centerTitle = "MAIN · FINDINGS"
		// Lane B: honest empty state as markdown.
		centerLines = MarkdownComponentLines(
			PlainLinesMarkdown(m.dashboardEmptyLines()), g.centerW-2, SpaceHeadingIndent-1)
		centerTotal = len(centerLines)
	} else {
		centerTitle = listTitle(m.sum)
		if shell {
			centerTitle = "MAIN · FINDINGS"
		}
		m.list.SetSize(g.centerW-2, g.bodyH-3)
		centerLines = strings.Split(strings.TrimRight(m.list.View(), "\n"), "\n")
		centerTotal = len(dashboardItems(m.sum))*2 + 2
		if centerTotal < len(centerLines) {
			centerTotal = len(centerLines)
		}
	}
	single := shell && g.leftW == 0
	var body string
	if single {
		// <=56 cols: the focused panel takes the screen.
		if leftFocused {
			body = panelBoxShell("NAV · PHASES/TOOLS", true, g.width, g.bodyH, leftLines, len(m.dashboardRailLines()))
		} else {
			body = panelBoxShell(centerTitle, true, g.width, g.bodyH, centerLines, centerTotal)
		}
	} else if shell {
		leftBox := panelBoxShell("NAV · PHASES/TOOLS", leftFocused, g.leftW, g.bodyH, leftLines, len(m.dashboardRailLines()))
		centerBox := panelBoxShell(centerTitle, centerFocused, g.centerW, g.bodyH, centerLines, centerTotal)
		parts := []string{leftBox, centerBox}
		if g.rightW > 0 {
			sess := m.dashboardSessionLines()
			parts = append(parts, panelBoxShell("INSPECTOR · SESSION", false, g.rightW, g.bodyH, sess, len(sess)))
		}
		body = lipgloss.JoinHorizontal(lipgloss.Top, parts...)
	} else {
		leftBox := panelBox("PHASES/TOOLS", leftFocused, g.leftW, g.bodyH, leftLines)
		centerBox := panelBox(centerTitle, centerFocused, g.centerW, g.bodyH, centerLines)
		parts := []string{leftBox, centerBox}
		if g.rightW > 0 {
			parts = append(parts, panelBox("SESSION", false, g.rightW, g.bodyH, m.dashboardSessionLines()))
		}
		body = lipgloss.JoinHorizontal(lipgloss.Top, parts...)
	}
	// Hit regions from the rendered frame: panels, finding
	// rows (located by ID in center lines), sidebar, header tabs.
	if single {
		m.hits.Add("panel:center", "findings", "focus-center", HitRect{X: 0, Y: g.bodyTop, W: g.width, H: g.bodyH}, true)
	} else {
		m.hits.Add("panel:left", "phases/tools", "focus-left", HitRect{X: 0, Y: g.bodyTop, W: g.leftW, H: g.bodyH}, true)
		m.hits.Add("panel:center", "findings", "focus-center", HitRect{X: g.leftW, Y: g.bodyTop, W: g.centerW, H: g.bodyH}, true)
	}
	if g.rightW > 0 {
		m.hits.Add("sidebar:session", "session", "sidebar:session", HitRect{X: g.leftW + g.centerW, Y: g.bodyTop, W: g.rightW, H: g.bodyH}, true)
	}
	if m.detail == nil {
		for _, it := range m.list.VisibleItems() {
			fi, ok := it.(findingItem)
			if !ok {
				continue
			}
			for li, ln := range centerLines {
				if strings.Contains(stripANSI(ln), fi.c.ID) {
					rowOff := 2 // classic: border + title row
					if shell {
						rowOff = 1 // shell: title in the border
					}
					m.hits.Add("finding:"+fi.c.ID, fi.c.Title, "finding:"+fi.c.ID,
						HitRect{X: g.leftW + 1, Y: g.bodyTop + rowOff + li, W: g.centerW - 2, H: 2}, true)
					break
				}
			}
		}
	}
	strip := ""
	if shell {
		strip = m.dashboardSummaryStrip(g.width)
	}
	for _, chip := range []struct{ id, label, action, tok string }{
		{"header:stats", "stats", "focus-left", "[1]Stats"},
		{"header:findings", "findings", "focus-center", "[2]Findings"},
	} {
		if ix := strings.Index(header, chip.tok); ix >= 0 {
			m.hits.Add(chip.id, chip.label, chip.action, HitRect{X: ix, Y: 0, W: len(chip.tok), H: 1}, true)
		} else if ix := strings.Index(strip, chip.tok); ix >= 0 {
			// Chips sit on the last strip row (row 2 wide,
			// row 3 when the strip wraps narrow, NEXT23);
			// x is measured within that row.
			row := strings.Count(strip[:ix], "\n")
			x := ix
			if nl := strings.LastIndex(strip[:ix], "\n"); nl >= 0 {
				x = ix - nl - 1
			}
			m.hits.Add(chip.id, chip.label, chip.action, HitRect{X: x, Y: 2 + row, W: len(chip.tok), H: 1}, true)
		}
	}
	footer := RenderFooterActions(m.dashboardFooterActions(), g.width, g.height-1, m.hover, m.pressed, m.hits)
	if m.note != "" {
		footer = dimStyle.Render(truncate(m.note, g.width))
	}
	var content string
	if shell {
		content = lipgloss.JoinVertical(lipgloss.Left, header,
			m.dashboardCrumbsTab(g.width), strip, body, footer)
	} else {
		content = lipgloss.JoinVertical(lipgloss.Left, header, crumbs, body, footer)
	}
	v := tea.NewView(content)
	v.AltScreen = true
	v.MouseMode = tea.MouseModeCellMotion
	v.ReportFocus = true
	return v
}
