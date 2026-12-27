package tui

// Wave7-B frontend views screen (`shikari tui views`): one
// keyboard/mouse surface over a scan dir — findings detail with
// evidence, hunt timeline, hunter matrix (live refresh), theme
// switcher with preview, help overlay, Ctrl+K palette, OSC52
// copy. Read-only: it never sends requests or mutates the run.

import (
	"fmt"
	"os"
	"sort"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"shikari/core"
	"shikari/core/events"
)

var frontendTabs = []string{"findings", "timeline", "hunters", "theme", "help"}

func maxInt(a, b int) int {
	if a > b {
		return a
	}
	return b
}

type frontendTickMsg struct{}

// FrontendModel is the views screen model.
type FrontendModel struct {
	dir     string
	sum     Summary
	evs     []events.Event
	tab     int
	sel     int // finding selection
	scroll  int
	themeIx int
	tick    int
	w, h    int
	note    string
	palette bool
	palQ    string
	palSel  int
	detail  bool
	hits    *HitRegistry
	hover   string
	pressed string
	blurred bool
}

func NewFrontendModel(dir string) FrontendModel {
	m := FrontendModel{dir: dir, w: 100, h: 32, hits: &HitRegistry{}}
	cur := activePalette().Name
	for i, n := range ThemeNames {
		if n == cur {
			m.themeIx = i
		}
	}
	m.refresh()
	return m
}

func (m *FrontendModel) refresh() {
	m.sum = LoadSummary(m.dir)
	if n := len(m.findings()); m.sel >= n {
		m.sel = n - 1
		if m.sel < 0 {
			m.sel = 0
		}
		m.detail = false
	}
	if evs, err := events.ReadAll(m.dir); err == nil {
		m.evs = evs
	}
}

func (m FrontendModel) findings() []findingItem {
	var out []findingItem
	for _, it := range dashboardItems(m.sum) {
		if fi, ok := it.(findingItem); ok {
			out = append(out, fi)
		}
	}
	return out
}

func (m FrontendModel) paletteRows() []PaletteRow {
	rows := []PaletteRow{
		{"view.findings", "go to findings detail", "tab 1", true},
		{"view.timeline", "go to hunt timeline", "tab 2", true},
		{"view.hunters", "go to hunter matrix", "tab 3", true},
		{"view.theme", "theme switcher (live preview)", "tab 4", true},
		{"view.help", "help overlay", "tab 5 / ?", true},
		{"copy.finding", "copy selected finding (OSC52)", "y", len(m.findings()) > 0},
		{"copy.url", "copy selected URL (OSC52)", "Y", len(m.findings()) > 0},
		{"refresh", "refresh from disk now", "r", true},
		{"quit", "quit views", "q", true},
	}
	return FilterPaletteRows(rows, m.palQ)
}

func (m FrontendModel) Init() tea.Cmd {
	return tea.Tick(900*time.Millisecond, func(time.Time) tea.Msg { return frontendTickMsg{} })
}

func (m FrontendModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		m.w, m.h = msg.Width, msg.Height
		return m, nil
	case tea.BlurMsg:
		m.blurred = true
		return m, nil
	case tea.FocusMsg:
		was := m.blurred
		m.blurred = false
		if was {
			return m, tea.Tick(900*time.Millisecond, func(time.Time) tea.Msg { return frontendTickMsg{} })
		}
		return m, nil
	case frontendTickMsg:
		if m.blurred {
			return m, nil // disk refresh paused while unfocused
		}
		m.tick++
		if m.tick%3 == 0 {
			m.refresh() // live matrix/timeline without a keypress
		}
		return m, tea.Tick(900*time.Millisecond, func(time.Time) tea.Msg { return frontendTickMsg{} })
	case tea.MouseWheelMsg:
		if msg.Button == tea.MouseWheelDown {
			if m.scroll < 10000 {
				m.scroll++
			}
		} else if m.scroll > 0 {
			m.scroll--
		}
		return m, nil
	case tea.MouseClickMsg:
		if msg.Button != tea.MouseLeft {
			return m, nil
		}
		ensureHits(&m.hits)
		_ = m.View()
		if r, ok := m.hits.Hit(msg.X, msg.Y); ok && r.Enabled {
			m.pressed = r.Action
			return m.frontendAction(r.Action)
		}
		return m, nil
	case tea.MouseReleaseMsg:
		m.pressed = ""
		return m, nil
	case tea.MouseMotionMsg:
		ensureHits(&m.hits) // hover resolves against the last rendered frame; a full View() per motion cell was the CPU cost
		m.hover = ""
		if r, ok := m.hits.Hit(msg.X, msg.Y); ok {
			m.hover = r.Action
		}
		return m, nil
	case tea.KeyPressMsg:
		key := msg.String()
		if m.palette {
			switch key {
			case "ctrl+c":
				return m, tea.Quit
			case "esc":
				m.palette = false
			case "up":
				if m.palSel > 0 {
					m.palSel--
				} else {
					m.note = "palette: already at the first command - type to filter, enter runs, esc closes"
				}
			case "down":
				if m.palSel < len(m.paletteRows())-1 {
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
				rows := m.paletteRows()
				m.palette = false
				if m.palSel < len(rows) && rows[m.palSel].Enabled {
					return m.runPalette(rows[m.palSel].ID)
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
			return m, nil
		}
		if IsPaletteKey(key) {
			m.palette, m.palQ, m.palSel = true, "", 0
			return m, nil
		}
		switch key {
		case "q", "ctrl+c":
			return m, tea.Quit
		case "esc":
			if m.detail {
				m.detail = false
				return m, nil
			}
			return m, tea.Quit
		case "tab":
			m.tab = (m.tab + 1) % len(frontendTabs)
			m.detail = false
		case "1", "2", "3", "4", "5":
			m.tab = int(key[0] - '1')
			m.detail = false
		case "?":
			m.tab = 4
		case "r":
			m.refresh()
			m.note = "refreshed from disk"
		case "up", "k":
			if m.tab == 3 && m.themeIx > 0 {
				m.themeIx--
			} else if m.sel > 0 {
				m.sel--
			}
			if m.scroll > 0 {
				m.scroll--
			}
		case "down", "j":
			if m.tab == 3 && m.themeIx < len(ThemeNames)-1 {
				m.themeIx++
			} else if m.sel < len(m.findings())-1 {
				m.sel++
			}
			m.scroll++
		case "enter":
			if m.tab == 0 && len(m.findings()) > 0 {
				m.detail = true
				m.scroll = 0
			}
			if m.tab == 3 {
				m.note = "theme applied: " + ApplyTheme(ThemeNames[m.themeIx])
			}
		case "y", "Y":
			items := m.findings()
			if m.sel < len(items) {
				if key == "Y" {
					m.note = CopyToast + " (URL)"
					return m, CopyCmd(items[m.sel].c.URL)
				}
				m.note = CopyToast + " (finding)"
				return m, CopyCmd(FindingCopyText(items[m.sel].c, items[m.sel].status))
			}
			m.note = "nothing selected to copy"
		default:
			// NEXT32 sibling audit: invalid keys were
			// silent in views (picker FAIL 6 pattern).
			m.note = "key " + key + ": no action in views - tab/1-5 switch, up/down move, enter open/apply, ctrl+k palette, ? help, q quit"
		}
	}
	return m, nil
}

func (m FrontendModel) runPalette(id string) (tea.Model, tea.Cmd) {
	switch id {
	case "view.findings":
		m.tab = 0
	case "view.timeline":
		m.tab = 1
	case "view.hunters":
		m.tab = 2
	case "view.theme":
		m.tab = 3
	case "view.help":
		m.tab = 4
	case "refresh":
		m.refresh()
	case "quit":
		return m, tea.Quit
	case "copy.finding", "copy.url":
		items := m.findings()
		if m.sel < len(items) {
			m.note = CopyToast
			if id == "copy.url" {
				return m, CopyCmd(items[m.sel].c.URL)
			}
			return m, CopyCmd(FindingCopyText(items[m.sel].c, items[m.sel].status))
		}
	}
	return m, nil
}

// HunterCells builds matrix cells: registry hunters with
// per-hunter candidate counts; a hunter with candidates or a
// checkpoint record reads done, others not run (never invented
// running state from stale files — live running comes from the
// live screen's event rows via HunterCellsFromRows).
func (m FrontendModel) HunterCells() []HunterCell {
	reg := loadHunterRegistry()
	seen := map[string]bool{}
	var cells []HunterCell
	for _, b := range reg {
		cands := m.sum.PerHunter[b.Module] + m.sum.PerHunter[b.ID] + m.sum.PerHunter[b.Slug]
		status := "not run"
		if cands > 0 {
			status = "done"
		}
		seen[b.Module] = true
		cells = append(cells, HunterCell{ID: b.ID, Name: b.Name, Status: status, Candidates: cands})
	}
	var extra []string
	for mod := range m.sum.PerHunter {
		if !seen[mod] {
			extra = append(extra, mod)
		}
	}
	sort.Strings(extra)
	for _, mod := range extra {
		cells = append(cells, HunterCell{ID: mod, Name: "extra module", Status: "done", Candidates: m.sum.PerHunter[mod]})
	}
	return cells
}

func (m FrontendModel) View() tea.View {
	ensureHits(&m.hits)
	m.hits.Reset()
	w, h := m.w, m.h
	if w <= 0 {
		w = 100
	}
	if h <= 0 {
		h = 32
	}
	var tabs []string
	for i, t := range frontendTabs {
		label := fmt.Sprintf(" %d %s ", i+1, t)
		if i == m.tab {
			label = "[" + strings.TrimSpace(label) + "]"
		}
		tabs = append(tabs, label)
	}
	header := truncate(strings.Join(tabs, " ")+"   "+truncateMiddle(m.dir, maxInt(10, w-len(strings.Join(tabs, " "))-3)), w)
	{
		x := 0
		for i, t := range frontendTabs {
			label := tabs[i]
			m.hits.Add("tab:"+t, t, "tab:"+hitItoa(i), HitRect{X: x, Y: 0, W: len([]rune(label)), H: 1}, true)
			x += len([]rune(label)) + 1
		}
	}
	bodyH := h - 3
	var body string
	if m.palette {
		body = RenderPalette(m.paletteRows(), m.palQ, m.palSel, w, bodyH)
	} else {
		switch m.tab {
		case 0:
			items := m.findings()
			if m.detail && m.sel < len(items) {
				it := items[m.sel]
				body = RenderFindingDetail(it.c, it.status, EvidenceNotes(m.dir, it.c.ID), m.scroll, w, bodyH)
			} else if len(items) == 0 {
				body = clampFrame(MarkdownComponentLines(
					"## findings — none recorded in this dir yet\n\nconfirmed / candidate / rejected stay **labelled and separate**; run a hunt, then `r` refresh",
					w, SpaceHeadingIndent-1), w, bodyH)
			} else {
				lines := []string{InlineMarkdownLine("**"+listTitle(m.sum)+"**") + "  (enter = detail+evidence, y copy, Y copy URL)"}
				for i, it := range items {
					marker := "  "
					if i == m.sel {
						marker = "▸ "
					}
					lines = append(lines, marker+RowMarkdownLine(truncate(it.Title(), w-4)))
				}
				body = clampFrame(lines, w, bodyH)
			}
		case 1:
			body = RenderTimeline(m.evs, w, bodyH)
		case 2:
			body = RenderHunterMatrix(m.HunterCells(), m.tick, w, bodyH)
		case 3:
			body = RenderThemeSwitcher(activePalette().Name, m.themeIx, w, bodyH)
		default:
			body = RenderHelpOverlay("views", w, bodyH)
		}
	}
	// Body row regions (body starts at line 1).
	if m.palette {
		for i, r := range m.paletteRows() {
			m.hits.Add("palette:"+r.ID, r.Title, "palette:"+r.ID, HitRect{X: 0, Y: 1 + 2 + i, W: w, H: 1}, r.Enabled)
		}
	} else if m.tab == 0 && !m.detail {
		for i, it := range m.findings() {
			m.hits.Add("finding:"+it.c.ID, it.c.Title, "finding:"+hitItoa(i), HitRect{X: 0, Y: 1 + 1 + i, W: w, H: 1}, true)
		}
	} else if m.tab == 3 {
		for i, name := range ThemeNames {
			m.hits.Add("theme:"+hitItoa(i), name, "theme:"+hitItoa(i), HitRect{X: 0, Y: 1 + 1 + i, W: w, H: 1}, true)
		}
	}
	footer := RenderFooterActions([]FooterAction{
		{"tab/1-5", "views", "tab:next", true},
		{"ctrl+k", "palette", "palette", true},
		{"?", "help", "tab:4", true},
		{"y/Y", "copy", "copy", len(m.findings()) > 0},
		{"r", "refresh", "refresh", true},
		{"q", "quit", "quit", true},
	}, w, h-1, m.hover, m.pressed, m.hits)
	if m.note != "" {
		footer = truncate(m.note+"   |   "+stripANSI(footer), w)
	}
	v := tea.NewView(header + "\n" + body + "\n" + footer)
	v.AltScreen = true
	v.MouseMode = tea.MouseModeCellMotion
	v.ReportFocus = true
	return v
}

// FrontendFramesText renders every view as plain frames — the
// non-TTY fallback and the frame-capture proof path.
func FrontendFramesText(dir string, w, h int) string {
	m := NewFrontendModel(dir)
	m.w, m.h = w, h
	var b strings.Builder
	for i := range frontendTabs {
		m.tab = i
		m.detail = i == 0 && len(m.findings()) > 0
		fmt.Fprintf(&b, "=== view %s %dx%d ===\n%s\n\n", frontendTabs[i], w, h, m.View().Content)
	}
	// A labelled demo finding frame when the dir has none, so
	// evidence rendering is still inspectable headlessly.
	if len(m.findings()) == 0 {
		demo := core.Candidate{ID: "DEMO-001", Module: "demo", Title: "demo candidate (not a real finding)",
			URL: "https://example.invalid/search?q=demo", Severity: "Medium", Confidence: "Low",
			OWASP: "A03", CWE: "CWE-79", Proof: "demo proof text, redacted; candidate only, never confirmed"}
		fmt.Fprintf(&b, "=== finding detail (demo) %dx%d ===\n%s\n", w, h,
			RenderFindingDetail(demo, "candidate", "demo evidence note line", 0, w, h))
	}
	// Wave8: no frame line may overflow the requested width.
	lines := strings.Split(b.String(), "\n")
	for i, ln := range lines {
		lines[i] = truncateVisible(ln, w)
	}
	return strings.Join(lines, "\n")
}

// FrontendFrameSize resolves the non-TTY frame size from
// COLUMNS/LINES (wave8: the frame was hardcoded 100x32 and
// ignored the terminal size), clamped to a sane range.
func FrontendFrameSize() (int, int) {
	w, h := 100, 32
	if v, err := strconv.Atoi(os.Getenv("COLUMNS")); err == nil && v >= 40 && v <= 300 {
		w = v
	}
	if v, err := strconv.Atoi(os.Getenv("LINES")); err == nil && v >= 10 && v <= 120 {
		h = v
	}
	return w, h
}

// RunFrontendViews runs the views screen; non-TTY prints frames
// sized by COLUMNS/LINES (default 100x32).
func RunFrontendViews(dir string) error {
	if !IsTTY() {
		w, h := FrontendFrameSize()
		fmt.Print(FrontendFramesText(dir, w, h))
		return nil
	}
	_, err := tea.NewProgram(WrapObserver(NewFrontendModel(dir)), ProgramOptions()...).Run()
	return err
}

// frontendAction dispatches hit-region actions (tabs, footer,
// finding rows, theme rows, palette rows) with keyboard parity.
func (m FrontendModel) frontendAction(action string) (tea.Model, tea.Cmd) {
	switch {
	case action == "quit":
		return m, tea.Quit
	case action == "palette":
		m.palette, m.palQ, m.palSel = true, "", 0
	case action == "refresh":
		m.refresh()
		m.note = "refreshed from disk"
	case action == "copy":
		items := m.findings()
		if m.sel < len(items) {
			m.note = CopyToast
			return m, CopyCmd(FindingCopyText(items[m.sel].c, items[m.sel].status))
		}
	case action == "tab:next":
		m.tab = (m.tab + 1) % len(frontendTabs)
		m.detail = false
	case strings.HasPrefix(action, "tab:"):
		var idx int
		fmt.Sscanf(strings.TrimPrefix(action, "tab:"), "%d", &idx)
		if idx >= 0 && idx < len(frontendTabs) {
			m.tab = idx
			m.detail = false
		}
	case strings.HasPrefix(action, "finding:"):
		var idx int
		fmt.Sscanf(strings.TrimPrefix(action, "finding:"), "%d", &idx)
		if idx == m.sel {
			m.detail = true
		} else {
			m.sel = idx
		}
	case strings.HasPrefix(action, "theme:"):
		var idx int
		fmt.Sscanf(strings.TrimPrefix(action, "theme:"), "%d", &idx)
		if idx >= 0 && idx < len(ThemeNames) {
			m.themeIx = idx
			m.note = "theme preview: " + ThemeNames[idx] + " (enter applies)"
		}
	case strings.HasPrefix(action, "palette:"):
		id := strings.TrimPrefix(action, "palette:")
		m.palette = false
		return m.runPalette(id)
	}
	return m, nil
}
