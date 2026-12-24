// P7 session sidebar + run tabs + width breakpoints and P9
// experiments gate (cred-lane Phase 2, Batch 10; DESIGN.md
// §7.3 P7/P9, §7.4 steps 6/8).
//
// P7: run tabs are compact (RunTabCompactWidth = 5 visible
// chars per tab label when narrow), and the layout degrades by
// breakpoint: wide shows all three shell panes (NAV rail /
// main / INSPECTOR), drawer hides the inspector unless
// toggled, single-panel (<=56) lets one panel take over.
//
// P9 GRADUATED (live-hunt re-skin, 17 Dec 2026): the exact-
// design shell style is the DEFAULT live hunt — no
// experimental.yaml is needed and a missing file means ON.
// config.experimental.redesigned_tui: false remains as an
// explicit opt-out to the classic layout only; it is read
// from the BASE dir first (then the session dir), never the
// session dir alone. LiveModel reads it once at construction
// (SetRedesignedTUI in tests).
package tui

import (
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// P7 layout constants (DESIGN.md §7.3 P7, opencode layout.ts).
const (
	// SessionSidebarWidth is the session sidebar width in
	// columns (opencode: session sidebar 42).
	SessionSidebarWidth = 42
	// RunTabCompactWidth is the compact tab-label width in
	// columns (opencode: tabs compact width 5): at the narrow
	// breakpoint each tab label truncates to this many runes.
	RunTabCompactWidth = 5
	// BreakpointSinglePanel is the narrow breakpoint: at or
	// below this width one panel takes over the screen.
	BreakpointSinglePanel = 56
	// BreakpointDrawer is the drawer breakpoint (the existing
	// narrowWidth = 84): at or below it the right sidebar is a
	// drawer.
	BreakpointDrawer = 84
	// RedesignedMinWidth is the smallest terminal the
	// redesigned layout renders in: the single-panel mode
	// keeps a <=56-col terminal usable instead of showing the
	// old "too small" screen (which required 60 cols).
	RedesignedMinWidth = 40
)

// LayoutMode is the P7 spatial mode for a terminal width.
type LayoutMode int

const (
	// LayoutWide shows all three columns.
	LayoutWide LayoutMode = iota
	// LayoutDrawer hides the right sidebar unless toggled.
	LayoutDrawer
	// LayoutSinglePanel lets one panel take over the screen.
	LayoutSinglePanel
)

// String names the mode (tests / diagnostics).
func (m LayoutMode) String() string {
	switch m {
	case LayoutWide:
		return "wide"
	case LayoutDrawer:
		return "drawer"
	case LayoutSinglePanel:
		return "single-panel"
	default:
		return "unknown"
	}
}

// LayoutModeFor resolves the P7 mode for a terminal width.
func LayoutModeFor(width int) LayoutMode {
	switch {
	case width <= BreakpointSinglePanel:
		return LayoutSinglePanel
	case width <= BreakpointDrawer:
		return LayoutDrawer
	default:
		return LayoutWide
	}
}

// RunTab is one run tab (DESIGN.md §7.3 P7: one tab per
// concurrent run). Today a LiveModel owns one run, so the tab
// list has one entry; the shape grows when concurrent runs
// exist instead of being re-invented then.
type RunTab struct {
	ID     string
	Label  string
	Active bool
}

// BuildRunTabs builds the tab list for the given runs, with
// current active. Runs are named in order; an empty list
// still yields the single "live" tab.
func BuildRunTabs(current string, runs []string) []RunTab {
	if len(runs) == 0 {
		runs = []string{"live"}
	}
	if current == "" {
		current = runs[0]
	}
	out := make([]RunTab, len(runs))
	for i, r := range runs {
		out[i] = RunTab{ID: r, Label: r, Active: r == current}
	}
	return out
}

// runTabs is the LiveModel's tab list (one tab per concurrent
// run — one run today).
func (m *LiveModel) runTabs() []RunTab {
	return BuildRunTabs("live", []string{"live"})
}

// RenderRunTabs renders the tab strip at the given width: the
// active tab is marked with *, each label truncates to
// RunTabCompactWidth runes at the narrow breakpoint (full
// label, capped at 12 runes, otherwise). The line never
// exceeds width — tabs are the flexible element, not the
// terminal.
func RenderRunTabs(tabs []RunTab, width int) string {
	if width <= 0 {
		width = defaultWidth
	}
	compact := width <= BreakpointSinglePanel
	var parts []string
	for _, t := range tabs {
		label := t.Label
		max := 12
		if compact {
			max = RunTabCompactWidth
		}
		label = truncate(label, max)
		mark := " "
		if t.Active {
			mark = "*"
		}
		parts = append(parts, "["+mark+label+"]")
	}
	return truncateVisible(strings.Join(parts, " "), width)
}

// RenderSessionSidebarLines renders the session sidebar
// content for the given sessions at the sidebar width: one
// line per session (selected row marked), each line truncated
// to the sidebar width so the 42-col sidebar never overflows
// its panel.
func RenderSessionSidebarLines(entries []SessionEntry, width, selected int) []string {
	w := SessionSidebarWidth
	if width > 0 && width < w {
		w = width
	}
	lines := []string{}
	for i, e := range entries {
		marker := "  "
		if i == selected {
			marker = "▸ "
		}
		lines = append(lines, truncate(marker+e.ID+" ("+e.Status+")", w-2))
	}
	if len(entries) == 0 {
		lines = append(lines, "  no sessions yet")
	}
	return lines
}

// RenderSessionSidebar renders the sidebar as a bordered
// panel box of the given height.
func RenderSessionSidebar(entries []SessionEntry, width, selected, height int) string {
	w := SessionSidebarWidth
	if width > 0 && width < w {
		w = width
	}
	return panelBoxShell("SESSIONS", true, w, height, RenderSessionSidebarLines(entries, w, selected), len(entries))
}

// ExperimentalConfig is the former P9 gate, now graduated:
// RedesignedTUI defaults ON; only an explicit
// redesigned_tui: false opts out to the classic layout.
// Unknown keys are ignored (forward-compatible).
type ExperimentalConfig struct {
	RedesignedTUI bool
}

// RedesignedTUIEnabled reports whether the shell re-skin is
// on (the default). This is the ONLY check the TUI consults —
// there is no env-var override.
func (c ExperimentalConfig) RedesignedTUIEnabled() bool { return c.RedesignedTUI }

// ParseExperimentalConfig parses a minimal YAML file:
//
//	experimental:
//	  redesigned_tui: true
//
// A top-level `redesigned_tui:` line is also accepted. Values
// are true/false (yes/no/1/0 accepted). Comments (#) and blank
// lines are skipped. A malformed boolean for the known key is
// an error; unknown keys are ignored.
func ParseExperimentalConfig(data []byte) (ExperimentalConfig, error) {
	// Graduated default: ON unless the file explicitly says
	// redesigned_tui: false.
	cfg := ExperimentalConfig{RedesignedTUI: true}
	inSection := false
	for i, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if strings.HasSuffix(line, ":") && !strings.Contains(line, " ") {
			inSection = strings.TrimSuffix(line, ":") == "experimental"
			continue
		}
		name, value, ok := strings.Cut(line, ":")
		if !ok {
			return cfg, fmt.Errorf("experimental config: line %d: expected \"name: value\", got %q", i+1, raw)
		}
		name = strings.TrimSpace(name)
		value = strings.TrimSpace(value)
		if name != "redesigned_tui" && name != "redesigned-tui" {
			continue
		}
		// A top-level key counts; a key under a non-experimental
		// section does not.
		if !inSection && strings.HasPrefix(raw, " ") {
			continue
		}
		b, err := strconv.ParseBool(value)
		if err != nil {
			// Accept yes/no as well as true/false/1/0.
			switch strings.ToLower(value) {
			case "yes", "on":
				b = true
			case "no", "off":
				b = false
			default:
				return cfg, fmt.Errorf("experimental config: line %d: redesigned_tui: invalid boolean %q", i+1, value)
			}
		}
		cfg.RedesignedTUI = b
	}
	return cfg, nil
}

// LoadExperimentalConfig reads <dir>/config/experimental.yaml.
// A missing file is not an error — the graduated shell design
// is ON by default. A malformed file is an error, so a typo
// never silently flips the layout.
func LoadExperimentalConfig(dir string) (ExperimentalConfig, error) {
	cfg, _, err := loadExperimentalConfigFile(dir)
	return cfg, err
}

// loadExperimentalConfigFile also reports whether the file
// existed, so the live constructor can prefer the base dir's
// explicit opt-out over the session dir's.
func loadExperimentalConfigFile(dir string) (ExperimentalConfig, bool, error) {
	if dir == "" {
		dir = "."
	}
	data, err := os.ReadFile(filepath.Join(dir, "config", "experimental.yaml"))
	if err != nil {
		if os.IsNotExist(err) {
			return ExperimentalConfig{RedesignedTUI: true}, false, nil
		}
		return ExperimentalConfig{RedesignedTUI: true}, false, err
	}
	cfg, err := ParseExperimentalConfig(data)
	return cfg, true, err
}

// LoadExperimentalConfigForLive resolves the graduated gate
// for a live hunt: the BASE dir's config wins (the audit found
// the gate was read from the session dir while baseDir was in
// hand), then the session dir's, else default ON.
func LoadExperimentalConfigForLive(baseDir, dir string) (ExperimentalConfig, error) {
	if baseDir != "" {
		if cfg, exists, err := loadExperimentalConfigFile(baseDir); err != nil || exists {
			return cfg, err
		}
	}
	return LoadExperimentalConfig(dir)
}

// liveGeom is the LiveModel's layout geometry. Default (the
// graduated shell re-skin): header + crumbs/tabs + NOW +
// dashboard above the body (liveTopRows), NAV rail / main /
// INSPECTOR panes at the classic breakpoints (so click x
// regions stay where the click-map tests pin them), the
// 42-col inspector only on wide terminals (>=160, where the
// main pane keeps >=86 cols), single-panel at <=56, and ONE
// footer band below the tail (tail+1, not tail+2). The
// explicit classic opt-out keeps liveLayoutTop exactly.
func (m *LiveModel) liveGeom() layoutGeom {
	if !m.redesignedTUI {
		return liveLayoutTop(m.width, m.height, m.sidebarOpen, m.liveTopRows())
	}
	width, height := m.width, m.height
	if width <= 0 {
		width = defaultWidth
	}
	if height <= 0 {
		height = defaultHeight
	}
	g := layoutGeom{width: width, height: height}
	if width < RedesignedMinWidth || height < minLayoutHeight {
		g.tooSmall = true
		return g
	}
	g.sidebarDrawer = width < 115
	g.collapseUnfocused = height <= narrowHeight
	switch {
	case width >= 160:
		g.leftW, g.rightW = 32, SessionSidebarWidth
	case width >= 140:
		g.leftW, g.rightW = 32, 34
	case width >= 115:
		g.leftW, g.rightW = 30, rightSidebarWidth
	case width >= 95:
		g.leftW, g.rightW = leftRailWidth, rightSidebarWidth
	default:
		g.leftW, g.rightW = 26, rightSidebarWidth
	}
	if g.sidebarDrawer && !m.sidebarOpen {
		g.rightW = 0
	}
	if width <= BreakpointSinglePanel {
		// One panel takes over: the body is a single full-width
		// panel; left/center/right widths are resolved by
		// singlePanelContent for the focused panel.
		g.leftW, g.centerW, g.rightW = 0, width, 0
	} else {
		g.centerW = width - g.leftW - g.rightW
	}
	g.bodyTop = m.liveTopRows()                                // header + crumbs/tabs + NOW + dashboard
	g.bodyH = height - g.bodyTop - (tailHeightFor(height) + 1) // tail + one footer band
	if g.bodyH < 3 {
		g.bodyH = 3
	}
	return g
}

// singlePanelContent returns the focused panel's content for
// the single-panel (<=56 col) layout: the panel that has
// focus takes over the screen at full width, with the other
// panels hidden (they are one Tab away). The 3-column body is
// untouched — this only re-hosts one panel's lines.
func (m *LiveModel) singlePanelContent(g layoutGeom) (string, bool, []string) {
	gg := g
	switch m.focusedPanel() {
	case "left":
		gg.leftW = g.width
		return "NAV · PHASES/TOOLS", true, m.leftRailContent(gg)
	case "right":
		gg.rightW = g.width
		return "INSPECTOR · SESSION", true, m.sessionContent(gg)
	case "live":
		title, lines := m.liveTailContent(gg)
		return title, true, lines
	default:
		gg.centerW = g.width
		title, focused, lines := m.centerContent(gg)
		_ = focused
		return title, true, lines
	}
}
