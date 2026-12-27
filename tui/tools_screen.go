// Tools screen (F5, 3 Dec 2026): the TUI entry for `shikari tools`
// that did not exist. Minimum viable slice per the audit: a
// read-only status view over the same catalog the CLI uses, plus
// install actions — enter installs the selected tool, `a` installs
// all missing installable tools. Installs never run a tool whose
// catalog entry is missing (the CLI installer enforces that), and
// linux-only entries are shown as such, never installed.
package tui

import (
	"fmt"
	"runtime"
	"strings"

	tea "charm.land/bubbletea/v2"

	"shikari/tools"
)

// catalogToolRow is one catalog row for the Tools screen: pure data, so
// the table can be built (and tested) without touching disk.
type catalogToolRow struct {
	Name        string
	Category    string
	Binary      string
	Method      string
	Installed   bool
	Installable bool // missing AND runnable on this OS
	Note        string
}

// buildCatalogToolRows builds display rows from a catalog for the
// runtime platform. resolve reports whether the binary is installed
// (tools.Resolve in production).
func buildCatalogToolRows(cat *tools.Catalog, resolve func(binary string) bool) []catalogToolRow {
	return buildCatalogToolRowsForOS(cat, resolve, runtime.GOOS, runtime.GOARCH)
}

// buildCatalogToolRowsForOS is buildCatalogToolRows for an explicit
// platform, so the linux-only verdict is deterministic on any test
// host (the old form read the host GOOS, so a linux-only fixture row
// was "missing+installable" on a Linux host and the Windows-authored
// expectation failed there).
func buildCatalogToolRowsForOS(cat *tools.Catalog, resolve func(binary string) bool, goos, goarch string) []catalogToolRow {
	rows := make([]catalogToolRow, 0, len(cat.Tools))
	for i := range cat.Tools {
		t := &cat.Tools[i]
		r := catalogToolRow{Name: t.Name, Category: t.Category, Binary: t.Binary, Method: t.Method, Installed: resolve(t.Binary)}
		switch {
		case r.Installed:
			r.Note = "installed"
		case !t.SupportsOS(goos, goarch):
			r.Note = "linux-only"
		default:
			r.Note = "missing"
			r.Installable = true
		}
		rows = append(rows, r)
	}
	return rows
}

// ToolsScreen is the :tools dialog.
type ToolsScreen struct {
	rows       []catalogToolRow
	sel        int
	scroll     int
	note       string
	installing string // name being installed, "" when idle
	footer     DialogFooter
	geom       DialogLayoutGeometry
	rowYs      []int
}

// NewToolsScreen builds the screen from the CLI catalog.
func NewToolsScreen() *ToolsScreen {
	s := &ToolsScreen{
		footer: DialogFooter{
			Primary:   NewButtonRow(NewButton("Install selected (enter)", "install-selected"), NewButton("Install all missing (a)", "install-all")),
			Secondary: NewButtonRow(NewButton("Close", "close")),
			HintCommands: map[string]CommandID{
				"close": CmdDialogClose,
			},
		},
	}
	s.footer.ResolveHints()
	s.refresh()
	return s
}

// refresh rebuilds the rows from the catalog + installed state.
func (s *ToolsScreen) refresh() {
	cat, err := tools.DefaultCatalog()
	if err != nil {
		s.note = "cannot read the tools catalog: " + err.Error()
		s.rows = nil
		return
	}
	s.rows = buildCatalogToolRows(cat, func(binary string) bool {
		_, _, ok := tools.Resolve(binary)
		return ok
	})
	if s.sel >= len(s.rows) {
		s.sel = len(s.rows) - 1
	}
	if s.sel < 0 {
		s.sel = 0
	}
}

// Rows returns the rows (tests).
func (s *ToolsScreen) Rows() []catalogToolRow {
	out := make([]catalogToolRow, len(s.rows))
	copy(out, s.rows)
	return out
}

// Selection returns the selected index (tests).
func (s *ToolsScreen) Selection() int { return s.sel }

// Note returns the transient note line (tests).
func (s *ToolsScreen) Note() string { return s.note }

// Installing returns the name being installed, "" when idle (tests).
func (s *ToolsScreen) Installing() string { return s.installing }

// NeedsSpinner: install-in-flight animates on the spinner tick.
func (s *ToolsScreen) NeedsSpinner() bool { return s.installing != "" }

// Title is the screen title.
func (s *ToolsScreen) Title() string { return "Tools — install / status" }

// Size is the XLarge (116-col) dialog: the rows are wide.
func (s *ToolsScreen) Size() DialogSize { return DialogXLarge }

// Dismissible reports true: esc closes the screen.
func (s *ToolsScreen) Dismissible() bool { return true }

// CloseOnClickOutside reports true.
func (s *ToolsScreen) CloseOnClickOutside() bool { return true }

// toolsInstallDoneMsg carries one install outcome (or the
// install-all summary) back to the screen.
type toolsInstallDoneMsg struct {
	Detail string
	Failed bool
}

// installCmd installs one catalog tool off the UI thread.
func (s *ToolsScreen) installCmd(name string) tea.Cmd {
	if s.installing != "" {
		return nil
	}
	// Never install what is already installed or cannot run here.
	for _, r := range s.rows {
		if r.Name == name && !r.Installable {
			if r.Installed {
				s.note = name + " is already installed"
			} else {
				s.note = name + " is linux-only on this OS — install it on Linux or under WSL"
			}
			return nil
		}
	}
	s.installing = name
	s.note = "installing " + name + "…"
	return func() tea.Msg {
		res, err := tools.Install(name)
		if err != nil {
			return toolsInstallDoneMsg{Detail: "install " + name + " failed: " + err.Error(), Failed: true}
		}
		note := ""
		if res.Note != "" {
			note = " — " + res.Note
		}
		return toolsInstallDoneMsg{Detail: fmt.Sprintf("ok %s (%s): %s -> %s%s", res.Name, res.Method, res.Status, res.Path, note)}
	}
}

// installAllCmd installs every missing installable tool, in
// catalog order, off the UI thread, and reports the summary.
func (s *ToolsScreen) installAllCmd() tea.Cmd {
	if s.installing != "" {
		return nil
	}
	var names []string
	for _, r := range s.rows {
		if r.Installable {
			names = append(names, r.Name)
		}
	}
	if len(names) == 0 {
		s.note = "nothing missing to install (installable tools are all present)"
		return nil
	}
	s.installing = "all"
	s.note = fmt.Sprintf("installing %d missing tool(s)…", len(names))
	return func() tea.Msg {
		ok, failed := 0, []string{}
		for _, name := range names {
			if _, err := tools.Install(name); err != nil {
				failed = append(failed, name)
				continue
			}
			ok++
		}
		if len(failed) > 0 {
			return toolsInstallDoneMsg{Detail: fmt.Sprintf("install all: %d ok, %d failed (%s)", ok, len(failed), strings.Join(failed, ", ")), Failed: true}
		}
		return toolsInstallDoneMsg{Detail: fmt.Sprintf("install all: %d ok, 0 failed", ok)}
	}
}

// applyInstallDone consumes an install outcome and refreshes.
func (s *ToolsScreen) applyInstallDone(m toolsInstallDoneMsg) {
	s.installing = ""
	s.note = m.Detail
	s.refresh()
}

// bodyLines builds the dialog body: counts, header, rows, note.
func (s *ToolsScreen) bodyLines() []string {
	installed, missing, linuxOnly := 0, 0, 0
	for _, r := range s.rows {
		switch {
		case r.Installed:
			installed++
		case r.Installable:
			missing++
		default:
			linuxOnly++
		}
	}
	lines := []string{fmt.Sprintf("%d installed · %d missing · %d linux-only (catalog %d)", installed, missing, linuxOnly, len(s.rows)), ""}
	lines = append(lines, "  "+padTo("name", 20)+padTo("category", 16)+padTo("binary", 16)+padTo("method", 12)+"status")
	for i, r := range s.rows {
		marker := "  "
		if i == s.sel {
			marker = "▸ "
		}
		line := marker + padTo(r.Name, 20) + padTo(r.Category, 16) + padTo(r.Binary, 16) + padTo(r.Method, 12) + r.Note + ToolFeedSuffix(r.Name)
		if s.installing == r.Name {
			line += " installing…"
		}
		if i == s.sel {
			line = DefaultTheme.ActionFocused.Render(line)
		}
		lines = append(lines, line)
	}
	if s.note != "" {
		lines = append(lines, "", s.note)
	}
	lines = append(lines, "", "↑↓ move · enter install selected · a install all missing · r refresh · esc close")
	return lines
}

// View renders the screen at the given box width / max height.
func (s *ToolsScreen) View(width, height int) string {
	body := s.bodyLines()
	// Lane B: summary intro + table header as markdown;
	// row click offsets recompute from the rendered intro.
	var introLen int
	body, introLen = markdownIntroSplice(body, 1,
		PlainLinesMarkdown(body[:1]), width)
	if len(body) > introLen+1 {
		body[introLen+1] = boldTableHeader(
			tableCol{"name", 20}, tableCol{"category", 16},
			tableCol{"binary", 16}, tableCol{"method", 12},
			tableCol{"status", 0})
	}
	// Clamp scroll to the body (audit 24 Dec 2026): pgdn/wheel
	// used to grow it unbounded, leaving a pgup dead zone.
	if height > 0 {
		if max := MaxScroll(len(body), height-7); s.scroll > max {
			s.scroll = max
		}
	}
	if s.scroll < 0 {
		s.scroll = 0
	}
	s.rowYs = make([]int, len(s.rows))
	visBody := height - 6
	if height > 0 && len(body)+6 > height {
		visBody = height - 7
	}
	for i := range s.rows {
		if i < s.scroll || i-s.scroll >= visBody-3 {
			s.rowYs[i] = -1
			continue
		}
		s.rowYs[i] = 3 + introLen + 2 + i - s.scroll
	}
	layout := DialogLayout{Title: s.Title(), Body: body, Footer: s.footer, Scroll: s.scroll}
	box, geom := layout.Render(width, height)
	s.geom = geom
	return box
}

// Update handles keys and async install results.
func (s *ToolsScreen) Update(msg tea.Msg) (Dialog, tea.Cmd) {
	switch m := msg.(type) {
	case toolsInstallDoneMsg:
		s.applyInstallDone(m)
		return s, nil
	case tea.KeyPressMsg:
		switch m.String() {
		case "pgup":
			if s.scroll > 0 {
				s.scroll--
			} else {
				s.note = "pgup: already at the top - pgdn scrolls, esc close"
			}
			return s, nil
		case "pgdn", "pgdown":
			s.scroll++
			return s, nil
		case "up", "k":
			if s.sel > 0 {
				s.sel--
			} else {
				s.note = "already at the first tool row - down/j move, enter installs, esc close"
			}
			return s, nil
		case "down", "j":
			if s.sel < len(s.rows)-1 {
				s.sel++
			} else {
				s.note = "already at the last tool row - up/k move, enter installs, esc close"
			}
			return s, nil
		case "r":
			s.refresh()
			s.note = "refreshed"
			return s, nil
		case "a":
			return s, s.installAllCmd()
		case "enter":
			if s.sel >= 0 && s.sel < len(s.rows) {
				return s, s.installCmd(s.rows[s.sel].Name)
			}
			s.note = "enter: no tool row selected - up/down select, esc close"
			return s, nil
		case "tab", "shift+tab", "left", "right", " ", "space":
			footer, activated, cmd := s.footer.Update(m)
			s.footer = footer
			switch activated {
			case "close":
				return nil, nil
			case "install-selected":
				if s.sel >= 0 && s.sel < len(s.rows) {
					return s, s.installCmd(s.rows[s.sel].Name)
				}
			case "install-all":
				return s, s.installAllCmd()
			}
			return s, cmd
		default:
			// NEXT32 sibling audit: invalid keys were
			// silent here (same pattern as picker FAIL 6).
			s.note = "key " + m.String() + ": no action on tools - up/down select, enter install selected, a install all, r refresh, tab footer, esc close"
			return s, nil
		}
	}
	footer, activated, cmd := s.footer.Update(msg)
	s.footer = footer
	if activated == "close" {
		return nil, nil
	}
	if activated == "install-selected" && s.sel >= 0 && s.sel < len(s.rows) {
		return s, s.installCmd(s.rows[s.sel].Name)
	}
	if activated == "install-all" {
		return s, s.installAllCmd()
	}
	return s, cmd
}

// HandleClick selects a row (click) or activates a footer button.
func (s *ToolsScreen) HandleClick(x, y int) (Dialog, tea.Cmd, bool) {
	if s.geom.FooterRow >= 0 && y == s.geom.FooterRow {
		actions := []string{}
		for _, b := range s.footer.Primary.Buttons {
			actions = append(actions, b.Action)
		}
		for _, b := range s.footer.Secondary.Buttons {
			actions = append(actions, b.Action)
		}
		for i, rc := range s.geom.Buttons {
			if i >= len(actions) {
				break
			}
			if x >= rc.X && x < rc.X+rc.Width {
				switch actions[i] {
				case "install-selected":
					if s.sel >= 0 && s.sel < len(s.rows) {
						return s, s.installCmd(s.rows[s.sel].Name), true
					}
				case "install-all":
					return s, s.installAllCmd(), true
				case "close":
					return nil, nil, true
				}
				return s, nil, true
			}
		}
		return s, nil, true
	}
	for i, ry := range s.rowYs {
		if y == ry && i < len(s.rows) {
			s.sel = i
			return s, nil, true
		}
	}
	return s, nil, true
}

// HandleMotion updates the footer buttons' hover state.
func (s *ToolsScreen) HandleMotion(x, y int) (Dialog, tea.Cmd) {
	if s.geom.FooterRow >= 0 && y == s.geom.FooterRow {
		s.footer.Primary.HandleMotion(x - 2)
		s.footer.Secondary.HandleMotion(x - 2)
	} else {
		s.footer.Primary.HandleMotion(-1)
		s.footer.Secondary.HandleMotion(-1)
	}
	return s, nil
}

// OnClose runs when the screen leaves the stack; nothing to clean up.
func (s *ToolsScreen) OnClose() tea.Cmd { return nil }

// openToolsScreen pushes the :tools screen on the live screen.
func (m *LiveModel) openToolsScreen() {
	m.pushDialog(NewToolsScreen())
}
