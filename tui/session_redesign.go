package tui

// Session screen redesign (D1/D2/D4): numbered clickable
// sidebar, clickable footer action bar, command palette
// (ctrl+k/ctrl+p), / search filter, T theme preview, markdown
// help + inspector. MouseMode CellMotion is ON for this screen
// (it was missing — the first screen's clicks were dead).
// Destructive delete still confirms by keyboard only.

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

func (m SessionModel) visibleEntries() []SessionEntry {
	q := strings.ToLower(strings.TrimSpace(m.searchQ))
	if q == "" {
		return m.entries
	}
	var out []SessionEntry
	for _, e := range m.entries {
		if strings.Contains(strings.ToLower(e.Target+" "+e.ID+" "+e.Status), q) {
			out = append(out, e)
		}
	}
	return out
}

func (m SessionModel) sessionPaletteRows() []PaletteRow {
	return FilterPaletteRows([]PaletteRow{
		{ID: "new", Title: "new session", Hint: "n", Enabled: true},
		{ID: "open", Title: "open selected session", Hint: "enter", Enabled: true},
		{ID: "setup", Title: "guided setup wizard", Hint: "s", Enabled: true},
		{ID: "keys", Title: "API keys", Hint: "K", Enabled: true},
		{ID: "search", Title: "search sessions", Hint: "/", Enabled: true},
		{ID: "theme", Title: "theme switcher (live preview)", Hint: "T", Enabled: true},
		{ID: "help", Title: "help (markdown)", Hint: "?", Enabled: true},
		{ID: "quit", Title: "quit", Hint: "q", Enabled: true},
	}, m.palQ)
}

// sessionAction dispatches a hit-region / palette action id.
// Keyboard parity: every action here has a key.
func (m SessionModel) sessionAction(action string) (tea.Model, tea.Cmd) {
	switch {
	case action == "new" || action == "sidebar:new":
		m.choice = SessionChoice{Kind: "new"}
		return m, tea.Quit
	case action == "setup" || action == "sidebar:setup":
		m.choice = SessionChoice{Kind: "setup"}
		return m, tea.Quit
	case action == "keys" || action == "sidebar:keys":
		m.choice = SessionChoice{Kind: "keys"}
		return m, tea.Quit
	case action == "quit" || action == "sidebar:quit":
		m.quit = true
		m.choice = SessionChoice{Kind: "quit"}
		return m, tea.Quit
	case action == "theme" || action == "sidebar:theme":
		m.overlay = "theme"
		return m, nil
	case action == "help" || action == "sidebar:help":
		m.overlay = "help-md"
		return m, nil
	case action == "palette":
		m.overlay, m.palQ, m.palSel = "palette", "", 0
		return m, nil
	case action == "search":
		m.search = true
		m.overlay = ""
		return m, nil
	case action == "sidebar:sessions":
		m.overlay = ""
		return m, nil
	case action == "open":
		return m.sessionOpen()
	case strings.HasPrefix(action, "row:"):
		var idx int
		fmt.Sscanf(strings.TrimPrefix(action, "row:"), "%d", &idx)
		if idx == m.cursor {
			return m.sessionOpen() // second click on selected row opens
		}
		m.cursor = idx
		return m, nil
	case strings.HasPrefix(action, "palette:"):
		m.overlay = ""
		return m.sessionAction(strings.TrimPrefix(action, "palette:"))
	case strings.HasPrefix(action, "theme:"):
		var idx int
		fmt.Sscanf(strings.TrimPrefix(action, "theme:"), "%d", &idx)
		if idx >= 0 && idx < len(ThemeNames) {
			if m.themePreviewIx == idx {
				// Second click applies, as the preview
				// note promises (it used to re-preview
				// forever — a dead click).
				m.themeIx = idx
				return m.sessionAction("theme-apply")
			}
			m.themeIx = idx
			m.themePreviewIx = idx
			m.note = "theme preview: " + ThemeNames[idx] + " (enter/click again applies)"
		}
		return m, nil
	case action == "theme-apply":
		m.note = "theme applied: " + ApplyTheme(ThemeNames[m.themeIx])
		m.overlay = ""
		m.themePreviewIx = -1
		return m, nil
	case action == "cancel":
		m.confirm = ""
		m.overlay = ""
		m.note = "cancelled"
		return m, nil
	}
	return m, nil
}

func (m SessionModel) sessionOpen() (tea.Model, tea.Cmd) {
	vis := m.visibleEntries()
	if m.cursor == 0 || len(vis) == 0 {
		m.choice = SessionChoice{Kind: "new"}
		return m, tea.Quit
	}
	if m.cursor-1 < len(vis) {
		e := vis[m.cursor-1]
		m.choice = SessionChoice{Kind: "resume", Entry: &e}
		return m, tea.Quit
	}
	return m, nil
}

// sessionOverlayKey handles palette/theme/help/search input.
// Returns handled=false to fall through to normal keys.
func (m SessionModel) sessionOverlayKey(key string) (SessionModel, tea.Cmd, bool) {
	// ctrl+c quits from every overlay/search state — it used
	// to be swallowed by the overlay handlers (dead key).
	if key == "ctrl+c" && (m.search || m.overlay != "") {
		m.quit = true
		m.choice = SessionChoice{Kind: "quit"}
		return m, tea.Quit, true
	}
	if m.search {
		switch key {
		case "esc":
			m.search, m.searchQ, m.cursor = false, "", 0
		case "enter":
			m.search = false
		case "backspace":
			if len(m.searchQ) > 0 {
				r := []rune(m.searchQ)
				m.searchQ = string(r[:len(r)-1])
			}
			m.cursor = 0
		case "down":
			if m.cursor < len(m.visibleEntries()) {
				m.cursor++
			} else {
				m.note = "search: already at the last match - enter keeps the filter, esc clears"
			}
		case "up":
			if m.cursor > 0 {
				m.cursor--
			} else {
				m.note = "search: already at the first match - type to filter, esc clears"
			}
		default:
			if key == "space" {
				key = " "
			}
			if len([]rune(key)) == 1 {
				m.searchQ += key
				m.cursor = 0
			} else {
				m.note = "key " + key + ": search is type to filter / up/down select / enter keep / esc clear"
			}
		}
		return m, nil, true
	}
	switch m.overlay {
	case "palette":
		rows := m.sessionPaletteRows()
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
			if len(m.palQ) > 0 {
				r := []rune(m.palQ)
				m.palQ = string(r[:len(r)-1])
			}
			m.palSel = 0
		case "enter":
			if m.palSel < len(rows) && rows[m.palSel].Enabled {
				m.overlay = ""
				nm, cmd := m.sessionAction(rows[m.palSel].ID)
				return nm.(SessionModel), cmd, true
			}
			m.note = "palette: nothing runnable selected - backspace clears the filter, esc closes"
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
		return m, nil, true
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
			nm, cmd := m.sessionAction("theme-apply")
			return nm.(SessionModel), cmd, true
		default:
			m.note = "key " + key + ": no action in theme picker - up/down preview, enter applies, esc/T back"
		}
		return m, nil, true
	case "help-md":
		if key == "esc" || key == "?" || key == "q" {
			m.overlay = ""
		} else {
			m.note = "key " + key + ": help is read-only here - esc/?/q back to the picker"
		}
		return m, nil, true
	}
	if IsPaletteKey(key) {
		m.overlay, m.palQ, m.palSel = "palette", "", 0
		return m, nil, true
	}
	switch key {
	case "/":
		m.search = true
		return m, nil, true
	case "T":
		m.overlay = "theme"
		return m, nil, true
	case "1", "2", "3", "4", "5", "6":
		actions := []string{"sidebar:sessions", "new", "setup", "keys", "theme", "help"}
		nm, cmd := m.sessionAction(actions[key[0]-'1'])
		return nm.(SessionModel), cmd, true
	}
	return m, nil, false
}

func (m SessionModel) sessionView() tea.View {
	ensureHits(&m.hits)
	m.hits.Reset()
	p := activePalette()
	w, h := m.width, m.height
	if w <= 0 {
		w = defaultWidth
	}
	if h <= 0 {
		h = defaultHeight
	}
	vis := m.visibleEntries()
	if m.cursor > len(vis) {
		m.cursor = len(vis)
	}
	// Header band: brand pill + surface + theme + AI status.
	themeName := activePalette().Name
	header := p.style(p.Accent, true).Render("SHIKARI") +
		p.style(p.Muted, false).Render("  sessions  ·  theme "+themeName+"  ·  "+hitItoa(len(m.entries))+" saved")
	rows := []string{truncateVisible(header, w)}
	if m.aiLine != "" && h > 10 {
		rows = append(rows, p.style(p.Muted, false).Render(sessionClip(m.aiLine, w)))
	}
	if m.setupIncomplete && h > 14 {
		rows = append(rows, p.style(p.Warning, false).Render(sessionClip("Setup incomplete — [3] guided setup wizard (skippable), or run `shikari setup`", w)))
	}
	footerY := h - 1
	bodyTop := len(rows)
	bodyH := footerY - bodyTop
	if m.note != "" || m.confirm != "" {
		bodyH--
	}
	if bodyH < 3 {
		bodyH = 3
	}

	// Main list lines (windowed, cursor always visible).
	listRows := []string{"New session — starts clean, no old data"}
	for _, e := range vis {
		status := e.Status
		if e.Status == "interrupted" {
			status = fmt.Sprintf("interrupted (pid %d dead)", e.DeadPID)
		}
		listRows = append(listRows, fmt.Sprintf("%s  %s · %d endpoints · %d cand · %d conf",
			e.Target, status, e.Endpoints, e.Candidates, e.Confirmed))
	}
	if len(m.entries) == 0 {
		listRows = append(listRows, "No previous sessions yet — a new session starts clean, with no old data.")
		if _, err := os.Stat(filepath.Join(m.base, "config", "scope.yaml")); err != nil {
			listRows = append(listRows,
				"First run: only hosts you own or are authorized to test.",
				"  press 3 / `shikari setup`  guided wizard (skippable)",
				"  shikari doctor              check this install")
		}
	}
	if m.search || m.searchQ != "" {
		listRows = append([]string{"/ " + m.searchQ + "▌  (" + hitItoa(len(vis)) + " match, esc clears)"}, listRows...)
	}

	sidebarW := 0
	if w >= 80 {
		sidebarW = 24
	}
	inspectorW := 0
	if w >= 120 && m.overlay == "" {
		inspectorW = 42
	}
	mainW := w - sidebarW - inspectorW
	mainX := sidebarW

	var body string
	switch m.overlay {
	case "palette":
		lines := []string{p.style(p.Accent, true).Render("command palette") + p.style(p.Muted, false).Render("  ctrl+k · esc closes"), "  > " + m.palQ + "▌"}
		prows := m.sessionPaletteRows()
		for i, r := range prows {
			marker := "  "
			if i == m.palSel {
				marker = "▸ "
			}
			lines = append(lines, marker+fmt.Sprintf("%-30s %s", truncate(r.Title, 30), r.Hint))
			m.hits.Add("palette:"+r.ID, r.Title, "palette:"+r.ID,
				HitRect{X: 1, Y: bodyTop + 2 + 2 + i, W: w - 2, H: 1}, r.Enabled)
		}
		body = panelBox("1 PALETTE", true, w, bodyH, lines)
	case "theme":
		lines := strings.Split(RenderThemeSwitcher(activePalette().Name, m.themeIx, w-2, bodyH-4), "\n")
		lines = append(lines, "")
		lines = append(lines, MarkdownComponentLines(
			"**preview** — headings, `code`, tables render in this theme:\n\n| field | value |\n|---|---|\n| status | candidate |",
			w-2, 1)...)
		for i := range ThemeNames {
			m.hits.Add("theme:"+hitItoa(i), ThemeNames[i], "theme:"+hitItoa(i),
				HitRect{X: 1, Y: bodyTop + 2 + 1 + i, W: w - 2, H: 1}, true)
		}
		body = panelBox("5 THEME — click preview, enter applies", true, w, bodyH, lines)
	case "help-md":
		md := HelpMarkdown("sessions", [][2]string{
			{"↑/↓, j/k, wheel", "select session"}, {"enter / click row", "open (click selected row again opens)"},
			{"1-6 / click sidebar", "sessions · new · setup · keys · theme · help"},
			{"ctrl+k", "command palette"}, {"/", "search sessions"}, {"T", "theme preview"},
			{"d", "delete (keyboard confirm only)"}, {"q", "quit"},
		})
		body = panelBox("6 HELP", true, w, bodyH, MarkdownComponentLines(md, w-2, 1))
	default:
		avail := bodyH - 2 // panel border+title
		if avail < 1 {
			avail = 1
		}
		start := 0
		cursorRow := m.cursor
		if m.search || m.searchQ != "" {
			cursorRow++
		}
		if cursorRow >= avail {
			start = cursorRow - avail + 1
		}
		if start+avail > len(listRows) {
			start = len(listRows) - avail
			if start < 0 {
				start = 0
			}
		}
		end := start + avail
		if end > len(listRows) {
			end = len(listRows)
		}
		var mainLines []string
		for i := start; i < end; i++ {
			rowIdx := i
			if m.search || m.searchQ != "" {
				rowIdx = i - 1
			}
			cursor := "  "
			style := p.style(p.Text, false)
			if rowIdx == m.cursor && rowIdx >= 0 {
				cursor = "▸ "
				style = p.style(p.Focus, true)
			}
			mainLines = append(mainLines, style.Render(sessionClip(cursor+listRows[i], mainW-2)))
			if rowIdx >= 0 && rowIdx <= len(vis) {
				m.hits.Add("row:"+hitItoa(rowIdx), listRows[i], "row:"+hitItoa(rowIdx),
					HitRect{X: mainX + 1, Y: bodyTop + 2 + (i - start), W: mainW - 2, H: 1}, true)
			}
		}
		parts := []string{}
		if sidebarW > 0 {
			nav := []SidebarItem{
				{Num: 1, Key: "1", Label: "Sessions", Action: "sidebar:sessions", Active: true, Badge: hitItoa(len(m.entries))},
				{Num: 2, Key: "2", Label: "New session", Action: "new"},
				{Num: 3, Key: "3", Label: "Setup", Action: "setup"},
				{Num: 4, Key: "4", Label: "API keys", Action: "keys"},
				{Num: 5, Key: "5", Label: "Theme", Action: "theme", Badge: themeName},
				{Num: 6, Key: "6", Label: "Help", Action: "help"},
			}
			navLines := RenderSidebarNav(nav, 1, bodyTop+2, sidebarW-2, m.hover, m.hits)
			navLines = append(navLines, "", p.style(p.Muted, false).Render(" click / 1-6 jump"))
			parts = append(parts, panelBox("NAV", false, sidebarW, bodyH, navLines))
		}
		parts = append(parts, panelBox("SESSIONS — click row, click again opens", true, mainW, bodyH, mainLines))
		if inspectorW > 0 {
			var insp []string
			if m.cursor == 0 || len(vis) == 0 {
				insp = MarkdownComponentLines("## New session\n\nStarts **clean** — no old data.\n\n- target chosen next\n- IDOR test-account capture offered after target\n- setup/keys from sidebar", inspectorW-2, 1)
			} else {
				e := vis[m.cursor-1]
				md := fmt.Sprintf("## %s\n\n| field | value |\n|---|---|\n| status | %s |\n| started | %s |\n| endpoints | %d |\n| candidates | %d |\n| confirmed | %d |\n| rejected | %d |\n\n`%s`",
					e.Target, e.Status, e.Started, e.Endpoints, e.Candidates, e.Confirmed, e.Rejected, e.ID)
				if e.Status == "interrupted" {
					md += fmt.Sprintf("\n\nHunt process **pid %d died mid-run** - nothing is running. Enter opens the **partial results** that landed; to continue the hunt, run `shikari resume --run %s --safe` or start a new session. Delete (d) works - no live process to stop.", e.DeadPID, e.Dir)
				}
				insp = MarkdownComponentLines(md, inspectorW-2, 1)
			}
			parts = append(parts, panelBox("INSPECTOR", false, inspectorW, bodyH, insp))
		}
		body = lipgloss.JoinHorizontal(lipgloss.Top, parts...)
	}
	rows = append(rows, body)
	if m.confirm != "" {
		rows = append(rows, p.style(p.Error, true).Render(sessionClip(
			fmt.Sprintf("Delete session %s (all its scan data)? Press y to delete, any other key / click footer cancel.", m.confirm), w)))
	} else if m.note != "" {
		rows = append(rows, p.style(p.Warning, false).Render(sessionClip(m.note, w)))
	}
	footer := RenderFooterActions([]FooterAction{
		{"enter", "open", "open", true},
		{"n", "new", "new", true},
		{"/", "search", "search", true},
		{"ctrl+k", "palette", "palette", true},
		{"T", "theme", "theme", true},
		{"?", "help", "help", true},
		{"q", "quit", "quit", true},
	}, w, footerY, m.hover, m.pressed, m.hits)
	rows = append(rows, footer)
	content := lipgloss.JoinVertical(lipgloss.Left, rows...)
	// Hard clamp to terminal height (resize contract).
	lines := strings.Split(content, "\n")
	if len(lines) > h {
		lines = lines[:h]
	}
	v := tea.NewView(strings.Join(lines, "\n"))
	v.AltScreen = true
	v.MouseMode = tea.MouseModeCellMotion
	v.ReportFocus = true
	return v
}
