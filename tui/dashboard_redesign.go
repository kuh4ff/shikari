package tui

// Dashboard redesign wiring (D2): mouse was enabled only on
// overlays and Update had no mouse case at all — sidebar,
// footer and finding rows were dead clicks despite MouseAudit
// claiming otherwise. Now: MouseMode on every frame, hit
// regions registered from the rendered frame (finding rows
// located by their ID in the center lines, so mapping can
// never drift from what is on screen), footer generated from
// the action registry, wheel scrolls list/detail.

import (
	"strings"

	tea "charm.land/bubbletea/v2"
)

func (m DashboardModel) dashboardFooterActions() []FooterAction {
	if m.detail != nil {
		return []FooterAction{
			{"esc", "back", "back", true},
			{"y", "copy finding", "copy", true},
			{"Y", "copy URL", "copyurl", true},
			{"?", "help", "help", true},
			{"ctrl+k", "palette", "palette", true},
			{"q", "quit", "quit", true},
		}
	}
	return []FooterAction{
		{"tab", "panels", "panels", true},
		{"enter", "detail", "open", m.list.SelectedItem() != nil},
		{"/", "filter", "filter", true},
		{"y/Y", "copy", "copy", m.list.SelectedItem() != nil},
		{"?", "help", "help", true},
		{"T", "theme", "theme", true},
		{"ctrl+k", "palette", "palette", true},
		{"r", "refresh", "refresh", true},
		{"q", "quit", "quit", true},
	}
}

func (m DashboardModel) dashboardAction(action string) (tea.Model, tea.Cmd) {
	switch {
	case action == "quit":
		m.quit = true
		return m, tea.Quit
	case action == "help":
		m.overlay = "help"
	case action == "theme":
		m.overlay = "theme"
	case action == "palette":
		m.overlay, m.palQ, m.palSel = "palette", "", 0
	case action == "refresh":
		if m.detail == nil {
			m = m.refresh()
			m.note = "refreshed from disk"
		}
	case action == "panels":
		m.focus = (m.focus + 1) % 2
	case action == "back":
		m.detail = nil
		m.crumbs = []string{"results"}
	case action == "filter":
		// bubbles list filter: '/' key through list update
		var cmd tea.Cmd
		m.list, cmd = m.list.Update(tea.KeyPressMsg{Text: "/"})
		return m, cmd
	case action == "copy" || action == "copyurl":
		if sel, ok := m.list.SelectedItem().(findingItem); ok {
			m.note = CopyToast
			if action == "copyurl" {
				return m, CopyCmd(sel.c.URL)
			}
			return m, CopyCmd(FindingCopyText(sel.c, sel.status))
		}
		m.note = "nothing selected to copy"
	case action == "open":
		if sel, ok := m.list.SelectedItem().(findingItem); ok {
			c := sel.c
			m.detail = &c
			m.detailStatus = sel.status
			m.scroll = 0
			m.crumbs = []string{"results", c.ID}
		}
	case action == "focus-left":
		m.focus = 0
	case action == "focus-center":
		m.focus = 1
	case action == "sidebar:session":
		m.note = "session: " + m.dir
	case strings.HasPrefix(action, "finding:"):
		id := strings.TrimPrefix(action, "finding:")
		items := m.list.VisibleItems()
		for i, it := range items {
			if fi, ok := it.(findingItem); ok && fi.c.ID == id {
				if m.list.Index() == i && m.detail == nil {
					return m.dashboardAction("open")
				}
				m.list.Select(i)
				m.focus = 1
				break
			}
		}
	case strings.HasPrefix(action, "palette:"):
		id := strings.TrimPrefix(action, "palette:")
		m.overlay = ""
		return m.dashboardAction(id)
	case strings.HasPrefix(action, "theme:"):
		var idx int
		for _, ch := range strings.TrimPrefix(action, "theme:") {
			idx = idx*10 + int(ch-'0')
		}
		if idx >= 0 && idx < len(ThemeNames) {
			m.themeIx = idx
			m.note = "theme preview: " + ThemeNames[idx] + " (enter applies)"
		}
	}
	return m, nil
}

// dashboardMouse resolves mouse messages against the registry
// of the last rendered frame (rebuilt here for geometry).
func (m DashboardModel) dashboardMouse(msg tea.Msg) (tea.Model, tea.Cmd, bool) {
	switch msg := msg.(type) {
	case tea.MouseClickMsg:
		if msg.Button != tea.MouseLeft {
			return m, nil, true
		}
		ensureHits(&m.hits)
		_ = m.View()
		if r, ok := m.hits.Hit(msg.X, msg.Y); ok {
			m.pressed = r.Action
			if !r.Enabled {
				m.note = r.Label + " unavailable here"
				return m, nil, true
			}
			nm, cmd := m.dashboardAction(r.Action)
			return nm, cmd, true
		}
		return m, nil, true
	case tea.MouseReleaseMsg:
		m.pressed = ""
		return m, nil, true
	case tea.MouseMotionMsg:
		ensureHits(&m.hits) // hover resolves against the last rendered frame; a full View() per motion cell was the CPU cost
		m.hover = ""
		if r, ok := m.hits.Hit(msg.X, msg.Y); ok {
			m.hover = r.Action
		}
		return m, nil, true
	case tea.MouseWheelMsg:
		// Wheel focuses the pane under the cursor (live
		// parity); only the center pane scrolls — left/right
		// wheel never fakes a scroll it does not have.
		g := m.dashboardGeom()
		if msg.X >= g.leftW && msg.X < g.leftW+g.centerW {
			m.focus = 1
		} else if msg.X < g.leftW {
			m.focus = 0
			return m, nil, true
		} else if g.rightW > 0 {
			return m, nil, true
		}
		if m.detail != nil {
			if msg.Button == tea.MouseWheelDown {
				m.scroll += 3
			} else if m.scroll >= 3 {
				m.scroll -= 3
			} else {
				m.scroll = 0
			}
			return m, nil, true
		}
		if msg.Button == tea.MouseWheelDown {
			m.list.CursorDown()
		} else if msg.Button == tea.MouseWheelUp {
			m.list.CursorUp()
		}
		return m, nil, true
	}
	return m, nil, false
}
