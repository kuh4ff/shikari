package tui

// Post-hunt dashboard exact-shell re-skin (17 Dec 2026): the
// results screen was the last old-layout surface (title row
// inside classic panels, no summary strip, no scrollbar
// thumb). It now renders the same shell as the live hunt by
// default — NAV / MAIN / INSPECTOR panes with titles in the
// top border, crumbs + [*results] tab, a distinct-counts
// summary strip, one footer band — and the explicit
// redesigned_tui: false opt-out keeps the classic layout.
// Counts stay labelled and separate (CONFIRMED / candidate /
// rejected are never summed into one headline).

import (
	"fmt"

	"charm.land/lipgloss/v2"
)

// dashboardShell reports whether the exact shell is on.
func (m DashboardModel) dashboardShell() bool { return m.redesigned }

// dashboardGeom is the results geometry. Shell: header +
// crumbs/tab + summary strip above the body (bodyTop 3), one
// footer band below; same breakpoints as the live shell
// (42-col inspector >=160, single-panel <=56). Classic keeps
// staticLayout exactly.
func (m DashboardModel) dashboardGeom() layoutGeom {
	if !m.dashboardShell() {
		return staticLayout(m.width, m.height, m.sidebarOpen)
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
		g.leftW, g.centerW, g.rightW = 0, width, 0
	} else {
		g.centerW = width - g.leftW - g.rightW
	}
	g.bodyTop = 2 + m.dashboardStripRows(width) // header + crumbs/tab + summary strip (2 rows narrow, NEXT23)
	g.bodyH = height - g.bodyTop - 1
	if g.bodyH < 3 {
		g.bodyH = 3
	}
	return g
}

// dashboardStripSegments is the distinct-counts strip content:
// confirmed / candidates / rejected labelled apart, then
// coverage counts, tools run/missing and payable apart.
func (m DashboardModel) dashboardStripSegments() []string {
	s := m.sum
	segs := []string{
		listTitle(s),
		fmt.Sprintf("endpoints %d", s.Endpoints),
		fmt.Sprintf("tools run %d, missing %d", s.ToolsRun, s.ToolsMissing),
		// NEXT22: payable is its own number on the results
		// screen too (confirmed != payable, 0 claimed) —
		// it used to live only inside report.md.
		"payable 0 claimed",
		"[1]Stats [2]Findings",
	}
	// NEXT27-FE: unreachable truth rides the strip even when
	// OSINT candidates exist — answered 0 is never clean.
	if s.NotProbedLine() != "" {
		segs = append([]string{segs[0], "⚠ NOT PROBED (0 answered)"}, segs[1:]...)
	}
	return segs
}

// dashboardStripRows: 1 when the whole strip fits one row,
// else 2. NEXT23 live at 80x24 the one-row right-shed dropped
// tools run/missing AND payable whole (the inspector that also
// carries them is a drawer at that width), so the two numbers
// the user asked to see apart were nowhere on screen.
func (m DashboardModel) dashboardStripRows(width int) int {
	segs := m.dashboardStripSegments()
	joined := ""
	for i, seg := range segs {
		if i > 0 {
			joined += " · "
		}
		joined += seg
	}
	if lipgloss.Width(joined) <= width {
		return 1
	}
	return 2
}

// dashboardSummaryStrip is the distinct-counts row(s) under
// the crumbs. Wide: one row, segments shed whole from the
// right. Narrow: two rows — counts+endpoints, then tools
// run/missing + payable + chips — so tools/payable never shed.
func (m DashboardModel) dashboardSummaryStrip(width int) string {
	segs := m.dashboardStripSegments()
	if m.dashboardStripRows(width) == 1 {
		return fitSegments(width, " · ", segs)
	}
	s := m.sum
	counts := fmt.Sprintf("Confirmed %d · Candidates %d · Rejected %d",
		len(s.Findings), s.CandidatesUnconfirmed, len(s.RejectedArr))
	line1 := fitSegments(width, " · ", []string{counts, segs[1]})
	line2 := fitSegments(width, " · ", segs[2:])
	return line1 + "\n" + line2
}

// dashboardCrumbsTab is crumbs left + [*results] tab right,
// one row, exactly width cells (live-shell parity).
func (m DashboardModel) dashboardCrumbsTab(width int) string {
	tabs := RenderRunTabs(BuildRunTabs("results", []string{"results"}), width)
	avail := width - lipgloss.Width(tabs) - 1
	if avail < 10 {
		avail = 10
	}
	return padVisible(crumbsRow(m.crumbs, avail), avail) + " " + tabs
}

// dashboardEmptyLines is the honest empty center: no rows is
// a result, stated with the distinct counts, never a blank
// list that reads as "still loading".
func (m DashboardModel) dashboardEmptyLines() []string {
	// NEXT27-FE: NOT PROBED leads the empty results — "no
	// findings" alone reads clean on an unreachable target.
	if line := m.sum.NotProbedLine(); line != "" {
		return []string{
			"⚠ " + line,
			"no confirmed findings, candidates or rejected rows in this run — because the target never answered",
			fmt.Sprintf("confirmed %d distinct · candidates %d distinct · rejected %d distinct",
				len(m.sum.Findings), m.sum.CandidatesUnconfirmed, len(m.sum.RejectedArr)),
			"fix DNS/network/VPN and re-hunt; [r] refresh re-reads the run dir",
			"payable 0 claimed — confirmed != payable; bounty only when the program triages/resolves and states an amount",
		}
	}
	return []string{
		"no confirmed findings, candidates or rejected rows in this run",
		fmt.Sprintf("confirmed %d distinct · candidates %d distinct · rejected %d distinct",
			len(m.sum.Findings), m.sum.CandidatesUnconfirmed, len(m.sum.RejectedArr)),
		"a candidate is never shown as CONFIRMED; [r] refresh re-reads the run dir",
		"payable 0 claimed — confirmed != payable; bounty only when the program triages/resolves and states an amount",
	}
}
