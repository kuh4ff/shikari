package tui

// FLOW + PLAN (3 Dec 2026, user complaint: "I cannot tell what
// will happen and how"). The TUI showed the current hunter/tool
// (NOW strip) and a phase checklist, but never the flow — current
// step, next step, what happens in each step — and never the tool
// plan — why this hunter/tool, in what order.
//
//   - flowWhat: one plain-language "what happens" line per phase.
//   - flowLines: the FLOW view — all 7 phases with status, what
//     each does, and the YOU ARE HERE / NEXT markers.
//   - planLines: the PLAN view — strategy.json in selection
//     order (the audit trail is append-only, so file order IS the
//     order tools were picked), each with the registry's "why"
//     (Summary + ceiling), variants, seed, budget and outcome.
//     Tools with no registry entry say so; hunters not run yet
//     are counted, never ordered by invention.
//   - flowCenter / navFlow / :flow: the center view, reached
//     from the command palette and `:flow`. Esc goes home via
//     goBack, like brain/log.
//
// The phases dialog (openPhasesDialog) is untouched: it keeps
// its row-per-phase detail. The rail's `next:` line (see
// honest_progress.go) points here.

import (
	"fmt"
	"sort"
	"strings"
)

// flowWhat is what happens in each pipeline phase, in order.
// Plain language, no jargon: the user asked to be told what
// will happen and how.
var flowWhat = [7]string{
	"crawl + enumerate subdomains and URLs into inventory.json",
	"check which hosts answer, keep the live ones",
	"collect every endpoint + params into the inventory",
	"identify the stack (server, framework, headers)",
	"run each hunter's payloads against endpoints, in strategy order",
	"re-prove every candidate — confirm it or reject it",
	"write the findings report",
}

// currentPhaseIdx is the phase the run is actually in right
// now: the first phase whose checkpoint status is "running";
// when no checkpoint says "running" but a tool is still running
// under a phase whose checkpoint already fired "done", that
// tool's phase instead. The live session proved the gap:
// inventory "done" at 16:43 while sourcemapper kept crawling
// at 17:31, so phaseStatus said nothing was running and the
// FLOW view showed no YOU ARE HERE at all. -1 when nothing
// is running.
func (m LiveModel) currentPhaseIdx() int {
	if m.sum.RunDead {
		return -1 // nothing is running: the process died
	}
	for i := range phaseNames {
		if m.phaseStatus(i) == "running" {
			return i
		}
	}
	return m.runningToolPhaseIdx()
}

// runningToolPhaseIdx is the phase of a still-running tool,
// -1 when no tool is running. It reads evRunStep, the step
// recorded at each running tool's tool_start — NOT m.events:
// the event ring is capped at 500 and a busy session's last
// 500 rows can be all request_sent, with the running tool's
// start event scrolled out (that is how YOU ARE HERE vanished
// on the live copy). Names are sorted first, matching
// currentTool's convention, so the result is stable when
// several tools run at once. A step that maps to no phase is
// skipped, never reported as the current phase.
func (m LiveModel) runningToolPhaseIdx() int {
	names := make([]string, 0, len(m.evRunStep))
	for name := range m.evRunStep {
		names = append(names, name)
	}
	sort.Strings(names)
	for _, name := range names {
		for j, key := range phaseStepKeys {
			if key == m.evRunStep[name] {
				return j
			}
		}
	}
	return -1
}

// lastActivePhaseIdx is the phase of the run's most recent
// activity (newest event whose step maps to a phase), -1 when
// the model has no such event. Used only when no tool is
// running: between tools the run still has a position — the
// phase its latest request, tool or checkpoint touched — and
// the FLOW view should say so instead of showing no marker
// at all. It never claims a tool is running. The event ring
// is capped at 500, but the newest event is always in it, so
// the latest activity is always visible to this scan.
func (m LiveModel) lastActivePhaseIdx() int {
	for i := len(m.events) - 1; i >= 0; i-- {
		for j, key := range phaseStepKeys {
			if key == m.events[i].Step {
				return j
			}
		}
	}
	return -1
}

// flowLines is the FLOW view body: one row per phase — mark,
// name, status, what it does — with the current phase marked
// YOU ARE HERE, the latest-activity phase marked LAST ACTIVE
// when no tool is running, and the next phase marked NEXT. A
// phase whose checkpoint says "done" while its tool still
// runs is shown running here (flow view only — the rail
// checklist keeps the checkpoint's word; see
// currentPhaseIdx).
func (m LiveModel) flowLines() []string {
	next := m.nextPhaseIdx()
	here := m.currentPhaseIdx()
	lastActive := -1
	if here < 0 {
		lastActive = m.lastActivePhaseIdx()
	}
	lines := []string{"FLOW — what happens, in order:"}
	for i, name := range phaseNames {
		status := m.phaseStatus(i)
		mark := phaseStatusGlyph(status)
		if i == here && status != "running" && status != "failed" && status != "skipped" {
			// A tool is running under this phase (event record):
			// shown running even when its checkpoint already
			// fired done, or has not fired at all yet.
			status = "running"
			mark = "●"
		}
		suffix := ""
		if i == here {
			suffix = " ◀ YOU ARE HERE"
		} else if i == lastActive {
			suffix = " ◀ LAST ACTIVE (no tool running)"
		} else if i == next {
			suffix = " ◀ NEXT"
		}
		sel := "  "
		if i == clampSel(m.flowSel, len(phaseNames)) {
			sel = "▸ "
		}
		lines = append(lines, fmt.Sprintf("%s%s %s (%s) — %s%s", sel, mark, name, status, flowWhat[i], suffix))
	}
	lines = append(lines, "", "click a phase row, or up/down + enter, for its detail · :flow reopens this view")
	return lines
}

// hunterBrainForTool finds the registry brain for a strategy
// tool name, matching id / slug / module case-insensitively.
// The strategy audit trail records tool/module names (katana,
// gospider, theharvester); the registry records the same names
// as module/slug/id. No match means "not recorded in registry",
// never an invented why.
func (m LiveModel) hunterBrainForTool(tool string) (hunterBrain, bool) {
	for _, b := range m.hunterReg {
		if strings.EqualFold(b.ID, tool) || strings.EqualFold(b.Slug, tool) || strings.EqualFold(b.Module, tool) {
			return b, true
		}
	}
	return hunterBrain{}, false
}

// planLines is the PLAN view body: the strategy audit trail in
// selection order, each tool with why it runs (registry Summary
// + ceiling), what it runs (variants), the seed and budget, and
// the outcome so far (pending while the run is live). The last
// lines count what is still to come without inventing an order
// for it.
func (m LiveModel) planLines() []string {
	sum := m.sum.Strategy
	lines := []string{"PLAN — tool order (strategy.json, selection order):"}
	if len(sum.Order) == 0 {
		lines = append(lines, "  no strategy selections recorded yet (strategy.json empty or missing)")
	} else {
		byTool := map[string]StrategyEntry{}
		for _, e := range sum.Entries {
			byTool[e.Tool] = e
		}
		shown := len(sum.Order)
		if shown > 12 {
			shown = 12
		}
		for i := 0; i < shown; i++ {
			tool := sum.Order[i]
			e := byTool[tool]
			why := "not recorded in registry"
			if b, ok := m.hunterBrainForTool(tool); ok {
				why = b.Summary
				if why == "" {
					why = "not recorded in registry"
				} else if b.Ceiling != "" {
					why += " (ceiling " + b.Ceiling + ")"
				}
			}
			variants := strings.Join(e.Variants, "+")
			if variants == "" {
				variants = "baseline"
			}
			seed := e.Seed
			if seed == "" {
				seed = "—"
			}
			budget := "—"
			if e.Budget > 0 {
				budget = fmt.Sprintf("%d/%d", e.BudgetUsed, e.Budget)
			}
			outcome := e.Outcome
			if outcome == "" {
				outcome = "pending"
			}
			lines = append(lines, fmt.Sprintf("  %d. %s — why: %s — %s (seed %s, budget %s) — %s",
				i+1, tool, why, variants, seed, budget, outcome))
		}
		if len(sum.Order) > 12 {
			lines = append(lines, fmt.Sprintf("  …and %d more selected tools (see strategy.json)", len(sum.Order)-12))
		}
		lines = append(lines, fmt.Sprintf("  strategy: %d selected · %d confirmed · %d empty",
			sum.Selections, sum.Confirmed, sum.Empty))
	}
	_, _, _, notrun, _ := m.hunterStatusCounts()
	if notrun > 0 {
		lines = append(lines, fmt.Sprintf("  %d hunters not run yet", notrun))
	}
	return lines
}

// flowCenter renders the FLOW + PLAN center view: the flow
// first, then the plan, then the hunt-flow backend state
// (funnel / coverage / chains / accounting).
//
// Lane B: section headings, plan and hunt-flow state render
// through the one markdown component; the phase rows stay
// plain clickable rows (wrapped, each display row recording
// its phase in secIdx so click mapping survives wrapping
// AND scrolling). The whole centre scrolls (pgup/pgdn/
// wheel) instead of truncating plan/coverage/chain below
// the fold, which is where they used to disappear.
func (m LiveModel) flowCenter(g layoutGeom, maxContent int) (string, bool, []string) {
	focused := m.focusedPanel() == "center"
	title := "  flow + plan"
	if focused {
		title = "▸ flow + plan"
	}
	innerW := g.centerW - 2
	avail := innerW - (SpaceHeadingIndent - 1) - SpaceRightGutter
	if avail < 20 {
		avail = 20
	}
	flow := m.flowLines()
	var lines []string
	var idx []int
	addMD := func(md string) {
		for _, ln := range MarkdownComponentLines(md, innerW, SpaceHeadingIndent-1) {
			lines = append(lines, ln)
			idx = append(idx, -1)
		}
	}
	addBlank := func() {
		if len(lines) > 0 && lines[len(lines)-1] != "" {
			lines = append(lines, "")
			idx = append(idx, -1)
		}
	}
	// FLOW heading (flowLines[0]), then the phase rows.
	if len(flow) > 0 {
		addMD(PlainLinesMarkdown(flow[:1]))
	}
	for i := 1; i <= len(phaseNames) && i < len(flow); i++ {
		for _, w := range wrapLine(flow[i], avail) {
			lines = append(lines, strings.Repeat(" ", SpaceHeadingIndent-1)+RowMarkdownLine(w))
			idx = append(idx, i-1)
		}
	}
	// Flow footer hint (last flowLines entry).
	if len(flow) > len(phaseNames)+1 {
		addBlank()
		addMD("> " + mdEscape(strings.TrimSpace(flow[len(flow)-1])))
	}
	addBlank()
	addMD(PlainLinesMarkdown(m.planLines()))
	addBlank()
	addMD(PlainLinesMarkdown(m.huntFlowLines()))
	if len(idx) > len(lines) {
		idx = idx[:len(lines)]
	}
	for len(idx) < len(lines) {
		idx = append(idx, -1)
	}
	m.setSecTotal("center", len(lines))
	window, offset := ScrollWindowLines(lines, maxContent, m.detailScroll)
	if m.secTop != nil {
		// secTop shifts by the scroll offset so y-top indexes
		// the full secIdx; the hint row maps to no phase.
		secIdx := append([]int{}, idx...)
		if len(lines) > maxContent && offset < len(lines)-maxContent && maxContent > 1 {
			secIdx[offset+maxContent-1] = -1
		}
		m.secTop["flow"] = g.bodyTop + m.contentOffset() - offset
		m.secRows["flow"] = len(window)
		m.secIdx["flow"] = secIdx
	}
	return title, focused, window
}

// navFlow opens the FLOW + PLAN center view.
func (m *LiveModel) navFlow() {
	m.detailScroll = 0
	m.viewMode = modeFlow
	m.crumbs = []string{"live", "flow"}
	// Node selection starts on the real current phase.
	if here := m.currentPhaseIdx(); here >= 0 {
		m.flowSel = here
	} else if next := m.nextPhaseIdx(); next >= 0 {
		m.flowSel = next
	}
}
