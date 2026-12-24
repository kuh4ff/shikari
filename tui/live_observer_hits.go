package tui

// LiveModel observer hit resolution (23 Dec 2026 deep audit,
// ISSUE: 87/87 live clicks logged bina hit_label/action).
// LiveModel never registered hit regions - clickAt resolves
// zones from secTop/secRows/secIdx + span maps at click time -
// so the observer could not name what was clicked on the live
// hunt screen, and dead clicks there were uncountable.
//
// observerHitAt mirrors clickAt's zone order exactly and names
// the row/button/segment under (x,y) from the same maps the
// last View() filled (the frame the user actually saw). Every
// click resolves to a label+action: a zone with no action
// resolves to live.noop with Enabled=false, so a dead click is
// countable instead of invisible. Labels pass through
// lane2Redact + truncation: a finding title or target string
// can never carry a credential-shaped token into the log.

import (
	"fmt"
	"strings"
)

func liveHit(id, label, action string, x, y int, enabled bool) HitRegion {
	label = truncate(lane2Redact(strings.TrimSpace(label)), 80)
	if label == "" {
		label = id
	}
	return HitRegion{ID: id, Label: label, Action: action,
		Rect: HitRect{X: x, Y: y, W: 1, H: 1}, Enabled: enabled}
}

func liveNoop(zone string, x, y int) HitRegion {
	return liveHit("live:"+zone, zone+" (no action)", "live.noop", x, y, false)
}

// sessionKindLabel names a session sidebar row kind.
func sessionKindLabel(kind int) string {
	switch kind {
	case sessionKindTarget:
		return "session target"
	case sessionKindEndpoints:
		return "session endpoints"
	case sessionKindConfirmed:
		return "session confirmed"
	case sessionKindParams:
		return "session params"
	case sessionKindPayloads:
		return "session payloads"
	case sessionKindEvents:
		return "session events"
	case sessionKindWAF:
		return "session waf"
	case sessionKindProxy:
		return "session proxy"
	case sessionKindKeys:
		return "session keys"
	default:
		return "session row"
	}
}

func dashActionName(a dashAction) string {
	switch a {
	case dashPhases:
		return "dashboard.phases"
	case dashFindings:
		return "dashboard.findings"
	case dashPayloads:
		return "dashboard.payloads"
	case dashWAF:
		return "dashboard.waf"
	case dashStuck:
		return "dashboard.stuck"
	case dashGate:
		return "dashboard.gate"
	case dashScope:
		return "dashboard.scope"
	case dashProxy:
		return "dashboard.proxy"
	case dashFinished:
		return "dashboard.finished"
	case dashFrozen:
		return "dashboard.resume"
	case dashCrash:
		return "dashboard.crash"
	default:
		return "live.noop"
	}
}

// observerHitAt resolves a live-screen click to the labelled
// region clickAt would dispatch. ok is always true for a
// LiveModel: the fallback names the zone with live.noop.
func (m LiveModel) observerHitAt(x, y int) (HitRegion, bool) {
	// Dialog open: the stack owns the click (clickAt never
	// sees it). Inside names the dialog (and the keys row /
	// footer button for the Keys screen); outside is the
	// click-outside-close arm.
	if !m.dialogs.IsEmpty() {
		top := m.dialogs.Top()
		rect, ok := m.dialogs.Layout()
		if ok && rect.Contains(x, y) {
			lx, ly := x-rect.X, y-rect.Y
			if ks, isKeys := top.(*KeysScreen); isKeys {
				if ks.geom.FooterRow >= 0 && ly == ks.geom.FooterRow {
					actions := []string{}
					for _, b := range ks.footer.Primary.Buttons {
						actions = append(actions, b.Action)
					}
					for _, b := range ks.footer.Secondary.Buttons {
						actions = append(actions, b.Action)
					}
					for i, rc := range ks.geom.Buttons {
						if i < len(actions) && lx >= rc.X && lx < rc.X+rc.Width {
							return liveHit("dialog:keys:"+actions[i],
								"keys button "+actions[i], "keys."+actions[i], x, y, true), true
						}
					}
					return liveHit("dialog:keys:footer", "keys footer", "live.noop", x, y, false), true
				}
				for i, ry := range ks.rowYs {
					if ly == ry && i < len(ks.rows) {
						return liveHit("dialog:keys:row:"+ks.rows[i].IdentityID,
							"keys row "+ks.rows[i].Name, "keys.select", x, y, true), true
					}
				}
			}
			return liveHit("dialog:"+fmt.Sprintf("%T", top), top.Title(), "dialog.click", x, y, true), true
		}
		return liveHit("dialog:outside", top.Title()+" (outside)", "dialog.outside-close", x, y, true), true
	}
	// Toasts consume before the base view (peek, never dismiss).
	if action, consumed := m.toasts.PeekClick(x, y); consumed {
		if action != "" {
			return liveHit("toast:"+action, "toast "+action, action, x, y, true), true
		}
		return liveHit("toast", "toast dismiss", "toast.dismiss", x, y, true), true
	}
	g := m.liveGeom()
	if g.tooSmall {
		return liveNoop("too-small", x, y), true
	}
	if y == 0 {
		target := m.sum.Target
		if target == "" {
			target = m.dir
		}
		if x >= 10 && x < 22+len([]rune(truncateMiddle(target, 34))) {
			return liveHit("live:header:target", "target "+target, "session.target", x, y, true), true
		}
		return liveNoop("header", x, y), true
	}
	if m.shellLayout() && y == 1 && x >= g.width-10 {
		return liveHit("live:run-tabs", "run tabs", "focus.findings", x, y, true), true
	}
	if y == g.bodyTop-2 {
		return liveHit("live:now-strip", "NOW strip (keys)", "keys.open", x, y, true), true
	}
	if y == g.bodyTop-1 {
		parts := m.dashboardPartsWidth(g.width)
		for i, sp := range m.dashboardSpans(g.width) {
			if x >= sp.start && x < sp.end && i < len(parts) {
				act := dashActionName(sp.action)
				return liveHit("live:"+act, parts[i].label, act, x, y, act != "live.noop"), true
			}
		}
		return liveNoop("dashboard strip", x, y), true
	}
	footY := g.bodyTop + g.bodyH + tailHeightFor(g.height)
	if m.shellLayout() {
		if y == footY {
			return m.footerHitAt(x, y), true
		}
	} else {
		if y == footY {
			if key := m.footerHintAt(x); key != "" {
				return liveHit("live:footer:"+key, "footer hint "+key, "hint:"+key, x, y, true), true
			}
			return liveNoop("footer hints", x, y), true
		}
		if y == footY+1 {
			return m.footerButtonHitAt(x, y), true
		}
	}
	tailTop := g.bodyTop + g.bodyH
	if y >= tailTop && y < tailTop+tailHeightFor(g.height) {
		if y == tailTop+m.contentOffset() {
			for f, span := range m.filterSpans {
				if x-1 >= span[0] && x-1 < span[1] {
					return liveHit("live:log-filter:"+string(f),
						"log filter "+string(f), "log.filter."+string(f), x, y, true), true
				}
			}
		}
		if top, ok := m.secTop["log"]; ok && y >= top {
			if y == top {
				return liveHit("live:log:header", "log header", "focus.log", x, y, true), true
			}
			if ev, ok := m.logTailEventAt(y, top); ok {
				// Event type only: Item can be a URL and
				// never belongs in the observer log.
				return liveHit("live:log:row", "log row "+string(ev.Type), "log.open", x, y, true), true
			}
			return liveHit("live:log:row", "log row", "log.open", x, y, true), true
		}
		return liveNoop("live tail", x, y), true
	}
	if y < g.bodyTop || y >= tailTop {
		return liveNoop("live frame", x, y), true
	}
	if m.shellLayout() && LayoutModeFor(g.width) == LayoutSinglePanel {
		switch m.focusedPanel() {
		case "left":
			return m.leftRailHitAt(x, y), true
		case "right":
			return m.rightHitAt(x, y), true
		default:
			return m.centerHitAt(x, y), true
		}
	}
	switch {
	case x < g.leftW:
		return m.leftRailHitAt(x, y), true
	case x < g.leftW+g.centerW:
		return m.centerHitAt(x, y), true
	default:
		if g.rightW > 0 {
			return m.rightHitAt(x, y), true
		}
		return liveNoop("live body", x, y), true
	}
}

// footerHitAt resolves the shell footer band: buttons first
// (clickFooterBand order), then hint segments.
func (m LiveModel) footerHitAt(x, y int) HitRegion {
	if r, ok := m.footerButtonHit(x, y); ok {
		return r
	}
	if key := m.footerHintAt(x); key != "" {
		return liveHit("live:footer:"+key, "footer hint "+key, "hint:"+key, x, y, true)
	}
	return liveNoop("footer band", x, y)
}

func (m LiveModel) footerButtonHitAt(x, y int) HitRegion {
	if r, ok := m.footerButtonHit(x, y); ok {
		return r
	}
	return liveNoop("footer buttons", x, y)
}

func (m LiveModel) footerButtonHit(x, y int) (HitRegion, bool) {
	for _, b := range m.footerButtons() {
		span, ok := m.btnSpans[b.label]
		if !ok {
			continue
		}
		if x >= span[0] && x < span[1] {
			label := "button " + b.label
			if !b.enabled && b.reason != "" {
				label += " (" + b.reason + ")"
			}
			return liveHit("live:button:"+b.action, label, "button."+b.action, x, y, b.enabled), true
		}
	}
	return HitRegion{}, false
}

func (m LiveModel) leftRailHitAt(x, y int) HitRegion {
	if top, ok := m.secTop["phases"]; ok && y >= top && y < top+m.secRows["phases"] {
		idx := y - top
		if idx >= 0 && idx < len(m.secIdx["phases"]) {
			phase := m.secIdx["phases"][idx]
			if phase >= 0 && phase < len(phaseNames) {
				return liveHit("live:phase:"+phaseNames[phase],
					"phase "+phaseNames[phase], "phase.open", x, y, true)
			}
			return liveHit("live:phases", "phases progress", "phases.open", x, y, true)
		}
		return liveNoop("phases", x, y)
	}
	if top, ok := m.secTop["tools"]; ok && y < top {
		return liveHit("live:tools:header", "tools header", "focus.tools", x, y, true)
	}
	if top, ok := m.secTop["tools"]; ok && y >= top && y <= top+m.secRows["tools"] {
		if y == top {
			return liveHit("live:tools:header", "tools header", "focus.tools", x, y, true)
		}
		idx := y - top - 1
		if idx >= 0 && idx < len(m.secIdx["tools"]) {
			items := m.toolRowItems()
			gi := m.secIdx["tools"][idx]
			if gi >= 0 && gi < len(items) {
				return liveHit("live:tool:"+items[gi].name,
					"tool "+items[gi].name, "tool.open", x, y, true)
			}
		}
		return liveNoop("tools list", x, y)
	}
	if top, ok := m.secTop["hunters"]; ok && y >= top && y <= top+m.secRows["hunters"] {
		if y == top {
			return liveHit("live:hunters:header", "hunters header", "focus.hunters", x, y, true)
		}
		pos := y - top - 1 - len(m.hunterCountsLine())
		if pos >= 0 && pos < len(m.secIdx["hunters"]) {
			rows := m.hunterRows()
			gi := m.secIdx["hunters"][pos]
			if gi >= 0 && gi < len(rows) {
				name := rows[gi].name
				if name == "" {
					name = rows[gi].id
				}
				return liveHit("live:hunter:"+rows[gi].id,
					"hunter "+name, "hunter.open", x, y, true)
			}
		}
		return liveNoop("hunters list", x, y)
	}
	return liveNoop("left rail", x, y)
}

func (m LiveModel) centerHitAt(x, y int) HitRegion {
	if m.viewMode == modeHunter {
		if top, ok := m.secTop["findingRows"]; ok && y >= top && y < top+m.secRows["findingRows"] {
			idx := y - top
			if idx >= 0 && idx < len(m.secIdx["findingRows"]) {
				items := dashboardItems(m.sum)
				gi := m.secIdx["findingRows"][idx]
				if gi >= 0 && gi < len(items) {
					if fi, ok := items[gi].(findingItem); ok {
						return liveHit("live:finding:"+fi.c.ID,
							"finding "+fi.c.ID+" "+fi.c.Title, "finding.open", x, y, true)
					}
				}
			}
		}
		return liveNoop("hunter detail", x, y)
	}
	if m.viewMode == modeFlow {
		if top, ok := m.secTop["flow"]; ok {
			idx := y - top
			if idx >= 0 && idx < len(m.secIdx["flow"]) {
				if phase := m.secIdx["flow"][idx]; phase >= 0 && phase < len(phaseNames) {
					return liveHit("live:flow:"+phaseNames[phase],
						"flow "+phaseNames[phase], "phase.open", x, y, true)
				}
			}
		}
		return liveNoop("flow detail", x, y)
	}
	if m.viewMode != modeFindings {
		return liveNoop("centre "+m.viewMode+" detail", x, y)
	}
	top, ok := m.secTop["findings"]
	if !ok || y < top || y > top+m.secRows["findings"] {
		return liveNoop("centre findings", x, y)
	}
	if y == top {
		return liveHit("live:findings:header", "findings header", "focus.findings", x, y, true)
	}
	idx := y - top - 1
	if idx >= 0 && idx < len(m.secIdx["findings"]) {
		items := dashboardItems(m.sum)
		gi := m.secIdx["findings"][idx]
		if gi >= 0 && gi < len(items) {
			if fi, ok := items[gi].(findingItem); ok {
				return liveHit("live:finding:"+fi.c.ID,
					"finding "+fi.c.ID+" "+fi.c.Title, "finding.open", x, y, true)
			}
			return liveHit("live:finding:row", "finding row", "finding.open", x, y, true)
		}
	}
	return liveNoop("findings list", x, y)
}

func (m LiveModel) rightHitAt(x, y int) HitRegion {
	if top, ok := m.secTop["session"]; ok && y >= top && y < top+m.secRows["session"] {
		idx := y - top
		if idx >= 0 && idx < len(m.secIdx["session"]) {
			kind := m.secIdx["session"][idx]
			return liveHit("live:"+strings.ReplaceAll(sessionKindLabel(kind), " ", ":"),
				sessionKindLabel(kind), "session.open", x, y, true)
		}
		return liveNoop("session panel", x, y)
	}
	if top, ok := m.secTop["brain"]; ok && y >= top && y <= top+m.secRows["brain"] {
		if y == top {
			return liveHit("live:brain:header", "brain header", "focus.brain", x, y, true)
		}
		return liveHit("live:brain:row", "brain row", "brain.open", x, y, true)
	}
	return liveNoop("right panel", x, y)
}
