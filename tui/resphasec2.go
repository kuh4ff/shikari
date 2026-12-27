// Resilience Phase C (C2) — clickable TUI (DESIGN.md §2).
//
// Everything new for the click map lives in this one file so a
// shape drift at merge time (the parallel C1 agent owns the
// proxy-stats.json writer) is a one-file fix:
//
//   - the proxy-stats adapter (readProxyStats) — the TUI only
//     reads files/events, it never touches the Pool (§2.4);
//   - the dashboard strip spans (dashboardParts /
//     dashboardSpans, §2.4 option (a));
//   - the 9 new dialogs (all on the existing pushDialog stack,
//     Esc/q to close, focus restored by the stack);
//   - the click dispatch (strip segments, phase rows, session
//     rows, log lines) and the `:` palette commands (§2.5).
//
// Clicks are handled only in Update (Bubble Tea event loop);
// opening a dialog is a model mutation, never a scan block
// (§2.6). No new goroutine, no hover handling, left-click only
// (the Update MouseClickMsg case already gates on MouseLeft).
package tui

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"shikari/core/events"
)

// proxyRotatedType is the proxy_rotated event type (DESIGN §1.6).
// C1 owns the constant in core/events; the TUI reads the type by
// its literal string so this file never touches events.go.
const proxyRotatedType = "proxy_rotated"

// --- Proxy stats adapter (DESIGN §1.6, C1's shapes) -------------
//
// Field names relied on (DESIGN §1.6, exact):
//   ProxySnapshot{Total, Healthy, Active, Rotations, Requests,
//     Direct, Proxies []ProxyState}
//   ProxyState{Host, Score, Requests, OK, Limited, Fails,
//     CoolUntil, Status} — Status in {"healthy","cooling","dead"}.
// proxy-stats.json holds the Snapshot plus a rotation log (last
// 200). The reader is tolerant about the envelope — C1 writes
// either the snapshot fields at top level or under a
// "snapshot" key, and the rotation log under "rotation_log" —
// because the file is written by a parallel agent and the TUI
// must read whatever shape lands, never crash on a missing
// file, and never invent a proxy that is not in the file.

// proxyState is one proxy's live state (DESIGN §1.6).
type proxyState struct {
	Host      string    `json:"host"`
	Score     int       `json:"score"`
	Requests  int       `json:"requests"`
	OK        int       `json:"ok"`
	Limited   int       `json:"limited"`
	Fails     int       `json:"fails"`
	CoolUntil time.Time `json:"cool_until"`
	Status    string    `json:"status"`
}

// proxyRotation is one rotation-log row (DESIGN §1.6, last 200).
type proxyRotation struct {
	From       string `json:"from"`
	To         string `json:"to"`
	Reason     string `json:"reason"`
	TargetType string `json:"target_type"`
	TS         string `json:"ts"`
}

// proxySnapshot is the pool snapshot (DESIGN §1.6).
type proxySnapshot struct {
	Total     int             `json:"total"`
	Healthy   int             `json:"healthy"`
	Active    string          `json:"active"`
	Rotations int             `json:"rotations"`
	Requests  int             `json:"requests"`
	Direct    int             `json:"direct"`
	Proxies   []proxyState    `json:"proxies"`
	RotLog    []proxyRotation `json:"-"`
}

// proxyStatsFile is the tolerant envelope reader: snapshot
// fields at top level, or nested under "snapshot"; the rotation
// log under "rotation_log" (top level or nested). NOTE: the
// log key is "rotation_log", never "rotations" — "rotations"
// is the snapshot's rotation COUNT (§1.6), so a log under the
// same key would collide with it in one JSON object and make
// the whole file unreadable. Merge check for C1: write the
// log under "rotation_log".
type proxyStatsFile struct {
	proxySnapshot
	Snapshot  *proxySnapshot  `json:"snapshot"`
	RotLogAlt []proxyRotation `json:"rotation_log"`
}

// readProxyStats reads <dir>/proxy-stats.json. ok is false when
// the file is absent or unreadable — no pool configured (or no
// run yet) means the proxy segment, sidebar line and summary
// section are all absent (quiet-when-zero, like waf-bypass).
func readProxyStats(dir string) (proxySnapshot, bool) {
	data, err := os.ReadFile(filepath.Join(dir, "proxy-stats.json"))
	if err != nil {
		return proxySnapshot{}, false
	}
	var f proxyStatsFile
	if err := json.Unmarshal(data, &f); err != nil {
		return proxySnapshot{}, false
	}
	snap := f.proxySnapshot
	if f.Snapshot != nil {
		snap = *f.Snapshot
	}
	if len(f.RotLogAlt) > 0 {
		snap.RotLog = f.RotLogAlt
	}
	return snap, true
}

// proxySummary is the finished-summary proxy section
// (DESIGN §1.6 Snapshot): the same adapter, shared by
// LoadSummary so summary.go never parses the file twice.
func proxySummary(dir string) (proxySnapshot, bool) {
	return readProxyStats(dir)
}

// proxySegment renders the dashboard strip proxy segment
// (S8): "proxy <host> · H/T healthy · R rotations". "" when
// the pool is not configured.
func proxySegment(snap proxySnapshot) string {
	active := snap.Active
	if active == "" {
		active = "direct"
	}
	return fmt.Sprintf("proxy %s · %d/%d healthy · %d rotations",
		active, snap.Healthy, snap.Total, snap.Rotations)
}

// proxySidebarLine renders the session sidebar proxy line (R8).
func proxySidebarLine(snap proxySnapshot) string {
	active := snap.Active
	if active == "" {
		active = "direct"
	}
	return fmt.Sprintf("proxy: %s · %d/%d healthy · %d rot", active, snap.Healthy, snap.Total, snap.Rotations)
}

// proxyRotatedEvents returns the proxy_rotated events in the
// model's ring buffer, oldest first (live rotation feed for
// the proxy detail dialog).
func (m LiveModel) proxyRotatedEvents() []events.Event {
	var out []events.Event
	for _, ev := range m.events {
		if ev.Type == proxyRotatedType {
			out = append(out, ev)
		}
	}
	return out
}

// --- Dashboard strip spans (DESIGN §2.4 option (a)) ------------

// dashAction is what a dashboard strip segment does on click.
// dashNone segments (the Brain v2 strategy counter) are not in
// the click map and do nothing.
type dashAction int

const (
	dashNone dashAction = iota
	dashPhases
	dashFindings
	dashPayloads
	dashWAF
	dashStuck
	dashGate
	dashScope
	dashProxy
	dashFinished
	dashFrozen
	dashCrash
)

// dashPart is one dashboard strip segment: its rendered label
// plus its click action.
type dashPart struct {
	label  string
	action dashAction
}

// dashboardParts builds the strip's segments in render order.
// dashboardLine renders exactly these labels joined with
// " · " — the render is unchanged, only the parts are now
// named so clicks can find them.
func (m LiveModel) dashboardParts() []dashPart {
	w := m.width
	if w <= 0 {
		w = defaultWidth
	}
	return m.dashboardPartsWidth(w)
}

func (m LiveModel) dashboardPartsWidth(width int) []dashPart {
	parts := []dashPart{{label: m.pipelineFlowLineWidth(width), action: dashPhases}}
	epLabel := fmt.Sprintf("endpoints %d · candidates %d · confirmed %d · rejected %d",
		m.sum.Endpoints, m.sum.Candidates, m.sum.Confirmed, m.sum.Rejected)
	if width < 140 {
		epLabel = fmt.Sprintf("ep %d · cand %d · conf %d · rej %d",
			m.sum.Endpoints, m.sum.Candidates, m.sum.Confirmed, m.sum.Rejected)
	}
	parts = append(parts, dashPart{label: epLabel, action: dashFindings})
	parts = append(parts, dashPart{label: fmt.Sprintf("reqs %d · payloads %d", m.evReq, m.evPay), action: dashPayloads})
	// Resilience Phase B: the WAF-bypass counter, shown only
	// when a bypass has fired (a quiet hunt shows nothing).
	if m.evWAFBypass > 0 {
		parts = append(parts, dashPart{label: fmt.Sprintf("waf-bypass %d attempts / %d worked", m.evWAFBypass, m.evWAFWorked), action: dashWAF})
	}
	if m.evStrategySel > 0 {
		// Brain v2 Phase C (C4) strategy counter — not in the
		// Resilience click map (§2.3: a click on it does
		// nothing; the strategy surface lives on the tool
		// rows, not the strip).
		parts = append(parts, dashPart{label: fmt.Sprintf("strategy %d selected · %d confirmed · %d empty", m.evStrategySel, m.evStrategyConf, m.evStrategyEmpty), action: dashNone})
	}
	if seg := m.livenessSegment(); seg != "" {
		act := dashStuck
		if m.gatePaused && m.gateCard != nil {
			act = dashGate
		}
		parts = append(parts, dashPart{label: seg, action: act})
	}
	if m.scopeRate > 0 {
		parts = append(parts, dashPart{label: fmt.Sprintf("scope %d hosts · %d/s", m.scopeHosts, m.scopeRate), action: dashScope})
	} else {
		parts = append(parts, dashPart{label: "scope ?", action: dashScope})
	}
	// Resilience Phase C (C2, §1.6): the proxy segment, only
	// when a pool is configured (quiet-when-zero).
	if m.proxyOK {
		parts = append(parts, dashPart{label: proxySegment(m.proxyStats), action: dashProxy})
	}
	// R1 (DESIGN.md §2.5): the intercept status line — the
	// live proxy's listen address + recorded count, only when
	// intercept events have arrived (quiet-when-zero). It is
	// not clickable: the request list lives in the run dir,
	// not in the TUI.
	if line := interceptStatusLine(m.evInterceptAddr, m.evInterceptRecorded); line != "" {
		parts = append(parts, dashPart{label: line, action: dashNone})
	}
	// R6 (DESIGN.md §2.5): the browser capture line — the
	// headless crawl's recorded count, only when a browse run
	// has finished (quiet-when-zero). It is not clickable:
	// the rows live in the run dir, not in the TUI.
	if line := browserStatusLine(m.evBrowserCaptured); line != "" {
		parts = append(parts, dashPart{label: line, action: dashNone})
	}
	// R4 (DESIGN.md §2.5): the differential status line — the
	// confirmed-candidate count, only when diff_candidate
	// events have arrived (quiet-when-zero). Not clickable:
	// the candidate detail lives in the run dir
	// (diff-candidates.md), not in the TUI.
	if line := detectStatusLine(m.evDiffCandidates); line != "" {
		parts = append(parts, dashPart{label: line, action: dashNone})
	}
	// R2 (DESIGN.md §2.5): the authz candidate count — the
	// number of BOLA/BFLA candidates so far, only when at
	// least one has arrived (quiet-when-zero). It is not
	// clickable: the candidates live in the run dir.
	if line := authzStatusLine(m.evAuthzCandidates); line != "" {
		parts = append(parts, dashPart{label: line, action: dashNone})
	}
	// R3 (DESIGN.md §2.5): the flow deviation count — the
	// number of flow-abuse candidates so far, only when at
	// least one has arrived (quiet-when-zero). It is not
	// clickable: the candidates live in the run dir.
	if line := flowStatusLine(m.evFlowDeviations); line != "" {
		parts = append(parts, dashPart{label: line, action: dashNone})
	}
	// R8 (DESIGN.md §2.5): the api finding count — the
	// number of API-surface findings so far, only when at
	// least one has arrived (quiet-when-zero). It is not
	// clickable: the findings live in the run dir.
	if line := apiStatusLine(m.evAPIFindings); line != "" {
		parts = append(parts, dashPart{label: line, action: dashNone})
	}
	// R7 (DESIGN.md §2.5): the plan hypothesis count — the
	// number of hypotheses planned so far, only when at
	// least one has arrived (quiet-when-zero). It is not
	// clickable: the plan lives in the run dir (plan.json).
	if line := planStatusLine(m.evPlanHypotheses); line != "" {
		parts = append(parts, dashPart{label: line, action: dashNone})
	}
	// R5 (DESIGN.md §2.5): the race-won round count — the
	// number of race-won rounds so far, only when at least
	// one has arrived (quiet-when-zero). It is not
	// clickable: the candidates live in the run dir.
	if line := raceStatusLine(m.evRaceWon); line != "" {
		parts = append(parts, dashPart{label: line, action: dashNone})
	}
	if m.finished {
		if m.runErr != nil {
			parts = append(parts, dashPart{label: "✗ FINISHED WITH ERROR", action: dashFinished})
		} else {
			parts = append(parts, dashPart{label: "✓ FINISHED", action: dashFinished})
		}
	}
	if m.frozen {
		parts = append(parts, dashPart{label: "⏸ FROZEN — space to resume", action: dashFrozen})
	}
	if m.finished && m.crashLog != "" {
		parts = append(parts, dashPart{label: "✗ CRASH — log: " + m.crashLog, action: dashCrash})
	}
	if width < 140 {
		// Abbreviated segment labels so the strip fits one
		// row at 80-120 cols without mid-token truncation.
		for i := range parts {
			switch parts[i].action {
			case dashWAF:
				parts[i].label = fmt.Sprintf("waf-bypass %d/%d", m.evWAFBypass, m.evWAFWorked)
			case dashScope:
				if m.scopeRate > 0 {
					parts[i].label = fmt.Sprintf("scope %d · %d/s", m.scopeHosts, m.scopeRate)
				}
			case dashProxy:
				parts[i].label = fmt.Sprintf("proxy %s · %d/%d", m.proxyStats.Active, m.proxyStats.Healthy, m.proxyStats.Total)
			case dashStuck:
				if seg := m.livenessSegment(); seg != "" && !m.gatePaused {
					if f := strings.Fields(seg); len(f) >= 2 {
						parts[i].label = f[0] + " " + f[1]
					}
				}
			case dashNone:
				if strings.HasPrefix(parts[i].label, "strategy ") {
					parts[i].label = fmt.Sprintf("strat %d/%d/%d", m.evStrategySel, m.evStrategyConf, m.evStrategyEmpty)
				}
			}
		}
	}
	// Wave4-C priority shed: state/proxy/scope segments must
	// survive the width shed; quiet counters shed first.
	rank := func(a dashAction) int {
		switch a {
		case dashPhases:
			return 0
		case dashFinished, dashFrozen, dashCrash, dashGate:
			return 1
		case dashFindings:
			return 2
		case dashPayloads:
			return 3
		case dashWAF:
			return 4
		case dashStuck:
			return 5
		case dashScope:
			return 6
		case dashProxy:
			return 7
		default:
			return 8
		}
	}
	sort.SliceStable(parts, func(i, j int) bool { return rank(parts[i].action) < rank(parts[j].action) })
	// NEXT20 merge fix: phase names (width>=100) must not push
	// tail segments (strategy/proxy/waf/scope) off the strip.
	// If the named strip does not fit whole, fall back to the
	// glyph-only phase segment so every segment survives.
	if width >= 100 {
		total := 0
		for i, p := range parts {
			if i > 0 {
				total += len([]rune(" · "))
			}
			total += len([]rune(p.label))
		}
		if total > width {
			parts[0].label = m.pipelineFlowLineWidth(0)
		}
	}
	return parts
}

// dashSpan is one segment's x-range in the rendered strip:
// [start, end) in runes (== cells: the strip uses width-1
// glyphs only). end is clamped at the truncate point — a
// click past it does nothing.
type dashSpan struct {
	start, end int
	action     dashAction
}

// dashboardSpans returns every segment's x-span for a strip
// rendered at width. Spans start at or after width are
// dropped (truncated away).
func (m LiveModel) dashboardSpans(width int) []dashSpan {
	parts := m.dashboardPartsWidth(width)
	var spans []dashSpan
	pos := 0
	for i, p := range parts {
		if i > 0 {
			pos += len([]rune(" · "))
		}
		start := pos
		end := start + len([]rune(p.label))
		pos = end
		if end > width {
			break // shed segment: not rendered, not clickable
		}
		spans = append(spans, dashSpan{start: start, end: end, action: p.action})
	}
	return spans
}

// clickDashboard dispatches a click on the dashboard strip
// (y == bodyTop-1) to the segment under x. A click on a
// gap, on the unclickable strategy segment, or past the
// truncate point does nothing.
func (m *LiveModel) clickDashboard(x, width int) tea.Cmd {
	for _, sp := range m.dashboardSpans(width) {
		if x < sp.start || x >= sp.end {
			continue
		}
		switch sp.action {
		case dashPhases:
			m.openPhasesDialog()
		case dashFindings:
			m.openFindingsView(false)
		case dashPayloads:
			m.openPayloadStatsDialog()
		case dashWAF:
			m.openWAFDialog()
		case dashStuck:
			m.openStuckDialog()
		case dashGate:
			m.reopenGateDialog()
		case dashScope:
			m.openScopeDialog()
		case dashProxy:
			m.openProxyDialog()
		case dashFinished:
			m.openFinishedDialog()
		case dashFrozen:
			return m.runCommand("resume", nil)
		case dashCrash:
			m.openCrashDialog()
		}
		return nil
	}
	return nil
}

// reopenGateDialog re-opens the gate card when the gate is
// pending but no dialog is visible (DESIGN §2.3 S6 — the
// stuck detector's "gate pending, no dialog visible" case).
// It calls the existing gate-pause path again; it invents no
// new gate mechanism. When a gate dialog is already open the
// click never reaches here (dialogs own clicks).
func (m *LiveModel) reopenGateDialog() {
	if !m.gatePaused || m.gateCard == nil {
		return
	}
	if !m.dialogs.IsEmpty() {
		return
	}
	card := *m.gateCard
	m.SetGatePaused(card, m.gateAllowSummary, m.gateOnDecide)
}

// --- Session sidebar row kinds (§2.3 R1–R9) --------------------
//
// secIdx["session"] carries one kind per rendered session line
// (before the brain header); wrapped lines repeat their row's
// kind, so a click on either half of a wrapped line opens the
// same dialog.
const (
	sessionKindOther = iota
	sessionKindTarget
	sessionKindEndpoints
	sessionKindConfirmed
	sessionKindParams
	sessionKindPayloads
	sessionKindEvents
	sessionKindWAF
	sessionKindProxy
	sessionKindKeys
)

// clickSessionRow dispatches a click on a session sidebar row
// by its kind. Unmapped lines (AI line, Brain R1–R12 line)
// only focus the right panel — today's behaviour for them.
func (m *LiveModel) clickSessionRow(kind int) tea.Cmd {
	switch kind {
	case sessionKindTarget:
		m.openTargetDialog()
	case sessionKindEndpoints:
		m.openFindingsView(false)
	case sessionKindConfirmed:
		m.openFindingsView(true)
	case sessionKindParams:
		m.openEndpointsDialog()
	case sessionKindPayloads:
		m.openPayloadStatsDialog()
	case sessionKindEvents:
		m.focus = indexOf(focusSections, "log")
		m.activateFocused()
	case sessionKindWAF:
		m.openWAFDialog()
	case sessionKindProxy:
		m.openProxyDialog()
	case sessionKindKeys:
		m.openKeysScreen()
	default:
		m.focus = indexOf(focusSections, "brain")
	}
	return nil
}

// openFindingsView focuses the findings table. When
// rejectedFocus is true and a rejected item exists, the
// selection lands on the first rejected item (R3).
func (m *LiveModel) openFindingsView(rejectedFocus bool) {
	m.navHome()
	m.focus = indexOf(focusSections, "findings")
	items := dashboardItems(m.sum)
	if len(items) == 0 {
		return
	}
	m.findingSel = 0
	if rejectedFocus {
		for i, it := range items {
			if fi, ok := it.(findingItem); ok && fi.status == "rejected" {
				m.findingSel = i
				break
			}
		}
	}
}

// --- Log tail → event mapping (Appendix UNVERIFIED #3) --------
//
// RESOLVED: in verbose mode the tail viewport shows
// EventLines(50) — the last 50 events, oldest first — so a
// visible tail row maps to its event by
//   contentIdx = viewport.YOffset() + (y - secTop["log"] - 1)
//   event = last-50-events[contentIdx].
// The viewport's own offset is the scroll position, so a
// scrolled-up tail still maps. In compact mode the tail shows
// LogTail() (checkpoint lines, not events) — those lines have
// no event to map to, so they keep today's behaviour (focus
// only); that is a recorded limitation, not a faked mapping.

// logTailEventAt returns the event behind the tail row at y
// (top is secTop["log"], the tail's title row). ok is false
// when the row is not a mappable event line.
func (m LiveModel) logTailEventAt(y, top int) (events.Event, bool) {
	if !m.verbose || len(m.events) == 0 {
		return events.Event{}, false
	}
	// -2: title row + filter chip row sit above the stream.
	r := y - top - 2
	if r < 0 {
		return events.Event{}, false
	}
	lines := m.logTailLines()
	contentIdx := m.logViewport.YOffset() + r
	if contentIdx < 0 || contentIdx >= len(lines) {
		return events.Event{}, false
	}
	evs := FilterEvents(m.events, m.VerboseFilter())
	if len(evs) > 50 {
		evs = evs[len(evs)-50:]
	}
	if contentIdx >= len(evs) {
		return events.Event{}, false
	}
	return evs[contentIdx], true
}

// openLogLineDetail opens the detail dialog for one tail event
// line: request_sent / payload_sent → request detail,
// waf_bypass → WAF detail, step_heartbeat → stuck detail,
// validate_verdict → finding detail. Other event types keep
// today's behaviour (focus only). It reports whether a detail
// opened, so the caller can fall back to activateFocused.
func (m *LiveModel) openLogLineDetail(y, top int) bool {
	ev, ok := m.logTailEventAt(y, top)
	if !ok {
		return false
	}
	switch ev.Type {
	case events.TypeRequestSent, events.TypePayloadSent:
		m.openRequestDialog(ev)
		return true
	case events.TypeWAFBypass:
		m.openWAFDialog()
		return true
	case events.TypeStepHeartbeat:
		m.openStuckDialog()
		return true
	case events.TypeValidateVerdict:
		if ev.Item != "" {
			m.navFinding(ev.Item)
			return true
		}
	}
	return false
}

// logViewLines are the lines the log center view shows — the
// same source the tail uses (EventLines(30) verbose, LogTail
// compact). The log selection (logSel) indexes into these.
func (m LiveModel) logViewLines() []string {
	if (m.verbose || m.VerboseFilter() != VerboseFilterAll) && len(m.events) > 0 {
		return m.EventLines(30)
	}
	return m.LogTail()
}

// openLogViewDetail opens the request detail for the selected
// log-view line (Enter in the log view, §2.5). It reports
// whether a detail opened.
func (m *LiveModel) openLogViewDetail() bool {
	if !m.verbose || len(m.events) == 0 {
		m.lastAction = "no request on this log line"
		return false
	}
	lines := m.logViewLines()
	sel := clampSel(m.logSel, len(lines))
	evs := m.events
	if len(evs) > 30 {
		evs = evs[len(evs)-30:]
	}
	if sel < 0 || sel >= len(evs) {
		return false
	}
	ev := evs[sel]
	switch ev.Type {
	case events.TypeRequestSent, events.TypePayloadSent:
		m.openRequestDialog(ev)
		return true
	case events.TypeWAFBypass:
		m.openWAFDialog()
		return true
	case events.TypeStepHeartbeat:
		m.openStuckDialog()
		return true
	case events.TypeValidateVerdict:
		if ev.Item != "" {
			m.navFinding(ev.Item)
			return true
		}
	}
	m.lastAction = "no request on this log line"
	return false
}

// --- Dialog openers (all via pushDialog) ----------------------

func (m *LiveModel) openPhasesDialog() {
	m.pushDialog(newPhasesDialog(m.phaseDetailRows()))
}

func (m *LiveModel) openPhaseDialog(idx int) {
	lines := m.phaseDetailLines(idx)
	m.pushDialog(newInfoDialog("phase detail — "+phaseNames[idx], lines))
}

func (m *LiveModel) openRequestDialog(ev events.Event) {
	m.pushDialog(newInfoDialog("request detail", requestDetailLines(m, ev)))
}

func (m *LiveModel) openPayloadStatsDialog() {
	m.pushDialog(newInfoDialog("payload stats", m.payloadStatsLines()))
}

func (m *LiveModel) openWAFDialog() {
	m.pushDialog(newInfoDialog("WAF detail", m.wafDetailLines()))
}

func (m *LiveModel) openStuckDialog() {
	m.pushDialog(newInfoDialog("stuck detail", m.stuckDetailLines()))
}

func (m *LiveModel) openProxyDialog() {
	m.pushDialog(newInfoDialog("proxy detail", m.proxyDetailLines()))
}

func (m *LiveModel) openScopeDialog() {
	m.pushDialog(newInfoDialog("scope detail", m.scopeDetailLines()))
}

func (m *LiveModel) openTargetDialog() {
	m.pushDialog(newInfoDialog("target detail", m.targetDetailLines()))
}

func (m *LiveModel) openEndpointsDialog() {
	m.pushDialog(newInfoDialog("endpoints — first page", m.endpointsLines()))
}

func (m *LiveModel) openFinishedDialog() {
	m.pushDialog(newInfoDialog("finished summary", finishedSummaryLines(m.dir)))
}

func (m *LiveModel) openCrashDialog() {
	// Crash log is raw evidence: markdown frame (heading +
	// fenced verbatim log), never reflowed prose.
	lines := crashLogLines(m.dir)
	var d mdDoc
	if len(lines) > 0 {
		d.field("crash log", strings.TrimPrefix(lines[0], "crash log: "))
		raw := lines[1:]
		if len(raw) > 0 && raw[len(raw)-1] == "esc — back" {
			raw = raw[:len(raw)-1]
		}
		if len(raw) > 0 {
			d.code(strings.Join(raw, "\n"))
		}
		d.quote("esc — back")
	}
	m.pushDialog(newMarkdownInfoDialog("crash log", d.String()))
}

// --- Phase data (Appendix UNVERIFIED #4) ----------------------
//
// RESOLVED: leftRailContent renders PhaseLines() (7 rows) then
// phaseBarLine (1 row) as content[0..7]; content line i sits
// at bodyTop+2+i, so the phases block is y in
// [bodyTop+2, bodyTop+10) with row i = phase i (0–6) and row 7
// = the progress bar. secTop["phases"] / secRows["phases"] /
// secIdx["phases"] are registered from exactly those rows
// (live.go leftRailContent), truncated with the content when
// the rail is short — a phase row cut by truncation is not
// clickable, it is not rendered.

var phaseNames = []string{"discover", "live hosts", "endpoints", "fingerprint", "hunt", "validate", "report"}

// phaseStepKeys are the checkpoint/event step keys behind each
// phase row (phaseLinesFor matches latest against these).
var phaseStepKeys = []string{"discover", "live", "endpoints", "fingerprint", "hunt", "validate", "report"}

// phaseStatus returns one phase's status: done / running /
// skipped / failed / unknown, from the same checkpoint-only
// array PhaseLines renders (P1-1: no count inference, no
// "queued" for a phase with no record).
func (m LiveModel) phaseStatus(idx int) string {
	statuses := phaseStatuses(m.sum)
	if idx < 0 || idx >= len(statuses) {
		return "unknown"
	}
	return statuses[idx]
}

// phaseEvents counts the model's events belonging to one phase.
func (m LiveModel) phaseEvents(idx int) int {
	if idx < 0 || idx >= len(phaseStepKeys) {
		return 0
	}
	n := 0
	for _, ev := range m.events {
		if ev.Step == phaseStepKeys[idx] {
			n++
		}
	}
	return n
}

// phaseDuration renders a phase's span from its first to its
// last event timestamp ("—" when the phase has no events —
// duration is event evidence, never invented).
func (m LiveModel) phaseDuration(idx int) string {
	if idx < 0 || idx >= len(phaseStepKeys) {
		return "—"
	}
	var first, last time.Time
	for _, ev := range m.events {
		if ev.Step != phaseStepKeys[idx] || ev.Ts.IsZero() {
			continue
		}
		if first.IsZero() || ev.Ts.Before(first) {
			first = ev.Ts
		}
		if last.IsZero() || ev.Ts.After(last) {
			last = ev.Ts
		}
	}
	if first.IsZero() {
		return "—"
	}
	return last.Sub(first).Round(time.Second).String()
}

// phaseDetailRows builds the phases-view rows: one per phase —
// name, status, duration, tools (checkpoints), events,
// watchdog state.
func (m LiveModel) phaseDetailRows() []string {
	lines := []string{"7 phases — click a row in the left rail, or ↑↓ + enter here, for detail:"}
	for i, name := range phaseNames {
		tools := 0
		for _, cp := range m.sum.Checkpoints {
			if cp.Step == phaseStepKeys[i] {
				tools++
			}
		}
		lines = append(lines, fmt.Sprintf("  %s — %s · %s · %d checkpoint(s) · %d event(s)",
			name, m.phaseStatus(i), m.phaseDuration(i), tools, m.phaseEvents(i)))
	}
	if st, ok := readStuckInfo(m.dir); ok {
		lines = append(lines, fmt.Sprintf("watchdog: STUCK on %s/%s — elapsed %s of %s timeout (gate pending: %v)",
			st.Step, st.Item, formatSecs(st.ElapsedSec), formatSecs(st.TimeoutSec), st.GatePending))
	} else if m.gatePaused {
		lines = append(lines, "watchdog: gate pending — no stuck.json")
	} else {
		lines = append(lines, "watchdog: no stuck.json — nothing stuck")
	}
	return lines
}

// phaseDetailLines builds one phase's detail dialog body.
func (m LiveModel) phaseDetailLines(idx int) []string {
	if idx < 0 || idx >= len(phaseNames) {
		return []string{"no such phase"}
	}
	lines := []string{
		fmt.Sprintf("phase: %s", phaseNames[idx]),
		fmt.Sprintf("status: %s", m.phaseStatus(idx)),
		fmt.Sprintf("duration (first–last event): %s", m.phaseDuration(idx)),
		fmt.Sprintf("events: %d", m.phaseEvents(idx)),
	}
	var cps []string
	for _, cp := range m.sum.Checkpoints {
		if cp.Step == phaseStepKeys[idx] {
			line := fmt.Sprintf("  %s: %s", cp.Item, cp.Status)
			if cp.Detail != "" {
				line += " — " + cp.Detail
			}
			cps = append(cps, line)
		}
	}
	if len(cps) > 0 {
		lines = append(lines, "checkpoints:")
		lines = append(lines, cps...)
	} else {
		lines = append(lines, "checkpoints: none recorded for this phase")
	}
	if st, ok := readStuckInfo(m.dir); ok && st.Step == phaseStepKeys[idx] {
		lines = append(lines, fmt.Sprintf("watchdog: STUCK — elapsed %s of %s timeout, last heartbeat %s, probes sent %d",
			formatSecs(st.ElapsedSec), formatSecs(st.TimeoutSec), st.LastHeartbeat, st.ProbesSent))
	}
	lines = append(lines, "esc — back")
	return lines
}

func formatSecs(f float64) string {
	return (time.Duration(f * float64(time.Second))).Round(time.Second).String()
}

// --- Dialog content builders -----------------------------------

// requestDetailLines builds a request detail dialog body from
// one request_sent / payload_sent event: method, redacted URL,
// status, ms, WAF signal when a waf_bypass event names the
// same point, linked candidate when a candidate URL matches.
func requestDetailLines(m *LiveModel, ev events.Event) []string {
	lines := []string{
		fmt.Sprintf("method: %s", ev.Method),
		fmt.Sprintf("url: %s", ev.URL),
		fmt.Sprintf("status: %d", ev.Status),
		fmt.Sprintf("time: %d ms", ev.Ms),
		fmt.Sprintf("at: %s", ev.Ts.Format(time.RFC3339)),
	}
	if ev.Type == events.TypePayloadSent {
		lines = append(lines,
			fmt.Sprintf("payload: %s (param %s, ref %s)", ev.Generator, ev.Param, ev.Ref))
	}
	for _, wev := range m.events {
		if wev.Type == events.TypeWAFBypass && strings.Contains(wev.Detail, ev.URL) {
			lines = append(lines, fmt.Sprintf("WAF signal: %s", wev.Detail))
			break
		}
	}
	linked := false
	// NEXT27-FE distinct partitions: CandidatesArr is
	// unconfirmed only, so a confirmed finding at this URL
	// must still link (labelled confirmed, never candidate).
	for _, c := range m.sum.Findings {
		if c.URL == ev.URL {
			lines = append(lines, fmt.Sprintf("linked candidate: %s — %s (%s) [CONFIRMED]", c.ID, c.Title, c.Severity))
			linked = true
		}
	}
	for _, c := range m.sum.CandidatesArr {
		if c.URL == ev.URL {
			lines = append(lines, fmt.Sprintf("linked candidate: %s — %s (%s)", c.ID, c.Title, c.Severity))
			linked = true
		}
	}
	if !linked {
		lines = append(lines, "linked candidate: none (no candidate URL matches)")
	}
	lines = append(lines, "esc — back")
	return lines
}

// payloadStatsLines builds the payload stats detail body.
func (m LiveModel) payloadStatsLines() []string {
	p := m.payload
	lines := []string{
		fmt.Sprintf("mode: %s", p.Mode),
		fmt.Sprintf("probes sent: %d (GET %d · POST %d · WS %d)", p.total(), p.ProbesSentGET, p.ProbesSentPOST, p.ProbesSentWS),
		fmt.Sprintf("candidates from payloads: %d", p.Candidates),
		fmt.Sprintf("events: %d requests · %d payloads", m.evReq, m.evPay),
	}
	byStep := map[string]int{}
	for _, ev := range m.events {
		if ev.Type == events.TypePayloadSent {
			byStep[ev.Step]++
		}
	}
	if len(byStep) > 0 {
		lines = append(lines, "payload probes by step:")
		steps := make([]string, 0, len(byStep))
		for s := range byStep {
			steps = append(steps, s)
		}
		sort.Strings(steps)
		for _, s := range steps {
			lines = append(lines, fmt.Sprintf("  %s: %d", s, byStep[s]))
		}
	}
	if st, ok := readStuckInfo(m.dir); ok {
		lines = append(lines, fmt.Sprintf("watchdog: STUCK on %s/%s — payloads step may be skipped at its deadline", st.Step, st.Item))
	}
	lines = append(lines, "esc — back")
	return lines
}

// wafDetailLines builds the WAF detail body: attempts /
// worked / blocked / challenges from the live counters, per
// variant counts and the per-point list from waf_bypass
// events, plus the strategy.json audit rows that carry a WAF
// signal.
func (m LiveModel) wafDetailLines() []string {
	blocked, challenges := 0, 0
	variants := map[string]int{}
	points := map[string][]string{}
	var pointOrder []string
	for _, ev := range m.events {
		if ev.Type != events.TypeWAFBypass {
			continue
		}
		switch ev.Verdict {
		case "worked":
		case "challenge":
			challenges++
		default:
			blocked++
		}
		// Detail shape (events.WAFBypass): "point: variant ->
		// outcome (signal)".
		detail := ev.Detail
		point, rest := detail, ""
		if i := strings.Index(detail, ": "); i >= 0 {
			point, rest = detail[:i], detail[i+2:]
		}
		variant := rest
		if i := strings.Index(rest, " -> "); i >= 0 {
			variant = rest[:i]
		}
		if variant != "" {
			variants[variant]++
		}
		if _, ok := points[point]; !ok {
			pointOrder = append(pointOrder, point)
		}
		points[point] = append(points[point], variant+" → "+ev.Verdict)
	}
	lines := []string{}
	// Honest progress (3 Dec 2026): when 4xx exist but no
	// bypass attempt has run, lead with what the count means
	// in plain language — the sidebar's "4x 4xx" alone reads
	// as a WAF verdict, which it is not.
	if lead := m.wafDetailLead(); lead != "" {
		lines = append(lines, lead)
	}
	lines = append(lines, fmt.Sprintf("attempts: %d · worked: %d · blocked: %d · challenges: %d",
		m.evWAFBypass, m.evWAFWorked, blocked, challenges))
	if len(variants) > 0 {
		lines = append(lines, "per-variant attempts:")
		names := make([]string, 0, len(variants))
		for v := range variants {
			names = append(names, v)
		}
		sort.Strings(names)
		for _, v := range names {
			lines = append(lines, fmt.Sprintf("  %s: %d", v, variants[v]))
		}
	}
	if len(pointOrder) > 0 {
		lines = append(lines, "per-point:")
		for _, p := range pointOrder {
			lines = append(lines, fmt.Sprintf("  %s: %s", p, strings.Join(points[p], ", ")))
		}
	}
	// strategy.json audit rows carrying a WAF signal (Phase B
	// fields waf_signal / bypass_attempts).
	n := 0
	for _, rec := range readStrategyAudit(m.dir) {
		if rec.WAFSignal != "" {
			n++
			if n <= 10 {
				lines = append(lines, fmt.Sprintf("  audit %s: signal %s · %d bypass attempt(s) · outcome %s",
					rec.Tool, rec.WAFSignal, rec.BypassAttempts, rec.Outcome))
			}
		}
	}
	if n > 10 {
		lines = append(lines, fmt.Sprintf("  …and %d more audit rows with a WAF signal", n-10))
	}
	if n == 0 && m.evWAFBypass == 0 {
		lines = append(lines, "no WAF bypass attempts recorded yet")
	}
	lines = append(lines, "esc — back")
	return lines
}

// stuckDetailLines builds the stuck detail body: last
// activity (absolute time), current step + elapsed, watchdog
// status + deadline, stuck.json contents when present, gate
// pending status.
func (m LiveModel) stuckDetailLines() []string {
	lines := []string{}
	if m.lastActivity.IsZero() {
		lines = append(lines, "last activity: none yet (no events seen)")
	} else {
		lines = append(lines, fmt.Sprintf("last activity: %s", m.lastActivity.Format(time.RFC3339)))
	}
	if m.currentStep != "" {
		elapsed := ""
		if !m.stepStarted.IsZero() && !m.lastActivity.IsZero() {
			elapsed = " · elapsed " + m.lastActivity.Sub(m.stepStarted).Round(time.Second).String()
		}
		lines = append(lines, fmt.Sprintf("current step: %s%s", m.currentStep, elapsed))
	} else {
		lines = append(lines, "current step: none")
	}
	if st, ok := readStuckInfo(m.dir); ok {
		lines = append(lines,
			fmt.Sprintf("watchdog: STUCK on %s/%s", st.Step, st.Item),
			fmt.Sprintf("  elapsed %s of %s timeout", formatSecs(st.ElapsedSec), formatSecs(st.TimeoutSec)),
			fmt.Sprintf("  last heartbeat: %s · last probe: %s · probes sent: %d", st.LastHeartbeat, st.LastProbe, st.ProbesSent),
			fmt.Sprintf("  gate pending: %v · at %s", st.GatePending, st.TS))
	} else {
		lines = append(lines, "watchdog: no stuck.json — nothing stuck")
	}
	if m.gatePaused && m.gateCard != nil {
		lines = append(lines, fmt.Sprintf("gate pending: %s %s (WAITING — decide in the gate dialog)", m.gateCard.Tool, m.gateCard.Operation))
	} else {
		lines = append(lines, "gate pending: no")
	}
	if m.frozen {
		lines = append(lines, "display: FROZEN (space to resume) — a display freeze never counts as stuck")
	}
	lines = append(lines, "esc — back")
	return lines
}

// proxyDetailLines builds the proxy detail body from
// proxy-stats.json + live proxy_rotated events. When no pool
// is configured it says so — it never invents a proxy.
func (m LiveModel) proxyDetailLines() []string {
	snap, ok := readProxyStats(m.dir)
	if !ok {
		return []string{"no proxy pool configured — the hunt runs direct", "esc — back"}
	}
	lines := []string{
		fmt.Sprintf("proxies: %d total · %d healthy · active %s", snap.Total, snap.Healthy, snap.Active),
		fmt.Sprintf("rotations: %d · requests via proxy: %d · direct: %d", snap.Rotations, snap.Requests, snap.Direct),
	}
	if len(snap.Proxies) == 0 {
		lines = append(lines, "per-proxy rows: none recorded")
	} else {
		lines = append(lines, "per-proxy:")
		for _, p := range snap.Proxies {
			cool := "—"
			if !p.CoolUntil.IsZero() {
				cool = p.CoolUntil.Format(time.RFC3339)
			}
			lines = append(lines, fmt.Sprintf("  %s — score %d · reqs %d · ok %d · 429s %d · fails %d · %s · cooling until %s",
				p.Host, p.Score, p.Requests, p.OK, p.Limited, p.Fails, p.Status, cool))
		}
	}
	rots := m.proxyRotatedEvents()
	if len(snap.RotLog) > 0 {
		lines = append(lines, "rotation log (last 20 in proxy-stats.json):")
		start := 0
		if len(snap.RotLog) > 20 {
			start = len(snap.RotLog) - 20
		}
		for _, r := range snap.RotLog[start:] {
			lines = append(lines, fmt.Sprintf("  %s → %s (%s, %s) %s", r.From, r.To, r.Reason, r.TargetType, r.TS))
		}
	} else if len(rots) > 0 {
		lines = append(lines, "rotations (live events):")
		start := 0
		if len(rots) > 20 {
			start = len(rots) - 20
		}
		for _, ev := range rots[start:] {
			lines = append(lines, fmt.Sprintf("  → %s (%s)", ev.Item, ev.Detail))
		}
	} else {
		lines = append(lines, "rotation log: none recorded yet")
	}
	lines = append(lines, "esc — back")
	return lines
}

// scopeDetailLines builds the scope detail body from the
// loaded scope.yaml (run dir copy — the same source the
// dashboard strip reads).
func (m LiveModel) scopeDetailLines() []string {
	lines := []string{}
	if m.scopeLoaded != nil {
		sc := m.scopeLoaded
		lines = append(lines,
			fmt.Sprintf("target: %s", sc.Target),
			fmt.Sprintf("rate: %d/s", sc.RateLimitPerSec),
			fmt.Sprintf("in-scope hosts (%d): %s", len(sc.InScope), strings.Join(sc.InScope, ", ")),
		)
		if len(sc.OutOfScope) > 0 {
			lines = append(lines, fmt.Sprintf("out-of-scope: %s", strings.Join(sc.OutOfScope, ", ")))
		}
		if len(sc.BlockedPaths) > 0 {
			lines = append(lines, fmt.Sprintf("blocked paths (%d): %s", len(sc.BlockedPaths), strings.Join(sc.BlockedPaths, ", ")))
		}
		if sc.H1User != "" {
			lines = append(lines, fmt.Sprintf("h1 user: %s", sc.H1User))
		}
	} else {
		lines = append(lines,
			fmt.Sprintf("hosts: %d · rate: %d/s", m.scopeHosts, m.scopeRate),
			"scope.yaml not loaded — in-scope host list unavailable")
	}
	lines = append(lines, "esc — back")
	return lines
}

// targetPlan is the local mirror of targettype-plan.json
// (core/targettype.Plan): the TUI reads the file, it does not
// import the classifier.
type targetPlan struct {
	Target      string `json:"target"`
	Class       string `json:"class"`
	Confidence  string `json:"confidence"`
	Reason      string `json:"reason"`
	HunterOrder []struct {
		ID string `json:"id"`
	} `json:"hunter_order"`
}

func readTargetPlan(dir string) (targetPlan, bool) {
	data, err := os.ReadFile(filepath.Join(dir, "targettype-plan.json"))
	if err != nil {
		return targetPlan{}, false
	}
	var p targetPlan
	if err := json.Unmarshal(data, &p); err != nil {
		return targetPlan{}, false
	}
	return p, true
}

// targetDetailLines builds the target detail body: target,
// scope hosts, rate, plan class when targettype-plan.json
// exists.
func (m LiveModel) targetDetailLines() []string {
	target := m.sum.Target
	if target == "" {
		target = m.dir
	}
	lines := []string{fmt.Sprintf("target: %s", target)}
	if m.scopeLoaded != nil {
		lines = append(lines,
			fmt.Sprintf("in-scope hosts (%d): %s", len(m.scopeLoaded.InScope), strings.Join(m.scopeLoaded.InScope, ", ")),
			fmt.Sprintf("rate: %d/s", m.scopeLoaded.RateLimitPerSec))
	} else {
		lines = append(lines, fmt.Sprintf("in-scope hosts: %d · rate: %d/s", m.scopeHosts, m.scopeRate))
	}
	if plan, ok := readTargetPlan(m.dir); ok {
		lines = append(lines,
			fmt.Sprintf("plan class: %s (confidence %s)", plan.Class, plan.Confidence))
		if plan.Reason != "" {
			lines = append(lines, "reason: "+plan.Reason)
		}
		if len(plan.HunterOrder) > 0 {
			n := len(plan.HunterOrder)
			if n > 5 {
				n = 5
			}
			var ids []string
			for _, h := range plan.HunterOrder[:n] {
				ids = append(ids, h.ID)
			}
			lines = append(lines, "hunter order (top 5): "+strings.Join(ids, ", "))
		}
	} else {
		lines = append(lines, "plan class: no targettype-plan.json — class unknown (hunt path never classified this run)")
	}
	lines = append(lines, "esc — back")
	return lines
}

// inventoryEndpoint is one row of inventory.json (path + URL
// only — the endpoints dialog never shows params or payloads).
type inventoryEndpoint struct {
	Path string `json:"path"`
	URL  string `json:"url"`
}

// endpointsLines lists the first page (15) of inventory.json
// endpoints. There is no endpoints center view in the TUI, so
// the R4 click opens this dialog instead of a center view —
// see REPORT.md (deviation D2).
func (m LiveModel) endpointsLines() []string {
	data, err := os.ReadFile(filepath.Join(m.dir, "inventory.json"))
	if err != nil {
		return []string{"no inventory.json — run `shikari discover` first", "esc — back"}
	}
	var inv struct {
		Endpoints []inventoryEndpoint `json:"endpoints"`
	}
	if err := json.Unmarshal(data, &inv); err != nil {
		return []string{"inventory.json is malformed", "esc — back"}
	}
	lines := []string{fmt.Sprintf("endpoints: %d (first page — 15)", len(inv.Endpoints))}
	n := len(inv.Endpoints)
	if n > 15 {
		n = 15
	}
	for _, ep := range inv.Endpoints[:n] {
		if ep.URL != "" {
			lines = append(lines, "  "+ep.URL)
		} else {
			lines = append(lines, "  "+ep.Path)
		}
	}
	if len(inv.Endpoints) > 15 {
		lines = append(lines, fmt.Sprintf("…and %d more", len(inv.Endpoints)-15))
	}
	lines = append(lines, "esc — back")
	return lines
}

// finishedSummaryLines renders the finished summary for the
// S9 click: the same PlainSummary the `tui` command prints
// after a run (plus the proxy section from §1.6).
func finishedSummaryLines(dir string) []string {
	return strings.Split(strings.TrimRight(PlainSummary(dir), "\n"), "\n")
}

// crashLogLines renders the crash log's first 20 lines for
// the S9 crash click (path + head — the full file lives on
// disk at <dir>/crash.log).
func crashLogLines(dir string) []string {
	p := filepath.Join(dir, "crash.log")
	data, err := os.ReadFile(p)
	if err != nil {
		return []string{"crash log not found: " + p, "esc — back"}
	}
	lines := []string{"crash log: " + p}
	raw := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
	n := len(raw)
	if n > 20 {
		n = 20
	}
	lines = append(lines, raw[:n]...)
	if len(raw) > 20 {
		lines = append(lines, fmt.Sprintf("…and %d more lines in the file", len(raw)-20))
	}
	lines = append(lines, "esc — back")
	return lines
}

// stuckInfo is the local mirror of watchdog.StuckInfo
// (stuck.json): the TUI reads the file, it does not import
// the watchdog.
type stuckInfo struct {
	Step          string  `json:"step"`
	Item          string  `json:"item"`
	ElapsedSec    float64 `json:"elapsed_s"`
	TimeoutSec    float64 `json:"timeout_s"`
	LastHeartbeat string  `json:"last_heartbeat"`
	LastProbe     string  `json:"last_probe,omitempty"`
	ProbesSent    int     `json:"probes_sent"`
	SubStep       string  `json:"sub_step,omitempty"`
	GatePending   bool    `json:"gate_pending"`
	TS            string  `json:"ts"`
}

func readStuckInfo(dir string) (stuckInfo, bool) {
	data, err := os.ReadFile(filepath.Join(dir, "stuck.json"))
	if err != nil {
		return stuckInfo{}, false
	}
	var st stuckInfo
	if err := json.Unmarshal(data, &st); err != nil {
		return stuckInfo{}, false
	}
	return st, true
}

// --- Dialogs ----------------------------------------------------

// newInfoDialog builds a read-only text dialog (Close button,
// pgup/pgdn scroll, esc/q close via the stack). All nine C2
// dialogs except the phases view are info dialogs.
func newInfoDialog(title string, lines []string) *infoDialog {
	closeBtn := NewButton("Close", "close")
	return &infoDialog{
		title:  title,
		lines:  lines,
		footer: DialogFooter{Primary: NewButtonRow(closeBtn)},
	}
}

// newMarkdownInfoDialog is newInfoDialog with a ready
// markdown document (crash log fenced raw, lane B).
func newMarkdownInfoDialog(title, md string) *infoDialog {
	d := newInfoDialog(title, nil)
	d.md = md
	return d
}

type infoDialog struct {
	title     string
	lines     []string
	md        string // ready markdown; "" = convert lines
	footer    DialogFooter
	lastWidth int
	geom      DialogLayoutGeometry
	scroll    int
}

func (d *infoDialog) Title() string             { return d.title }
func (d *infoDialog) Size() DialogSize          { return DialogLarge }
func (d *infoDialog) Dismissible() bool         { return true }
func (d *infoDialog) CloseOnClickOutside() bool { return true }

func (d *infoDialog) Update(msg tea.Msg) (Dialog, tea.Cmd) {
	switch m := msg.(type) {
	case tea.KeyPressMsg:
		switch m.String() {
		case "pgup":
			if d.scroll > 0 {
				d.scroll--
			}
			return d, nil
		case "pgdn", "pgdown":
			d.scroll++
			return d, nil
		case "left", "right", "tab", "shift+tab", "enter", " ", "space":
			footer, activated, cmd := d.footer.Update(m)
			d.footer = footer
			if activated == "close" {
				return nil, nil
			}
			return d, cmd
		}
		return d, nil
	}
	footer, activated, cmd := d.footer.Update(msg)
	d.footer = footer
	if activated == "close" {
		return nil, nil
	}
	return d, cmd
}

func (d *infoDialog) View(width, height int) string {
	d.lastWidth = width
	// Lane B: every detail dialog renders through the one
	// markdown component (phase/request/payload/WAF/stuck/
	// proxy/scope/target/endpoints/finished + crash fenced).
	body := PlainDialogLines(d.lines, width)
	if d.md != "" {
		body = MarkdownDialogLines(d.md, width)
	}
	layout := DialogLayout{
		Title:  d.Title(),
		Body:   body,
		Footer: d.footer,
		Scroll: d.scroll,
	}
	box, geom := layout.Render(width, height)
	d.geom = geom
	return box
}

func (d *infoDialog) HandleClick(x, y int) (Dialog, tea.Cmd, bool) {
	if d.geom.FooterRow < 0 {
		return d, nil, true
	}
	if y != d.geom.FooterRow {
		return d, nil, true
	}
	row, action, cmd := d.footer.Primary.HandleClick(x - 2)
	d.footer.Primary = row
	if action == "close" {
		return nil, nil, true
	}
	_ = cmd
	return d, nil, true
}

func (d *infoDialog) HandleMotion(x, y int) (Dialog, tea.Cmd) {
	if d.geom.FooterRow >= 0 && y == d.geom.FooterRow {
		d.footer.Primary.HandleMotion(x - 2)
	} else {
		d.footer.Primary.HandleMotion(-1)
	}
	return d, nil
}

func (d *infoDialog) OnClose() tea.Cmd { return nil }

// openPhaseDetailMsg asks the model to open a phase detail
// dialog for one phase row (sent by the phases dialog's Enter
// key — a dialog cannot push another dialog itself).
type openPhaseDetailMsg struct{ idx int }

// phasesDialog is the phases view: the 7 phase rows,
// selectable with ↑/↓, Enter opens that phase's detail
// (via openPhaseDetailMsg), esc closes. It is the keyboard
// path to a phase detail (§2.5): `:phases`, ↑↓, Enter.
type phasesDialog struct {
	rows   []string
	sel    int
	footer DialogFooter
	geom   DialogLayoutGeometry
	scroll int
}

func newPhasesDialog(rows []string) *phasesDialog {
	closeBtn := NewButton("Close", "close")
	return &phasesDialog{
		rows:   rows,
		footer: DialogFooter{Primary: NewButtonRow(closeBtn)},
	}
}

func (d *phasesDialog) Title() string             { return "phases" }
func (d *phasesDialog) Size() DialogSize          { return DialogLarge }
func (d *phasesDialog) Dismissible() bool         { return true }
func (d *phasesDialog) CloseOnClickOutside() bool { return true }

// phaseRowCount is the number of selectable rows: the 7 phase
// rows (rows[1..7] — rows[0] is the header line).
func (d *phasesDialog) phaseRowCount() int {
	if len(d.rows) <= 1 {
		return 0
	}
	n := len(d.rows) - 1
	if n > 7 {
		n = 7
	}
	return n
}

func (d *phasesDialog) bodyLines() []string {
	out := make([]string, len(d.rows))
	copy(out, d.rows)
	for i := 1; i <= d.phaseRowCount(); i++ {
		mark := "  "
		if d.sel == i-1 {
			mark = "▸ "
		}
		// Row markdown (lane B): phase name bold, visible
		// width unchanged, selection marker preserved.
		out[i] = mark + RowMarkdownLine(strings.TrimPrefix(out[i], "  "))
	}
	if len(out) > 0 {
		out[0] = RowMarkdownLine(out[0])
	}
	return out
}

func (d *phasesDialog) Update(msg tea.Msg) (Dialog, tea.Cmd) {
	switch m := msg.(type) {
	case tea.KeyPressMsg:
		switch m.String() {
		case "up", "k":
			if d.sel > 0 {
				d.sel--
			}
			return d, nil
		case "down", "j":
			if d.sel < d.phaseRowCount()-1 {
				d.sel++
			}
			return d, nil
		case "enter":
			idx := d.sel
			return d, func() tea.Msg { return openPhaseDetailMsg{idx: idx} }
		case "pgup":
			if d.scroll > 0 {
				d.scroll--
			}
			return d, nil
		case "pgdn", "pgdown":
			d.scroll++
			return d, nil
		case "left", "right", "tab", "shift+tab", " ":
			footer, activated, cmd := d.footer.Update(m)
			d.footer = footer
			if activated == "close" {
				return nil, nil
			}
			return d, cmd
		}
		return d, nil
	}
	footer, activated, cmd := d.footer.Update(msg)
	d.footer = footer
	if activated == "close" {
		return nil, nil
	}
	return d, cmd
}

func (d *phasesDialog) View(width, height int) string {
	layout := DialogLayout{
		Title:  d.Title(),
		Body:   d.bodyLines(),
		Footer: d.footer,
		Scroll: d.scroll,
	}
	box, geom := layout.Render(width, height)
	d.geom = geom
	return box
}

func (d *phasesDialog) HandleClick(x, y int) (Dialog, tea.Cmd, bool) {
	if d.geom.FooterRow < 0 {
		return d, nil, true
	}
	if y != d.geom.FooterRow {
		return d, nil, true
	}
	row, action, cmd := d.footer.Primary.HandleClick(x - 2)
	d.footer.Primary = row
	if action == "close" {
		return nil, nil, true
	}
	_ = cmd
	return d, nil, true
}

func (d *phasesDialog) HandleMotion(x, y int) (Dialog, tea.Cmd) {
	if d.geom.FooterRow >= 0 && y == d.geom.FooterRow {
		d.footer.Primary.HandleMotion(x - 2)
	} else {
		d.footer.Primary.HandleMotion(-1)
	}
	return d, nil
}

func (d *phasesDialog) OnClose() tea.Cmd { return nil }
