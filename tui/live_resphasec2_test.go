// Resilience Phase C (C2) — clickable TUI tests.
//
// Headless, deterministic: every event carries a fixed
// timestamp and the model clock (pollMsg ticks) is never sent.
// Clicks are fed to Update as tea.MouseClickMsg with real
// rendered coordinates (found via lineIndex on View().Content,
// like live83_test.go) — behaviour tests, not goldens, except
// the dashboard strip golden (with + without the proxy
// segment).
package tui

import (
	"reflect"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"shikari/core/events"
	"shikari/core/gate"
)

var resPhaseC2Time = time.Date(2026, 11, 30, 12, 0, 0, 0, time.FixedZone("IST", 5*60*60+30*60))

const resPhaseC2ProxyStats = `{"total":3,"healthy":2,"active":"p1.example","rotations":4,"requests":120,"direct":5,"proxies":[{"host":"p1.example","score":90,"requests":60,"ok":55,"limited":2,"fails":0,"status":"healthy"},{"host":"p2.example","score":40,"requests":40,"ok":20,"limited":15,"fails":2,"cool_until":"2026-11-30T12:00:00Z","status":"cooling"},{"host":"p3.example","score":0,"requests":20,"ok":0,"limited":20,"fails":5,"status":"dead"}],"rotation_log":[{"from":"p2.example","to":"p1.example","reason":"rate-limit","target_type":"e-commerce","ts":"2026-11-30T11:00:00Z"}]}`

const resPhaseC2ProxyStatsNested = `{"snapshot":{"total":2,"healthy":1,"active":"p9.example","rotations":1,"requests":10,"direct":0,"proxies":[{"host":"p9.example","score":80,"requests":10,"ok":10,"limited":0,"fails":0,"status":"healthy"}]},"rotation_log":[{"from":"","to":"p9.example","reason":"rotate-every","target_type":"unknown","ts":"2026-11-30T11:00:00Z"}]}`

const resPhaseC2ScopeYAML = `target: example.test
in_scope:
  - example.test
  - api.example.test
out_of_scope:
  - pay.example.test
rate_limit: 5
h1_user: kuashalx
blocked_paths:
  - /api/payment/complete
`

const resPhaseC2PlanJSON = `{"target":"example.test","class":"e-commerce","confidence":"high","reason":"cart + checkout endpoints","hunter_order":[{"id":"h13"},{"id":"h01"},{"id":"h05"}]}`

const resPhaseC2StuckJSON = `{"step":"hunt","item":"sqli-deep","elapsed_s":300,"timeout_s":600,"last_heartbeat":"2026-11-30T11:55:00Z","last_probe":"2026-11-30T11:59:00Z","probes_sent":42,"gate_pending":false,"ts":"2026-11-30T12:00:00Z"}`

// resModel builds a 120x40 live model on a fixture dir with
// the C2 fixture files (proxy stats, scope, plan, stuck)
// already written, so refreshExtras in the constructor picks
// them up.
func resModel(t *testing.T, verbose bool) LiveModel {
	t.Helper()
	dir := fixtureDir(t)
	writeFile(t, dir, "proxy-stats.json", resPhaseC2ProxyStats)
	writeFile(t, dir, "config/scope.yaml", resPhaseC2ScopeYAML)
	writeFile(t, dir, "targettype-plan.json", resPhaseC2PlanJSON)
	writeFile(t, dir, "stuck.json", resPhaseC2StuckJSON)
	m := NewLiveModelVerbose(dir, nil, verbose)
	m.width, m.height = 120, 40
	_ = m.View()
	return m
}

// resPlainModel is resModel without the proxy-stats file (the
// quiet-when-zero control).
func resPlainModel(t *testing.T) LiveModel {
	t.Helper()
	dir := fixtureDir(t)
	m := NewLiveModelVerbose(dir, nil, false)
	m.width, m.height = 120, 40
	_ = m.View()
	return m
}

func resClick(t *testing.T, m LiveModel, x, y int) LiveModel {
	t.Helper()
	updated, _ := m.Update(tea.MouseClickMsg{X: x, Y: y, Button: tea.MouseLeft})
	nm, ok := updated.(LiveModel)
	if !ok {
		t.Fatalf("Update did not return a LiveModel")
	}
	_ = nm.View()
	return nm
}

func resTopTitle(t *testing.T, m LiveModel) string {
	t.Helper()
	top := m.dialogs.Top()
	if top == nil {
		t.Fatalf("expected a dialog on top, stack is empty")
	}
	return top.Title()
}

func resApplyRequest(m *LiveModel, url string, status int) {
	ev := events.Request("GET", url, status, 42)
	ev.Ts = resPhaseC2Time
	m.applyEvent(ev)
}

func resApplyWAF(m *LiveModel) {
	ev := events.WAFBypass("sqli-deep", "https://example.test/?q", "double-encode", "rate-limit", "worked", 200)
	ev.Ts = resPhaseC2Time
	m.applyEvent(ev)
}

func resApplyPayload403(m *LiveModel) {
	ev := events.Payload("sqli-deep", "q", "magic:sqli", "double-encode", "https://example.test/?q", 403, 10)
	ev.Ts = resPhaseC2Time
	m.applyEvent(ev)
}

// TestResPhaseC2DashboardGoldenProxy: the dashboard strip
// shows no proxy segment without proxy-stats.json
// (quiet-when-zero) and shows "proxy p1.example · 2/3 healthy
// · 4 rotations" with it. The strip render is otherwise
// unchanged (phase + endpoints + reqs + scope still there).
func TestResPhaseC2DashboardGoldenProxy(t *testing.T) {
	plain := resPlainModel(t)
	if strings.Contains(plain.dashboardLine(200), "proxy ") {
		t.Fatalf("dashboard must be quiet without a proxy pool:\n%s", plain.dashboardLine(200))
	}
	m := resModel(t, false)
	line := m.dashboardLine(200)
	if !strings.Contains(line, "proxy p1.example · 2/3 healthy · 4 rotations") {
		t.Fatalf("dashboard must show the proxy segment:\n%s", line)
	}
	for _, want := range []string{"1/7", "endpoints 2 · candidates 2", "reqs 0 · payloads 0", "scope 2 hosts · 5/s"} {
		if !strings.Contains(line, want) {
			t.Fatalf("dashboard must keep %q:\n%s", want, line)
		}
	}
}

// TestResPhaseC2DashboardSpans: spans follow the rendered
// strip in order, end at the truncate point, and a click past
// the last span does nothing.
func TestResPhaseC2DashboardSpans(t *testing.T) {
	m := resModel(t, false)
	resApplyWAF(&m)
	resApplyRequest(&m, "https://example.test/", 200)
	spans := m.dashboardSpans(300)
	if len(spans) == 0 {
		t.Fatal("dashboard must have spans")
	}
	// Spans are ordered, non-overlapping, and tile the joined
	// strip: each span starts where the previous ended + 3
	// (the " · " separator).
	for i := 1; i < len(spans); i++ {
		if spans[i].start != spans[i-1].end+3 {
			t.Fatalf("span %d starts at %d, previous ends at %d", i, spans[i].start, spans[i-1].end)
		}
	}
	var actions []dashAction
	for _, sp := range spans {
		actions = append(actions, sp.action)
	}
	for _, want := range []dashAction{dashPhases, dashFindings, dashPayloads, dashWAF, dashStuck, dashScope} {
		found := false
		for _, a := range actions {
			if a == want {
				found = true
			}
		}
		if !found {
			t.Fatalf("spans must include action %d, got %v", want, actions)
		}
	}
	// Clicking past the last span (x = 199, strip is shorter)
	// opens nothing.
	m2 := resClick(t, m, 199, 3)
	if m2.dialogs.Len() != 0 {
		t.Fatalf("a click past the truncate point must do nothing, opened %q", resTopTitle(t, m2))
	}
	// The NOW strip (y = bodyTop-2) still opens Keys; the
	// dashboard row (y = bodyTop-1) no longer does.
	m3 := resClick(t, m, 2, 2)
	if _, ok := m3.dialogs.Top().(*KeysScreen); !ok {
		t.Fatalf("NOW-strip click must open the Keys screen, got %T", m3.dialogs.Top())
	}
}

// TestTUIClickMap: every new click target opens its
// action. One model per target (a click opens a dialog, and
// dialogs own further clicks).
func TestTUIClickMap(t *testing.T) {
	// S1: phase segment → phases view.
	{
		m := resModel(t, false)
		spans := m.dashboardSpans(120)
		var x int
		for _, sp := range spans {
			if sp.action == dashPhases {
				x = sp.start + 1
			}
		}
		m = resClick(t, m, x, 3)
		if _, ok := m.dialogs.Top().(*phasesDialog); !ok {
			t.Fatalf("S1 phase segment must open the phases view, got %T", m.dialogs.Top())
		}
	}
	// S2: endpoints segment → findings view (focus findings).
	{
		m := resModel(t, false)
		spans := m.dashboardSpans(120)
		var x int
		for _, sp := range spans {
			if sp.action == dashFindings {
				x = sp.start + 1
			}
		}
		m = resClick(t, m, x, 3)
		if m.dialogs.Len() != 0 {
			t.Fatalf("S2 must focus findings, not open a dialog, got %q", resTopTitle(t, m))
		}
		if focusSections[m.focus] != "findings" {
			t.Fatalf("S2 must focus findings, focus is %q", focusSections[m.focus])
		}
	}
	// S3: reqs segment → payload stats detail.
	{
		m := resModel(t, false)
		spans := m.dashboardSpans(120)
		var x int
		for _, sp := range spans {
			if sp.action == dashPayloads {
				x = sp.start + 1
			}
		}
		m = resClick(t, m, x, 3)
		if got := resTopTitle(t, m); got != "payload stats" {
			t.Fatalf("S3 must open payload stats, got %q", got)
		}
	}
	// S4: waf-bypass segment → WAF detail.
	{
		m := resModel(t, false)
		resApplyWAF(&m)
		_ = m.View()
		spans := m.dashboardSpans(120)
		var x int
		for _, sp := range spans {
			if sp.action == dashWAF {
				x = sp.start + 1
			}
		}
		m = resClick(t, m, x, 3)
		if got := resTopTitle(t, m); got != "WAF detail" {
			t.Fatalf("S4 must open WAF detail, got %q", got)
		}
	}
	// S5: liveness segment → stuck detail.
	{
		m := resModel(t, false)
		resApplyRequest(&m, "https://example.test/", 200)
		_ = m.View()
		spans := m.dashboardSpans(120)
		var x int
		for _, sp := range spans {
			if sp.action == dashStuck {
				x = sp.start + 1
			}
		}
		m = resClick(t, m, x, 3)
		if got := resTopTitle(t, m); got != "stuck detail" {
			t.Fatalf("S5 must open stuck detail, got %q", got)
		}
	}
	// S6: WAITING gate segment re-opens the gate dialog when
	// the gate is pending but no dialog is visible. A gate
	// pause adds the banner row, so the dashboard sits at
	// bodyTop-1 = 4 here, not 3.
	{
		m := resModel(t, false)
		m.gatePaused = true
		m.gateCard = &gate.Card{Tool: "sqlmap", Operation: "dump"}
		m.gateOnDecide = func(gate.Decision) {}
		_ = m.View()
		if !strings.Contains(m.dashboardLine(200), "WAITING gate: sqlmap dump") {
			t.Fatalf("dashboard must show WAITING gate:\n%s", m.dashboardLine(200))
		}
		spans := m.dashboardSpans(120)
		var x int
		for _, sp := range spans {
			if sp.action == dashGate {
				x = sp.start + 1
			}
		}
		m = resClick(t, m, x, m.liveGeom().bodyTop-1)
		if _, ok := m.dialogs.Top().(*GateCardDialog); !ok {
			t.Fatalf("S6 must re-open the gate card dialog, got %T", m.dialogs.Top())
		}
	}
	// S7: scope segment → scope detail.
	{
		m := resModel(t, false)
		spans := m.dashboardSpans(120)
		var x int
		for _, sp := range spans {
			if sp.action == dashScope {
				x = sp.start + 1
			}
		}
		m = resClick(t, m, x, 3)
		if got := resTopTitle(t, m); got != "scope detail" {
			t.Fatalf("S7 must open scope detail, got %q", got)
		}
	}
	// S8: proxy segment → proxy detail. The full strip is
	// wider than 120 cols, so this model runs at 220 cols —
	// at 120 the proxy segment is truncated away (and a
	// click past the truncate point does nothing, per §2.4).
	{
		m := resModel(t, false)
		m.width = 220
		_ = m.View()
		spans := m.dashboardSpans(220)
		var x int
		for _, sp := range spans {
			if sp.action == dashProxy {
				x = sp.start + 1
			}
		}
		m = resClick(t, m, x, 3)
		if got := resTopTitle(t, m); got != "proxy detail" {
			t.Fatalf("S8 must open proxy detail, got %q", got)
		}
	}
	// S9a: FINISHED segment → finished summary (220 cols —
	// the segment sits past the 120-col truncate point).
	{
		m := resModel(t, false)
		m.finished = true
		m.width = 220
		_ = m.View()
		spans := m.dashboardSpans(220)
		var x int
		for _, sp := range spans {
			if sp.action == dashFinished {
				x = sp.start + 1
			}
		}
		m = resClick(t, m, x, 3)
		if got := resTopTitle(t, m); got != "finished summary" {
			t.Fatalf("S9 finished must open the finished summary, got %q", got)
		}
	}
	// S9b: FROZEN segment → resume (space equivalent).
	{
		m := resModel(t, false)
		m.frozen = true
		m.width = 220
		_ = m.View()
		spans := m.dashboardSpans(220)
		var x int
		for _, sp := range spans {
			if sp.action == dashFrozen {
				x = sp.start + 1
			}
		}
		m = resClick(t, m, x, 3)
		if m.frozen {
			t.Fatal("S9 frozen click must resume the display")
		}
	}
	// S9c: CRASH segment → crash log dialog (220 cols).
	{
		m := resModel(t, false)
		m.finished = true
		writeFile(t, m.dir, "crash.log", "scan died: boom\nline2\n")
		m.crashLog = m.dir + "/crash.log"
		m.width = 220
		_ = m.View()
		spans := m.dashboardSpans(220)
		var x int
		for _, sp := range spans {
			if sp.action == dashCrash {
				x = sp.start + 1
			}
		}
		m = resClick(t, m, x, 3)
		if got := resTopTitle(t, m); got != "crash log" {
			t.Fatalf("S9 crash must open the crash log, got %q", got)
		}
	}
	// Strategy segment (Brain v2 C4) is not in the click map:
	// clicking it does nothing.
	{
		m := resModel(t, false)
		ev := events.StrategySelected("nuclei", []string{"S96"}, "a3f9c21e", 1, 3, "exact")
		ev.Ts = resPhaseC2Time
		m.applyEvent(ev)
		_ = m.View()
		spans := m.dashboardSpans(300)
		var x int
		for _, sp := range spans {
			if sp.action == dashNone {
				x = sp.start + 1
			}
		}
		m = resClick(t, m, x, 3)
		if m.dialogs.Len() != 0 {
			t.Fatalf("strategy segment click must do nothing, opened %q", resTopTitle(t, m))
		}
	}
	// P1–P7: phase rows → phase detail; P8: bar → phases view.
	{
		m := resModel(t, false)
		view := m.View().Content
		y := lineIndex(t, view, "? discover (no record)")
		m = resClick(t, m, 2, y)
		if got := resTopTitle(t, m); got != "phase detail — discover" {
			t.Fatalf("P1 must open the discover phase detail, got %q", got)
		}
	}
	{
		m := resModel(t, false)
		view := m.View().Content
		y := lineIndex(t, view, "? report (no record)")
		m = resClick(t, m, 2, y)
		if got := resTopTitle(t, m); got != "phase detail — report" {
			t.Fatalf("P7 must open the report phase detail, got %q", got)
		}
	}
	{
		m := resModel(t, false)
		view := m.View().Content
		y := lineIndex(t, view, "1/7 phases")
		m = resClick(t, m, 2, y)
		if _, ok := m.dialogs.Top().(*phasesDialog); !ok {
			t.Fatalf("P8 bar must open the phases view, got %T", m.dialogs.Top())
		}
	}
	// P8b (honest progress, 3 Dec 2026): the work line under
	// the bar is part of the phases block — clicking it opens
	// the phases view too.
	{
		m := resModel(t, false)
		view := m.View().Content
		y := lineIndex(t, view, "hunters 0/121 done") // embedded registry (P1-3): no-registry line is gone
		m = resClick(t, m, 2, y)
		if _, ok := m.dialogs.Top().(*phasesDialog); !ok {
			t.Fatalf("P8b work line must open the phases view, got %T", m.dialogs.Top())
		}
	}
	// R1–R9: session sidebar rows (x in the right rail).
	// Right rail starts at leftW+centerW = 90; x=92 is inside.
	{
		// R1 (re-skin dedupe): target lives in the header
		// once; clicking it there opens target detail.
		m := resModel(t, false)
		view := m.View().Content
		if strings.Contains(view, "Target   example.test") {
			t.Fatalf("inspector must not repeat the header target:\n%s", view)
		}
		m = resClick(t, m, 24, 0)
		if got := resTopTitle(t, m); got != "target detail" {
			t.Fatalf("R1 header target click must open target detail, got %q", got)
		}
	}
	{
		m := resModel(t, false)
		view := m.View().Content
		y := lineIndex(t, view, "endpoints: 2   candidates: 2")
		m = resClick(t, m, 92, y)
		if focusSections[m.focus] != "findings" {
			t.Fatalf("R2 must focus findings, focus is %q", focusSections[m.focus])
		}
	}
	{
		// R3 (re-skin dedupe): confirmed/rejected live in the
		// dashboard strip once (S2 click covers findings
		// focus); the inspector must not repeat the line.
		m := resModel(t, false)
		view := m.View().Content
		if strings.Contains(view, "confirmed: 1   rejected: 1") {
			t.Fatalf("inspector must not repeat dashboard counts:\n%s", view)
		}
		if !strings.Contains(view, "conf 1") && !strings.Contains(view, "confirmed 1") {
			t.Fatalf("dashboard strip must carry the counts once:\n%s", view)
		}
	}
	{
		m := resModel(t, false)
		view := m.View().Content
		y := lineIndex(t, view, "params 1 · forms 0 · roles 1")
		m = resClick(t, m, 92, y)
		if got := resTopTitle(t, m); got != "endpoints — first page" {
			t.Fatalf("R4 must open the endpoints list, got %q", got)
		}
	}
	{
		m := resModel(t, false)
		view := m.View().Content
		y := lineIndex(t, view, "payloads sent: 0")
		m = resClick(t, m, 92, y)
		if got := resTopTitle(t, m); got != "payload stats" {
			t.Fatalf("R5 must open payload stats, got %q", got)
		}
	}
	{
		m := resModel(t, true)
		resApplyRequest(&m, "https://example.test/", 200)
		m.refreshLogViewport()
		view := m.View().Content
		y := lineIndex(t, view, "events: 1 requests")
		m = resClick(t, m, 92, y)
		if m.viewMode != modeLog {
			t.Fatalf("R6 must open the log view, mode is %q", m.viewMode)
		}
	}
	{
		m := resModel(t, false)
		resApplyPayload403(&m)
		resApplyPayload403(&m)
		resApplyPayload403(&m)
		_ = m.View()
		view := m.View().Content
		y := lineIndex(t, view, "WAF?: 3x 403")
		m = resClick(t, m, 92, y)
		if got := resTopTitle(t, m); got != "WAF detail" {
			t.Fatalf("R7 must open WAF detail, got %q", got)
		}
	}
	{
		m := resModel(t, false)
		view := m.View().Content
		y := lineIndex(t, view, "proxy: p1.example")
		m = resClick(t, m, 92, y)
		if got := resTopTitle(t, m); got != "proxy detail" {
			t.Fatalf("R8 must open proxy detail, got %q", got)
		}
	}
	{
		m := resModel(t, false)
		view := m.View().Content
		y := lineIndex(t, view, "Keys: k / :keys")
		m = resClick(t, m, 92, y)
		if _, ok := m.dialogs.Top().(*KeysScreen); !ok {
			t.Fatalf("R9 must open the Keys screen, got %T", m.dialogs.Top())
		}
	}
	// Negative controls inside the map: right-click does
	// nothing; a header click does nothing.
	{
		m := resModel(t, false)
		updated, _ := m.Update(tea.MouseClickMsg{X: 2, Y: 6, Button: tea.MouseRight})
		nm := updated.(LiveModel)
		if nm.dialogs.Len() != 0 {
			t.Fatal("right-click must do nothing")
		}
		m = resClick(t, m, 2, 0)
		if m.dialogs.Len() != 0 {
			t.Fatal("header click must do nothing")
		}
	}
}

// TestResPhaseC2LogLines: a click on a rendered request line
// in the LIVE tail opens the request detail; a click on a
// waf_bypass line opens WAF detail; a step_heartbeat line
// opens stuck detail; a verdict line opens the finding
// detail. Compact (checkpoint) tail lines keep today's
// behaviour (focus + log view, no dialog).
func TestResPhaseC2LogLines(t *testing.T) {
	// Request line.
	{
		m := resModel(t, true)
		resApplyRequest(&m, "https://example.test/api/deal/1", 200)
		m.refreshLogViewport()
		_ = m.View()
		top := m.secTop["log"]
		m = resClick(t, m, 2, top+2) // title row + filter chip row above stream
		if got := resTopTitle(t, m); got != "request detail" {
			t.Fatalf("log request line must open request detail, got %q", got)
		}
		d := m.dialogs.Top().(*infoDialog)
		body := strings.Join(d.lines, "\n")
		if !strings.Contains(body, "url: https://example.test/api/deal/1") || !strings.Contains(body, "linked candidate: EV-H01-001") {
			t.Fatalf("request detail must show the URL + linked candidate:\n%s", body)
		}
	}
	// WAF line.
	{
		m := resModel(t, true)
		resApplyWAF(&m)
		m.refreshLogViewport()
		_ = m.View()
		top := m.secTop["log"]
		m = resClick(t, m, 2, top+2) // title row + filter chip row above stream
		if got := resTopTitle(t, m); got != "WAF detail" {
			t.Fatalf("log waf_bypass line must open WAF detail, got %q", got)
		}
	}
	// Heartbeat line.
	{
		m := resModel(t, true)
		ev := events.Heartbeat("hunt", "sqli-deep", 3, "probing", resPhaseC2Time)
		ev.Ts = resPhaseC2Time
		m.applyEvent(ev)
		m.refreshLogViewport()
		_ = m.View()
		top := m.secTop["log"]
		m = resClick(t, m, 2, top+2) // title row + filter chip row above stream
		if got := resTopTitle(t, m); got != "stuck detail" {
			t.Fatalf("log step_heartbeat line must open stuck detail, got %q", got)
		}
	}
	// Verdict line → finding detail (center view, not dialog).
	{
		m := resModel(t, true)
		ev := events.Verdict("validate", "EV-H01-001", "confirmed", "")
		ev.Ts = resPhaseC2Time
		m.applyEvent(ev)
		m.refreshLogViewport()
		_ = m.View()
		top := m.secTop["log"]
		m = resClick(t, m, 2, top+2) // title row + filter chip row above stream
		if m.viewMode != modeFinding || m.detailID != "EV-H01-001" {
			t.Fatalf("log verdict line must open the finding detail, mode %q detail %q", m.viewMode, m.detailID)
		}
	}
	// Compact tail (no verbose): no mapping, focus + log view.
	{
		m := resModel(t, false)
		_ = m.View()
		top := m.secTop["log"]
		m = resClick(t, m, 2, top+2) // title row + filter chip row above stream
		if m.dialogs.Len() != 0 {
			t.Fatalf("compact tail click must not open a dialog, got %q", resTopTitle(t, m))
		}
		if m.viewMode != modeLog {
			t.Fatalf("compact tail click must open the log view, mode %q", m.viewMode)
		}
	}
}

// TestResPhaseC2SessionProxyLine: the session sidebar shows
// the proxy line only when a pool is configured.
func TestResPhaseC2SessionProxyLine(t *testing.T) {
	plain := resPlainModel(t)
	for _, l := range plain.sessionContent(plain.liveGeom()) {
		if strings.Contains(l, "proxy:") {
			t.Fatalf("sidebar must not show a proxy line without a pool: %q", l)
		}
	}
	m := resModel(t, false)
	found := false
	for _, l := range m.sessionContent(m.liveGeom()) {
		if strings.Contains(l, "proxy: p1.example") {
			found = true
		}
	}
	if !found {
		t.Fatalf("sidebar must show the proxy line with a pool:\n%v", m.sessionContent(m.liveGeom()))
	}
}

// TestResPhaseC2PaletteCommands: every new click action has a
// `:` palette command opening the same dialog.
func TestResPhaseC2PaletteCommands(t *testing.T) {
	cases := map[string]string{
		"phases":    "phases",
		"payloads":  "payload stats",
		"waf":       "WAF detail",
		"stuck":     "stuck detail",
		"scope":     "Scope — view + edit",
		"proxy":     "proxy detail",
		"target":    "target detail",
		"endpoints": "endpoints — first page",
	}
	for cmd, want := range cases {
		m := resModel(t, false)
		m.runCommand(cmd, nil)
		if got := resTopTitle(t, m); got != want {
			t.Fatalf(":%s must open %q, got %q", cmd, want, got)
		}
	}
}

// TestResPhaseC2PhasesDialogKeys: `:phases`, ↓, Enter opens
// that phase's detail on top of the phases view.
func TestResPhaseC2PhasesDialogKeys(t *testing.T) {
	m := resModel(t, false)
	m.runCommand("phases", nil)
	if _, ok := m.dialogs.Top().(*phasesDialog); !ok {
		t.Fatalf(":phases must open the phases view, got %T", m.dialogs.Top())
	}
	updated, _ := m.Update(tea.KeyPressMsg{Text: "down"})
	m = updated.(LiveModel)
	updated, cmd := m.Update(tea.KeyPressMsg{Text: "enter"})
	m = updated.(LiveModel)
	if cmd == nil {
		t.Fatal("Enter on a phases row must produce an open-phase-detail command")
	}
	msg := cmd()
	updated, _ = m.Update(msg)
	m = updated.(LiveModel)
	if got := resTopTitle(t, m); got != "phase detail — live hosts" {
		t.Fatalf("Enter on row 2 must open the live-hosts phase detail, got %q", got)
	}
}

// TestResPhaseC2LogViewEnter: in the log view, Enter opens the
// selected line's request detail (§2.5 keyboard fallback).
func TestResPhaseC2LogViewEnter(t *testing.T) {
	m := resModel(t, true)
	resApplyRequest(&m, "https://example.test/api/deal/1", 200)
	m.focus = indexOf(focusSections, "log")
	m.activateFocused()
	if m.viewMode != modeLog {
		t.Fatalf("activateFocused on log must open the log view, mode %q", m.viewMode)
	}
	updated, _ := m.Update(tea.KeyPressMsg{Text: "enter"})
	m = updated.(LiveModel)
	if got := resTopTitle(t, m); got != "request detail" {
		t.Fatalf("Enter in the log view must open request detail, got %q", got)
	}
}

// TestClickNeverBlocksScan: clicks never touch the scan —
// the done channel stays open, checkpoints stay identical,
// the model never records finished.
func TestClickNeverBlocksScan(t *testing.T) {
	dir := fixtureDir(t)
	doneCh := make(chan error, 1)
	m := NewLiveModelVerbose(dir, doneCh, false)
	m.width, m.height = 120, 40
	_ = m.View()
	before := append([]CheckpointEvent(nil), m.sum.Checkpoints...)
	for _, click := range [][2]int{{2, 6}, {2, 3}, {92, 6}, {2, 34}} {
		updated, _ := m.Update(tea.MouseClickMsg{X: click[0], Y: click[1], Button: tea.MouseLeft})
		m = updated.(LiveModel)
	}
	if m.finished {
		t.Fatal("clicks must never mark the run finished")
	}
	select {
	case err := <-doneCh:
		t.Fatalf("clicks must never close/deliver on the scan done channel (got %v)", err)
	default:
	}
	if !reflect.DeepEqual(before, m.sum.Checkpoints) {
		t.Fatal("clicks must never change the checkpoints")
	}
}

// TestResPhaseC2ProxyAdapterNested: the proxy-stats reader
// accepts the nested snapshot envelope + rotation_log key
// (C1 shape tolerance — the adapter is the one file that may
// drift at merge).
func TestResPhaseC2ProxyAdapterNested(t *testing.T) {
	dir := fixtureDir(t)
	writeFile(t, dir, "proxy-stats.json", resPhaseC2ProxyStatsNested)
	snap, ok := readProxyStats(dir)
	if !ok {
		t.Fatal("nested proxy-stats.json must read")
	}
	if snap.Total != 2 || snap.Healthy != 1 || snap.Active != "p9.example" || snap.Rotations != 1 {
		t.Fatalf("nested snapshot fields wrong: %+v", snap)
	}
	if len(snap.RotLog) != 1 || snap.RotLog[0].Reason != "rotate-every" {
		t.Fatalf("nested rotation log wrong: %+v", snap.RotLog)
	}
	if _, ok := readProxyStats(fixtureDir(t)); ok {
		t.Fatal("a missing proxy-stats.json must read as not-configured")
	}
}

// TestResPhaseC2DialogContents: the dialog bodies carry their
// specified data sources (no new store) — proxy per-proxy
// rows + rotation log, scope hosts + blocked paths, target
// plan class + hunter order, stuck.json contents.
func TestResPhaseC2DialogContents(t *testing.T) {
	m := resModel(t, false)
	body := strings.Join(m.proxyDetailLines(), "\n")
	for _, want := range []string{
		"proxies: 3 total · 2 healthy · active p1.example",
		"p1.example — score 90 · reqs 60 · ok 55 · 429s 2 · fails 0 · healthy",
		"p2.example — score 40 · reqs 40 · ok 20 · 429s 15 · fails 2 · cooling",
		"p2.example → p1.example (rate-limit, e-commerce)",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("proxy detail must contain %q:\n%s", want, body)
		}
	}
	body = strings.Join(m.scopeDetailLines(), "\n")
	for _, want := range []string{
		"in-scope hosts (2): example.test, api.example.test",
		"blocked paths (1): /api/payment/complete",
		"h1 user: kuashalx",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("scope detail must contain %q:\n%s", want, body)
		}
	}
	body = strings.Join(m.targetDetailLines(), "\n")
	for _, want := range []string{
		"plan class: e-commerce (confidence high)",
		"hunter order (top 5): h13, h01, h05",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("target detail must contain %q:\n%s", want, body)
		}
	}
	body = strings.Join(m.stuckDetailLines(), "\n")
	for _, want := range []string{
		"watchdog: STUCK on hunt/sqli-deep",
		"elapsed 5m0s of 10m0s timeout",
		"probes sent: 42",
	} {
		if !strings.Contains(body, want) {
			t.Fatalf("stuck detail must contain %q:\n%s", want, body)
		}
	}
	// WAF detail with no attempts says so honestly.
	m2 := resPlainModel(t)
	body = strings.Join(m2.wafDetailLines(), "\n")
	if !strings.Contains(body, "no WAF bypass attempts recorded yet") {
		t.Fatalf("WAF detail with no attempts must say so:\n%s", body)
	}
	// Proxy detail with no pool says so honestly.
	body = strings.Join(m2.proxyDetailLines(), "\n")
	if !strings.Contains(body, "no proxy pool configured") {
		t.Fatalf("proxy detail with no pool must say so:\n%s", body)
	}
}
