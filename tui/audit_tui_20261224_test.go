package tui

// VM deep audit lane TUI (24 Dec 2026, 0.162.5 base): regression
// probes for the distinct dead-click / key / observer-secret /
// finished-CPU / report-auto / manual-panel / auto-approve
// issues found screen by screen. Each test names the broken
// behaviour it pins.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"
)

func auditCtrlC() tea.KeyPressMsg { return tea.KeyPressMsg{Code: 'c', Mod: tea.ModCtrl} }

// TUI-1: manual detail/mode esc must go back / cancel the mode,
// not close the whole panel (the dialog stack's modal esc layer
// used to pop the dismissible panel before it saw the key,
// despite the footer advertising "esc back").
func TestAuditManualEscBackNotClose(t *testing.T) {
	p := newTestPanel(t)
	s := NewDialogStack()
	s.Push(p, nil)
	p.Update(key("enter")) // list -> detail
	if p.view != manualViewDetail {
		t.Fatal("enter did not open detail")
	}
	closed, _, _ := s.Update(key("esc"))
	if closed != nil || s.Len() != 1 {
		t.Fatal("esc in manual detail closed the whole panel (want back to list)")
	}
	if p.view != manualViewList {
		t.Fatal("esc in manual detail did not return to list")
	}
	// Search mode esc cancels the mode, panel stays.
	p.Update(key("/"))
	if p.mode != manualModeSearch {
		t.Fatal("/ did not enter search mode")
	}
	closed, _, _ = s.Update(key("esc"))
	if closed != nil || s.Len() != 1 || p.mode != manualModeNone {
		t.Fatal("esc in manual search mode closed panel or left mode armed")
	}
	// ctrl+c in detail still closes the panel (modal escape hatch).
	p.Update(key("enter"))
	closed, _, _ = s.Update(auditCtrlC())
	if closed == nil || s.Len() != 0 {
		t.Fatal("ctrl+c in manual detail did not close the panel")
	}
}

// TUI-2: observer log must never carry a secret-shaped hit
// label / screen / detail verbatim (row labels are whole row
// text on shell/session/scrollbar screens).
func TestAuditObserverRedactsHitLabel(t *testing.T) {
	log := filepath.Join(t.TempDir(), "tui-events.jsonl")
	t.Setenv("SHIKARI_OBSERVER_LOG", log)
	t.Cleanup(closeObserverLog)
	writeObserverEvent(observerEvent{
		Model: "AppModel", Kind: "click",
		HitLbl: "row https://x.test/cb?token=tok_live_123456789&session=sess_abcdef123456 sk-proj-1234567890abcdef",
		Screen: "keys Authorization: Bearer abcdef1234567890",
		Detail: "cookie=sessionid=deadbeefcafe1234",
	})
	b, err := os.ReadFile(log)
	if err != nil {
		t.Fatal(err)
	}
	for _, secret := range []string{"tok_live_123456789", "sess_abcdef123456", "sk-proj-1234567890abcdef", "abcdef1234567890", "deadbeefcafe1234"} {
		if strings.Contains(string(b), secret) {
			t.Fatalf("secret %q leaked into observer log:\n%s", secret, b)
		}
	}
}

// TUI-3: dashboard finding detail scrolls by keyboard and
// enter-open resets a stale scroll offset (wheel was the only
// scroll path; enter kept the previous finding's offset).
func TestAuditDashboardDetailKeyboardScroll(t *testing.T) {
	m := NewDashboardModel(fixtureDir(t))
	m.width, m.height = 140, 40
	m.scroll = 9 // stale offset from a previous detail
	nm, _ := m.Update(key("enter"))
	m = nm.(DashboardModel)
	if m.detail == nil {
		t.Fatal("enter did not open detail")
	}
	if m.scroll != 0 {
		t.Fatalf("enter-open kept stale scroll %d", m.scroll)
	}
	nm, _ = m.Update(key("down"))
	m = nm.(DashboardModel)
	if m.scroll == 0 {
		t.Fatal("down in dashboard detail did not scroll (dead key)")
	}
	nm, _ = m.Update(tea.KeyPressMsg{Code: tea.KeyPgDown})
	m = nm.(DashboardModel)
	if m.scroll < 5 {
		t.Fatalf("pgdn in dashboard detail scroll=%d, want a page step", m.scroll)
	}
	nm, _ = m.Update(key("up"))
	m = nm.(DashboardModel)
	if m.scroll >= 11 {
		t.Fatalf("up in dashboard detail did not scroll back: %d", m.scroll)
	}
}

// TUI-4: session overlays must not swallow ctrl+c, space must
// type into search/palette, theme second click applies (the
// note promised it), and a click during delete-confirm must
// not act behind the confirm.
func TestAuditSessionOverlayKeysAndClicks(t *testing.T) {
	m := NewSessionModel(t.TempDir(), "")
	m.width, m.height = 140, 40
	// search: space types, ctrl+c quits
	nm, _ := m.Update(key("/"))
	m = nm.(SessionModel)
	nm, _ = m.Update(tea.KeyPressMsg{Code: ' ', Text: " "})
	m = nm.(SessionModel)
	if m.searchQ != " " {
		t.Fatalf("space did not type into session search: %q", m.searchQ)
	}
	_, cmd := m.Update(auditCtrlC())
	if cmd == nil {
		t.Fatal("ctrl+c in session search was swallowed (dead key)")
	}
	// palette ctrl+c quits
	m2 := NewSessionModel(t.TempDir(), "")
	nm, _ = m2.Update(tea.KeyPressMsg{Code: 'k', Mod: tea.ModCtrl})
	m2 = nm.(SessionModel)
	if m2.overlay != "palette" {
		t.Fatalf("ctrl+k overlay=%q", m2.overlay)
	}
	if _, cmd := m2.Update(auditCtrlC()); cmd == nil {
		t.Fatal("ctrl+c in session palette was swallowed")
	}
	// theme: second click on the previewed theme applies it
	m3 := NewSessionModel(t.TempDir(), "")
	nm, _ = m3.sessionAction("theme:1")
	m3 = nm.(SessionModel)
	nm, _ = m3.sessionAction("theme:1")
	m3 = nm.(SessionModel)
	if m3.overlay != "" || !strings.Contains(m3.note, "applied") {
		t.Fatalf("second theme click did not apply: overlay=%q note=%q", m3.overlay, m3.note)
	}
	// click during delete-confirm is ignored
	m4 := NewSessionModel(t.TempDir(), "")
	m4.width, m4.height = 140, 40
	m4.confirm = "some-session"
	_ = m4.View()
	nm, cmd = m4.Update(tea.MouseClickMsg{X: 1, Y: 1, Button: tea.MouseLeft})
	m4 = nm.(SessionModel)
	if cmd != nil || m4.confirm != "some-session" {
		t.Fatal("click acted behind the delete confirm")
	}
}

// TUI-5: lane2 actions with no host/dispatch handler must say
// BLOCKED honestly, never "dispatched to host" while nothing
// runs (setup.recheck / setup.skip / sessions.remove).
func TestAuditLane2DeadActionsHonest(t *testing.T) {
	m := NewLane2Model(Lane2Data{})
	for _, action := range []string{"setup.skip", "sessions.remove", "no.such.action"} {
		got := m.Dispatch(action)
		if got.LastAction != "" {
			t.Fatalf("%s set LastAction=%q but no host handles it", action, got.LastAction)
		}
		if !strings.Contains(got.Note, "BLOCKED") {
			t.Fatalf("%s note=%q, want honest BLOCKED", action, got.Note)
		}
	}
	// A real host action still dispatches.
	got := m.Dispatch("doctor")
	if got.LastAction != "doctor" {
		t.Fatalf("doctor LastAction=%q, want dispatched", got.LastAction)
	}
}

// TUI-6: auto-approve toggle answers the mouse (click toggles)
// and q aborts like esc; default stays OFF.
func TestAuditAutoApproveClickAndQ(t *testing.T) {
	m := newAutoApproveModel(MotionPrefs{})
	if m.toggle.On() {
		t.Fatal("auto-approve must start OFF")
	}
	nm, _ := m.Update(tea.MouseClickMsg{X: 2, Y: 1, Button: tea.MouseLeft})
	m = nm.(autoApproveModel)
	if !m.toggle.On() {
		t.Fatal("click on auto-approve toggle did not turn it ON (dead click)")
	}
	nm, _ = m.Update(tea.MouseClickMsg{X: 2, Y: 1, Button: tea.MouseLeft})
	m = nm.(autoApproveModel)
	if m.toggle.On() {
		t.Fatal("second click did not turn auto-approve OFF")
	}
	if m.View().MouseMode == tea.MouseModeNone {
		t.Fatal("auto-approve view does not enable mouse reporting")
	}
	nm, cmd := m.Update(key("q"))
	m = nm.(autoApproveModel)
	if !m.aborted || cmd == nil {
		t.Fatal("q did not abort the auto-approve prompt")
	}
}

// TUI-7: finished live screen with a dialog open must not keep
// the spinner loop (full View render per tick) alive forever
// when the dialog has nothing loading.
func TestAuditFinishedDialogSpinnerStops(t *testing.T) {
	m := NewLiveModel(t.TempDir(), nil)
	m.finished = true
	m.pushDialog(NewHelpDialog(nil))
	_, cmd := m.Update(spinner.TickMsg{})
	if cmd != nil {
		t.Fatal("finished+help-dialog spinner tick re-armed forever (finished CPU)")
	}
}

// TUI-8: report-auto must not claim "ready" when the report
// subprocess exits 0 but the FINAL bundle proof is not fresh.
func TestAuditReportAutoFalseReady(t *testing.T) {
	dir := reportAutoFixture(t)
	m := NewLiveModel(dir, nil)
	m.reportAutoState = reportAutoRunning
	m.reportAutoPhase = "report"
	cmd := m.handleReportAutoPhase(reportAutoPhaseMsg{phase: "report"})
	_ = cmd
	if m.reportAutoState == reportAutoDone {
		t.Fatalf("report exit 0 with no bundle proof claimed Done: %q", m.reportAutoDetail)
	}
	if m.reportAutoState != reportAutoFailed {
		t.Fatalf("state=%v detail=%q, want Failed naming the missing proof", m.reportAutoState, m.reportAutoDetail)
	}
}

// TUI-9: manual panel wheel moves one row (not a 10-row page
// jump via the stack's pgdn synthesis), detail pgdn is a page
// step, and detail scroll clamps instead of growing unbounded.
func TestAuditManualWheelAndScrollClamp(t *testing.T) {
	p := newTestPanel(t)
	s := NewDialogStack()
	s.Push(p, nil)
	s.Update(tea.MouseWheelMsg{X: 10, Y: 10, Button: tea.MouseWheelDown})
	if p.sel != 1 {
		t.Fatalf("one wheel tick moved manual sel to %d, want 1", p.sel)
	}
	p.Update(key("enter")) // detail
	for i := 0; i < 50; i++ {
		p.Update(tea.KeyPressMsg{Code: tea.KeyPgDown})
	}
	_ = p.View(116, 24)
	if p.scroll > len(p.detailLines()) {
		t.Fatalf("detail scroll %d beyond body %d (unbounded, pgup dead zone)", p.scroll, len(p.detailLines()))
	}
}

// TUI-10: manual row click mapping must match the rendered
// rows even while the list->detail transition bar is showing
// (the bar prepends a body line and used to shift every row).
func TestAuditManualRowClickWithTransitionBar(t *testing.T) {
	p := newTestPanel(t)
	p.switchView(manualViewDetail)
	p.switchView(manualViewList) // transition armed
	if !p.trans.Active() {
		t.Skip("transition not active under this motion pref")
	}
	box := stripANSI(p.View(116, 40))
	lines := strings.Split(box, "\n")
	vis := p.visible()
	if len(vis) < 3 {
		t.Fatal("need at least 3 manual rows")
	}
	// Find the rendered line of row index 2 by its flow id.
	wantY := -1
	for i, ln := range lines {
		if strings.Contains(ln, vis[2].Flow.ID) {
			wantY = i
			break
		}
	}
	if wantY < 0 {
		t.Fatalf("row 2 flow %s not rendered:\n%s", vis[2].Flow.ID, box)
	}
	if p.rowYs[2] != wantY {
		t.Fatalf("rowYs[2]=%d but row renders at y=%d (click lands on wrong row)", p.rowYs[2], wantY)
	}
}

// Finished/idle CPU evidence: per-frame View cost of the main
// screens (tick loops multiply this: shell 100ms, live anim
// 50-100ms + spinner, frontend 900ms + disk refresh 2.7s).
func BenchmarkAuditShellView(b *testing.B) {
	m := NewAppModel(Lane2Data{})
	m.Lane.width, m.Lane.height = 140, 40
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = m.View()
	}
}

func BenchmarkAuditLiveView(b *testing.B) {
	m := NewLiveModel(b.TempDir(), nil)
	m.width, m.height = 140, 40
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = m.View()
	}
}

func BenchmarkAuditSessionView(b *testing.B) {
	m := NewSessionModel(b.TempDir(), "")
	m.width, m.height = 140, 40
	b.ResetTimer()
	for i := 0; i < b.N; i++ {
		_ = m.View()
	}
}
