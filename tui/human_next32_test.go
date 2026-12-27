package tui

// NEXT32 human-fails regressions (HUMAN16228-B FAIL 1,2,3,5,6
// + welcome blank frame). Real key input through the existing
// model Update paths; fake install checkpoints for FAIL 3.

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
)

func n32Key(m Lane2Model, key string) Lane2Model {
	nm, _ := m.Update(tea.KeyPressMsg{Text: key})
	return nm.(Lane2Model)
}

// FAIL 1: palette [settings] chip keyboard + :settings + back.
func TestNext32PaletteSettingsChipKeyboard(t *testing.T) {
	m := NewLane2Model(Lane2Data{Palette: PaletteEntries(DefaultKeymap())})
	m = n32Key(m, "ctrl+k")
	if m.Screen != "palette" || m.shellTab != 0 {
		t.Fatalf("palette open: screen=%q tab=%d", m.Screen, m.shellTab)
	}
	m = n32Key(m, "tab")
	if m.shellTab != 1 || !strings.Contains(m.Note, "settings") {
		t.Fatalf("tab chip: tab=%d note=%q", m.shellTab, m.Note)
	}
	st := m.State()
	if st.ActiveTab != 1 {
		t.Fatalf("ActiveTab=%d want 1", st.ActiveTab)
	}
	joined := strings.Join(st.Rows, "\n")
	if !strings.Contains(joined, "settings:") {
		t.Fatalf("settings rows missing:\n%s", joined)
	}
	for _, e := range m.paletteFiltered() {
		if e.Category != "settings" {
			t.Fatalf("settings chip leaked command %q", e.Name)
		}
	}
	// Right cycles back to commands, left to settings again.
	m = n32Key(m, "right")
	if m.shellTab != 0 {
		t.Fatalf("right cycle: tab=%d want 0", m.shellTab)
	}
	m = n32Key(m, "left")
	if m.shellTab != 1 {
		t.Fatalf("left cycle: tab=%d want 1", m.shellTab)
	}
	// Enter on a settings row runs it (first row after sort).
	m.Sel = 0
	m = n32Key(m, "enter")
	if m.Screen == "palette" && m.Note == "" {
		t.Fatal("enter on settings row was silent/dead")
	}
	// Esc back-stack: palette -> origin.
	m2 := n32Key(NewLane2Model(Lane2Data{Palette: PaletteEntries(DefaultKeymap())}), "ctrl+k")
	m2 = n32Key(m2, "tab")
	m2 = n32Key(m2, "esc")
	if m2.Screen != "start" || m2.Quit {
		t.Fatalf("esc back: screen=%q quit=%v", m2.Screen, m2.Quit)
	}
}

func TestNext32PaletteSettingsChipMouse(t *testing.T) {
	m := n32Key(NewLane2Model(Lane2Data{Palette: PaletteEntries(DefaultKeymap())}), "ctrl+k")
	_ = m.View()
	found := false
	for _, r := range m.hits.Regions() {
		if r.Action == "tab.1" || r.Action == "tab:1" {
			cx, cy := r.Rect.X+r.Rect.W/2, r.Rect.Y+r.Rect.H/2
			nm, _ := m.Update(tea.MouseClickMsg{X: cx, Y: cy, Button: tea.MouseLeft})
			m = nm.(Lane2Model)
			found = true
			break
		}
	}
	if !found {
		t.Fatal("settings chip has no mouse hit region")
	}
	if m.shellTab != 1 || !strings.Contains(m.Note, "settings") {
		t.Fatalf("chip click: tab=%d note=%q", m.shellTab, m.Note)
	}
}

func TestNext32ColonSettingsOpensSettingsScreen(t *testing.T) {
	m := NewLane2Model(Lane2Data{Palette: PaletteEntries(DefaultKeymap())})
	m = n32Key(m, ":")
	for _, k := range []string{"s", "e", "t", "t", "i", "n", "g", "s"} {
		m = n32Key(m, k)
	}
	m = n32Key(m, "enter")
	if m.Screen != "lanea" || m.LaneAFrame != 13 {
		t.Fatalf(":settings -> %q/%d note=%q", m.Screen, m.LaneAFrame, m.Note)
	}
	if strings.Contains(m.Note, "unknown command") {
		t.Fatalf(":settings still unknown: %q", m.Note)
	}
	m = n32Key(m, "esc")
	if m.Screen != "start" {
		t.Fatalf("esc from settings -> %q want start (origin)", m.Screen)
	}
	// Live :settings is a registered command too.
	lm := NewLiveModel(t.TempDir(), nil)
	lm.runCommand("settings", nil)
	if strings.Contains(lm.lastAction, "unknown command") {
		t.Fatalf("live :settings unknown: %q", lm.lastAction)
	}
}

// FAIL 2: target confirm No/Esc retains typed value + note.
func TestNext32TargetConfirmNoRetainsTyped(t *testing.T) {
	oldIn, oldCf := targetInputRunner, targetConfirmRunner
	defer func() { targetInputRunner, targetConfirmRunner = oldIn, oldCf }()
	retainedTarget = ""
	defer func() { retainedTarget = "" }()

	// Type 127.0.0.1:8899, confirm card Enter = safe No.
	targetInputRunner = func(form *huh.Form, typed *string) error {
		*typed = "127.0.0.1:8899"
		return nil
	}
	raw, err := typeNewTarget()
	if err != nil || raw != "127.0.0.1:8899" {
		t.Fatalf("typed raw=%q err=%v", raw, err)
	}
	targetConfirmRunner = func(form *huh.Form, ok *bool) error {
		*ok = false // Enter on safe No
		return nil
	}
	choice, err := ConfirmTarget(t.TempDir(), raw)
	if err != nil || choice.Confirmed {
		t.Fatalf("No choice=%+v err=%v", choice, err)
	}
	// Back at input: value retained, named note, placeholder not reset.
	var seenInitial string
	targetInputRunner = func(form *huh.Form, typed *string) error {
		seenInitial = *typed
		return nil // user presses Enter again unchanged
	}
	raw2, err := typeNewTarget()
	if err != nil || seenInitial != "127.0.0.1:8899" || raw2 != "127.0.0.1:8899" {
		t.Fatalf("retained initial=%q raw2=%q err=%v", seenInitial, raw2, err)
	}
	if !strings.Contains(RetainedTargetNote(raw2), "kept for edit") {
		t.Fatal("retained note missing kept-for-edit wording")
	}
	// Esc path: abort = decline + retained, no error wipe.
	targetConfirmRunner = func(form *huh.Form, ok *bool) error {
		return huh.ErrUserAborted
	}
	choice, err = ConfirmTarget(t.TempDir(), raw2)
	if err != nil || choice.Confirmed || retainedTarget != "127.0.0.1:8899" {
		t.Fatalf("esc choice=%+v err=%v retained=%q", choice, err, retainedTarget)
	}
	// Explicit clear removes it.
	targetInputRunner = func(form *huh.Form, typed *string) error {
		*typed = ""
		return nil
	}
	raw3, err := typeNewTarget()
	if err != nil || raw3 != "" || retainedTarget != "" {
		t.Fatalf("clear raw3=%q retained=%q err=%v", raw3, retainedTarget, err)
	}
}

// FAIL 3: install phase states render, incl. 80x24, no fake %.
func TestNext32InstallPhaseStates(t *testing.T) {
	base := time.Date(2026, 12, 27, 10, 0, 0, 0, time.UTC)
	ts := func(sec int) string { return base.Add(time.Duration(sec) * time.Second).Format(time.RFC3339) }
	ev := func(sec int, status, detail string) CheckpointEvent {
		return CheckpointEvent{TS: ts(sec), Step: "install-consent", Status: status, Detail: detail}
	}
	// Queued: decision only, named core-six waiting.
	ph := parseInstallPhase(nil, "core", base, base.Add(3*time.Second))
	lines := ph.lines(80)
	if !ph.Visible || !ph.Queued || len(lines) < 2 {
		t.Fatalf("queued ph=%+v lines=%v", ph, lines)
	}
	if !strings.Contains(lines[0], "install queued") || !strings.Contains(lines[0], "[0/6]") ||
		!strings.Contains(strings.Join(lines, " "), "ffuf waiting") || strings.Contains(lines[0], "%") {
		t.Fatalf("queued lines: %v", lines)
	}
	// Downloading: [i/N] named tool, done/waiting states.
	evs := []CheckpointEvent{
		ev(0, "running", "consent clear (yes-flag) - installing 6 tool(s), then hunt"),
		ev(1, "running", "[1/6] 0% installing subfinder (~5 MB est)"),
		ev(4, "running", "ok subfinder"),
		ev(4, "running", "[2/6] 16% installing httpx (~50 MB est)"),
	}
	ph = parseInstallPhase(evs, "core", base, base.Add(9*time.Second))
	lines = ph.lines(80)
	if ph.Current != "httpx" || ph.Index != 2 || ph.Total != 6 {
		t.Fatalf("downloading ph=%+v", ph)
	}
	if !strings.Contains(lines[0], "[2/6] downloading httpx") || strings.Contains(lines[0], "%") ||
		!strings.Contains(strings.Join(lines, " "), "subfinder done") || !strings.Contains(strings.Join(lines, " "), "katana waiting") {
		t.Fatalf("downloading lines: %v", lines)
	}
	for _, ln := range lines {
		if len([]rune(ln)) > 80 {
			t.Fatalf("80-col overflow: %q", ln)
		}
	}
	// Retry + failed with reason/next step.
	evs = append(evs,
		ev(10, "running", "retry httpx once (transient failure, download resumes)"),
		ev(20, "failed", "FAIL httpx: proxy auth failed · retry: shikari tools install httpx --yes"),
		ev(21, "failed", "FAIL httpx: 1 installed, 1 failed of 6 consented; hunt starting degraded · retry next hunt"),
	)
	ph = parseInstallPhase(evs, "core", base, base.Add(30*time.Second))
	lines = ph.lines(140)
	if !ph.Done || ph.Failed != 1 {
		t.Fatalf("failed ph=%+v", ph)
	}
	if !strings.Contains(lines[0], "failures") || !strings.Contains(strings.Join(lines, " "), "proxy auth") {
		t.Fatalf("failed lines: %v", lines)
	}
	// Done clean.
	evs2 := []CheckpointEvent{
		ev(0, "running", "consent clear (yes-flag) - installing 6 tool(s), then hunt"),
		ev(30, "done", "done - 6 installed, 0 failed (distinct, of 6 consented); hunt starting"),
	}
	ph = parseInstallPhase(evs2, "core", base, base.Add(40*time.Second))
	if !ph.Done || !strings.Contains(ph.lines(80)[0], "install done [6/6]") {
		t.Fatalf("done ph=%+v lines=%v", ph, ph.lines(80))
	}
	// Live view at 80x24 carries the panel; decision file read.
	dir := t.TempDir()
	rec := `{"decision":"core","at":"` + ts(0) + `"}`
	if err := os.WriteFile(filepath.Join(dir, "install-consent-decision.json"), []byte(rec), 0o644); err != nil {
		t.Fatal(err)
	}
	lm := NewLiveModel(dir, nil)
	lm.width, lm.height = 80, 24
	lm.now = base.Add(5 * time.Second)
	view := stripANSI(lm.View().Content)
	if !strings.Contains(view, "install queued") || !strings.Contains(view, "core six") {
		t.Fatalf("80x24 live view missing install panel:\n%s", view)
	}
	if n := len(strings.Split(view, "\n")); n > 24 {
		t.Fatalf("80x24 view height %d > 24", n)
	}
}

// FAIL 5: q detach frame immediate, no stale spray, bounded.
func TestNext32LiveQDetachFrame(t *testing.T) {
	lm := NewLiveModel(t.TempDir(), nil)
	lm.width, lm.height = 80, 24
	lm.lastAction = "IDOR skip spray OAST warning stale"
	nm, cmd := lm.Update(tea.KeyPressMsg{Text: "q"})
	lm = nm.(LiveModel)
	if !lm.Detach() || !lm.detaching {
		t.Fatalf("q: detach=%v detaching=%v", lm.Detach(), lm.detaching)
	}
	if cmd == nil {
		t.Fatal("q returned no bounded quit cmd")
	}
	view := stripANSI(lm.View().Content)
	if !strings.Contains(view, "detaching") || !strings.Contains(view, "keeps running") {
		t.Fatalf("detach frame:\n%s", view)
	}
	if strings.Contains(view, "IDOR skip spray") {
		t.Fatal("stale log spray survived q")
	}
	if detachTransitionDelay > time.Second {
		t.Fatalf("detach delay %v unbounded-feeling", detachTransitionDelay)
	}
	// Second q quits immediately (cmd present, still detaching).
	_, cmd2 := lm.Update(tea.KeyPressMsg{Text: "q"})
	if cmd2 == nil {
		t.Fatal("second q no quit cmd")
	}
	// Finished q: results wording, never detach.
	lm2 := NewLiveModel(t.TempDir(), nil)
	lm2.finished = true
	nm, _ = lm2.Update(tea.KeyPressMsg{Text: "q"})
	lm2 = nm.(LiveModel)
	if lm2.Detach() || !strings.Contains(stripANSI(lm2.View().Content), "results") {
		t.Fatal("finished q must open results, never detach")
	}
	// Host heartbeat: immediate named line, done inside bound.
	var buf bytes.Buffer
	done := make(chan error, 1)
	done <- nil
	if !DetachWaitHeartbeat(&buf, done, 5*time.Second, "detaching - hunt keeps running") {
		t.Fatal("heartbeat should report done")
	}
	if !strings.Contains(buf.String(), "detaching") {
		t.Fatalf("heartbeat output %q", buf.String())
	}
}

// FAIL 6: picker invalid named + sibling screens.
func TestNext32PickerInvalidKeyNamed(t *testing.T) {
	m := NewSessionModel(t.TempDir(), "")
	m.width, m.height = 80, 24
	nm, _ := m.Update(tea.KeyPressMsg{Text: "z"})
	m = nm.(SessionModel)
	if !strings.Contains(m.note, "key z") || !strings.Contains(m.note, "session picker") {
		t.Fatalf("picker z note=%q", m.note)
	}
	if !strings.Contains(stripANSI(m.View().Content), "key z") {
		t.Fatal("picker note not rendered at 80x24")
	}
	// Valid keys unchanged: down/up move, boundary named.
	nm, _ = m.Update(tea.KeyPressMsg{Text: "up"})
	m = nm.(SessionModel)
	if !strings.Contains(m.note, "top row") {
		t.Fatalf("picker up-at-top note=%q", m.note)
	}
	// Theme + help overlays.
	m.overlay = "theme"
	nm, _ = m.Update(tea.KeyPressMsg{Text: "z"})
	m = nm.(SessionModel)
	if !strings.Contains(m.note, "theme picker") {
		t.Fatalf("theme z note=%q", m.note)
	}
	m.overlay = "help-md"
	nm, _ = m.Update(tea.KeyPressMsg{Text: "z"})
	m = nm.(SessionModel)
	if !strings.Contains(m.note, "help is read-only") {
		t.Fatalf("help z note=%q", m.note)
	}
}

func TestNext32SiblingInvalidKeysNamed(t *testing.T) {
	// Tools dialog.
	ts := NewToolsScreen()
	d, _ := ts.Update(tea.KeyPressMsg{Text: "z"})
	if !strings.Contains(d.(*ToolsScreen).Note(), "key z") {
		t.Fatalf("tools z note=%q", d.(*ToolsScreen).Note())
	}
	// Sessions dialog.
	ss := NewSessionsScreen(t.TempDir())
	d, _ = ss.Update(tea.KeyPressMsg{Text: "z"})
	if !strings.Contains(d.(*SessionsScreen).Note(), "key z") {
		t.Fatalf("sessions z note=%q", d.(*SessionsScreen).Note())
	}
	// Frontend views.
	fm := NewFrontendModel(t.TempDir())
	nm, _ := fm.Update(tea.KeyPressMsg{Text: "z"})
	if !strings.Contains(nm.(FrontendModel).note, "key z") {
		t.Fatalf("views z note=%q", nm.(FrontendModel).note)
	}
	// Dashboard theme/help overlays.
	dm := NewDashboardModel(t.TempDir())
	dm.overlay = "theme"
	nm, _ = dm.Update(tea.KeyPressMsg{Text: "z"})
	if !strings.Contains(nm.(DashboardModel).note, "theme picker") {
		t.Fatalf("dashboard theme z note=%q", nm.(DashboardModel).note)
	}
	dm.overlay = "help"
	nm, _ = dm.Update(tea.KeyPressMsg{Text: "z"})
	if !strings.Contains(nm.(DashboardModel).note, "help is read-only") {
		t.Fatalf("dashboard help z note=%q", nm.(DashboardModel).note)
	}
}

// Welcome: first frame checking before checks finish.
func TestNext32WelcomeCheckingFirstFrame(t *testing.T) {
	var buf bytes.Buffer
	wp := NewWelcomeProgress(&buf)
	wp.Start()
	// Before any check completes, the frame already names it.
	if !strings.Contains(buf.String(), "checking readiness") {
		t.Fatalf("first frame %q", buf.String())
	}
	wp.Step("Setup wizard")
	wp.Step("Scope & authorization")
	wp.Done()
	out := buf.String()
	if !strings.Contains(out, "[1] Setup wizard") || !strings.Contains(out, "[2] Scope") ||
		!strings.Contains(out, "checking done: 2 check(s)") {
		t.Fatalf("welcome progress %q", out)
	}
}

// Consent regression: Enter = safe No on confirm card path
// (target confirm) and invalid keys named in palette.
func TestNext32ConsentAndPaletteRegression(t *testing.T) {
	m := n32Key(NewLane2Model(Lane2Data{Palette: PaletteEntries(DefaultKeymap())}), "ctrl+k")
	m = n32Key(m, "tab") // settings chip
	m = n32Key(m, "f1")
	if !strings.Contains(m.Note, "key f1") {
		t.Fatalf("palette invalid note=%q", m.Note)
	}
	// 80x24 palette settings render.
	m.width, m.height = 80, 24
	view := stripANSI(m.View().Content)
	if !strings.Contains(view, "settings") {
		t.Fatalf("80x24 palette settings missing:\n%s", view)
	}
}
