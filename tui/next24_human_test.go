package tui

// NEXT24 human lane regressions: dead hunt stale "running"
// (picker/results/phases/tools), huh confirm/select invalid
// keys silent + help truncation + blank frame, setup frame
// 80x24 prompt/input/footer shed.

import (
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/huh/v2"
)

// squashView makes rendered-panel text comparable across
// line wraps: box-drawing borders are dropped and every
// whitespace run collapses to one space, so a phrase split
// across wrapped lines still matches as one substring.
func squashView(s string) string {
	s = strings.Map(func(r rune) rune {
		switch r {
		case '│', '╭', '╮', '╰', '╯', '─', '┌', '┐', '└', '┘', '├', '┤', '┼', '█':
			return ' '
		}
		return r
	}, s)
	return strings.Join(strings.Fields(s), " ")
}

// deadPID returns a pid that is provably dead: a child that
// exited and was reaped.
func deadPID(t *testing.T) int {
	t.Helper()
	cmd := exec.Command("true")
	if err := cmd.Run(); err != nil {
		// Fallback: a pid far above any live range.
		return 999999
	}
	return cmd.Process.Pid
}

func writeDeadSession(t *testing.T, base string) (string, int) {
	t.Helper()
	pid := deadPID(t)
	dir := filepath.Join(base, "sessions", "20261226-164449-127.0.0.1")
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	files := map[string]string{
		".running":          fmt.Sprintf("pid %d scan running\n", pid),
		"config/scope.yaml": "target: 127.0.0.1\nin_scope:\n  - 127.0.0.1\n",
		"checkpoints.jsonl": "{\"seq\":1,\"step\":\"discover\",\"item\":\"crawl\",\"status\":\"done\"}\n{\"seq\":2,\"step\":\"fingerprint\",\"item\":\"fingerprint\",\"status\":\"running\",\"detail\":\"6 endpoint(s) before fingerprint batch\"}\n",
		"inventory.json":    "{\"target\":\"127.0.0.1\",\"endpoints\":[{\"url\":\"http://127.0.0.1/\"}]}\n",
		"candidates.json":   "[]\n",
		"events.jsonl":      "{\"type\":\"phase_change\",\"step\":\"fingerprint\",\"item\":\"fingerprint\",\"verdict\":\"running\"}\n",
	}
	for name, body := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	return dir, pid
}

func TestNext24DeadHuntPickerInterrupted(t *testing.T) {
	base := t.TempDir()
	dir, pid := writeDeadSession(t, base)
	entries := ListSessions(base)
	if len(entries) != 1 {
		t.Fatalf("entries=%d, want 1", len(entries))
	}
	e := entries[0]
	if e.Status != "interrupted" || e.DeadPID != pid {
		t.Fatalf("dead hunt status=%q pid=%d, want interrupted/%d (stale running)", e.Status, e.DeadPID, pid)
	}
	// Plain summary names the dead pid + honest resume path.
	text := SessionSummaryText(base, "")
	for _, want := range []string{"interrupted", fmt.Sprintf("pid %d", pid), "shikari resume --run " + dir} {
		if !strings.Contains(text, want) {
			t.Fatalf("summary missing %q:\n%s", want, text)
		}
	}
	// Picker row + inspector name it too. Wrap-insensitive:
	// the inspector sentence wraps at panel width, and where
	// it wraps depends on the resume path length (a long
	// TMPDIR splits "Delete\n(d) works"), so compare with
	// box borders dropped and whitespace collapsed. The UI
	// text itself is whole; only the assert was brittle.
	m := NewSessionModel(base, "")
	m.width, m.height = 140, 42
	m.cursor = 1
	view := stripANSI(m.View().Content)
	squashed := squashView(view)
	for _, want := range []string{fmt.Sprintf("interrupted (pid %d dead)", pid), "partial results", "Delete (d) works"} {
		if !strings.Contains(squashed, squashView(want)) {
			t.Fatalf("picker view missing %q:\n%s", want, view)
		}
	}
	// Delete is no longer blocked by a ghost process.
	updated, _ := m.Update(tea.KeyPressMsg{Code: 'd', Text: "d"})
	m = updated.(SessionModel)
	if m.confirm == "" {
		t.Fatalf("d on interrupted session must ask delete confirm, note=%q", m.note)
	}
}

func TestNext24DeadHuntResultsPhasesInterrupted(t *testing.T) {
	base := t.TempDir()
	dir, pid := writeDeadSession(t, base)
	sum := LoadSummary(dir)
	if !sum.RunDead || sum.RunDeadPID != pid {
		t.Fatalf("RunDead=%v pid=%d, want true/%d", sum.RunDead, sum.RunDeadPID, pid)
	}
	statuses := phaseStatuses(sum)
	// phaseStepKeys order: discover, live, endpoints,
	// fingerprint, hunt, validate, report.
	if statuses[3] != "interrupted" {
		t.Fatalf("fingerprint status=%q, want interrupted (all=%v)", statuses[3], statuses)
	}
	lines := strings.Join(phaseLinesFor(sum, dir), "\n")
	if !strings.Contains(lines, "fingerprint (interrupted)") || strings.Contains(lines, "(running)") {
		t.Fatalf("phase lines still claim running:\n%s", lines)
	}
	items := checkpointToolItems(sum.Checkpoints, sum.RunDead)
	found := false
	for _, it := range items {
		if it.name == "fingerprint/fingerprint" {
			found = true
			if it.status != "interrupted" {
				t.Fatalf("tool row status=%q, want interrupted", it.status)
			}
		}
	}
	if !found {
		t.Fatal("fingerprint tool row missing")
	}
	// Dashboard inspector banner + last checkpoint truth.
	dm := NewDashboardModel(dir)
	joined := strings.Join(dm.dashboardSessionLines(), "\n")
	for _, want := range []string{"INTERRUPTED", fmt.Sprintf("pid %d died", pid), "interrupted (never closed)"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("dashboard inspector missing %q:\n%s", want, joined)
		}
	}
	// Report generation is not blocked by the dead marker.
	lm := LiveModel{dir: dir, sum: sum}
	if !lm.canGenerateReport() {
		t.Fatal("canGenerateReport blocked by dead .running marker")
	}
	// Flow: nothing is YOU ARE HERE, next-step names the death.
	if lm.currentPhaseIdx() != -1 {
		t.Fatalf("currentPhaseIdx=%d for dead run, want -1", lm.currentPhaseIdx())
	}
	if !strings.Contains(lm.nextStepLine(), "interrupted") {
		t.Fatalf("nextStepLine=%q, want interrupted named", lm.nextStepLine())
	}
	// Hunt-flow projection (graphs/main) agrees.
	p := LoadHuntFlow(dir, 0)
	for _, ph := range p.Phases {
		if ph.Status == "running" {
			t.Fatalf("hunt-flow phase %s still running for dead hunt", ph.Key)
		}
	}
	if joined := strings.Join(p.LiveLines(), "\n"); strings.Contains(joined, "running fingerprint") {
		t.Fatalf("live lines claim running:\n%s", joined)
	}
}

func TestNext24LiveHuntStillRunning(t *testing.T) {
	base := t.TempDir()
	dir := filepath.Join(base, "sessions", "20261226-170000-127.0.0.1")
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	// Own pid is alive: a live hunt must still read running.
	if err := os.WriteFile(filepath.Join(dir, ".running"),
		[]byte(fmt.Sprintf("pid %d scan running\n", os.Getpid())), 0o644); err != nil {
		t.Fatal(err)
	}
	entries := ListSessions(base)
	if len(entries) != 1 || entries[0].Status != "running" {
		t.Fatalf("live hunt entries=%+v, want one running", entries)
	}
	if LoadSummary(dir).RunDead {
		t.Fatal("live hunt marked RunDead")
	}
}

// pumpCmds executes returned tea cmds and feeds their msgs
// back, like the real program loop (huh completes via
// nextField/nextGroup msgs, not synchronously).
func pumpCmds(w *formWrapModel, cmd tea.Cmd) {
	for i := 0; i < 20 && cmd != nil; i++ {
		msg := cmd()
		if msg == nil {
			return
		}
		if batch, ok := msg.(tea.BatchMsg); ok {
			for _, c := range batch {
				pumpCmds(w, c)
			}
			return
		}
		_, cmd = w.Update(msg)
	}
}

func next24ConfirmWrap(ok *bool) *formWrapModel {
	form := huh.NewForm(huh.NewGroup(
		huh.NewConfirm().Title("Send payload probes? (default: No)").
			Affirmative("Yes, send payloads").Negative("No, safe mode only").Value(ok),
	))
	form.WithKeyMap(formKeyMap())
	w := &formWrapModel{form: form, name: "hunt.payloads-confirm", width: 80}
	_, _ = w.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	return w
}

func TestNext24HuhConfirmInvalidKeyNamed(t *testing.T) {
	ok := false
	w := next24ConfirmWrap(&ok)
	_, _ = w.Update(tea.KeyPressMsg{Code: 'z', Text: "z"})
	if ok {
		t.Fatal("invalid key flipped the confirm to Yes")
	}
	if !strings.Contains(w.note, "key z: no action") {
		t.Fatalf("invalid key silent: note=%q", w.note)
	}
	view := stripANSI(w.View().Content)
	for _, want := range []string{"key z", "keys: y/n choose", "enter confirm", "esc back"} {
		if !strings.Contains(view, want) {
			t.Fatalf("confirm view missing %q:\n%s", want, view)
		}
	}
	for _, line := range strings.Split(view, "\n") {
		if strings.HasPrefix(line, "keys:") && len([]rune(line)) > 80 {
			t.Fatalf("key line exceeds 80: %q", line)
		}
	}
	// A valid key clears the note; Enter keeps safe No and
	// completes the form.
	_, cmd := w.Update(tea.KeyPressMsg{Code: 'n', Text: "n"})
	pumpCmds(w, cmd)
	if w.note != "" || ok {
		t.Fatalf("n must clear note and stay No: note=%q ok=%v", w.note, ok)
	}
	if w.form.State != huh.StateCompleted {
		t.Fatalf("n must complete the confirm, state=%v", w.form.State)
	}
}

func TestNext24HuhConfirmEnterIsSafeNoAndViewNeverBlank(t *testing.T) {
	ok := false
	w := next24ConfirmWrap(&ok)
	if strings.TrimSpace(stripANSI(w.View().Content)) == "" {
		t.Fatal("confirm view blank before any key")
	}
	_, cmd := w.Update(tea.KeyPressMsg{Code: tea.KeyEnter})
	pumpCmds(w, cmd)
	if ok {
		t.Fatal("Enter on a default-No card must stay No")
	}
	if w.form.State != huh.StateCompleted {
		t.Fatalf("Enter must complete, state=%v", w.form.State)
	}
	// Quitting form renders "" in huh; wrapper keeps a frame.
	if strings.TrimSpace(stripANSI(w.View().Content)) == "" {
		t.Fatal("wrapper view blank after completion (blank-card capture)")
	}
	if !w.View().AltScreen {
		t.Fatal("wrapper view must be alt-screen")
	}
}

func TestNext24HuhSelectInvalidKeyNamed(t *testing.T) {
	var picked string
	form := huh.NewForm(huh.NewGroup(
		huh.NewSelect[string]().Title("Target").
			Options(huh.NewOption("127.0.0.1", "127.0.0.1"),
				huh.NewOption("Type a new target…", "")).Value(&picked),
	))
	form.WithKeyMap(formKeyMap())
	w := &formWrapModel{form: form, name: "target.pick", width: 80}
	_, _ = w.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	_, _ = w.Update(tea.KeyPressMsg{Code: 'z', Text: "z"})
	if !strings.Contains(w.note, "key z: no action") {
		t.Fatalf("select invalid key silent: note=%q", w.note)
	}
	if !strings.Contains(stripANSI(w.View().Content), "keys: up/down move") {
		t.Fatalf("select key line missing:\n%s", w.View().Content)
	}
	// Filter mode: typing is valid and clears the note.
	_, _ = w.Update(tea.KeyPressMsg{Code: '/', Text: "/"})
	_, _ = w.Update(tea.KeyPressMsg{Code: 'z', Text: "z"})
	if w.note != "" {
		t.Fatalf("filter typing must not be named invalid: note=%q", w.note)
	}
}

func TestNext24SetupFrame80x24KeepsPromptInputFooter(t *testing.T) {
	steps := []SetupStepView{
		{ID: "target", Title: "Target", Status: "PASS"},
		{ID: "chrome", Title: "Chrome", Status: "SKIP"},
		{ID: "ca", Title: "CA", Status: "SKIP"},
		{ID: "oast", Title: "OAST", Status: "SKIP"},
		{ID: "keys", Title: "Keys", Status: "SKIP"},
		{ID: "ai", Title: "AI", Status: "SKIP"},
		{ID: "wsl", Title: "WSL", Status: "SKIP"},
		{ID: "tools", Title: "Recon tool pack", Status: "RUN", Consequence: "missing tools skip"},
		{ID: "noskip", Title: "No-skip", Status: "PENDING"},
	}
	var log []string
	for i := 0; i < 30; i++ {
		log = append(log, fmt.Sprintf("[SKIP] step%d skipped by operator - consequence text that wraps at eighty columns for sure\n       fix: re-run `shikari setup` and do the step%d step", i, i))
	}
	st := SetupFrameState{
		Home: "/home/user/.config/shikari", Steps: steps, Current: 7,
		Running: false, Log: log,
		Prompt: "install missing tools now? [all / category:<cat> / Enter=skip]:",
		Input:  "unfurl",
		Note:   "key z: answer y / n / enter (default) / esc = n",
	}
	frame := stripANSI(RenderSetupFrame(st, 80, 24))
	lines := strings.Split(frame, "\n")
	if len(lines) > 24 {
		t.Fatalf("frame %d lines > 24:\n%s", len(lines), frame)
	}
	for _, want := range []string{"install missing tools now?", "> unfurl", "key z:", "enter do/confirm"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("80x24 setup frame shed %q:\n%s", want, frame)
		}
	}
}

func TestNext24TallHuhConfirm80x24KeepsKeyLineAndNote(t *testing.T) {
	ok := false
	desc := strings.Repeat("Install detail that wraps across the card and consumes another row.\n", 18)
	form := huh.NewForm(huh.NewGroup(
		huh.NewConfirm().Title("Install missing tools before the hunt?").
			Description(desc).
			Affirmative("Yes, install missing tools, then hunt").
			Negative("No, hunt without them (named skips)").Value(&ok),
	))
	form.WithKeyMap(formKeyMap())
	w := &formWrapModel{form: form, name: "hunt.install-consent", width: 80, height: 24}
	_, _ = w.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	_, _ = w.Update(tea.KeyPressMsg{Code: 'z', Text: "z"})
	view := stripANSI(w.View().Content)
	lines := strings.Split(view, "\n")
	if len(lines) > 24 {
		t.Fatalf("tall confirm view %d lines > 24:\n%s", len(lines), view)
	}
	for _, want := range []string{"keys: y/n choose", "key z: no action", "esc=No install, hunt on"} {
		if !strings.Contains(view, want) {
			t.Fatalf("80x24 tall confirm shed %q:\n%s", want, view)
		}
	}
	if ok {
		t.Fatal("invalid key flipped tall install confirm to Yes")
	}
}
