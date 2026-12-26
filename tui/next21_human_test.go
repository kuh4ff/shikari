package tui

import (
	"errors"
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
)

// NEXT21 human journey regressions: toast/footer overlap,
// finished-error next-step truncation, footer note mid-word
// cut, setup log fix-line truncation.

func TestNext21ToastKeepsFooterRow(t *testing.T) {
	q := NewToastQueue()
	q.PushWarning("No API keys found — tools run degraded. Press k to add keys.", "Open keys", "open-keys")
	rows := make([]string, 42)
	for i := range rows {
		rows[i] = strings.Repeat(".", 140)
	}
	rows[41] = "[enter] open tool · [space] Pause · [Export] · [?] Help · [q] Detach · [Stop hunt]"
	out := stripANSI(q.OverlayAboveFooter(strings.Join(rows, "\n"), 140, 42))
	lines := strings.Split(out, "\n")
	if strings.TrimRight(lines[41], " ") != rows[41] {
		t.Fatalf("footer row must survive the toast verbatim:\n%q", lines[41])
	}
	if !strings.Contains(out, "No API keys found") {
		t.Fatalf("toast text must still show:\n%s", out)
	}
}

func TestNext21FinishedErrorNextStepFull(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModel(dir, nil)
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 140, Height: 42})
	m = updated.(LiveModel)
	m.finished = true
	m.runErr = errors.New("session discover: discover: inventory has 0 endpoints — check the target is up and in scope, then re-run `shikari hunt --safe`")
	v := stripANSI(m.View().Content)
	// Wrapped across panel lines; join panel text loosely.
	flat := strings.Join(strings.Fields(v), " ")
	if !strings.Contains(flat, "then re-run") || !strings.Contains(flat, "shikari hunt --safe") {
		t.Fatalf("finished findings must carry the full next-step:\n%s", v)
	}
	if strings.Contains(v, "then r…") {
		t.Fatalf("next-step still truncated mid-word:\n%s", v)
	}
}

func TestNext21FooterNoteWordTruncate(t *testing.T) {
	got := truncateWords("— report bundle: skipped — nothing to validate/report · press R", 40)
	if strings.HasSuffix(got, "valid…") || !strings.HasSuffix(got, "…") {
		t.Fatalf("note must cut at a word boundary with ellipsis: %q", got)
	}
	if len([]rune(got)) > 40 {
		t.Fatalf("note over budget: %q", got)
	}
}

func TestNext21SetupLogFixLineWraps(t *testing.T) {
	st := SetupFrameState{
		Home: "/tmp/home", Current: 3,
		Steps: []SetupStepView{
			{ID: "target", Title: "Target", Status: "PASS"},
			{ID: "chrome", Title: "Chrome", Status: "WARN"},
			{ID: "ca", Title: "CA", Status: "SKIP"},
			{ID: "oast", Title: "OAST collaborator", Status: "WARN", Consequence: "blind stays needs-review"},
		},
		Log: []string{
			"[WARN] oast     interactsh-client not installed - managed OAST cannot start",
			"       fix: install with consent: `shikari setup --only oast --oast-managed --oast-install --probe` (catalog download)",
		},
		Prompt: "Step oast: Enter=do it, s=skip",
	}
	v := stripANSI(RenderSetupFrame(st, 140, 42))
	flat := strings.Join(strings.Fields(strings.ReplaceAll(v, "│", " ")), " ")
	if !strings.Contains(flat, "--oast-install --probe") {
		t.Fatalf("setup log fix command must wrap in full, not truncate:\n%s", v)
	}
}

func TestNext21FooterKeepsQuitHelpAt80(t *testing.T) {
	actions := []FooterAction{
		{Key: "enter", Label: "open selected", Action: "open", Enabled: true},
		{Key: "ctrl+k", Label: "palette", Action: "palette", Enabled: true},
		{Key: ":", Label: "command", Action: "command", Enabled: true},
		{Key: "/", Label: "search", Action: "search", Enabled: true},
		{Key: "v", Label: "verbose", Action: "verbose", Enabled: true},
		{Key: "?", Label: "help", Action: "help", Enabled: true},
		{Key: "q", Label: "quit", Action: "back", Enabled: true},
	}
	out := stripANSI(RenderFooterActions(actions, 76, 23, "", "", nil))
	if !strings.Contains(out, "[q] quit") || !strings.Contains(out, "[?] help") {
		t.Fatalf("80-col footer must keep help+quit: %q", out)
	}
}

func TestNext21FindingsSummaryAt80x24(t *testing.T) {
	dir := fixtureDir(t)
	m := NewLiveModel(dir, nil)
	updated, _ := m.Update(tea.WindowSizeMsg{Width: 80, Height: 24})
	m = updated.(LiveModel)
	m.finished = true
	m.runErr = errors.New("session discover: inventory has 0 endpoints")
	v := stripANSI(m.View().Content)
	if !strings.Contains(v, "HUNT FINISHED WITH ERROR") || !strings.Contains(v, "tab to focus") {
		t.Fatalf("80x24 findings panel must show a summary, not an empty box:\n%s", v)
	}
}
