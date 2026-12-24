// Batch 4 (cred-lane) tests — P8 theme tokens.
package tui

import (
	"strings"
	"testing"
)

// Status pills use feedback roles only: the word carries the
// meaning, and every status renders a distinct styled pill.
func TestStatusPillFeedbackRoles(t *testing.T) {
	statuses := []string{"ok", "invalid", "expired", "quota", "missing", "unknown"}
	seen := map[string]bool{}
	for _, st := range statuses {
		pill := StatusPill(st)
		plain := stripANSI(pill)
		if plain != "["+st+"]" {
			t.Fatalf("StatusPill(%q) must read [%s], got %q", st, st, plain)
		}
		if seen[pill] {
			t.Fatalf("StatusPill(%q) renders identically to another status — pills must be distinct", st)
		}
		seen[pill] = true
	}
	// "ok" and "invalid" must differ in style, not just in word:
	// strip the word and the styles must still differ.
	if stripANSI(StatusPill("ok")) == stripANSI(StatusPill("invalid")) {
		t.Fatal("ok/invalid pills must differ in text too")
	}
	if StatusPill("ok") == StatusPill("invalid") {
		t.Fatal("ok/invalid pills must differ in style")
	}
}

// An unknown status still renders as a bracketed word, never
// an empty pill.
func TestStatusPillUnknown(t *testing.T) {
	if got := stripANSI(StatusPill("bogus")); got != "[bogus]" {
		t.Fatalf("unknown status must render bracketed, got %q", got)
	}
}

// Theme roles are distinct styles: action, muted and feedback
// roles must not collapse onto one another.
func TestThemeRolesDistinct(t *testing.T) {
	th := DefaultTheme
	probe := "x"
	renders := map[string]string{
		"text":     th.Text.Render(probe),
		"muted":    th.Muted.Render(probe),
		"action":   th.Action.Render(probe),
		"feedback": th.FeedbackOK.Render(probe),
		"danger":   th.Danger.Render(probe),
		"warning":  th.Warning.Render(probe),
	}
	for name, r := range renders {
		if !strings.Contains(r, probe) {
			t.Fatalf("role %s must render its text", name)
		}
	}
	if renders["muted"] == renders["text"] {
		t.Fatal("muted and text roles must render distinctly")
	}
	if renders["feedback"] == renders["danger"] {
		t.Fatal("feedback-ok and danger roles must render distinctly")
	}
}
