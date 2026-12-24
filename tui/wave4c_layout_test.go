package tui

import (
	"strings"
	"testing"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// Wave4-C: main screen must render aligned at 80x24, 120x40,
// 160x50 with pipeline flow, status fields and no critical
// truncation (phase names / verdict words cut with ellipsis).
func TestWave4CMainScreenBreakpoints(t *testing.T) {
	for _, sz := range [][2]int{{80, 24}, {120, 40}, {160, 50}} {
		m := NewLiveModel(t.TempDir(), nil)
		updated, _ := m.Update(tea.WindowSizeMsg{Width: sz[0], Height: sz[1]})
		lm := updated.(LiveModel)
		frame := stripANSI(lm.View().Content)
		lines := strings.Split(frame, "\n")
		if len(lines) > sz[1] {
			t.Fatalf("%dx%d: frame %d lines exceeds height\n%s", sz[0], sz[1], len(lines), frame)
		}
		for i, ln := range lines {
			if lipgloss.Width(ln) > sz[0] {
				t.Fatalf("%dx%d line %d width %d > %d: %q\n%s", sz[0], sz[1], i, lipgloss.Width(ln), sz[0], ln, frame)
			}
		}
		for _, want := range []string{"discover", "hunt", "validate", "report", "OAST", "AI", "keys"} {
			if !strings.Contains(frame, want) {
				t.Fatalf("%dx%d frame missing %q\n%s", sz[0], sz[1], want, frame)
			}
		}
		// Critical truncation: a phase/status word cut mid-word.
		for _, bad := range []string{"discov…", "valida…", "unreachab…", "fingerpr…", "candida…"} {
			if strings.Contains(frame, bad) {
				t.Fatalf("%dx%d critical truncation %q\n%s", sz[0], sz[1], bad, frame)
			}
		}
		// Pipeline flow arrows visible (not just a bar).
		if !strings.Contains(frame, ">") && !strings.Contains(frame, "→") {
			t.Fatalf("%dx%d no pipeline flow\n%s", sz[0], sz[1], frame)
		}
	}
}

func TestWave4CKeysScreenUnlocksAndStatuses(t *testing.T) {
	s := NewKeysScreen(nil, nil, nil, DefaultKeymap())
	frame := stripANSI(s.View(116, 40))
	rows := s.Rows()
	if len(rows) != 14 {
		t.Fatalf("keys rows = %d, want 14 distinct identities", len(rows))
	}
	for _, want := range []string{"unlocks", "[missing]"} {
		if !strings.Contains(frame, want) {
			t.Fatalf("keys frame missing %q\n%s", want, frame)
		}
	}
	// Selected row detail shows what it unlocks + guided add.
	if rows[0].Unlocks == "" || !strings.Contains(frame, "enter") {
		t.Fatalf("keys frame must show unlocks detail + guided add\n%s", frame)
	}
}

func TestWave4CSessionsGuidedNextRole(t *testing.T) {
	if got := NextSessionRole(nil); got != "test-a" {
		t.Fatalf("next role empty = %q", got)
	}
	if got := NextSessionRole([]string{"test-a"}); got != "test-b" {
		t.Fatalf("next role after a = %q", got)
	}
	if got := NextSessionRole([]string{"test-a", "test-b"}); got != "test-c" {
		t.Fatalf("next role after b = %q", got)
	}
	if got := NextSessionRole([]string{"test-a", "test-b", "test-c"}); got != "test-admin" {
		t.Fatalf("next role after c = %q", got)
	}
}
