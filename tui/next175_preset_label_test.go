package tui

// NEXT175 TUI audit: frame 19 (presets) rendered all four
// preset rows [OK] unconditionally while the row below said
// [DEGRADED] "no preset applied in shell". There is no
// applied-preset state anywhere in the shell (the screen def
// itself says "static preset registry" / "preset not applied
// to a target yet"), so green claimed an applied/clean state
// that is never proven. Label now binds to the actual state:
// each preset row is DEGRADED with "not applied" named and its
// description kept, matching the summary row below. OK returns
// only when a real applied state exists to bind to.

import (
	"strings"
	"testing"
)

func TestNext175PresetRowsNotApplied(t *testing.T) {
	rows, _ := laneABuild(Lane2Data{}, LaneAScreenDef{Num: 19}, "")
	if len(rows) != 5 {
		t.Fatalf("preset screen rows = %d, want 5 (4 presets + summary): %q", len(rows), rows)
	}
	for _, name := range []string{"Com Olho preset", "HackerOne preset", "YesWeHack preset", "lab preset"} {
		found := ""
		for _, row := range rows {
			if strings.Contains(row, name) {
				found = row
				break
			}
		}
		if found == "" {
			t.Fatalf("no row for %q in %q", name, rows)
		}
		if strings.HasPrefix(found, "[OK]") {
			t.Errorf("preset row rendered green though nothing is applied: %q", found)
		}
		if !strings.HasPrefix(found, "[DEGRADED]") || !strings.Contains(found, "not applied") {
			t.Errorf("preset row %q is not DEGRADED with not-applied named", found)
		}
	}
	// Descriptions survive the relabel.
	joined := strings.Join(rows, "\n")
	for _, want := range []string{"safe rate/report defaults", "scope from program only", "own targets only", "approval-gated"} {
		if !strings.Contains(joined, want) {
			t.Errorf("preset descriptions lost %q: %q", want, rows)
		}
	}
}

func TestNext175PresetSummaryAndButtonUnchanged(t *testing.T) {
	rows, buttons := laneABuild(Lane2Data{Target: "example.test"}, LaneAScreenDef{Num: 19}, "")
	last := rows[len(rows)-1]
	if !strings.HasPrefix(last, "[DEGRADED]") || !strings.Contains(last, "no preset applied in shell") {
		t.Fatalf("summary row changed: %q", last)
	}
	if strings.Contains(strings.Join(rows, "\n"), "[OK]") {
		t.Fatalf("preset screen still shows green with no applied state: %q", rows)
	}
	found := false
	for _, b := range buttons {
		if b.Action == "presets" && b.Enabled {
			found = true
		}
	}
	if !found {
		t.Fatalf("preset guidance button lost/disabled: %+v", buttons)
	}
}
