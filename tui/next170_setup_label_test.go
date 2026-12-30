package tui

// NEXT170 TUI audit: frame 03 (setup dashboard) rendered the
// setup-state row [OK] whenever config/setup-state.json merely
// existed — complete=false (wizard left unfinished) and even an
// unknown recorded time showed green. Label now binds to the
// recorded completion: OK only when complete with a recorded
// time, DEGRADED with the reason named otherwise, BLOCKED when
// no state file exists (unchanged).

import (
	"strings"
	"testing"
)

func next170SetupRow(present, complete bool, updated string) string {
	data := Lane2Data{}
	data.LaneA.SetupPresent = present
	data.LaneA.SetupComplete = complete
	data.LaneA.SetupUpdated = updated
	rows, _ := laneABuild(data, LaneAScreenDef{Num: 3}, "")
	if len(rows) == 0 {
		return ""
	}
	return rows[0]
}

func TestNext170SetupRowLabelTable(t *testing.T) {
	cases := []struct {
		name     string
		present  bool
		complete bool
		updated  string
		want     string // label prefix
		why      string // named reason substring, "" = none required
	}{
		{"complete with time", true, true, "2026-12-30T10:00:00Z", "[OK]", "complete=true"},
		{"incomplete with time", true, false, "2026-12-30T10:00:00Z", "[DEGRADED]", "incomplete"},
		{"incomplete no time", true, false, "", "[DEGRADED]", "incomplete"},
		{"complete no time", true, true, "", "[DEGRADED]", "time unknown"},
		{"no state file", false, false, "", "[BLOCKED]", "no setup state file"},
		{"absent but complete flag set", false, true, "2026-12-30T10:00:00Z", "[BLOCKED]", "no setup state file"},
	}
	for _, c := range cases {
		row := next170SetupRow(c.present, c.complete, c.updated)
		if !strings.HasPrefix(row, c.want) {
			t.Errorf("%s: row %q does not start with %s", c.name, row, c.want)
		}
		if c.why != "" && !strings.Contains(row, c.why) {
			t.Errorf("%s: row %q does not name %q", c.name, row, c.why)
		}
	}
}

func TestNext170SetupIncompleteNeverGreen(t *testing.T) {
	row := next170SetupRow(true, false, "2026-12-30T10:00:00Z")
	if strings.Contains(row, "[OK]") {
		t.Fatalf("incomplete setup rendered green: %q", row)
	}
	if !strings.Contains(row, "complete=false") {
		t.Fatalf("incomplete setup row hides recorded state: %q", row)
	}
	// The clean case keeps its OK and recorded detail.
	ok := next170SetupRow(true, true, "2026-12-30T10:00:00Z")
	if !strings.HasPrefix(ok, "[OK]") || !strings.Contains(ok, "2026-12-30T10:00:00Z") {
		t.Fatalf("complete setup lost its OK/detail: %q", ok)
	}
}
