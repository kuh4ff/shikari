package tui

// NEXT172 TUI audit: frame 50 (triage) rendered its run row
// [OK] on the SessionsStored>0 proxy alone — with an empty
// RunID it showed "[OK] latest run unknown: candidates 0
// confirmed 0 ...", i.e. zero-value counts presented as a
// loaded run's real counts. Label now binds to the actual
// run identity: OK only with stored sessions, a recorded
// RunID and non-negative counts; no identity is BLOCKED
// (counts unknown, not zero, like frames 36/40), invalid
// counts are DEGRADED, and the triage-guidance button binds
// to the same identity, not the proxy.

import (
	"strings"
	"testing"
)

func next172Triage(sessions int, runID string, cand, conf, rej, ends int) ([]string, []FooterAction) {
	data := Lane2Data{}
	data.LaneA.SessionsStored = sessions
	data.LaneA.RunID = runID
	data.LaneA.Candidates = cand
	data.LaneA.Confirmed = conf
	data.LaneA.Rejected = rej
	data.LaneA.Endpoints = ends
	return laneABuild(data, LaneAScreenDef{Num: 50}, "")
}

func TestNext172TriageRowLabelTable(t *testing.T) {
	cases := []struct {
		name     string
		sessions int
		runID    string
		cand     int
		conf     int
		rej      int
		ends     int
		want     string // label prefix
		why      string // named reason substring
	}{
		{"clean run", 2, "run-20261230-01", 5, 1, 2, 40, "[OK]", "latest run run-20261230-01: candidates 5 confirmed 1 rejected 2 endpoints 40"},
		{"clean zero counts", 1, "run-1", 0, 0, 0, 0, "[OK]", "latest run run-1: candidates 0"},
		{"run id trimmed", 1, "  run-2  ", 3, 0, 0, 9, "[OK]", "latest run run-2:"},
		{"empty run id proxy only", 3, "", 0, 0, 0, 0, "[BLOCKED]", "identity not recorded"},
		{"blank run id", 1, "   ", 0, 0, 0, 0, "[BLOCKED]", "identity not recorded"},
		{"literal unknown run id", 1, "unknown", 0, 0, 0, 0, "[BLOCKED]", "identity not recorded"},
		{"unknown case-insensitive", 1, "Unknown", 7, 0, 0, 0, "[BLOCKED]", "identity not recorded"},
		{"no sessions", 0, "", 0, 0, 0, 0, "[BLOCKED]", "no run loaded"},
		{"run id but no sessions", 0, "run-9", 4, 0, 0, 0, "[BLOCKED]", "no run loaded"},
		{"negative candidates", 1, "run-3", -1, 0, 0, 0, "[DEGRADED]", "invalid"},
		{"negative confirmed", 1, "run-3", 2, -1, 0, 0, "[DEGRADED]", "invalid"},
	}
	for _, c := range cases {
		rows, _ := next172Triage(c.sessions, c.runID, c.cand, c.conf, c.rej, c.ends)
		if len(rows) == 0 {
			t.Errorf("%s: no rows", c.name)
			continue
		}
		row := rows[0]
		if !strings.HasPrefix(row, c.want) {
			t.Errorf("%s: row %q does not start with %s", c.name, row, c.want)
		}
		if c.why != "" && !strings.Contains(row, c.why) {
			t.Errorf("%s: row %q does not name %q", c.name, row, c.why)
		}
	}
}

func TestNext172UnknownRunNeverGreenAndButtonBound(t *testing.T) {
	for _, runID := range []string{"", "   ", "unknown", "UNKNOWN"} {
		rows, buttons := next172Triage(2, runID, 0, 0, 0, 0)
		for _, row := range rows {
			if strings.Contains(row, "[OK]") {
				t.Fatalf("run id %q rendered green: %q", runID, row)
			}
		}
		for _, b := range buttons {
			if b.Action == "triage" && b.Enabled {
				t.Fatalf("run id %q: triage button enabled on proxy alone", runID)
			}
		}
	}
	// The clean case keeps its OK, severity note and button.
	rows, buttons := next172Triage(1, "run-1", 5, 1, 2, 40)
	if !strings.HasPrefix(rows[0], "[OK]") {
		t.Fatalf("clean run lost its OK: %q", rows[0])
	}
	foundNote, foundButton := false, false
	for _, row := range rows {
		if strings.Contains(row, "severity strip") {
			foundNote = true
		}
	}
	for _, b := range buttons {
		if b.Action == "triage" && b.Enabled {
			foundButton = true
		}
	}
	if !foundNote || !foundButton {
		t.Fatalf("clean run lost severity note/button: note=%v button=%v rows=%q", foundNote, foundButton, rows)
	}
}
