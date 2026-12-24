// Brain v2 Phase C (C4, DESIGN.md §7.3): the finished-summary
// strategy section — totals over every strategy.json record
// plus one line per tool (latest selection). The final outcome
// is the validate verdict when one exists, else the tool-time
// outcome. Absent entirely when no strategy ran.
package tui

import (
	"strings"
	"testing"
)

const strategySummaryFixture = `[
{"tool":"nuclei","phase":"hunt","target_type":"saas-app","index":0,"variants":["S96","S97"],"seed":"a3f9c21e","history_used":true,"history_source":"exact","outcome":"confirmed","recorded_utc":"2026-11-30T06:00:00Z","strategy_key":"a3f9c21e9d8c7b6a5","budget_used":1,"budget":3},
{"tool":"nuclei","phase":"hunt","target_type":"saas-app","index":1,"variants":["S96","S98"],"seed":"b2e71a90","history_used":true,"history_source":"same-type","outcome":"empty","recorded_utc":"2026-11-30T06:01:00Z","strategy_key":"b2e71a9098765432","budget_used":2,"budget":3},
{"tool":"dalfox","phase":"hunt","target_type":"saas-app","index":0,"variants":["S15"],"seed":"c3d4e5f6","history_used":false,"outcome":"confirmed","validate_outcome":"rejected","recorded_utc":"2026-11-30T06:02:00Z","strategy_key":"c3d4e5f6a1b2c3d4","budget_used":1,"budget":3}
]`

func TestStrategySummaryPlainText(t *testing.T) {
	dir := fixtureDir(t)
	writeFile(t, dir, "strategy.json", strategySummaryFixture)
	s := LoadSummary(dir)
	if s.Strategy.Selections != 3 {
		t.Fatalf("selections: %d, want 3", s.Strategy.Selections)
	}
	if s.Strategy.Confirmed != 1 || s.Strategy.Empty != 1 || s.Strategy.Rejected != 1 {
		t.Fatalf("totals: confirmed %d empty %d rejected %d (want 1/1/1)",
			s.Strategy.Confirmed, s.Strategy.Empty, s.Strategy.Rejected)
	}
	if s.Strategy.HistoryUsed != 2 {
		t.Fatalf("history used: %d, want 2", s.Strategy.HistoryUsed)
	}
	if len(s.Strategy.Entries) != 2 {
		t.Fatalf("entries: %d, want 2 (one per tool)", len(s.Strategy.Entries))
	}
	// Entries are sorted by tool; nuclei shows its LATEST
	// record (S96+S98, empty), dalfox its validate verdict.
	if s.Strategy.Entries[0].Tool != "dalfox" || s.Strategy.Entries[0].Outcome != "rejected" {
		t.Fatalf("dalfox entry: %+v", s.Strategy.Entries[0])
	}
	if s.Strategy.Entries[1].Tool != "nuclei" || s.Strategy.Entries[1].Outcome != "empty" {
		t.Fatalf("nuclei entry: %+v", s.Strategy.Entries[1])
	}
	if s.Strategy.Entries[1].HistoryUsedCount != 2 {
		t.Fatalf("nuclei history_used count: %d, want 2", s.Strategy.Entries[1].HistoryUsedCount)
	}
	text := s.PlainText()
	for _, want := range []string{
		"strategy: 3 selection(s) · 1 confirmed · 1 empty · 1 rejected · history used: 2",
		"  nuclei: S96+S98 (seed b2e71a90, 2/3) — empty · history used 2",
		"  dalfox: S15 (seed c3d4e5f6, 1/3) — rejected · history used 0",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("summary must contain %q:\n%s", want, text)
		}
	}
}

// TestStrategySummaryAbsent: a run without strategy.json gets
// no strategy section at all (not a zero-count section).
func TestStrategySummaryAbsent(t *testing.T) {
	s := LoadSummary(fixtureDir(t))
	if s.Strategy.Selections != 0 {
		t.Fatalf("selections: %d, want 0", s.Strategy.Selections)
	}
	if strings.Contains(s.PlainText(), "strategy:") {
		t.Fatalf("summary must not show a strategy section with no strategy.json:\n%s", s.PlainText())
	}
}
