package core

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Next-wave A: coverage ledger covers every stage, absence is a
// named gap, latest-per-hunter wins, denominators never shrink.
func TestCoverageLedgerAllStages(t *testing.T) {
	dir := t.TempDir()
	StopCapture()
	recs := []CoverageRecord{
		{Stage: "recon", Host: "lab.example.test", Family: "recon-tools", Hunter: "subfinder", Outcome: "ran", HuntersTotal: 2},
		{Stage: "recon", Host: "lab.example.test", Family: "recon-tools", Hunter: "amass", Outcome: "blocked", Reason: "tool-missing", HuntersTotal: 2},
		{Stage: "crawl", Host: "lab.example.test", Family: "crawl-tools", Hunter: "katana", Outcome: "ran", HuntersTotal: 1},
		{Stage: "hunt", Host: "lab.example.test", Family: "bugclasses", Hunter: "xss", Outcome: "ran", HuntersTotal: 1, CandidateCount: 3},
		{Stage: "validate", Host: "lab.example.test", Family: "validate-modules", Hunter: "xss", Outcome: "ran", HuntersTotal: 1, CandidateCount: 3, ConfirmedCount: 1},
		// report deliberately absent: must surface as a named gap.
	}
	n, err := AppendCoverageRecords(dir, recs)
	if err != nil || n != len(recs) {
		t.Fatalf("append: n=%d err=%v", n, err)
	}
	// Second invocation appends and continues seq + hash chain.
	n, err = AppendCoverageRecords(dir, []CoverageRecord{
		{Stage: "recon", Host: "lab.example.test", Family: "recon-tools", Hunter: "amass", Outcome: "ran", HuntersTotal: 2},
	})
	if err != nil || n != 1 {
		t.Fatalf("append2: n=%d err=%v", n, err)
	}
	got, verify, corrupt, err := ReadCoverageLedger(dir)
	if err != nil || corrupt != 0 || len(got) != len(recs)+1 {
		t.Fatalf("read: %d records corrupt=%d err=%v", len(got), corrupt, err)
	}
	if !verify.OK || verify.Chained != len(got) {
		t.Fatalf("hash chain must verify over appended records: %+v", verify)
	}
	if got[len(got)-1].Seq != int64(len(got)) {
		t.Fatalf("seq must continue across invocations: %+v", got[len(got)-1])
	}
	sums := SummarizeCoverage(got)
	byStage := map[string]CoverageStageSummary{}
	for _, s := range sums {
		byStage[s.Stage] = s
	}
	// amass blocked then ran: latest wins, recon fully tested,
	// stale tool-missing reason gone.
	if s := byStage["recon"]; s.State != "tested" || s.Gap != "" || len(s.Reasons) != 0 {
		t.Fatalf("recon want tested after latest-wins: %+v", s)
	}
	for _, stage := range []string{"crawl", "hunt", "validate"} {
		if s := byStage[stage]; s.State != "tested" {
			t.Fatalf("%s want tested: %+v", stage, s)
		}
	}
	if s := byStage["report"]; s.State != "not-tested" || !strings.Contains(s.Gap, "no coverage records") {
		t.Fatalf("absent report stage must be a named gap, never tested: %+v", s)
	}
	lines := strings.Join(CoverageLedgerLines(got), "\n")
	if !strings.Contains(lines, "coverage[report]: not-tested") {
		t.Fatalf("ledger lines must name the report gap:\n%s", lines)
	}
}

// Invalid accounting is refused: unknown stage, reasonless
// non-ran, zero denominator (shrunk/unknown total).
func TestCoverageLedgerRefusesInvalid(t *testing.T) {
	dir := t.TempDir()
	StopCapture()
	bad := []CoverageRecord{
		{Stage: "banana", Host: "h", Family: "f", Hunter: "a", Outcome: "ran", HuntersTotal: 1},
		{Stage: "hunt", Host: "h", Family: "f", Hunter: "a", Outcome: "blocked", HuntersTotal: 1},
		{Stage: "hunt", Host: "h", Family: "f", Hunter: "a", Outcome: "ran", HuntersTotal: 0},
		{Stage: "hunt", Host: "", Family: "f", Hunter: "a", Outcome: "ran", HuntersTotal: 1},
	}
	n, err := AppendCoverageRecords(dir, bad)
	if err == nil || n != 0 {
		t.Fatalf("invalid records must be refused: n=%d err=%v", n, err)
	}
	if _, err := os.Stat(filepath.Join(dir, "coverage.jsonl")); err != nil {
		// File may exist empty; it must hold no records either way.
		if !os.IsNotExist(err) {
			t.Fatal(err)
		}
	}
	got, _, _, _ := ReadCoverageLedger(dir)
	if len(got) != 0 {
		t.Fatalf("refused records leaked into ledger: %+v", got)
	}
	// Legacy stage-less records fold as hunt, never as recon.
	cells := FoldCoverage([]CoverageRecord{
		{Host: "h", Family: "f", Hunter: "a", Outcome: "ran", HuntersTotal: 1},
	})
	if len(cells) != 1 || cells[0].Stage != StageHunt || cells[0].State != "tested" {
		t.Fatalf("legacy record must fold as hunt: %+v", cells)
	}
	// Re-run does not double-count candidates; ran-then-degraded
	// is degraded, not tested.
	cells = FoldCoverage([]CoverageRecord{
		{Seq: 1, Stage: "hunt", Host: "h", Family: "f", Hunter: "a", Outcome: "ran", HuntersTotal: 1, CandidateCount: 5},
		{Seq: 2, Stage: "hunt", Host: "h", Family: "f", Hunter: "a", Outcome: "degraded", Reason: "timeout", HuntersTotal: 1, CandidateCount: 2},
	})
	if len(cells) != 1 || cells[0].State != "degraded" || cells[0].CandidateCount != 2 {
		t.Fatalf("latest-per-hunter fold wrong: %+v", cells)
	}
	// Missing ledger: every stage a named gap, zero tested.
	for _, s := range SummarizeCoverage(nil) {
		if s.State != "not-tested" || s.Gap == "" || s.TestedCells != 0 {
			t.Fatalf("empty ledger stage must be not-tested gap: %+v", s)
		}
	}
}
