package core

// NEXT124 probe: cell-level negative ledger (advanced-approach
// design 9). Written BEFORE the implementation: on the NEXT123
// tree this file does not compile (no CellRecord, no verdicts,
// no fold) -- that compile failure is the recorded FAIL probe
// proving a negative result today never becomes a counted
// per-cell proof. After the fix every assertion below must pass.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func cell124(endpoint, param, class, method, verdict string) CellRecord {
	return CellRecord{
		Endpoint: endpoint, Param: param, Class: class,
		Method: method, Runner: class + "-deep", Verdict: verdict,
	}
}

// A proven-clean cell is only honest with a benign control that
// actually ran and at least one probe sent. Anything else must
// be refused entry, never filed as clean.
func TestCell124ProvenCleanNeedsControl(t *testing.T) {
	bare := cell124("http://t/search", "q", "ssi", "echo-directive", CellProvenClean)
	if ok, why := ValidCellRecord(bare); ok {
		t.Fatalf("proven-clean without control accepted (why=%q)", why)
	}
	noProbes := bare
	noProbes.ControlOK = true
	noProbes.ControlStatus = 200
	if ok, _ := ValidCellRecord(noProbes); ok {
		t.Fatal("proven-clean with zero probes accepted")
	}
	good := noProbes
	good.Probes = 4
	good.Signal = "no echo evaluation; literal directive reflected"
	if ok, why := ValidCellRecord(good); !ok {
		t.Fatalf("honest proven-clean refused: %s", why)
	}
}

// Not-tested and degraded cells must name why. An empty reason
// is the khaali-wajah failure this ledger exists to kill.
func TestCell124NotTestedNeedsReason(t *testing.T) {
	for _, v := range []string{CellNotTested, CellDegraded} {
		rec := cell124("http://t/x", "id", "sqli", "error", v)
		if ok, _ := ValidCellRecord(rec); ok {
			t.Fatalf("%s without reason accepted", v)
		}
		rec.Reason = "budget-cap: runner cap reached before this point"
		if ok, why := ValidCellRecord(rec); !ok {
			t.Fatalf("%s with reason refused: %s", v, why)
		}
	}
	cand := cell124("http://t/x", "q", "ssi", "echo-directive", CellCandidate)
	if ok, _ := ValidCellRecord(cand); ok {
		t.Fatal("candidate without signal accepted")
	}
	cand.Signal = "echo var DATE_LOCAL evaluated"
	cand.Probes = 1
	cand.ControlOK = true
	if ok, why := ValidCellRecord(cand); !ok {
		t.Fatalf("candidate with signal refused: %s", why)
	}
	bad := cell124("http://t/x", "q", "ssi", "echo-directive", "clean-ish")
	if ok, _ := ValidCellRecord(bad); ok {
		t.Fatal("unknown verdict accepted")
	}
}

// The fold is distinct-cell accounting: re-running a point
// updates its cell, never double-counts it, and the summary
// sum must judna exactly (total = candidate + proven-clean +
// not-tested + degraded) with zero empty reasons.
func TestCell124FoldSumsAndDedups(t *testing.T) {
	mk := func(ep, verdict string) CellRecord {
		r := cell124(ep, "q", "ssi", "echo-directive", verdict)
		r.ControlOK, r.ControlStatus, r.Probes = true, 200, 4
		r.Signal = "no signal"
		if verdict == CellNotTested || verdict == CellDegraded {
			r.Reason = "named reason"
			r.ControlOK, r.Probes = false, 0
		}
		return r
	}
	recs := []CellRecord{
		mk("http://t/a", CellProvenClean),
		mk("http://t/a", CellProvenClean), // re-run: same cell
		mk("http://t/b", CellCandidate),
		mk("http://t/c", CellNotTested),
		mk("http://t/d", CellDegraded),
		mk("http://t/e", CellProvenClean),
	}
	sum := SummarizeCells(recs)
	if sum.Total != 5 || sum.ProvenClean != 2 || sum.Candidate != 1 ||
		sum.NotTested != 1 || sum.Degraded != 1 {
		t.Fatalf("fold wrong: %+v", sum)
	}
	if sum.Total != sum.Candidate+sum.ProvenClean+sum.NotTested+sum.Degraded {
		t.Fatalf("sum nahi judta: %+v", sum)
	}
	if sum.EmptyReason != 0 {
		t.Fatalf("empty reasons: %d", sum.EmptyReason)
	}
	if err := AssertCellAccounting(recs); err != nil {
		t.Fatalf("assert refused honest ledger: %v", err)
	}
	// Latest verdict wins: a cell first not-tested, then run
	// clean, is proven-clean -- history neither poisons nor
	// blesses.
	flip := []CellRecord{mk("http://t/a", CellNotTested), mk("http://t/a", CellProvenClean)}
	if s := SummarizeCells(flip); s.Total != 1 || s.ProvenClean != 1 || s.NotTested != 0 {
		t.Fatalf("latest-wins fold wrong: %+v", s)
	}
	// A ledger smuggling an unexplained cell fails the assert.
	smuggled := append([]CellRecord{}, recs...)
	bad := mk("http://t/z", CellNotTested)
	bad.Reason = ""
	smuggled = append(smuggled, bad)
	if err := AssertCellAccounting(smuggled); err == nil {
		t.Fatal("assert accepted empty-reason cell")
	}
}

// Cells persist hash-chained in cells.jsonl and read back with
// the chain verified; a tampered line breaks verification.
func TestCell124LedgerRoundTrip(t *testing.T) {
	dir := t.TempDir()
	r := cell124("http://t/a", "q", "ssi", "echo-directive", CellProvenClean)
	r.ControlOK, r.ControlStatus, r.Probes, r.Signal = true, 200, 4, "no signal"
	n, err := AppendCellRecords(dir, []CellRecord{r})
	if err != nil || n != 1 {
		t.Fatalf("append: n=%d err=%v", n, err)
	}
	// Second append continues seq + chain.
	r2 := cell124("http://t/b", "q", "ssi", "echo-directive", CellNotTested)
	r2.Reason = "budget-cap"
	if n, err = AppendCellRecords(dir, []CellRecord{r2}); err != nil || n != 1 {
		t.Fatalf("append2: n=%d err=%v", n, err)
	}
	recs, verify, corrupt, err := ReadCellLedger(dir)
	if err != nil || corrupt != 0 || len(recs) != 2 || !verify.OK {
		t.Fatalf("read: recs=%d corrupt=%d verify=%+v err=%v", len(recs), corrupt, verify, err)
	}
	if recs[1].Seq != 2 {
		t.Fatalf("seq not continued: %d", recs[1].Seq)
	}
	// Invalid records are refused and counted, never filed.
	bad := cell124("http://t/c", "q", "ssi", "echo-directive", CellProvenClean)
	if n, err := AppendCellRecords(dir, []CellRecord{bad}); err == nil || n != 0 {
		t.Fatalf("invalid append: n=%d err=%v", n, err)
	}
	// Missing ledger is a named gap, not an error and not clean.
	recs, _, _, err = ReadCellLedger(filepath.Join(dir, "nope"))
	if err != nil || len(recs) != 0 {
		t.Fatalf("missing ledger: recs=%d err=%v", len(recs), err)
	}
	lines := CellLedgerLines(nil)
	if len(lines) == 0 || !strings.Contains(lines[0], "not-tested") {
		t.Fatalf("empty ledger must render named gap, got %v", lines)
	}
	if _, err := os.Stat(filepath.Join(dir, "cells.jsonl")); err != nil {
		t.Fatalf("cells.jsonl missing: %v", err)
	}
}
