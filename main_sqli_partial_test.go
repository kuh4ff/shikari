package main

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core"
	"shikari/core/checkpoint"
)

// Defect (f), fix 2026-12-03: sqli-deep lost its own partial work
// on the 10m watchdog timeout (r8: 0 points / 0 probes / 0
// candidates, 0 inj_sqli lines in candidates-partial.jsonl).
// watchedDeep discards a timed-out runner's in-memory results,
// so the sqli-deep call site must sink each candidate to
// candidates-partial.jsonl the moment the runner finds it (the
// gap-2 pattern), and the hunt's merge must recover it.

// TestSqliDeepSinkPersistsCandidate: the sink helper writes one
// candidate per call to the run dir's partial file, deduped by
// ID, and mergePartialCandidates recovers it.
func TestSqliDeepSinkPersistsCandidate(t *testing.T) {
	dir := t.TempDir()
	sink := sqliDeepSink(dir)
	mk := func(id string) core.Candidate {
		return core.Candidate{ID: id, Module: "inj_sqli", Title: "t", URL: "http://127.0.0.1/x", Severity: "Medium", Confidence: "Low"}
	}
	sink(mk("EV-SQLI-001"))
	sink(mk("EV-SQLI-001")) // duplicate: the partial file must still hold one line
	sink(mk("EV-SQLI-002"))
	data, err := os.ReadFile(filepath.Join(dir, "candidates-partial.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	lines := strings.Split(strings.TrimSpace(string(data)), "\n")
	if len(lines) != 2 {
		t.Fatalf("partial file has %d lines, want 2 (dedup by ID): %s", len(lines), data)
	}
	var cands []core.Candidate
	if n := mergePartialCandidates(dir, &cands); n != 2 {
		t.Fatalf("merge added %d, want 2", n)
	}
	if cands[0].ID != "EV-SQLI-001" || cands[1].ID != "EV-SQLI-002" {
		t.Fatalf("merged = %+v, want EV-SQLI-001 + EV-SQLI-002", cands)
	}
}

// TestWatchedDeepTimeoutKeepsSinkPersistedCandidates is the
// timeout proof: a runner that sinks a candidate and then sits
// past the watchdog deadline still has that candidate recovered
// by the merge — the exact path r8 lost.
func TestWatchedDeepTimeoutKeepsSinkPersistedCandidates(t *testing.T) {
	dir := t.TempDir()
	defer os.Remove("stuck.json") // watchedDeep writes it to "." on timeout
	ckpt, err := checkpoint.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	sink := sqliDeepSink(dir)
	cd := core.Candidate{ID: "EV-SQLI-001", Module: "inj_sqli", Title: "t", URL: "http://127.0.0.1/x", Severity: "Medium", Confidence: "Low"}
	done := make(chan struct{})
	cands, _, skips := watchedDeep("hunt", "sqli-deep",
		20*time.Millisecond, ckpt,
		func(ctx context.Context) ([]core.Candidate, fakeDeepStats, []string) {
			sink(cd) // found before the deadline ...
			<-done   // ... then stuck past it, like the real runner
			return nil, fakeDeepStats{}, nil
		})
	close(done) // let the abandoned goroutine finish, never leak it
	if len(cands) != 0 {
		t.Fatalf("a timed-out deep runner must still return no candidates, got %d", len(cands))
	}
	if len(skips) != 1 || !strings.HasPrefix(skips[0], "watchdog-timeout") {
		t.Fatalf("want one watchdog-timeout skip, got %v", skips)
	}
	var recovered []core.Candidate
	if n := mergePartialCandidates(dir, &recovered); n != 1 {
		t.Fatalf("merge recovered %d, want 1 (the pre-timeout candidate)", n)
	}
	if recovered[0].ID != "EV-SQLI-001" || recovered[0].Module != "inj_sqli" {
		t.Fatalf("recovered = %+v, want EV-SQLI-001 inj_sqli", recovered)
	}
}
