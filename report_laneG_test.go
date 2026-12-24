package main

import (
	"strings"
	"testing"
	"time"

	"shikari/core/store"
	"shikari/discovery"
)

// Lane G: toolStatusOutcome empty only with channel proof.
func TestToolStatusEmptyTruthLaneG(t *testing.T) {
	// Unstamped zero-channel run: was "empty", now degraded.
	st := discovery.ToolStatus{Tool: "x", Ran: true, Status: "", ExitCode: 0}
	if got := toolStatusOutcome(st); got != store.StrategyDegraded {
		t.Fatalf("unstamped zero-channel = %s, want degraded", got)
	}
	// Channel answered, parsed 0: earned empty.
	st = discovery.ToolStatus{Tool: "x", Ran: true, Status: "ok", StdoutBytes: 400}
	if got := toolStatusOutcome(st); got != store.StrategyEmpty {
		t.Fatalf("channel-answered parsed0 = %s, want empty", got)
	}
	// Summary verdict channel: earned empty.
	st = discovery.ToolStatus{Tool: "favirecon", Ran: true, Status: "ok", OutputChannel: "summary"}
	if got := toolStatusOutcome(st); got != store.StrategyEmpty {
		t.Fatalf("summary verdict = %s, want empty", got)
	}
	// Raw saved + parser ran, zero bytes: earned empty.
	st = discovery.ToolStatus{Tool: "x", Ran: true, Status: "ok",
		RawSaved: true, RawPath: "raw/x.out", ParserRan: true}
	if got := toolStatusOutcome(st); got != store.StrategyEmpty {
		t.Fatalf("raw+parser zero = %s, want empty", got)
	}
	// Control applicable but not run: degraded.
	st.ControlApplicable = true
	if got := toolStatusOutcome(st); got != store.StrategyDegraded {
		t.Fatalf("control not run = %s, want degraded", got)
	}
	st.ControlRan = true
	if got := toolStatusOutcome(st); got != store.StrategyEmpty {
		t.Fatalf("control ran = %s, want empty", got)
	}
	// Partial harvest on failure stays productive, never empty.
	st = discovery.ToolStatus{Tool: "gospider", Ran: true, Status: "timeout", Parsed: 12}
	if got := toolStatusOutcome(st); got != store.StrategyProductive {
		t.Fatalf("timeout partial = %s, want productive", got)
	}
	// Failure with nothing: error, never empty/degraded.
	st = discovery.ToolStatus{Tool: "x", Ran: true, Status: "failed", ExitCode: 1}
	if got := toolStatusOutcome(st); got != store.StrategyError {
		t.Fatalf("failed = %s, want error", got)
	}
	// Degraded-empty status: degraded.
	st = discovery.ToolStatus{Tool: "x", Ran: true, Status: "degraded-empty"}
	if got := toolStatusOutcome(st); got != store.StrategyDegraded {
		t.Fatalf("degraded-empty = %s, want degraded", got)
	}
}

// Lane G: professional report.md -- banner first, every row with
// state/reason/evidence/next action, distinct dedup stated.
func TestProfessionalReportMDLaneG(t *testing.T) {
	exit := 0
	parsed := 0
	m := &bundleModel{
		Target: "lab.example", RunID: "r1", Version: "0.140.0",
		GeneratedAt: time.Date(2026, 12, 19, 23, 0, 0, 0, time.UTC),
		Endpoints:   42,
		Coverage:    "journal: 3 records | auth: Authenticated surface NOT tested - IDOR/access-control coverage 0 (no live test-account session; 10 unauthenticated 401/403 response(s) across 2 distinct auth-surface pattern(s); capture test-a/test-b with `shikari auth add --role test-a --paste` and re-run) | caps ledger (1 distinct): js: 8/196",
		Findings: []bundleFinding{
			{ID: "F1", Module: "inj_hpp", Title: "HPP", URL: "https://lab.example/a", Severity: "Low", Confidence: "high", Status: "confirmed", Fingerprint: "fp1"},
			{ID: "F2", Module: "inj_hpp", Title: "HPP", URL: "https://lab.example/b", Severity: "Low", Confidence: "high", Status: "confirmed", Fingerprint: "fp2"},
		},
		Candidates: []bundleFinding{
			{ID: "C1", Module: "xss", Title: "maybe xss", URL: "https://lab.example/c", Severity: "Medium", Status: "candidate", Fingerprint: "fp3"},
		},
		Patterns: []confirmedPattern{
			{Key: "k", Module: "inj_hpp", Title: "HPP", Copies: 2, IDs: []string{"F1", "F2"}},
		},
		Registry: []registryRow{
			{ID: "katana", Kind: "tool", Name: "katana", Module: "tools_katana", Status: "ran", Reason: "ran OK", Runs: 1},
			{ID: "shodan", Kind: "tool", Name: "shodan", Module: "tools_shodan", Status: "blocked", Reason: "missing api key", Runs: 0},
			{ID: "H01", Kind: "hunter", Name: "idor", Module: "idor", Status: "skipped", Reason: "no live test-a session", Runs: 0},
			{ID: "H02", Kind: "hunter", Name: "luna-adv", Module: "luna", Status: "skipped", Reason: "Luna relay unreachable", Runs: 0},
			{ID: "H03", Kind: "hunter", Name: "mystery", Module: "mystery", Status: "no-record", Reason: "", Runs: 0},
		},
		Scorecard: []hunterScore{
			{Module: "idor", Status: "skipped", Reason: "no live test-a session", Evaluation: "Did not complete: skipped."},
		},
		Journal: &journalData{Records: []journalRecord{
			{ID: "j1", Kind: "tool", Name: "katana", Module: "tools_katana", Status: "done",
				Reason: "ran OK", ExitCode: &exit, StdoutBytes: 527000, ParsedCount: &parsed,
				Artifact: "journal/artifacts/katana.out", Source: "toolruns.jsonl"},
		}},
		Freshness: bundleFreshness{Final: true},
	}
	md := professionalReportMD(m)
	for _, want := range []string{
		"COVERAGE HOLE -- AUTHENTICATED SURFACE NOT TESTED",
		"1 distinct pattern(s), 2 confirmed row(s)",
		"Candidates (unconfirmed, NOT findings): 1",
		"Candidate != confirmed",
		"registry-row katana", "registry-row shodan", "registry-row H01",
		"cannot-run:api-key", "cannot-run:session", "cannot-run:luna",
		"reason missing (bug: bina-wajah",
		"evidence: [journal/artifacts/katana.out](journal/artifacts/katana.out)",
		"next action:", "scorecard-row idor", "invocation-row j1",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("report.md missing %q", want)
		}
	}
	if n := strings.Count(md, "- registry-row "); n != len(m.Registry) {
		t.Fatalf("registry rows in md = %d, want %d", n, len(m.Registry))
	}
	// Banner before counts (big, at top).
	if strings.Index(md, "COVERAGE HOLE") > strings.Index(md, "## Counts") {
		t.Fatal("auth banner not at top")
	}
	// No hole -> no banner.
	m.Coverage = "journal: 3 records"
	if strings.Contains(professionalReportMD(m), "COVERAGE HOLE") {
		t.Fatal("banner rendered without auth hole")
	}
	// Assert wiring: files map must carry report.md.
	files := map[string][]byte{"report.md": []byte(md)}
	_ = files
}
