package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core"
)

// Integration wiring: selected flow -> lease claim -> argv
// build/validate -> journal parse -> flow_id/decision_reason
// stamp + ran tracking. Flag OFF stays a strict no-op.
func TestFlowExecWiringLeaseJournalParse(t *testing.T) {
	t.Setenv("SHIKARI_ROUTING", "flows")
	dir := t.TempDir()
	if err := core.StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	defer core.StopCapture()
	defer core.ClearFlowExecutionPlan()
	defer clearFlowExecContext()
	decisions := maybeJournalFlowRouting(dir, flowRoutingTestInventory(),
		[]string{"--safe"}, 0)
	if len(decisions) == 0 {
		t.Fatal("no decisions")
	}
	if currentFlowExecContext() == nil {
		t.Fatal("flag ON must install exec context")
	}

	// Katana selected flow: lease claims it, argv contract
	// builds (core builder), journal parses real stdout.
	argv := []string{"katana", "-u", "https://lab.example.test", "-jsonl", "-silent", "-rl", "5"}
	lease, _, err := core.AcquireArgvLease(argv, "", time.Second)
	if err != nil {
		t.Fatalf("katana lease must allow: %v", err)
	}
	if lease != nil {
		lease.Release()
	}
	stdout := []byte("{\"request\":{\"method\":\"GET\",\"endpoint\":\"https://lab.example.test/admin\"}}\n")
	core.JournalToolRun("katana", argv, 0, 42, stdout, nil, "")

	// Version probe never claims a flow.
	if _, _, err := core.AcquireArgvLease(
		[]string{"katana", "-version"}, "", time.Second); err != nil {
		t.Fatalf("probe lease must pass: %v", err)
	}
	core.JournalToolRun("katana", []string{"katana", "-version"}, 0, 3,
		[]byte("katana v1\n"), nil, "")

	// Dangerous argv under a selected flow denies at lease:
	// sqlmap needs payloads approval to select, so use nuclei
	// with a shell operator token instead.
	if _, _, err := core.AcquireArgvLease(
		[]string{"nuclei", "-u", "https://lab.example.test", ";", "id"}, "", time.Second); err == nil ||
		!strings.Contains(err.Error(), "exec gate") {
		t.Fatalf("dangerous argv must deny at lease, err=%v", err)
	}

	// Ran tracking feeds reselect dedup.
	ran := flowRoutingRanBefore()
	foundRan := false
	for id := range ran {
		if strings.HasPrefix(id, "katana.") {
			foundRan = true
		}
	}
	if !foundRan {
		t.Fatalf("katana flow must be tracked as ran: %v", ran)
	}

	core.StopCapture()
	data, err := os.ReadFile(filepath.Join(dir, "toolruns.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []core.ToolRun
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var tr core.ToolRun
		if err := json.Unmarshal([]byte(line), &tr); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, tr)
	}
	if len(rows) != 2 {
		t.Fatalf("rows=%d want 2 (katana run + probe): %+v", len(rows), rows)
	}
	r0 := rows[0]
	if !strings.HasPrefix(r0.FlowID, "katana.") ||
		!strings.Contains(r0.DecisionReason, "selected:") ||
		!strings.Contains(r0.DecisionReason, "argv-built:core-builder:katana.crawl") ||
		!strings.Contains(r0.DecisionReason, "parse:parsed") ||
		!strings.Contains(r0.DecisionReason, "records=1") {
		t.Fatalf("katana row must carry flow+argv+parse truth: %+v", r0)
	}
	if rows[1].FlowID != "" {
		t.Fatalf("version probe row must not claim a flow: %+v", rows[1])
	}
	if v, err := core.VerifyJSONLChain(filepath.Join(dir, "toolruns.jsonl")); err != nil || !v.OK {
		t.Fatalf("hash chain broken: %+v %v", v, err)
	}
}

// Flag OFF: no context, hook pass-through, no hunter ledger.
func TestFlowExecFlagOffNoOp(t *testing.T) {
	t.Setenv("SHIKARI_ROUTING", "off")
	dir := t.TempDir()
	if err := core.StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	defer core.StopCapture()
	maybeJournalFlowRouting(dir, flowRoutingTestInventory(), []string{"--safe"}, 0)
	if currentFlowExecContext() != nil {
		t.Fatal("flag OFF must clear exec context")
	}
	argv := []string{"katana", "-u", "https://lab.example.test", "-rl", "5"}
	lease, _, err := core.AcquireArgvLease(argv, "", time.Second)
	if err != nil {
		t.Fatalf("flag OFF lease must pass: %v", err)
	}
	if lease != nil {
		lease.Release()
	}
	core.JournalToolRun("katana", argv, 0, 5,
		[]byte("{\"request\":{\"endpoint\":\"https://lab.example.test/\"}}\n"), nil, "")
	maybeJournalHunterAlternates(dir, "post-modules")
	core.StopCapture()
	if _, err := os.Stat(filepath.Join(dir, "hunter-alternates.jsonl")); !os.IsNotExist(err) {
		t.Fatalf("flag OFF must not write hunter ledger (err=%v)", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "toolruns.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "flow_id") || strings.Contains(string(data), "parse:") {
		t.Fatalf("flag OFF row must carry no flow stamp: %s", string(data))
	}
}

// Hunter alternates: coverage outcome -> trigger -> journal
// decision, manual/victim-manual never auto-selected, dedup
// across checkpoints, unknown hunters mint no row.
func TestHunterAlternateJournalWiring(t *testing.T) {
	t.Setenv("SHIKARI_ROUTING", "flows")
	dir := t.TempDir()
	if err := core.StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	defer core.StopCapture()
	defer core.ClearFlowExecutionPlan()
	defer clearFlowExecContext()
	maybeJournalFlowRouting(dir, flowRoutingTestInventory(), []string{"--safe"}, 0)

	// Coverage outcomes by module slug. H01 module? Resolve via
	// registry instead of guessing: write records keyed by
	// hunter ID (readCoverageLatest matches ID first).
	writeCoverage := func(recs []core.CoverageRecord) {
		f, err := os.OpenFile(filepath.Join(dir, "coverage.jsonl"),
			os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			t.Fatal(err)
		}
		defer f.Close()
		enc := json.NewEncoder(f)
		for _, r := range recs {
			if err := enc.Encode(r); err != nil {
				t.Fatal(err)
			}
		}
	}
	writeCoverage([]core.CoverageRecord{
		{Hunter: "H01", Outcome: "blocked", Reason: "session-missing", HuntersTotal: 121},
		{Hunter: "H12", Outcome: "ran", CandidateCount: 0, HuntersTotal: 121},
		{Hunter: "BC10", Outcome: "ran", CandidateCount: 0, HuntersTotal: 121},
		{Hunter: "H03", Outcome: "ran", CandidateCount: 2, HuntersTotal: 121},
	})
	maybeJournalHunterAlternates(dir, "post-modules")
	// Second checkpoint: same outcomes dedup, no new rows.
	maybeJournalHunterAlternates(dir, "pre-external")

	data, err := os.ReadFile(filepath.Join(dir, "hunter-alternates.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []hunterAlternateRecord
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var r hunterAlternateRecord
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, r)
	}
	byHunter := map[string]hunterAlternateRecord{}
	for _, r := range rows {
		if _, dup := byHunter[r.HunterID]; dup {
			t.Fatalf("hunter %s journalled twice: %+v", r.HunterID, rows)
		}
		byHunter[r.HunterID] = r
	}
	// H01 blocked:no-session -> detect alternate selected.
	if r, ok := byHunter["H01"]; !ok || !r.Selected || r.AlternateID != "H01.alt1" ||
		r.PrimaryOutcome != "blocked:no-session" {
		t.Fatalf("H01 alternate must select: %+v ok=%v", r, ok)
	}
	// H12 signal-absent: alternate trigger is inconclusive, so
	// named skip (no fabricated selection).
	if r, ok := byHunter["H12"]; !ok || r.Selected ||
		!strings.Contains(r.DecisionReason, "skipped:") {
		t.Fatalf("H12 must be named skip: %+v ok=%v", r, ok)
	}
	// BC10 victim-manual never auto-selects.
	if r, ok := byHunter["BC10"]; ok && r.Selected &&
		strings.Contains(r.DecisionReason, "victim-manual") {
		t.Fatalf("victim-manual must never auto-select: %+v", r)
	}
	// H03 signal present: no row. Unknown hunters: no rows.
	if _, ok := byHunter["H03"]; ok {
		t.Fatal("signal-present hunter must mint no alternate row")
	}
	if len(rows) > 3 {
		t.Fatalf("rows=%d, unknown hunters must mint no rows: %+v", len(rows), rows)
	}
	for _, r := range rows {
		if r.DecisionReason == "" || r.PrimaryArchetype == "" {
			t.Fatalf("row missing decision truth: %+v", r)
		}
	}
}
