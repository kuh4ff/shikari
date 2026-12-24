// Resilience Phase C C3 tests (DESIGN.md §6 C3): the WAF
// selection-record update (§3.4) and the point_key audit
// field (§3.2) in strategy.json.
package strategy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"testing"
)

// readAuditRecords reads <dir>/strategy.json as raw records.
func readAuditRecords(t *testing.T, dir string) []map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(dir, "strategy.json"))
	if err != nil {
		t.Fatalf("strategy.json not read: %v", err)
	}
	var recs []map[string]any
	if err := json.Unmarshal(data, &recs); err != nil {
		t.Fatalf("strategy.json unparsable: %v", err)
	}
	return recs
}

// TestUpdateStrategyRecordOutcome: a pending selection record
// (outcome "") gets its outcome set; a second call finds no
// pending record and reports updated=false.
func TestUpdateStrategyRecordOutcome(t *testing.T) {
	dir := t.TempDir()
	strat := Strategy{Tool: "sqli-deep", Variants: []string{"double-encode"}, Seed: "abc", PointKey: "p1"}
	ctx := InvocationContext{Tool: "sqli-deep", Phase: "hunt", Target: "hostinger.com", TargetType: "e-commerce", RunID: "run-1"}
	if err := WriteSelections(dir, []Selection{{Strategy: strat, Context: ctx, Outcome: ""}}); err != nil {
		t.Fatalf("WriteSelections: %v", err)
	}
	key := strat.Key()
	updated, err := UpdateStrategyRecordOutcome(dir, "sqli-deep", key, "p1", "confirmed")
	if err != nil {
		t.Fatalf("UpdateStrategyRecordOutcome: %v", err)
	}
	if !updated {
		t.Fatal("UpdateStrategyRecordOutcome reported updated=false, want true")
	}
	recs := readAuditRecords(t, dir)
	if len(recs) != 1 {
		t.Fatalf("records = %d, want 1 (update in place, no second record)", len(recs))
	}
	if recs[0]["outcome"] != "confirmed" {
		t.Errorf("outcome = %v, want confirmed", recs[0]["outcome"])
	}
	if recs[0]["point_key"] != "p1" {
		t.Errorf("point_key = %v, want p1", recs[0]["point_key"])
	}
	// The record already has an outcome: no pending match.
	updated, err = UpdateStrategyRecordOutcome(dir, "sqli-deep", key, "p1", "empty")
	if err != nil {
		t.Fatalf("second UpdateStrategyRecordOutcome: %v", err)
	}
	if updated {
		t.Error("second update reported updated=true, want false (no pending record left)")
	}
	if recs := readAuditRecords(t, dir); recs[0]["outcome"] != "confirmed" {
		t.Errorf("outcome after second update = %v, want confirmed (unchanged)", recs[0]["outcome"])
	}
}

// TestUpdateStrategyRecordOutcomeNoMatch: a wrong point key,
// a wrong tool, and a missing file all report updated=false
// with no error (the caller falls back to writing a full
// record).
func TestUpdateStrategyRecordOutcomeNoMatch(t *testing.T) {
	dir := t.TempDir()
	strat := Strategy{Tool: "sqli-deep", Variants: []string{"double-encode"}, Seed: "abc", PointKey: "p1"}
	ctx := InvocationContext{Tool: "sqli-deep", Phase: "hunt", Target: "hostinger.com", TargetType: "e-commerce", RunID: "run-1"}
	if err := WriteSelections(dir, []Selection{{Strategy: strat, Context: ctx, Outcome: ""}}); err != nil {
		t.Fatalf("WriteSelections: %v", err)
	}
	key := strat.Key()
	for _, tc := range []struct{ name, tool, point string }{
		{"wrong point", "sqli-deep", "p2"},
		{"wrong tool", "xss-deep", "p1"},
		{"wrong key", "sqli-deep", "p1"},
	} {
		k := key
		if tc.name == "wrong key" {
			k = "0000000000000000"
		}
		updated, err := UpdateStrategyRecordOutcome(dir, tc.tool, k, tc.point, "confirmed")
		if err != nil {
			t.Fatalf("%s: UpdateStrategyRecordOutcome: %v", tc.name, err)
		}
		if updated {
			t.Errorf("%s: reported updated=true, want false", tc.name)
		}
	}
	// Missing file: no pending record, no error.
	updated, err := UpdateStrategyRecordOutcome(t.TempDir(), "sqli-deep", key, "p1", "confirmed")
	if err != nil {
		t.Fatalf("missing file: UpdateStrategyRecordOutcome: %v", err)
	}
	if updated {
		t.Error("missing file: reported updated=true, want false")
	}
	// Unknown outcome: an error (the closed outcome set).
	if _, err := UpdateStrategyRecordOutcome(dir, "sqli-deep", key, "p1", "bogus"); err == nil {
		t.Error("unknown outcome accepted, want an error")
	}
}

// TestWriteStrategyRecordPointKey: WriteStrategyRecord
// carries point_key plus the §3.2 feedback fields from the
// Strategy struct.
func TestWriteStrategyRecordPointKey(t *testing.T) {
	dir := t.TempDir()
	strat := Strategy{
		Tool: "xss-deep", Variants: []string{"case-mix"}, Seed: "abc",
		Reason:      "waf waf-block -> case-mix (status 403) point=p7 attempt=2/3 proxy=",
		HistoryUsed: true, HistorySource: "exact", HistoryAgeDays: 2,
		Demoted: []string{"entities"}, PointKey: "p7",
	}
	ctx := InvocationContext{Tool: "xss-deep", Phase: "hunt", Target: "hostinger.com", TargetType: "e-commerce", RunID: "run-1", WAFSignal: "waf-block", BypassAttempts: 2}
	if err := WriteStrategyRecord(dir, strat, ctx, "empty"); err != nil {
		t.Fatalf("WriteStrategyRecord: %v", err)
	}
	recs := readAuditRecords(t, dir)
	if len(recs) != 1 {
		t.Fatalf("records = %d, want 1", len(recs))
	}
	r := recs[0]
	if r["point_key"] != "p7" {
		t.Errorf("point_key = %v, want p7", r["point_key"])
	}
	if r["history_source"] != "exact" {
		t.Errorf("history_source = %v, want exact", r["history_source"])
	}
	if r["history_age_days"] != float64(2) {
		t.Errorf("history_age_days = %v, want 2", r["history_age_days"])
	}
	demoted, _ := r["demoted"].([]any)
	if len(demoted) != 1 || demoted[0] != "entities" {
		t.Errorf("demoted = %v, want [entities]", r["demoted"])
	}
	if r["outcome"] != "empty" {
		t.Errorf("outcome = %v, want empty", r["outcome"])
	}
}
