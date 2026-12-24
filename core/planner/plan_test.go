package planner

import (
	"bytes"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestPlanWriteLoadRoundTrip(t *testing.T) {
	hyps := Generate(fixtureInventory(), nil)
	p := NewPlan("127.0.0.1", "e-commerce", hyps, "memory disabled — fixed payoff order")
	p.RecordDisagreement(Disagreement{
		HypothesisID:      hyps[0].ID,
		PlannerDecision:   "rank 1: test authz first",
		EngineStrategyKey: "r2-strategy-hash",
		EngineDecision:    "strategy demoted by history: run injection variants first",
		Reason:            "engine prefers injection variants on this target type",
	})
	dir := t.TempDir()
	path := filepath.Join(dir, "plan.json")
	if err := WritePlan(path, p); err != nil {
		t.Fatalf("WritePlan: %v", err)
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if bytes.Contains(raw, []byte("\r")) {
		t.Fatal("plan.json contains CR bytes — Go encoding/json must emit LF only")
	}
	loaded, err := LoadPlan(path)
	if err != nil {
		t.Fatalf("LoadPlan: %v", err)
	}
	if loaded.Version != PlanVersion {
		t.Fatalf("version = %q, want %q", loaded.Version, PlanVersion)
	}
	if len(loaded.Hypotheses) != len(hyps) {
		t.Fatalf("hypotheses = %d, want %d", len(loaded.Hypotheses), len(hyps))
	}
	// The disagreement log schema (gap #8) round-trips with
	// every field present.
	if len(loaded.Disagreements) != 1 {
		t.Fatalf("disagreements = %d, want 1", len(loaded.Disagreements))
	}
	d := loaded.Disagreements[0]
	if d.HypothesisID == "" || d.PlannerDecision == "" || d.EngineStrategyKey == "" ||
		d.EngineDecision == "" || d.Reason == "" || d.Timestamp == "" {
		t.Fatalf("disagreement lost a field: %+v", d)
	}
}

func TestLoadPlanRefusesBadVersionAndEmpty(t *testing.T) {
	dir := t.TempDir()
	bad := filepath.Join(dir, "bad.json")
	if err := os.WriteFile(bad, []byte(`{"version":"shikari-plan/99","hypotheses":[{"id":"hyp-x"}]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPlan(bad); err == nil {
		t.Fatal("LoadPlan must refuse an unknown plan version")
	}
	empty := filepath.Join(dir, "empty.json")
	if err := os.WriteFile(empty, []byte(`{"version":"shikari-plan/1","hypotheses":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadPlan(empty); err == nil {
		t.Fatal("LoadPlan must refuse a plan with no hypotheses")
	}
	if _, err := LoadPlan(filepath.Join(dir, "missing.json")); err == nil {
		t.Fatal("LoadPlan must refuse a missing file")
	}
}

func TestEngineOrderAndModuleOrder(t *testing.T) {
	hyps := Generate(fixtureInventory(), nil)
	p := NewPlan("127.0.0.1", "e-commerce", hyps, "")
	// Ranked hypotheses start r2 (authz), then r4
	// (injection), then r8 (api-surface), then r5 (race).
	order := EngineOrder(p)
	if len(order) < 2 || order[0] != EngineR2 {
		t.Fatalf("engine order = %v, want it to start with r2", order)
	}
	// Plan order r8-before-r2 reorders the governed modules.
	p2 := &Plan{Version: PlanVersion, Hypotheses: []Hypothesis{
		{ID: "hyp-a", Engine: EngineR8, PayoffRank: PayoffAPISurface},
		{ID: "hyp-b", Engine: EngineR2, PayoffRank: PayoffAuthz},
	}}
	mods := PlanModuleOrder([]string{"a01", "h06", "h05", "h08", "a05"}, p2)
	want := []string{"h06", "a01", "h05", "h08", "a05"}
	if len(mods) != len(want) {
		t.Fatalf("module order = %v, want %v", mods, want)
	}
	for i := range want {
		if mods[i] != want[i] {
			t.Fatalf("module order = %v, want %v", mods, want)
		}
	}
	// r4 governs no module (it wraps existing runners): an
	// r4-first plan leaves the module list untouched.
	p3 := &Plan{Version: PlanVersion, Hypotheses: []Hypothesis{
		{ID: "hyp-a", Engine: EngineR4, PayoffRank: PayoffInjection},
	}}
	mods3 := PlanModuleOrder([]string{"a01", "h06"}, p3)
	if mods3[0] != "a01" || mods3[1] != "h06" {
		t.Fatalf("r4-first plan must not reorder modules: %v", mods3)
	}
}

func TestLedgerRoundTrip(t *testing.T) {
	dir := t.TempDir()
	row := LedgerRow{
		HypothesisID: "hyp-1", Engine: EngineR2, CandidateID: "cand-1",
		Signals:      []string{"bola", "second-account-re-read"},
		EvidenceRefs: []string{"authz-candidates.md#f-1"},
		Verdict:      "confirmed",
	}
	if err := AppendLedger(dir, row); err != nil {
		t.Fatalf("AppendLedger: %v", err)
	}
	rows, err := ReadLedger(filepath.Join(dir, "ledger.jsonl"))
	if err != nil {
		t.Fatalf("ReadLedger: %v", err)
	}
	if len(rows) != 1 || rows[0].HypothesisID != "hyp-1" || rows[0].Verdict != "confirmed" {
		t.Fatalf("ledger rows = %+v, want the one confirmed row", rows)
	}
	if len(rows[0].Signals) != 2 {
		t.Fatalf("ledger row names %d signal(s), want both confirming signals", len(rows[0].Signals))
	}
	// Missing ledger = no rows, no error (first hunt).
	empty, err := ReadLedger(filepath.Join(dir, "no-such.jsonl"))
	if err != nil || len(empty) != 0 {
		t.Fatalf("missing ledger must read as zero rows, got %v / %v", empty, err)
	}
}

func TestSummariseDistinctCounts(t *testing.T) {
	hyps := Generate(fixtureInventory(), nil)
	// A duplicated hypothesis id counts once.
	dup := append(append([]Hypothesis{}, hyps...), hyps[0])
	_ = CloseHypothesis(&dup[1], StatusFalsified, "account B got 403")
	s := Summarise(dup, nil)
	if s.Generated != len(hyps) {
		t.Fatalf("generated = %d, want distinct %d", s.Generated, len(hyps))
	}
	if s.Falsified != 1 {
		t.Fatalf("falsified = %d, want 1", s.Falsified)
	}
	if s.Open != len(hyps)-1 {
		t.Fatalf("open = %d, want %d", s.Open, len(hyps)-1)
	}
	if !strings.Contains(s.DedupRule, "distinct") {
		t.Fatalf("dedup rule = %q, want it stated", s.DedupRule)
	}
	dir := t.TempDir()
	if err := WriteSummary(dir, s); err != nil {
		t.Fatalf("WriteSummary: %v", err)
	}
	for _, f := range []string{"summary.json", "summary.md"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Fatalf("%s missing: %v", f, err)
		}
	}
	md, _ := os.ReadFile(filepath.Join(dir, "summary.md"))
	if !strings.Contains(string(md), "Dedup rule:") {
		t.Fatalf("summary.md does not state the dedup rule:\n%s", md)
	}
}
