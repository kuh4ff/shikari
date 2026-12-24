package main

// Lane J1 fail-first tests: budget-tail ordering, altflow +
// budget-tail bundle ledger, registry reason truth (dalfox
// probe vs signal skip, budget-deferred phase item fold).

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestLaneJ1BudgetTailOrderCoversDeferred13(t *testing.T) {
	deferred := []string{"cewl", "webanalyze", "sslscan", "testssl", "sslyze",
		"openssl", "lbd", "cdnstrip", "cvemap", "exploitdb", "urlcrazy",
		"gobuster", "unfurl", "webanalyze"} // dup must dedup
	ordered := budgetTailOrder(deferred)
	if len(ordered) != 13 {
		t.Fatalf("ordered=%v want 13 distinct", ordered)
	}
	if ordered[0] != "webanalyze" {
		t.Errorf("first=%q want webanalyze (cheap fingerprint first)", ordered[0])
	}
	if ordered[len(ordered)-1] != "testssl" {
		t.Errorf("last=%q want testssl (deep audit last)", ordered[len(ordered)-1])
	}
	// Every one of the 13 must have a tail runner or the design
	// claim (execute or named reason) is hollow for the real list.
	for _, tool := range ordered {
		if budgetTailMinRemaining(tool) <= 0 {
			t.Errorf("%s has no min-remaining gate", tool)
		}
	}
}

func TestLaneJ1BudgetTailWindowEnv(t *testing.T) {
	t.Setenv("SHIKARI_BUDGET_TAIL_MINUTES", "0")
	if budgetTailWindow() != 0 {
		t.Fatalf("window=%s want 0 (operator opt-out)", budgetTailWindow())
	}
	t.Setenv("SHIKARI_BUDGET_TAIL_MINUTES", "7")
	if budgetTailWindow().Minutes() != 7 {
		t.Fatalf("window=%s want 7m", budgetTailWindow())
	}
}

func TestLaneJ1AltflowAndBudgetTailInBundleLedger(t *testing.T) {
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "altflow.json"),
		[]byte(`[{"id":"H01","ran":true,"detail":"alternate-ran"}]`), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "budget-tail.json"),
		[]byte(`{"window_s":900,"deferred":["webanalyze"],"records":[{"tool":"webanalyze","status":"ran","reason":"ok"}],"executed_distinct":1,"skipped_named_distinct":0}`), 0o644); err != nil {
		t.Fatal(err)
	}
	m := &bundleModel{}
	files, _, _ := bundleLedgerFiles(m, dir)
	for _, name := range []string{"journal/altflow.json", "journal/budget-tail.json"} {
		if len(files[name]) == 0 {
			t.Errorf("bundle ledger missing %s (session-root file must ship + manifest)", name)
		}
	}
	if !strings.Contains(string(files["journal/altflow.json"]), "H01") {
		t.Errorf("altflow copy lost content: %s", files["journal/altflow.json"])
	}
}

func TestLaneJ1AltflowAbsentIsNamedNotSilent(t *testing.T) {
	dir := t.TempDir()
	m := &bundleModel{}
	files, _, _ := bundleLedgerFiles(m, dir)
	if !strings.Contains(string(files["journal/altflow.json"]), "not-recorded") {
		t.Errorf("absent altflow must ship a named not-recorded record, got %q", files["journal/altflow.json"])
	}
	if !strings.Contains(string(files["journal/budget-tail.json"]), "not-recorded") {
		t.Errorf("absent budget-tail must ship a named not-recorded record, got %q", files["journal/budget-tail.json"])
	}
}

// Dalfox: version-probe record first, real signal-gate skip
// second, same rank. Registry reason must be the signal skip,
// never the probe label (0.144 registry said probe-only).
func TestLaneJ1RegistryDalfoxProbeReasonSuperseded(t *testing.T) {
	m := &bundleModel{}
	j := &journalData{Records: []journalRecord{
		{Kind: "tool", Name: "dalfox", Module: "tools_dalfox", Status: "skipped",
			Reason: "version/help probe only -- not a scan, does not count as ran"},
		{Kind: "tool", Name: "dalfox", Module: "tools_dalfox", Status: "skipped",
			Reason: "dalfox: no raw-reflecting params on 5 URL(s) - dalfox not run"},
	}}
	rows := buildRegistryAccounting(m, j)
	for _, r := range rows {
		if r.ID == "dalfox" {
			if !strings.Contains(r.Reason, "no raw-reflecting params") {
				t.Fatalf("dalfox registry reason=%q want signal-gate skip, not probe label", r.Reason)
			}
			return
		}
	}
	t.Fatal("dalfox row missing")
}

// Budget-deferred phase_change: item is the tool, verdict
// skipped, detail the budget reason. Journal fold must keep it
// as a tool record so the registry reason is budget-exhausted,
// not generic not-scheduled/signal-gated (0.144 webanalyze/
// gobuster mislabels).
func TestLaneJ1JournalFoldBudgetDeferredItem(t *testing.T) {
	dir := t.TempDir()
	events := `{"type":"phase_change","step":"discover","item":"webanalyze","verdict":"skipped","detail":"budget-exhausted:discover (soft cap 12m0s exceeded; deferred to deep-discover lane, re-run with --deep-discover)"}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "events.jsonl"), []byte(events), 0o644); err != nil {
		t.Fatal(err)
	}
	j := loadRunJournal(dir)
	found := false
	for _, r := range j.Records {
		if r.Kind == "tool" && r.Name == "webanalyze" && strings.Contains(r.Reason, "budget-exhausted:discover") {
			found = true
		}
	}
	if !found {
		t.Fatalf("budget-deferred tool record lost in journal fold: %+v", j.Records)
	}
	rows := buildRegistryAccounting(&bundleModel{}, j)
	for _, r := range rows {
		if r.ID == "webanalyze" {
			if !strings.Contains(r.Reason, "budget-exhausted") {
				t.Fatalf("webanalyze registry reason=%q want budget-exhausted", r.Reason)
			}
			return
		}
	}
	t.Fatal("webanalyze row missing")
}

// Window 0 (operator opt-out): every deferred item still gets
// exactly one named record and budget-tail.json is written --
// execute-or-named holds even when execution is disabled.
func TestLaneJ1BudgetTailOptOutNamesEveryDeferred(t *testing.T) {
	t.Setenv("SHIKARI_BUDGET_TAIL_MINUTES", "0")
	dir := t.TempDir()
	deferred := `{"phase":"discover","cap_s":720,"elapsed_s":1799,"deferred":["webanalyze","gobuster","testssl"]}`
	if err := os.WriteFile(filepath.Join(dir, "deferred-discover.json"), []byte(deferred), 0o644); err != nil {
		t.Fatal(err)
	}
	inv := &discovery.Inventory{Target: "example.test"}
	records := runBudgetTailDeferred(dir, &core.Scope{Target: "example.test"}, inv, true, nil, "test")
	if len(records) != 3 {
		t.Fatalf("records=%+v want 3 (one per deferred)", records)
	}
	for _, r := range records {
		if r.Status != "skipped" || !strings.Contains(r.Reason, "budget-tail disabled") {
			t.Errorf("record %+v want named opt-out skip", r)
		}
	}
	data, err := os.ReadFile(filepath.Join(dir, "budget-tail.json"))
	if err != nil {
		t.Fatalf("budget-tail.json not written: %v", err)
	}
	var out budgetTailFile
	if json.Unmarshal(data, &out) != nil || out.SkippedNamed != 3 || out.Executed != 0 {
		t.Fatalf("budget-tail.json=%s want skipped_named=3 executed=0", data)
	}
}
