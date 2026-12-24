package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestBundleManualTasksLaneA(t *testing.T) {
	dir := t.TempDir()
	journal := `{"ts":"2026-12-22T00:00:00Z","flow_id":"a.f1","tool":"a","reason":"offline-artifact","class":"offline-artifact","status":"running","action":"run","actor":"operator"}
{"ts":"2026-12-22T00:01:00Z","flow_id":"a.f1","tool":"a","reason":"offline-artifact","class":"offline-artifact","status":"done","action":"import","records":2,"actor":"operator"}
{"ts":"2026-12-22T00:02:00Z","flow_id":"b.f1","tool":"b","reason":"gui-interactive","class":"gui-interactive","status":"skipped","action":"skip","detail":"no GUI","actor":"operator"}
`
	if err := os.WriteFile(filepath.Join(dir, "manual-tasks.jsonl"), []byte(journal), 0o600); err != nil {
		t.Fatal(err)
	}
	files, counts, _ := bundleLedgerFiles(&bundleModel{}, dir)
	if !strings.Contains(string(files["journal/manual-tasks.jsonl"]), "a.f1") {
		t.Fatalf("manual journal not in bundle: %s", files["journal/manual-tasks.jsonl"])
	}
	if counts["manual_task_rows"] != 3 || counts["manual_task_distinct_flows"] != 2 ||
		counts["manual_task_done"] != 1 || counts["manual_task_skipped"] != 1 {
		t.Fatalf("manual counts = %v", counts)
	}
	// Absent journal: named not-recorded, never silent.
	files, counts, _ = bundleLedgerFiles(&bundleModel{}, t.TempDir())
	if !strings.Contains(string(files["journal/manual-tasks.jsonl"]), "not-recorded") {
		t.Fatal("absent manual journal not named")
	}
	if counts["manual_task_rows"] != 0 {
		t.Fatalf("absent counts = %v", counts)
	}
}
