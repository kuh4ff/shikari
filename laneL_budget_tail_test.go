package main

import (
	"os"
	"path/filepath"
	"testing"
)

// Lane L (0.145 girawat): the 8 key-recon/cloud tools deferred
// in the real run order early in the budget-tail (they have
// runners now), and s3scanner's bucket feed reads s3enum.json.
func TestLaneLBudgetTailKeyReconOrderAndBuckets(t *testing.T) {
	deferred := []string{"unfurl", "asnmap", "uncover", "cloudlist", "mapcidr",
		"shodan", "censys", "cloud-enum", "s3scanner", "cewl", "testssl"}
	ordered := budgetTailOrder(deferred)
	if len(ordered) != len(deferred) {
		t.Fatalf("ordered=%v want %d distinct", ordered, len(deferred))
	}
	pos := map[string]int{}
	for i, tool := range ordered {
		pos[tool] = i
	}
	for _, tool := range []string{"asnmap", "uncover", "shodan", "s3scanner"} {
		if pos[tool] > pos["cewl"] || pos[tool] > pos["testssl"] {
			t.Errorf("%s at %d must run before cewl/testssl in tail: %v", tool, pos[tool], ordered)
		}
	}
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, "s3enum.json"),
		[]byte(`{"tool":"s3enum","buckets":["muse-assets","muse-backup"]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	buckets := budgetTailS3Buckets(dir)
	found := map[string]bool{}
	for _, b := range buckets {
		found[b] = true
	}
	if !found["muse-assets"] || !found["muse-backup"] {
		t.Fatalf("buckets=%v want s3enum candidates included", buckets)
	}
	if got := budgetTailS3Buckets(t.TempDir()); len(got) != 0 {
		t.Fatalf("empty disco buckets=%v want none (named skip downstream)", got)
	}
}
