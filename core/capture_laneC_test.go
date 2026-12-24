package core

import (
	"os"
	"path/filepath"
	"testing"
)

// Lane A audit: duplicate toolrun IDs (63 records, 60
// distinct) from two writers seeded with the same seq.
func TestResyncSeqLaneC(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "toolruns.jsonl")
	if err := os.WriteFile(path, []byte("{}\n{}\n{}\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	if got := resyncSeq(dir, "toolruns.jsonl", 1); got != 3 {
		t.Fatalf("resyncSeq=%d want 3 (disk floor)", got)
	}
	if got := resyncSeq(dir, "toolruns.jsonl", 9); got != 9 {
		t.Fatalf("resyncSeq=%d want 9 (local forward)", got)
	}
}
