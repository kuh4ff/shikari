package checkpoint

// Fix wave 19 Dec 2026, Lane B: checkpoint history is append-only.
// Reset archives the previous log verbatim before truncating;
// AppendEvent preserves original timestamps (kept discover events
// are never re-stamped) with monotonic seq.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLaneBResetArchivesHistoryVerbatim(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Done("discover", "ports", "2 open port(s)")
	_ = l.Done("validate", "candidates", "26 confirmed")
	before, err := os.ReadFile(filepath.Join(dir, FileName))
	if err != nil {
		t.Fatal(err)
	}
	archive, err := l.ResetArchiving()
	if err != nil {
		t.Fatal(err)
	}
	if archive == "" || !strings.HasPrefix(archive, "checkpoints-archive-") ||
		!strings.HasSuffix(archive, ".jsonl") {
		t.Fatalf("archive name wrong: %q", archive)
	}
	archived, err := os.ReadFile(filepath.Join(dir, archive))
	if err != nil {
		t.Fatal(err)
	}
	if string(archived) != string(before) {
		t.Fatalf("archive not verbatim:\narchived %q\nbefore   %q", archived, before)
	}
	if len(l.Events()) != 0 {
		t.Fatal("reset must clear in-memory state")
	}
	// Reset on an empty log archives nothing (no empty archive files).
	archive2, err := l.ResetArchiving()
	if err != nil {
		t.Fatal(err)
	}
	if archive2 != "" {
		t.Fatalf("empty reset archived %q, want none", archive2)
	}
	// Plain Reset also archives (history never silently destroyed).
	_ = l.Done("hunt", "a01", "")
	if err := l.Reset(); err != nil {
		t.Fatal(err)
	}
	entries, _ := os.ReadDir(dir)
	archives := 0
	for _, e := range entries {
		if strings.HasPrefix(e.Name(), "checkpoints-archive-") {
			archives++
		}
	}
	if archives != 2 {
		t.Fatalf("archive files = %d, want 2", archives)
	}
}

func TestLaneBAppendEventPreservesTSMonotonicSeq(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	kept := Event{
		Seq: 6, TS: "2026-12-19T11:49:31Z",
		Step: "endpoints", Item: "inventory-seed",
		Status: "done", Detail: "83 endpoint(s)",
	}
	if err := l.AppendEvent(kept); err != nil {
		t.Fatal(err)
	}
	if err := l.AppendEvent(Event{
		Seq: 3, TS: "2026-12-19T11:43:15Z",
		Step: "discover", Item: "ports", Status: "done",
	}); err != nil {
		t.Fatal(err)
	}
	evs := l.Events()
	if len(evs) != 2 {
		t.Fatalf("events = %d, want 2", len(evs))
	}
	if evs[0].TS != kept.TS {
		t.Fatalf("kept TS re-stamped: %q, want %q", evs[0].TS, kept.TS)
	}
	if !(evs[1].Seq > evs[0].Seq) {
		t.Fatalf("seq not monotonic: %d then %d", evs[0].Seq, evs[1].Seq)
	}
	// Reopen: preserved TS survives on disk.
	l2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if l2.Events()[0].TS != kept.TS {
		t.Fatalf("on-disk TS = %q, want %q", l2.Events()[0].TS, kept.TS)
	}
}
