package external

import (
	"testing"
	"time"

	"shikari/core/events"
)

// Progress must come from real output growth only: an empty
// write (a silent/hung tool) leaves LastProgress untouched,
// a real write advances it. This is the regression test for
// the removed fake heartbeat ticker.
func TestProgressWriterNotesOnlyRealGrowth(t *testing.T) {
	w := newProgressWriter()
	if _, err := w.Write([]byte("hello\n")); err != nil {
		t.Fatal(err)
	}
	before := events.ProgressSnapshot().LastProgress
	if before.IsZero() {
		t.Fatal("real output must note progress")
	}
	time.Sleep(2 * time.Millisecond)
	if _, err := w.Write(nil); err != nil {
		t.Fatal(err)
	}
	if got := events.ProgressSnapshot().LastProgress; !got.Equal(before) {
		t.Fatalf("empty write noted progress: %v -> %v (fake heartbeat is back?)", before, got)
	}
	if _, err := w.Write([]byte("more\n")); err != nil {
		t.Fatal(err)
	}
	if got := events.ProgressSnapshot().LastProgress; !got.After(before) {
		t.Fatalf("output growth must advance progress: %v -> %v", before, got)
	}
	if w.String() != "hello\nmore\n" || w.Len() != 11 || w.Total() != 11 {
		t.Fatalf("capture wrong: %q len=%d total=%d", w.String(), w.Len(), w.Total())
	}
}
