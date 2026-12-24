package checkpoint

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func TestLogRoundTrip(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(l.Events()) != 0 {
		t.Fatalf("want empty log, got %d events", len(l.Events()))
	}
	if err := l.Done("hunt", "a01", "2 candidates"); err != nil {
		t.Fatal(err)
	}
	if err := l.Skipped("hunt", "h06", "needs --approve graphql"); err != nil {
		t.Fatal(err)
	}
	if !l.IsDone("hunt", "a01") {
		t.Fatal("a01 must be done")
	}
	if l.IsDone("hunt", "h06") {
		t.Fatal("skipped must NOT count as done")
	}
	// Re-open: state survives, seq continues.
	l2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(l2.Events()) != 2 {
		t.Fatalf("want 2 events after reopen, got %d", len(l2.Events()))
	}
	if !l2.IsDone("hunt", "a01") || l2.IsDone("hunt", "h06") {
		t.Fatal("reopened state wrong")
	}
	if got := l2.DoneItems("hunt"); len(got) != 1 || got[0] != "a01" {
		t.Fatalf("DoneItems = %v", got)
	}
	if err := l2.Done("hunt", "a05", ""); err != nil {
		t.Fatal(err)
	}
	if l2.Events()[2].Seq != 3 {
		t.Fatalf("seq must continue at 3, got %d", l2.Events()[2].Seq)
	}
}

func TestLogCorruptLineTolerance(t *testing.T) {
	dir := t.TempDir()
	raw := "{\"seq\":1,\"ts\":\"x\",\"step\":\"hunt\",\"item\":\"a01\",\"status\":\"done\"}\n" +
		"this is not json\n" +
		"{\"seq\":2,\"step\":\"hunt\"}\n" + // missing item -> corrupt
		"{\"seq\":3,\"ts\":\"x\",\"step\":\"hunt\",\"item\":\"a05\",\"status\":\"done\"}\n"
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte(raw), 0o644); err != nil {
		t.Fatal(err)
	}
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if l.CorruptLines() != 2 {
		t.Fatalf("want 2 corrupt lines, got %d", l.CorruptLines())
	}
	if len(l.Events()) != 2 || !l.IsDone("hunt", "a01") || !l.IsDone("hunt", "a05") {
		t.Fatalf("good events must survive corruption: %+v", l.Events())
	}
	// Appending after a corrupt load keeps seq monotonic.
	if err := l.Done("hunt", "h02", ""); err != nil {
		t.Fatal(err)
	}
	if l.Events()[2].Seq != 4 {
		t.Fatalf("seq must continue past corrupt lines at 4, got %d", l.Events()[2].Seq)
	}
}

func TestLogReset(t *testing.T) {
	dir := t.TempDir()
	l, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	_ = l.Done("hunt", "a01", "")
	if err := l.Reset(); err != nil {
		t.Fatal(err)
	}
	if len(l.Events()) != 0 || l.IsDone("hunt", "a01") {
		t.Fatal("reset must clear in-memory state")
	}
	l2, err := Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	if len(l2.Events()) != 0 {
		t.Fatalf("reset must truncate the file, got %d events", len(l2.Events()))
	}
	if !strings.HasSuffix(l.path, FileName) {
		t.Fatalf("log path must end in %s", FileName)
	}
}
