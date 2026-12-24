package external

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// phase374 reconcile: the crack cap must apply to the copy the
// tool actually receives, and cracker output tails must never
// carry cracked plaintext into a failure reason.
func TestReconcileCappedHashCopy(t *testing.T) {
	dir := t.TempDir()
	lines := []string{"5d41402abc4b2a76b9719d911017c592", "098f6bcd4621d373cade4e832627b4f6"}
	path, err := writeCappedHashCopy(dir, lines)
	if err != nil {
		t.Fatalf("writeCappedHashCopy: %v", err)
	}
	data, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	if string(data) != strings.Join(lines, "\n")+"\n" {
		t.Fatalf("capped copy content mismatch: %q", data)
	}
	if filepath.Dir(path) != dir {
		t.Fatalf("capped copy must live in the temp dir, got %s", path)
	}
}

func TestReconcileRedactCrackTail(t *testing.T) {
	out := []byte("PASSWORD FOUND!!!!: pw == hunter2secret\n5d41402abc4b2a76b9719d911017c592:hello\n")
	got := redactCrackTail(out)
	if strings.Contains(got, "hunter2secret") || strings.Contains(got, "5d41402") || strings.Contains(got, "hello") {
		t.Fatalf("redacted tail leaked plaintext: %q", got)
	}
	if !strings.Contains(got, "redacted") {
		t.Fatalf("want redacted placeholder, got %q", got)
	}
}
