//go:build windows

package tools

import (
	"os"
	"testing"
)

// The Windows disk-space check (plan/81) must return a real
// number on a real Windows filesystem — installs refuse without
// it, so a zero/error here is a blocker, not a skip.
func TestDiskFreeBytesWindows(t *testing.T) {
	dir := t.TempDir()
	free, err := diskFreeBytes(dir)
	if err != nil {
		t.Fatalf("diskFreeBytes(%q) error: %v", dir, err)
	}
	if free == 0 {
		t.Fatalf("diskFreeBytes(%q) returned 0 free bytes", dir)
	}
	if _, err := os.Stat(dir); err != nil {
		t.Fatal(err)
	}
	t.Logf("diskFreeBytes(%q) = %d bytes", dir, free)
}
