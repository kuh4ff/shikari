package store

import (
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

// TestDSNForPath (plan/81): the SQLite file: URI must open on both
// platforms. The pre-fix form rendered file://D:%5C... on Windows
// and modernc.org/sqlite failed every Open with "SQL logic error:
// out of memory (1)".
func TestDSNForPath(t *testing.T) {
	if runtime.GOOS == "windows" {
		got := dsnForPath(`D:\tools\shikari\shikari.db`)
		if !strings.HasPrefix(got, "file:///D:/tools/shikari/shikari.db?") {
			t.Fatalf("windows DSN = %q, want file:///D:/tools/shikari/shikari.db?...", got)
		}
		if strings.Contains(got, "%5C") || strings.Contains(got, `\`) {
			t.Fatalf("windows DSN must not contain backslashes or %%5C: %q", got)
		}
		return
	}
	got := dsnForPath(filepath.Join("/", "tmp", "shikari.db"))
	if !strings.HasPrefix(got, "file:///tmp/shikari.db?") {
		t.Fatalf("unix DSN = %q, want file:///tmp/shikari.db?...", got)
	}
}
