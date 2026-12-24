package discovery

import (
	"os"
	"path/filepath"
	"testing"

	"shikari/core"
)

// Root-cause lane B: archive tools skip honestly (IP target,
// missing binary) with a summary file, never a silent no-op.
func TestRunArchiveToolSkipsHonestly(t *testing.T) {
	t.Setenv("PATH", t.TempDir())
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SHIKARI_TOOLS_DIR", t.TempDir())
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", t.TempDir())
	outDir := t.TempDir()
	inv := &Inventory{Target: "127.0.0.1"}
	st := RunArchiveTool(&core.Scope{Target: "127.0.0.1"}, core.NewBus(), inv, outDir, "gau")
	if st.Ran || st.Status != "skipped" {
		t.Fatalf("IP target: want skipped, got %+v", st)
	}
	if _, err := os.Stat(filepath.Join(outDir, "gau.json")); err != nil {
		t.Fatalf("gau.json summary not written: %v", err)
	}
	inv2 := &Inventory{Target: "example.com"}
	st = RunArchiveTool(&core.Scope{Target: "example.com"}, core.NewBus(), inv2, outDir, "waybackurls")
	if st.Found || st.Ran || st.Status != "skipped" {
		t.Fatalf("missing binary: want skipped/not-found, got %+v", st)
	}
	if len(inv2.Endpoints) != 0 {
		t.Fatalf("missing tool merged endpoints: %+v", inv2.Endpoints)
	}
}
