package tools

import (
	"os"
	"path/filepath"
	"testing"
)

// Lane E: dist layout <root>/shikari/dist/shikari.exe with
// bundled tools in <root>/shikari/bin and source bin at
// <root>/shikari-src/bin must both resolve.
func TestLaneEParentAndSrcBinFromDistLayout(t *testing.T) {
	root := t.TempDir()
	exeDir := filepath.Join(root, "shikari", "dist")
	for _, d := range []string{exeDir, filepath.Join(root, "shikari", "bin"), filepath.Join(root, "shikari-src", "bin")} {
		if err := os.MkdirAll(d, 0o755); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.WriteFile(filepath.Join(root, "shikari-src", "go.mod"), []byte("module x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if got := parentBinFromExeDir(exeDir); got != filepath.Join(root, "shikari", "bin") {
		t.Fatalf("parentBin = %q", got)
	}
	if got := srcBinFromExeDir(exeDir); got != filepath.Join(root, "shikari-src", "bin") {
		t.Fatalf("srcBin = %q", got)
	}
	// No marker, no claim: a random sibling bin is not src-bin.
	if err := os.Remove(filepath.Join(root, "shikari-src", "go.mod")); err != nil {
		t.Fatal(err)
	}
	if got := srcBinFromExeDir(exeDir); got != "" {
		t.Fatalf("srcBin without go.mod = %q, want empty", got)
	}
}
