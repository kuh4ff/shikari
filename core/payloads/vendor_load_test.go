package payloads

import (
	"os"
	"path/filepath"
	"testing"
)

// repoRoot walks up from the test working directory (the package dir)
// until it finds go.mod. The loader's vendor path is relative to the
// repo root, like config/ and plan/.
func repoRoot(t *testing.T) string {
	t.Helper()
	dir, err := os.Getwd()
	if err != nil {
		t.Fatal(err)
	}
	for {
		if _, err := os.Stat(filepath.Join(dir, "go.mod")); err == nil {
			return dir
		}
		parent := filepath.Dir(dir)
		if parent == dir {
			t.Fatal("go.mod not found walking up from test dir")
		}
		dir = parent
	}
}

// TestVendorTreeLoads loads the real vendored tree (if present) and
// reports counts only — never payload contents. It asserts structure
// (every mapped hunter/class loads at least one safe line), not exact
// counts, so an upstream tree change does not break the build.
func TestVendorTreeLoads(t *testing.T) {
	root := filepath.Join(repoRoot(t), DefaultVendorRoot)
	if !VendorAvailable(root) {
		t.Skip("vendored tree not present")
	}
	for _, m := range Mapped {
		got, st, err := Load(m.Hunter, root)
		if err != nil {
			t.Fatalf("Load(%s): %v", m.Hunter, err)
		}
		if len(got) == 0 {
			t.Fatalf("Load(%s): want >0 safe payloads, got 0 (%+v)", m.Hunter, st)
		}
		t.Logf("hunter %s: %d payloads from %d file(s); dropped-content=%d excluded-files=%d missing=%d fully-excluded=%d",
			m.Hunter, len(got), st.FilesLoaded, st.LinesDroppedContent, st.FilesExcluded, st.FilesMissing, st.FullyExcludedFiles)
	}
	for _, m := range InjectionMapped {
		got, st, err := LoadClass(m.Class, root)
		if err != nil {
			t.Fatalf("LoadClass(%s): %v", m.Class, err)
		}
		if len(got) == 0 {
			t.Fatalf("LoadClass(%s): want >0 safe payloads, got 0 (%+v)", m.Class, st)
		}
		t.Logf("class %s: %d payloads from %d file(s); dropped-content=%d excluded-files=%d missing=%d fully-excluded=%d",
			m.Class, len(got), st.FilesLoaded, st.LinesDroppedContent, st.FilesExcluded, st.FilesMissing, st.FullyExcludedFiles)
	}
}
