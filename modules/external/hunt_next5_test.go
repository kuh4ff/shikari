package external

import (
	"os"
	"path/filepath"
	"testing"
)

// Hunt-next5: provision-cache templates root is a nuclei
// templates candidate for the legacy runner.
func TestHuntNext5ProvisionTemplatesCandidate(t *testing.T) {
	root := t.TempDir()
	t.Setenv("SHIKARI_PROVISION_DIR", root)
	t.Setenv("SHIKARI_TEMPLATES_DIR", "")
	t.Setenv("HOME", t.TempDir())
	dir := filepath.Join(root, "nuclei-templates", "http")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "x.yaml"), []byte("id: x\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	found := false
	for _, c := range templatesDirCandidates() {
		if c == filepath.Join(root, "nuclei-templates") {
			found = true
		}
	}
	if !found {
		t.Fatalf("provision templates root not in candidates %v", templatesDirCandidates())
	}
}
