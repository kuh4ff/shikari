package discovery

import (
	"os"
	"path/filepath"
	"testing"
)

// Deepwave: moveDir copy fallback (cross-device laptop
// C: temp -> D: session) never created nested dirs, so
// nested evidence silently vanished. Force the fallback
// by making dst's parent a file? Rename onto an existing
// non-empty dir fails on Unix, exercising the copy path.
func TestDeepwaveMoveDirNestedEvidence(t *testing.T) {
	src := t.TempDir()
	nested := filepath.Join(src, "a", "b")
	if err := os.MkdirAll(nested, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(nested, "page.html"), []byte("evidence"), 0o644); err != nil {
		t.Fatal(err)
	}
	dst := filepath.Join(t.TempDir(), "keep")
	if err := os.MkdirAll(dst, 0o755); err != nil {
		t.Fatal(err)
	}
	// Existing dst dir: rename src->dst fails (dst exists
	// and is a dir on a different parent), copy must land
	// the nested file.
	if err := moveDir(src, dst); err != nil {
		t.Fatalf("moveDir: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dst, "a", "b", "page.html"))
	if err != nil || string(data) != "evidence" {
		t.Fatalf("nested evidence lost: data=%q err=%v", data, err)
	}
}
