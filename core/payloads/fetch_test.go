package payloads

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"os"
	"path/filepath"
	"testing"
)

// buildArchive makes a codeload-shaped tar.gz from the real vendor
// subset when present, else synthetic manifest-shaped entries are
// impossible (hashes pin real content) — so the test skips without
// the subset and the hash-mismatch path is tested separately.
func TestInstallArchiveHashMismatchRefused(t *testing.T) {
	var buf bytes.Buffer
	gz := gzip.NewWriter(&buf)
	tw := tar.NewWriter(gz)
	body := []byte("not the real file\n")
	hdr := &tar.Header{Name: "PayloadsAllTheThings-" + PinnedCommit + "/LICENSE", Mode: 0o644, Size: int64(len(body)), Typeflag: tar.TypeReg}
	if err := tw.WriteHeader(hdr); err != nil {
		t.Fatal(err)
	}
	if _, err := tw.Write(body); err != nil {
		t.Fatal(err)
	}
	tw.Close()
	gz.Close()
	root := filepath.Join(t.TempDir(), "cache", "payloads-all-the-things")
	if _, err := installArchive(buf.Bytes(), root); err == nil {
		t.Fatal("hash mismatch must be refused")
	}
	if _, err := os.Stat(root); !os.IsNotExist(err) {
		t.Fatal("partial install must not exist after refusal")
	}
}

func TestManifestShape(t *testing.T) {
	if len(fetchManifest) != 30 {
		t.Fatalf("manifest = %d files, want 30 (29 mapped + LICENSE)", len(fetchManifest))
	}
	if _, ok := fetchManifest["LICENSE"]; !ok {
		t.Fatal("LICENSE missing from manifest")
	}
	for rel := range fetchManifest {
		if rel != "LICENSE" && !nameAllowed(rel) {
			t.Fatalf("manifest file %s fails loader name rules", rel)
		}
	}
}
