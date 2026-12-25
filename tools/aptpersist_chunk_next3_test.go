package tools

import (
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"testing"
)

// Install-next3 (25 Dec 2026): prune-mode installs stream
// download -> extract -> delete in bounded chunks so peak disk
// is extracted-prefix + one chunk, not prefix + whole closure
// .debs (burpsuite EDQUOT mid-extract with prune on).

func TestNext3AptChunks(t *testing.T) {
	pkgs := []string{"a", "b", "c", "d", "e", "f", "g", "h", "i"}
	got := aptChunks(pkgs, aptDownloadChunkPkgs)
	if len(got) != 3 || len(got[0]) != 4 || len(got[1]) != 4 || len(got[2]) != 1 {
		t.Fatalf("chunks = %v, want 4+4+1", got)
	}
	if got[0][0] != "a" || got[2][0] != "i" {
		t.Fatalf("chunk order broken: %v", got)
	}
	if aptChunks(nil, 4) != nil {
		t.Fatal("empty pkgs must chunk to nil")
	}
	if one := aptChunks(pkgs, 0); len(one) != 1 || len(one[0]) != len(pkgs) {
		t.Fatalf("size<=0 must be one chunk: %v", one)
	}
}

func TestNext3DeliverAptChunksErrorIsSentinel(t *testing.T) {
	var sizes []int
	err := deliverAptChunks([]string{"a", "b", "c", "d", "e"}, func(files []string) error {
		sizes = append(sizes, len(files))
		return fmt.Errorf("tar extract: disk quota exceeded")
	})
	if !errors.Is(err, errAptChunkFailed) {
		t.Fatalf("chunk error must wrap sentinel, got %v", err)
	}
	if len(sizes) != 1 || sizes[0] != aptDownloadChunkPkgs {
		t.Fatalf("delivery must stop at first failing chunk, sizes=%v", sizes)
	}
	if err := deliverAptChunks([]string{"a"}, nil); err != nil {
		t.Fatalf("nil consumer must be a no-op: %v", err)
	}
}

// All-cached Kali closure delivers cached .debs to the chunk
// consumer in bounded chunks without any apt-get download.
func TestNext3KaliCachedChunkDelivery(t *testing.T) {
	if _, err := exec.LookPath("dpkg-deb"); err != nil {
		t.Skip("dpkg-deb not available")
	}
	cache := t.TempDir()
	names := []string{"pkga", "pkgb", "pkgc", "pkgd", "pkge"}
	for _, pkg := range names {
		root := filepath.Join(t.TempDir(), pkg)
		if err := os.MkdirAll(filepath.Join(root, "DEBIAN"), 0o755); err != nil {
			t.Fatal(err)
		}
		_ = os.Chmod(root, 0o755)
		_ = os.Chmod(filepath.Join(root, "DEBIAN"), 0o755)
		control := "Package: " + pkg + "\nVersion: 1.0\nArchitecture: all\nMaintainer: t <t@t>\nDescription: t\n"
		if err := os.WriteFile(filepath.Join(root, "DEBIAN", "control"), []byte(control), 0o644); err != nil {
			t.Fatal(err)
		}
		if out, err := exec.Command("dpkg-deb", "--build", root, filepath.Join(cache, pkg+"_1.0_all.deb")).CombinedOutput(); err != nil {
			t.Fatalf("dpkg-deb --build %s: %v %s", pkg, err, out)
		}
	}
	var sizes []int
	var delivered []string
	got, err := kaliDownloadPkgsChunked("/tmp/state", names, cache, func(files []string) error {
		sizes = append(sizes, len(files))
		delivered = append(delivered, files...)
		// Simulate extract + prune: the .deb leaves the cache
		// before the next chunk is delivered.
		for _, f := range files {
			_ = os.Remove(filepath.Join(cache, f))
		}
		return nil
	})
	if err != nil {
		t.Fatalf("all-cached chunked download: %v", err)
	}
	if len(got) != len(names) || len(delivered) != len(names) {
		t.Fatalf("got=%v delivered=%v, want all %d", got, delivered, len(names))
	}
	if len(sizes) != 2 || sizes[0] != aptDownloadChunkPkgs || sizes[1] != 1 {
		t.Fatalf("chunk sizes = %v, want [%d 1]", sizes, aptDownloadChunkPkgs)
	}
	if left, _ := filepath.Glob(filepath.Join(cache, "*.deb")); len(left) != 0 {
		t.Fatalf("prune simulation left debs: %v", left)
	}
}

func TestNext3CorruptDebExtractError(t *testing.T) {
	if !aptExtractErrorIsCorruptDeb(fmt.Errorf("tar extract x.deb failed: tar: Unexpected EOF in archive")) {
		t.Fatal("tar EOF must classify as corrupt deb")
	}
	if !aptExtractErrorIsCorruptDeb(fmt.Errorf("dpkg-deb: unexpected end of file or stream")) {
		t.Fatal("dpkg-deb EOF must classify as corrupt deb")
	}
	if aptExtractErrorIsCorruptDeb(fmt.Errorf("tar extract x.deb failed: Disk quota exceeded")) {
		t.Fatal("quota failure must NOT delete the cached deb")
	}
	if aptExtractErrorIsCorruptDeb(nil) {
		t.Fatal("nil error is not corrupt")
	}
}
