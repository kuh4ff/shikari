package tools

import (
	"os"
	"path/filepath"
	"testing"
)

// Hunt-next5: apt testssl (/usr/bin/testssl) resolves for the
// catalog binary testssl.sh; testssl.sh still wins when both
// exist.
func TestHuntNext5TestsslAlias(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("SHIKARI_TOOLS_DIR", dir)
	t.Setenv("PATH", dir)
	if err := os.WriteFile(filepath.Join(dir, "testssl"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if p, _, ok := Resolve("testssl"); !ok || filepath.Base(p) != "testssl" {
		t.Fatalf("Resolve(testssl)=%q ok=%v, want apt alias", p, ok)
	}
	if err := os.WriteFile(filepath.Join(dir, "testssl.sh"), []byte("#!/bin/sh\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	if p, _, ok := Resolve("testssl"); !ok || filepath.Base(p) != "testssl.sh" {
		t.Fatalf("Resolve(testssl)=%q ok=%v, want testssl.sh first", p, ok)
	}
}
