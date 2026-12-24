package h60_truth

import (
	"os"
	"path/filepath"
	"testing"
)

// H36 must not flag an env-var NAME (ALL_CAPS) as a secret —
// Phase B's provider.go declares EnvAPIKey = "SHIKARI_AI_API_KEY"
// and that is a name, not a credential (plan/26 §7). A real
// secret literal must still be flagged.
func TestSelfScanSkipsEnvVarNameFlagsRealSecret(t *testing.T) {
	dir := t.TempDir()
	clean := "package x\n\nconst EnvAPIKey = \"SHIKARI_AI_API_KEY\"\n"
	if err := os.WriteFile(filepath.Join(dir, "clean.go"), []byte(clean), 0o644); err != nil {
		t.Fatal(err)
	}
	hits, files, err := SelfScan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if hits != 0 {
		t.Fatalf("want 0 hits for an env-var name, got %d in %v", hits, files)
	}

	dirty := "package x\n\nvar apiKey = \"sk-abcdefghij1234567890\"\n"
	if err := os.WriteFile(filepath.Join(dir, "dirty.go"), []byte(dirty), 0o644); err != nil {
		t.Fatal(err)
	}
	hits, files, err = SelfScan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if hits != 1 || len(files) != 1 {
		t.Fatalf("want 1 hit for a real secret literal, got %d in %v", hits, files)
	}
}

// H36 must not flag the twin's documented fake seeded key
// (twin/twin.go: sk-shikari-seeded-fake-..., commented FAKE).
// A real secret literal without the marker must still be flagged.
func TestSelfScanSkipsFakeSeedMarker(t *testing.T) {
	dir := t.TempDir()
	seeded := "package x\n\nconst API_KEY = \"sk-shikari-seeded-fake-1234567890abcdef\"\n"
	if err := os.WriteFile(filepath.Join(dir, "seed.go"), []byte(seeded), 0o644); err != nil {
		t.Fatal(err)
	}
	hits, files, err := SelfScan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if hits != 0 {
		t.Fatalf("want 0 hits for a shikari-marked fake seed, got %d in %v", hits, files)
	}

	dirty := "package x\n\nvar apiKey = \"sk-live-real-1234567890abcdef\"\n"
	if err := os.WriteFile(filepath.Join(dir, "dirty.go"), []byte(dirty), 0o644); err != nil {
		t.Fatal(err)
	}
	hits, files, err = SelfScan(dir)
	if err != nil {
		t.Fatal(err)
	}
	if hits != 1 || len(files) != 1 {
		t.Fatalf("want 1 hit for a real secret literal, got %d in %v", hits, files)
	}
}
