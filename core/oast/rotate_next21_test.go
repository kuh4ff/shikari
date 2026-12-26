package oast

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeSized(t *testing.T, path, token string, size int, mtime time.Time) {
	t.Helper()
	line := `{"protocol":"http","full-id":"` + token + `"}` + "\n"
	data := line + strings.Repeat("x", size)
	if err := os.WriteFile(path, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	if !mtime.IsZero() {
		if err := os.Chtimes(path, mtime, mtime); err != nil {
			t.Fatal(err)
		}
	}
}

// NEXT21 rotation: oversized live file rotates, harvest
// (FindInLogs over live+rotated) still resolves the token
// that landed before rotation, keep bound prunes.
func TestNext21RotateSizeAndHarvestAfter(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "oast-interactions.jsonl")
	now := time.Now()
	writeSized(t, path, "shikari-setup-aaa111", 200, now)
	note, err := RotateInteractions(path, RotateOpts{MaxBytes: 100, Keep: 2, Now: now})
	if err != nil || !strings.Contains(note, "rotated") {
		t.Fatalf("rotate: note=%q err=%v", note, err)
	}
	if _, err := os.Stat(path); !os.IsNotExist(err) {
		t.Fatalf("live file should be renamed away, stat err=%v", err)
	}
	// Fresh client appends a new callback to the live path.
	writeSized(t, path, "shikari-setup-bbb222", 10, now)
	logs := append([]string{path}, RotatedPaths(path, 2)...)
	if hit := FindInLogs(logs, "shikari-setup-aaa111"); hit == nil {
		t.Fatal("pre-rotation token not harvestable after rotation")
	}
	if hit := FindInLogs(logs, "shikari-setup-bbb222"); hit == nil {
		t.Fatal("post-rotation token not harvestable")
	}
	// Second oversized rotation shifts .1 -> .2, third prunes.
	writeSized(t, path, "shikari-setup-ccc333", 200, now)
	if _, err := RotateInteractions(path, RotateOpts{MaxBytes: 100, Keep: 2, Now: now}); err != nil {
		t.Fatal(err)
	}
	writeSized(t, path, "shikari-setup-ddd444", 200, now)
	if _, err := RotateInteractions(path, RotateOpts{MaxBytes: 100, Keep: 2, Now: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".3"); !os.IsNotExist(err) {
		t.Fatal("keep=2 violated: .3 exists")
	}
	logs = RotatedPaths(path, 2)
	if hit := FindInLogs(logs, "shikari-setup-aaa111"); hit != nil {
		t.Fatal("oldest token should have been pruned beyond keep")
	}
	if hit := FindInLogs(logs, "shikari-setup-ddd444"); hit == nil {
		t.Fatal("newest rotated token missing")
	}
}

func TestNext21RotateAgeAndNoop(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "oast-interactions.jsonl")
	now := time.Now()
	// Small + fresh: no rotation.
	writeSized(t, path, "shikari-setup-fresh1", 10, now)
	note, err := RotateInteractions(path, RotateOpts{MaxBytes: 1000, Now: now})
	if err != nil || note != "" {
		t.Fatalf("fresh small file rotated: note=%q err=%v", note, err)
	}
	// Small + stale: age rotation.
	old := now.Add(-40 * 24 * time.Hour)
	writeSized(t, path, "shikari-setup-stale1", 10, old)
	note, err = RotateInteractions(path, RotateOpts{MaxBytes: 1000, Now: now})
	if err != nil || !strings.Contains(note, "age") {
		t.Fatalf("stale file not age-rotated: note=%q err=%v", note, err)
	}
	// Rotated file past max age is pruned on the next pass.
	if err := os.Chtimes(path+".1", old, old); err != nil {
		t.Fatal(err)
	}
	if _, err := RotateInteractions(path, RotateOpts{Now: now}); err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(path + ".1"); !os.IsNotExist(err) {
		t.Fatal("stale rotated file not pruned")
	}
	// Missing file: no error.
	if _, err := RotateInteractions(filepath.Join(dir, "nope.jsonl"), RotateOpts{}); err != nil {
		t.Fatal(err)
	}
}
