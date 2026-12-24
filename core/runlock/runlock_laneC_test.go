package runlock

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Lane C (23 Dec 2026): finished hunt left .shikari-run.lock +
// .running behind (TUI finished screen open for hours). Release
// removes its own lock file; CleanupStale removes leftovers
// only on dead-pid + finished-run proof.

func TestLaneCReleaseRemovesLockFile(t *testing.T) {
	dir := t.TempDir()
	l, err := Acquire(dir)
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, FileName)); err != nil {
		t.Fatalf("lock file must exist while held: %v", err)
	}
	l.Release()
	if _, err := os.Stat(filepath.Join(dir, FileName)); !os.IsNotExist(err) {
		t.Fatalf("lock file must be removed on release, stat err = %v", err)
	}
	l.Release() // idempotent
}

func writeFinishedManifest(t *testing.T, dir string, at time.Time) {
	t.Helper()
	body := fmt.Sprintf(`{"finished":true,"finished_at":%q}`, at.UTC().Format(time.RFC3339))
	if err := os.WriteFile(filepath.Join(dir, "run-manifest.json"), []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestLaneCCleanupStaleDeadPidFinished(t *testing.T) {
	dir := t.TempDir()
	// Dead pid: a pid far above any live process. pidAlive on
	// unix kill(0) -> ESRCH; on windows OpenProcess ->
	// ERROR_INVALID_PARAMETER. (If a machine ever has this
	// pid live, the test fails loudly, not silently.)
	if err := os.WriteFile(filepath.Join(dir, FileName), []byte("pid 999999999 started 2026-12-23T00:00:00Z\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, RunningMarker), []byte("pid 999999999 scan running\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	writeFinishedManifest(t, dir, time.Now())
	cleaned, err := CleanupStale(dir)
	if err != nil || !cleaned {
		t.Fatalf("CleanupStale = (%v,%v), want cleaned", cleaned, err)
	}
	for _, name := range []string{FileName, RunningMarker} {
		if _, err := os.Stat(filepath.Join(dir, name)); !os.IsNotExist(err) {
			t.Fatalf("%s must be removed, stat err = %v", name, err)
		}
	}
}

func TestLaneCCleanupStaleKeepsLiveAndUnfinished(t *testing.T) {
	// Live pid (this process) + finished manifest: never touch.
	dir := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir, FileName), []byte(fmt.Sprintf("pid %d started x\n", os.Getpid())), 0o644)
	_ = os.WriteFile(filepath.Join(dir, RunningMarker), []byte("scan running\n"), 0o644)
	writeFinishedManifest(t, dir, time.Now())
	if cleaned, _ := CleanupStale(dir); cleaned {
		t.Fatal("live holder must never be cleaned")
	}
	// Dead pid but NO finished proof: keep evidence.
	dir2 := t.TempDir()
	_ = os.WriteFile(filepath.Join(dir2, FileName), []byte("pid 999999999 started x\n"), 0o644)
	_ = os.WriteFile(filepath.Join(dir2, RunningMarker), []byte("scan running\n"), 0o644)
	if cleaned, _ := CleanupStale(dir2); cleaned {
		t.Fatal("unfinished run must not be cleaned")
	}
	// Marker-only: finished stamp newer than marker cleans;
	// older stamp (fresh scan in reused dir) keeps.
	dir3 := t.TempDir()
	marker := filepath.Join(dir3, RunningMarker)
	_ = os.WriteFile(marker, []byte("scan running\n"), 0o644)
	writeFinishedManifest(t, dir3, time.Now().Add(-time.Hour))
	if cleaned, _ := CleanupStale(dir3); cleaned {
		t.Fatal("marker newer than finished stamp is a fresh scan - keep")
	}
	writeFinishedManifest(t, dir3, time.Now().Add(time.Hour))
	if cleaned, _ := CleanupStale(dir3); !cleaned {
		t.Fatal("marker older than finished stamp must be cleaned")
	}
}
