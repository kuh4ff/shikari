// Fixround tests: store-handle leaks (Brain v2 Phase B laptop
// failures 2026-11-30). On Windows an open SQLite handle blocks
// deletion of shikari.db, which failed TempDir cleanup; on Linux
// unlinking an open file succeeds, so the close is proven here
// with /proc/self/fd (Linux-only) plus the os.Remove assertion
// (which is the Windows proof on the laptop run).
package main

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"shikari/core/store"
	"shikari/core/strategy"
	"shikari/tools"
)

// openFDsFor returns the /proc/self/fd entries whose target is
// path (Linux only). An open store handle shows up here even
// when nothing has written to it — the sql.DB pool holds one
// idle connection with the file open.
func openFDsFor(t *testing.T, path string) []string {
	t.Helper()
	entries, err := os.ReadDir("/proc/self/fd")
	if err != nil {
		t.Fatalf("read /proc/self/fd: %v", err)
	}
	var found []string
	for _, e := range entries {
		target, err := os.Readlink(filepath.Join("/proc/self/fd", e.Name()))
		if err != nil {
			continue
		}
		if target == path {
			found = append(found, e.Name())
		}
	}
	return found
}

func TestRecordStrategyOutcomeClosesStore(t *testing.T) {
	dir := t.TempDir()
	strat := strategy.Strategy{Tool: "nuclei", Variants: []string{"S95"}}
	ctx := strategy.InvocationContext{Tool: "nuclei", TargetType: "unknown", RunID: "run-1"}
	recordStrategyOutcome(dir, strat, ctx, store.StrategyConfirmed)
	dbPath := store.DefaultPath(dir)
	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("recordStrategyOutcome did not create %s: %v", dbPath, err)
	}
	if runtime.GOOS == "linux" {
		if fds := openFDsFor(t, dbPath); len(fds) > 0 {
			t.Errorf("store still open after recordStrategyOutcome (fds %v) — revert the Close and this fails", fds)
		}
	}
	if err := os.Remove(dbPath); err != nil {
		t.Errorf("shikari.db not removable after recordStrategyOutcome: %v", err)
	}
}

func TestBuildStrategyEngineOffClosesStore(t *testing.T) {
	dir := t.TempDir()
	eng, _, err := buildStrategyEngine([]string{"--strategy-off"}, dir)
	if err != nil || eng != nil {
		t.Fatalf("strategy-off: eng=%v err=%v", eng != nil, err)
	}
	dbPath := store.DefaultPath(dir)
	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("buildStrategyEngine did not create %s: %v", dbPath, err)
	}
	if runtime.GOOS == "linux" {
		if fds := openFDsFor(t, dbPath); len(fds) > 0 {
			t.Errorf("store still open after strategy-off build (fds %v) — revert the Close and this fails", fds)
		}
	}
	if err := os.Remove(dbPath); err != nil {
		t.Errorf("shikari.db not removable after strategy-off build: %v", err)
	}
}

func TestEngineCloseReleasesHistory(t *testing.T) {
	dir := t.TempDir()
	profs, err := tools.LoadStrategyProfiles()
	if err != nil {
		t.Fatalf("LoadStrategyProfiles: %v", err)
	}
	st, err := store.Open(store.DefaultPath(dir))
	if err != nil {
		t.Fatalf("open store: %v", err)
	}
	eng, err := strategy.NewEngine(profs, st, map[string]bool{}, "", 0)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	if err := eng.Close(); err != nil {
		t.Fatalf("Close: %v", err)
	}
	if eng.History != nil {
		t.Error("Close did not nil the History")
	}
	dbPath := store.DefaultPath(dir)
	if runtime.GOOS == "linux" {
		if fds := openFDsFor(t, dbPath); len(fds) > 0 {
			t.Errorf("store still open after Engine.Close (fds %v) — revert the Close and this fails", fds)
		}
	}
	if err := os.Remove(dbPath); err != nil {
		t.Errorf("shikari.db not removable after Engine.Close: %v", err)
	}
	// Close is idempotent.
	if err := eng.Close(); err != nil {
		t.Errorf("second Close: %v", err)
	}
}
