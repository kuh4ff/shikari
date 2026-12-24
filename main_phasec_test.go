package main

// Brain v2 Phase C C2 — Engine.Close contract (DESIGN.md §5.5, §8 C2).
//
// TestEngineClose proves buildStrategyEngine + Close() leaves no
// open store handle: the store file exists (the engine opened it),
// the engine owns it via Store(), and after Close() no file
// descriptor references it on Linux and the directory is removable
// (the Windows proof — the laptop run is the proof there; the VM
// test pins the Close contract). Revert the cmdHunt Close (or the
// Engine.Close wiring) and this test fails.

import (
	"os"
	"runtime"
	"testing"

	"shikari/core/store"
)

func TestEngineClose(t *testing.T) {
	dir := t.TempDir()
	chdir(t, dir)
	eng, _, err := buildStrategyEngine(nil, dir)
	if err != nil {
		t.Fatalf("buildStrategyEngine: %v", err)
	}
	if eng == nil {
		t.Fatal("buildStrategyEngine returned a nil engine (expected one)")
	}
	// The engine must own the store it opened (§5.5: main.go
	// passes the engine's store to recordStrategyOutcome).
	if eng.Store() == nil {
		t.Fatal("engine Store() is nil — the store was not opened or not shared")
	}
	dbPath := store.DefaultPath(dir)
	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("engine did not create %s: %v", dbPath, err)
	}
	eng.Close()
	if runtime.GOOS == "linux" {
		if fds := openFDsFor(t, dbPath); len(fds) > 0 {
			t.Errorf("store still open after Engine.Close (fds %v) — revert the Close wiring and this fails", fds)
		}
	}
	// Windows proof (laptop run): the file must be removable.
	assertStoreClosed(t, dir)
}
