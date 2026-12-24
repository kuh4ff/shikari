// Fixround tests: store-handle leaks (Brain v2 Phase B laptop
// failures 2026-11-30). On Windows an open SQLite handle blocks
// deletion of shikari.db, which failed TempDir cleanup; on Linux
// unlinking an open file succeeds, so the close is proven here
// with /proc/self/fd (Linux-only) plus the os.Remove assertion
// (which is the Windows proof on the laptop run).
package orchestrate

import (
	"os"
	"path/filepath"
	"runtime"
	"testing"

	"shikari/core/store"
	"shikari/core/strategy"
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
	r := &runnerEnv{cfg: Config{Target: "example.test", BaseURL: "https://example.test", Safe: true, RunDir: dir}, base: "https://example.test"}
	sel := strategy.Selection{
		Strategy: strategy.Strategy{Tool: "ffuf", Variants: []string{"S92"}},
		Context:  strategy.InvocationContext{Tool: "ffuf", TargetType: "unknown"},
		Outcome:  store.StrategyConfirmed,
	}
	r.recordStrategyOutcome(sel)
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
