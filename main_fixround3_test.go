// Fixround-3 tests: the hunt-path store-handle leak (Brain v2 Phase B
// laptop failures 2026-11-30). Fixround-1 closed recordStrategyOutcome,
// buildStrategyEngine's nil-engine paths and added Engine.Close() —
// but cmdHunt built the engine and never closed it, so the engine's
// History store (./shikari.db) stayed open for the process lifetime
// and failed TempDir cleanup in all 12 hunt tests on the laptop.
//
// The refused hunt is the minimal reproduction: the engine is built
// BEFORE the inventory check, so a hunt that refuses in ~1.5s still
// leaked the handle (TestHuntRefusesWrongTargetInventory, 1.52s).
// This test repeats that setup and asserts the store is released
// after the refusal — the /proc/self/fd check is the Linux proof
// (it fails when the Close is reverted), the os.Remove assertion
// is the Windows proof on the laptop run.
package main

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"

	"shikari/core/store"
)

func TestRefusedHuntClosesEngineStore(t *testing.T) {
	hits := 0
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits++
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	dir := t.TempDir()
	chdir(t, dir)
	if err := os.MkdirAll("config", 0o755); err != nil {
		t.Fatal(err)
	}
	scopeYAML := "target: hpanel.hostinger.com\nin_scope:\n  - hpanel.hostinger.com\n  - 127.0.0.1\nrate_limit: 5\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\n"
	if err := os.WriteFile(filepath.Join("config", "scope.yaml"), []byte(scopeYAML), 0o644); err != nil {
		t.Fatal(err)
	}
	inv := `{"target":"127.0.0.1","endpoints":[{"subdomain":"127.0.0.1","method":"GET","path":"/page","url":"` + srv.URL + `/page","auth_required":false,"source":"test","first_seen":"","protocol":"rest"}]}`
	if err := os.WriteFile("inventory.json", []byte(inv), 0o644); err != nil {
		t.Fatal(err)
	}
	err := cmdHunt([]string{"--modules", "a01,a05", "--safe", "--target", "hpanel.hostinger.com"})
	if err == nil {
		t.Fatal("hunt must refuse an inventory with zero rows for its target")
	}
	if !strings.Contains(err.Error(), "no rows for target") || !strings.Contains(err.Error(), "hpanel.hostinger.com") {
		t.Fatalf("refusal must name the target: %v", err)
	}
	if hits != 0 {
		t.Fatalf("refused hunt must send zero requests, got %d hit(s)", hits)
	}
	// The engine was built before the refusal, so the store file
	// must exist — if it does not, this test proves nothing (the
	// engine never opened it).
	dbPath := store.DefaultPath(dir)
	if _, err := os.Stat(dbPath); err != nil {
		t.Fatalf("cmdHunt did not create %s (engine store never opened?): %v", dbPath, err)
	}
	if runtime.GOOS == "linux" {
		if fds := openFDsFor(t, dbPath); len(fds) > 0 {
			t.Errorf("store still open after refused hunt (fds %v) — revert the cmdHunt Close and this fails", fds)
		}
	}
	// Windows proof (laptop run): the file must be removable.
	assertStoreClosed(t, dir)
}
