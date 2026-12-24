package main

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"

	"shikari/core"
)

// Remaining Lane C (2026-12-19): hunt-path clients carry the
// process stop context (Client.Ctx finally has a caller).
func TestHuntClientCarriesStopContext(t *testing.T) {
	c := huntClient(&core.Scope{Target: "127.0.0.1", RateLimitPerSec: 1})
	if c == nil || c.Ctx == nil {
		t.Fatal("huntClient returned client without stop context")
	}
	if c.Ctx != huntStopContext() {
		t.Fatal("huntClient context is not the process hunt-stop context")
	}
	if core.HuntContext() != huntStopContext() {
		t.Fatal("core hunt context not installed for external runners")
	}
}

// Remaining Lane C: dashboard/inbox/update state writes use
// random temps -- concurrent writers never collide on a fixed
// .tmp name and no temp litter remains.
func TestStateWritesConcurrentNoTmpLitter(t *testing.T) {
	home := t.TempDir()
	var wg sync.WaitGroup
	errs := make(chan error, 64)
	for i := 0; i < 16; i++ {
		wg.Add(2)
		go func(n int) {
			defer wg.Done()
			st := &readinessState{Version: 1, Updated: fmt.Sprint(n)}
			if err := saveReadiness(home, st); err != nil {
				errs <- err
			}
		}(i)
		go func(n int) {
			defer wg.Done()
			st := &inboxState{Items: map[string]*inboxItem{}}
			if err := saveInbox(home, st); err != nil {
				errs <- err
			}
		}(i)
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent state write: %v", err)
	}
	if _, err := loadReadinessCache(home); err != nil {
		t.Fatalf("readiness unreadable after concurrent writes: %v", err)
	}
	entries, err := os.ReadDir(filepath.Join(home, "config"))
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") || strings.HasPrefix(e.Name(), ".shikari-") {
			t.Fatalf("temp litter left behind: %s", e.Name())
		}
	}
}

func TestUpdateStateAndRestoreConcurrent(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	var wg sync.WaitGroup
	errs := make(chan error, 32)
	for i := 0; i < 8; i++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			if err := updateSaveState(&updateState{}); err != nil {
				errs <- err
			}
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		t.Fatalf("concurrent updateSaveState: %v", err)
	}
	if _, ok, err := updateLoadState(); err != nil || !ok {
		t.Fatalf("update state unreadable: ok=%v err=%v", ok, err)
	}
	src := filepath.Join(dir, "newbin")
	dst := filepath.Join(dir, "shikari.exe")
	if err := os.WriteFile(src, []byte("binary-v2"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(dst, []byte("binary-v1"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := updateRestoreFile(src, dst, true); err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(dst)
	if err != nil || string(data) != "binary-v2" {
		t.Fatalf("restored content = %q err=%v", data, err)
	}
	entries, err := os.ReadDir(dir)
	if err != nil {
		t.Fatal(err)
	}
	for _, e := range entries {
		if strings.Contains(e.Name(), ".tmp") || strings.HasPrefix(e.Name(), ".shikari-") {
			t.Fatalf("temp litter left behind: %s", e.Name())
		}
	}
}

// Remaining Lane C: DNS-rebinding GET (evil Host) is refused on
// read routes too; loopback GET still works.
func TestDashboardRebindingGetRefused(t *testing.T) {
	ds := newDashServer(t.TempDir(), nil)
	for _, tc := range []struct {
		host string
		want int
	}{
		{"evil.example.net", http.StatusForbidden},
		{"192.168.1.5:8765", http.StatusForbidden},
		{"127.0.0.1:8765", http.StatusOK},
		{"localhost:8765", http.StatusOK},
	} {
		r := httptest.NewRequest(http.MethodGet, "/api/health", nil)
		r.Host = tc.host
		w := httptest.NewRecorder()
		ds.mux.ServeHTTP(w, r)
		if w.Code != tc.want {
			t.Errorf("GET /api/health Host=%s: %d, want %d", tc.host, w.Code, tc.want)
		}
	}
}
