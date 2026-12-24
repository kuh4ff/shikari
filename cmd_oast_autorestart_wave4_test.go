package main

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Wave4 OAST auto-restart: configured+dead restarts, alive reuses,
// stopped / never-configured never spawn, race lock, failure signal.

func wave4Home(t *testing.T, st *oastClientState, yamlURL string) string {
	t.Helper()
	home := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if st != nil {
		if err := saveOASTClientState(home, *st); err != nil {
			t.Fatal(err)
		}
	}
	if yamlURL != "" {
		if err := writeOASTYAML(home, yamlURL); err != nil {
			t.Fatal(err)
		}
	}
	return home
}

func wave4Seams(t *testing.T, alive bool, startErr error) *atomic.Int32 {
	t.Helper()
	var starts atomic.Int32
	oldAlive, oldStart, oldResolve := oastProcessAlive, oastStartManaged, oastResolveBinary
	oastProcessAlive = func(pid int) bool { return alive }
	oastResolveBinary = func() (string, bool) { return "interactsh-client", true }
	oastStartManaged = func(home, binary string, timeout time.Duration) (oastClientState, error) {
		starts.Add(1)
		if startErr != nil {
			return oastClientState{}, startErr
		}
		st := oastClientState{PID: 4242, URL: "https://newpayload.oast.fun",
			LogPath: filepath.Join(home, "config", "oast-client.log"), Started: time.Now().Format(time.RFC3339)}
		if err := saveOASTClientState(home, st); err != nil {
			return st, err
		}
		if err := writeOASTYAML(home, st.URL); err != nil {
			return st, err
		}
		return st, nil
	}
	t.Cleanup(func() { oastProcessAlive, oastStartManaged, oastResolveBinary = oldAlive, oldStart, oldResolve })
	return &starts
}

func TestWave4AutoRestartConfiguredDead(t *testing.T) {
	t.Setenv("SHIKARI_OAST_URL", "")
	t.Setenv("SHIKARI_OAST_AUTOSTART", "")
	home := wave4Home(t, &oastClientState{PID: 1111, URL: "https://oldpayload.oast.fun"}, "https://oldpayload.oast.fun")
	// scope.yaml with a stale oast_url must be rewritten too.
	scope := "target: example.com\noast_url: https://oldpayload.oast.fun\nrate_limit: 2\n"
	if err := os.WriteFile(filepath.Join(home, "config", "scope.yaml"), []byte(scope), 0o600); err != nil {
		t.Fatal(err)
	}
	starts := wave4Seams(t, false, nil)
	sig := ensureManagedOAST(home, 5*time.Second)
	if starts.Load() != 1 {
		t.Fatalf("starts=%d want 1", starts.Load())
	}
	if !sig.Restarted || sig.Status != "PASS" {
		t.Fatalf("sig=%+v want restarted PASS", sig)
	}
	if !strings.Contains(sig.Line(), "OAST restarted: newpayload.oast.fun (live)") {
		t.Fatalf("line=%q", sig.Line())
	}
	data, _ := os.ReadFile(filepath.Join(home, "config", "scope.yaml"))
	if !strings.Contains(string(data), "oast_url: https://newpayload.oast.fun") ||
		!strings.Contains(string(data), "target: example.com") {
		t.Fatalf("scope not rewritten preserving other lines:\n%s", data)
	}
}

func TestWave4AutoRestartAliveReuseSamePID(t *testing.T) {
	t.Setenv("SHIKARI_OAST_URL", "")
	home := wave4Home(t, &oastClientState{PID: 2222, URL: "https://livepayload.oast.fun"}, "https://livepayload.oast.fun")
	starts := wave4Seams(t, true, nil)
	sig := ensureManagedOAST(home, 5*time.Second)
	if starts.Load() != 0 {
		t.Fatalf("alive client must be reused, starts=%d", starts.Load())
	}
	if sig.PID != 2222 || sig.Restarted {
		t.Fatalf("sig=%+v want reuse pid 2222", sig)
	}
	if !strings.Contains(sig.Line(), "OAST live: livepayload.oast.fun") {
		t.Fatalf("line=%q", sig.Line())
	}
}

func TestWave4AutoRestartStoppedNoSpawn(t *testing.T) {
	t.Setenv("SHIKARI_OAST_URL", "")
	home := wave4Home(t, &oastClientState{PID: 3333, URL: "https://stopped.oast.fun", Stopped: true}, "https://stopped.oast.fun")
	starts := wave4Seams(t, false, nil)
	sig := ensureManagedOAST(home, 5*time.Second)
	if starts.Load() != 0 || !sig.Skipped {
		t.Fatalf("deliberate --oast-stop must persist: starts=%d sig=%+v", starts.Load(), sig)
	}
}

func TestWave4AutoRestartNeverConfiguredNoSpawnNoError(t *testing.T) {
	t.Setenv("SHIKARI_OAST_URL", "")
	home := wave4Home(t, nil, "")
	starts := wave4Seams(t, false, nil)
	sig := ensureManagedOAST(home, 5*time.Second)
	if starts.Load() != 0 || !sig.Skipped || sig.Line() != "" {
		t.Fatalf("never-configured: starts=%d sig=%+v line=%q", starts.Load(), sig, sig.Line())
	}
	// Manual collaborator yaml without managed state: also no spawn.
	home2 := wave4Home(t, nil, "https://webhook.example.test/abc")
	sig = ensureManagedOAST(home2, 5*time.Second)
	if starts.Load() != 0 || !sig.Skipped {
		t.Fatalf("manual yaml-only must not spawn managed client: %+v", sig)
	}
}

func TestWave4AutoRestartFailureSignal(t *testing.T) {
	t.Setenv("SHIKARI_OAST_URL", "")
	home := wave4Home(t, &oastClientState{PID: 4444, URL: "https://dead.oast.fun"}, "https://dead.oast.fun")
	wave4Seams(t, false, errors.New("interactsh-client exited before printing a URL"))
	sig := ensureManagedOAST(home, 5*time.Second)
	if sig.Status != "FAIL" || sig.Restarted {
		t.Fatalf("sig=%+v want FAIL", sig)
	}
	if !strings.Contains(sig.Line(), "OAST auto-restart FAIL") || !strings.Contains(sig.Line(), "--oast-restart") {
		t.Fatalf("failure line must carry exact issue+fix: %q", sig.Line())
	}
}

func TestWave4AutoRestartRaceLockSingleSpawn(t *testing.T) {
	t.Setenv("SHIKARI_OAST_URL", "")
	home := wave4Home(t, &oastClientState{PID: 5555, URL: "https://race.oast.fun"}, "https://race.oast.fun")
	var starts atomic.Int32
	oldAlive, oldStart, oldResolve := oastProcessAlive, oastStartManaged, oastResolveBinary
	// Alive only after the (single) restart writes pid 4242.
	oastProcessAlive = func(pid int) bool { return pid == 4242 }
	oastResolveBinary = func() (string, bool) { return "interactsh-client", true }
	oastStartManaged = func(home, binary string, timeout time.Duration) (oastClientState, error) {
		starts.Add(1)
		time.Sleep(300 * time.Millisecond) // widen the race window
		st := oastClientState{PID: 4242, URL: "https://raced.oast.fun", Started: time.Now().Format(time.RFC3339)}
		_ = saveOASTClientState(home, st)
		_ = writeOASTYAML(home, st.URL)
		return st, nil
	}
	t.Cleanup(func() { oastProcessAlive, oastStartManaged, oastResolveBinary = oldAlive, oldStart, oldResolve })
	var wg sync.WaitGroup
	sigs := make([]oastEnsureSignal, 2)
	for i := 0; i < 2; i++ {
		wg.Add(1)
		go func(i int) { defer wg.Done(); sigs[i] = ensureManagedOAST(home, 10*time.Second) }(i)
	}
	wg.Wait()
	if starts.Load() != 1 {
		t.Fatalf("two concurrent starts spawned %d clients, want exactly 1", starts.Load())
	}
	for _, s := range sigs {
		if s.Status != "PASS" || s.PID != 4242 {
			t.Fatalf("both starts must end on the one live client: %+v", sigs)
		}
	}
}

func TestWave4StopPersistsStoppedState(t *testing.T) {
	home := wave4Home(t, &oastClientState{PID: 6666, URL: "https://stopme.oast.fun"}, "https://stopme.oast.fun")
	oldAlive := oastProcessAlive
	oastProcessAlive = func(pid int) bool { return false }
	t.Cleanup(func() { oastProcessAlive = oldAlive })
	stopped, err := stopOASTClient(home)
	if err != nil || !stopped {
		t.Fatalf("stop=%v err=%v", stopped, err)
	}
	st, ok := loadOASTClientState(home)
	if !ok || !st.Stopped {
		t.Fatalf("stopped state must persist for opt-out, got %+v ok=%v", st, ok)
	}
}

func TestWave4ParseInteractshURLPrefersPayloadOverServerBanner(t *testing.T) {
	// Real interactsh-client -v log shape (wave4 sim): payload
	// label line, then a warning naming the server URL. The old
	// parser returned https://oast.pro (the server), so the
	// managed collaborator pointed at the wrong host and no
	// callback could ever land on it.
	log := "[INF] Listing 1 payload for OOB Testing\n" +
		"[INF] abc123def456.oast.pro\n" +
		"[WRN] Server https://oast.pro publishes no IPv6 (AAAA) records\n"
	if got := parseInteractshURL(log); got != "https://abc123def456.oast.pro" {
		t.Fatalf("parseInteractshURL = %q, want payload URL", got)
	}
}
