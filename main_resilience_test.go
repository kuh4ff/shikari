package main

import (
	"context"
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"

	tea "charm.land/bubbletea/v2"

	"shikari/core"
	"shikari/core/checkpoint"
	"shikari/core/gate"
	"shikari/discovery"
	"shikari/tui"
)

// TestGatePrompterTUI is the A1 wiring proof: when a TUI gate
// sink is registered, newConfirmationGate uses the TUI
// prompter (card → live screen dialog → decision), NOT
// CLIPrompter on stdin. The dialog is driven by a LiveModel
// stand-in for the *tea.Program, exactly as the program's
// event loop would drive it.
//
// Negative control: reverting the wiring in
// newConfirmationGate (dropping the TUIPrompter branch) makes
// this test FAIL — the gate falls back to CLIPrompter, stdin
// is not a TTY in tests, so the run is non-interactive and
// Consult denies.
func TestGatePrompterTUI(t *testing.T) {
	dir := t.TempDir()
	done := make(chan error, 1)
	model := tui.NewLiveModel(dir, done)
	var mu sync.Mutex
	send := func(msg tea.Msg) {
		mu.Lock()
		defer mu.Unlock()
		updated, _ := model.Update(msg)
		model = updated.(tui.LiveModel)
	}
	tui.SetTestGateSend(send)
	defer tui.ClearTestGateSend()

	g := newConfirmationGate([]string{}, "payloads", core.RunOptions{})
	defer g.Close()
	card := gate.NewCard("arjun", "param-mine", "GET", "https://example.com", "",
		"magic:arjun", "", "sends probe requests that may be logged by the target", true)

	type outcome struct {
		d   gate.Decision
		err error
	}
	res := make(chan outcome, 1)
	go func() {
		d, err := g.Check(card, true)
		res <- outcome{d, err}
	}()

	// Wait for the dialog to open, then answer it ("1" =
	// Allow once) — the scan goroutine is blocked on the
	// decision channel until then, never on stdin.
	deadline := time.Now().Add(5 * time.Second)
	for {
		mu.Lock()
		paused := model.IsGatePaused()
		mu.Unlock()
		if paused {
			break
		}
		if time.Now().After(deadline) {
			t.Fatal("the gate card must open the dialog (model never paused)")
		}
		time.Sleep(5 * time.Millisecond)
	}
	send(tea.KeyPressMsg{Text: "1"})

	select {
	case o := <-res:
		if o.err != nil {
			t.Fatalf("the TUI-prompter gate must answer without error: %v", o.err)
		}
		if o.d != gate.DecisionAllowOnce {
			t.Fatalf("the dialog decision must come back as AllowOnce, got %v", o.d)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the gate must return once the user decides in the dialog (scan blocked?)")
	}
	mu.Lock()
	paused := model.IsGatePaused()
	mu.Unlock()
	if paused {
		t.Fatal("the pause must clear after the decision")
	}
}

// TestGatePrompterTUINilFailsClosed: with no TUI sink, the
// gate has no prompter to use in a non-TTY run and denies
// (fail closed, never hangs on stdin).
func TestGatePrompterTUINilFailsClosed(t *testing.T) {
	tui.ClearTestGateSend()
	tui.ClearGateProgram(nil)
	if tui.TUIPrompter() != nil {
		t.Fatal("TUIPrompter must be nil when no TUI program is registered")
	}
	g := newConfirmationGate([]string{}, "payloads", core.RunOptions{})
	defer g.Close()
	d, err := g.Check(gate.NewCard("arjun", "param-mine", "GET", "https://example.com", "",
		"magic:arjun", "", "sends probe requests", true), true)
	if err != nil {
		t.Fatalf("a fail-closed deny must not error: %v", err)
	}
	if d.Allowed() {
		t.Fatalf("with no TUI sink and no TTY, the gate must deny, got %v", d)
	}
}

// TestWatchedDeepTimeout: a deep runner that never returns is
// timed out by watchedDeep, recorded as a watchdog-timeout
// skip, and the hunt continues (zero candidates, no hang).
func TestWatchedDeepTimeout(t *testing.T) {
	dir := t.TempDir()
	ckpt, err := checkpoint.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	never := make(chan struct{})
	cands, stats, skips := watchedDeep("hunt", "sqli-deep",
		20*time.Millisecond, ckpt,
		func(ctx context.Context) ([]core.Candidate, fakeDeepStats, []string) {
			<-never
			return nil, fakeDeepStats{}, nil
		})
	_ = stats
	if len(cands) != 0 {
		t.Fatalf("a timed-out deep runner must return no candidates, got %d", len(cands))
	}
	if len(skips) != 1 || len(skips[0]) < 16 || skips[0][:16] != "watchdog-timeout" {
		t.Fatalf("a timed-out deep runner must report one watchdog-timeout skip, got %v", skips)
	}
	found := false
	for _, ev := range ckpt.Events() {
		if ev.Step == "hunt" && ev.Item == "sqli-deep" && ev.Status == "skipped" {
			found = true
		}
	}
	if !found {
		t.Fatal("the deep-runner timeout must be checkpointed as skipped")
	}
}

// fakeDeepStats stands in for a deep runner's stats struct.
type fakeDeepStats struct{ Probes int }

// TestCloneInventoryDeepCopy: the payloads-step watchdog works
// on a copy of the inventory, so a timed-out step's late merge
// can never touch the hunt's own inventory.
func TestCloneInventoryDeepCopy(t *testing.T) {
	orig := discovery.Inventory{
		Target: "example.com",
		Endpoints: []discovery.Endpoint{
			{URL: "https://example.com/a"},
			{URL: "https://example.com/b"},
		},
	}
	cp := cloneInventory(orig)
	if len(cp.Endpoints) != 2 || cp.Target != "example.com" {
		t.Fatalf("the clone must carry the inventory, got %+v", cp)
	}
	cp.Endpoints = append(cp.Endpoints, discovery.Endpoint{URL: "https://example.com/c"})
	cp.Endpoints[0].URL = "https://example.com/CHANGED"
	if len(orig.Endpoints) != 2 || orig.Endpoints[0].URL != "https://example.com/a" {
		t.Fatalf("mutating the clone must not touch the original, got %+v", orig)
	}
}

// TestLoadProxyPoolMissingFile: no proxies.yaml means an
// empty pool (direct connection) and no error.
func TestLoadProxyPoolMissingFile(t *testing.T) {
	t.Chdir(t.TempDir())
	pool, err := loadProxyPool()
	if err != nil {
		t.Fatalf("a missing proxies.yaml must not fail the hunt: %v", err)
	}
	if pool == nil || pool.Len() != 0 {
		t.Fatalf("a missing proxies.yaml must mean an empty pool, got %+v", pool)
	}
}

// TestLoadProxyPoolBadFile: a malformed proxies.yaml fails
// the hunt start loudly (never a half-run).
func TestLoadProxyPoolBadFile(t *testing.T) {
	dir := t.TempDir()
	t.Chdir(dir)
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "config", "proxies.yaml"),
		[]byte("proxies:\n  - \"ftp://proxy.example.com:21\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := loadProxyPool(); err == nil {
		t.Fatal("a bad proxies.yaml must fail the hunt start")
	}
}
