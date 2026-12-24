package pack

import (
	"context"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"shikari/core"
	"shikari/discovery"
)

// Lane C (23 Dec 2026 sqli-deep orphan): watchdog timed out at
// 19:21, the goroutine ignored cancellation, payloads phase
// dragged to 19:53. The runner now takes the step context via
// opts.Ctx: in-flight requests cancel, the loop stops between
// probes, emit/sink stops, and the return carries a named
// degraded skip.

func laneCSQLIInventory(url string, params int) discovery.Inventory {
	names := make([]string, params)
	for i := range names {
		names[i] = fmt.Sprintf("p%d", i)
	}
	return discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Subdomain: "127.0.0.1", Method: "GET", Path: "/search", URL: url + "/search", Params: names},
	}}
}

func TestLaneCSQLIDeepPreCancelled(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 5}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	sinkCalls := 0
	opts := core.RunOptions{Ctx: ctx, OnDeepCandidate: func(core.Candidate) { sinkCalls++ }}
	start := time.Now()
	_, stats, skips := RunSQLIDeepOpts(core.NewClient(scope), laneCSQLIInventory(srv.URL, 5), scope, true, "", opts)
	if elapsed := time.Since(start); elapsed > 2*time.Second {
		t.Fatalf("pre-cancelled runner took %v, want prompt return", elapsed)
	}
	if hits.Load() != 0 || stats.Probes != 0 {
		t.Fatalf("pre-cancelled runner sent probes: hits=%d probes=%d", hits.Load(), stats.Probes)
	}
	if sinkCalls != 0 {
		t.Fatalf("sink called %d times after cancel", sinkCalls)
	}
	joined := strings.Join(skips, " | ")
	if !strings.Contains(joined, "cancelled by watchdog") || !strings.Contains(joined, "degraded") {
		t.Fatalf("want named degraded cancel skip, got %v", skips)
	}
}

func TestLaneCSQLIDeepCancelMidRunStopsSideEffects(t *testing.T) {
	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		time.Sleep(30 * time.Millisecond)
		_, _ = w.Write([]byte("results page"))
	}))
	defer srv.Close()
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 5}
	ctx, cancel := context.WithCancel(context.Background())
	opts := core.RunOptions{Ctx: ctx}
	done := make(chan []string, 1)
	go func() {
		_, _, skips := RunSQLIDeepOpts(core.NewClient(scope), laneCSQLIInventory(srv.URL, 20), scope, true, "", opts)
		done <- skips
	}()
	// Let it send some probes, then cancel like the watchdog.
	deadline := time.Now().Add(5 * time.Second)
	for hits.Load() < 3 && time.Now().Before(deadline) {
		time.Sleep(10 * time.Millisecond)
	}
	if hits.Load() < 3 {
		t.Fatalf("runner never started probing (hits=%d)", hits.Load())
	}
	cancelAt := time.Now()
	cancel()
	var skips []string
	select {
	case skips = <-done:
	case <-time.After(5 * time.Second):
		t.Fatal("runner ignored cancellation for 5s (orphan shape)")
	}
	if elapsed := time.Since(cancelAt); elapsed > 3*time.Second {
		t.Fatalf("runner took %v to honour cancel", elapsed)
	}
	if !strings.Contains(strings.Join(skips, " | "), "cancelled by watchdog") {
		t.Fatalf("want named degraded cancel skip, got %v", skips)
	}
	// No late side effects: hit count frozen after return.
	after := hits.Load()
	time.Sleep(400 * time.Millisecond)
	if hits.Load() != after {
		t.Fatalf("late requests after cancel-return: %d -> %d", after, hits.Load())
	}
}
