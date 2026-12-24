package discovery

import (
	"context"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

// B3: growing output at soft timeout earns extension to the
// 1.5x hard cap; the watcher does not kill at soft.
func TestToolWatchProgressExtensionLaneD(t *testing.T) {
	t.Setenv("SHIKARI_TOOL_STALL_SEC", "10")
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var bytesN atomic.Int64
	stop := watchTool(ctx, cancel, "gospider", 600*time.Millisecond,
		func() toolActivity { return toolActivity{Bytes: bytesN.Load(), CPUMillis: -1} })
	// Grow output steadily past the soft bound.
	deadline := time.Now().Add(800 * time.Millisecond)
	for time.Now().Before(deadline) {
		bytesN.Add(100)
		time.Sleep(50 * time.Millisecond)
	}
	if ctx.Err() != nil {
		t.Fatal("growing tool killed at/before soft timeout - no progress extension")
	}
	res := stop()
	if !res.Extended {
		t.Fatal("extension not recorded")
	}
	if res.Reason != "" {
		t.Fatalf("reason=%q want empty (tool still running)", res.Reason)
	}
}

// B3: silent tool past the stall bound is killed early as
// `stalled`, distinct from timeout, well before soft expiry
// (sigsubs 120s / gospider+cariddi 180s frozen-raw case).
func TestToolWatchStallKillLaneD(t *testing.T) {
	if got := stallWindow(30 * time.Second); got != 0 {
		t.Fatalf("stall window for 30s tool=%s want 0 (timeout semantics)", got)
	}
	os.Setenv("SHIKARI_TOOL_STALL_SEC", "10")
	defer os.Unsetenv("SHIKARI_TOOL_STALL_SEC")
	if got := stallWindow(180 * time.Second); got != 10*time.Second {
		t.Fatalf("stall window=%s want 10s override", got)
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start := time.Now()
	// Lane B: normal=0 here isolates the silent-window kill;
	// production sigsubs normal is 100s (see laneB test).
	stop := watchToolBound(ctx, cancel, "sigsubs", 5*time.Second, 0, 100*time.Millisecond,
		func() toolActivity { return toolActivity{Bytes: 42, CPUMillis: 0} }) // some output, then frozen, no CPU
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("stalled tool not killed early")
	}
	if elapsed := time.Since(start); elapsed > time.Second {
		t.Fatalf("stall kill took %s, want ~100ms", elapsed)
	}
	if res := stop(); res.Reason != "stalled" {
		t.Fatalf("reason=%q want stalled (distinct from timeout)", res.Reason)
	}
}

// B3/B4: silent tool hits soft timeout (not extension), and the
// partial harvest count is exact.
func TestToolWatchSilentTimeoutPartialLaneD(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	// Lane B: generic (unprofiled) tool at scaled soft; a
	// profiled tool's normal duration exceeds a 200ms soft by
	// design and would earn the extension instead.
	stop := watchTool(ctx, cancel, "generictool", 400*time.Millisecond,
		func() toolActivity { return toolActivity{Bytes: 0, CPUMillis: 0} })
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("silent tool not killed at soft timeout")
	}
	res := stop()
	if res.Reason != "timeout" {
		t.Fatalf("reason=%q want timeout", res.Reason)
	}
	if res.Extended {
		t.Fatal("silent tool must not earn a progress extension")
	}
	partial := []byte("https://example.test/a\nhttps://example.test/b\n\npartial-line")
	if got := parsedRecordCount(partial); got != 3 {
		t.Fatalf("parsed partial records=%d want 3", got)
	}
}
