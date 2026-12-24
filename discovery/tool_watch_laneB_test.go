package discovery

import (
	"context"
	"os"
	"sync/atomic"
	"testing"
	"time"
)

// Lane B run-2 acceptance: a normal naabu/nmap run cannot be
// stall-killed. Run-1 naabu finished OK in 62.7s silent;
// run-2 killed it at 60.1s. The earliest possible stall kill
// must sit past the normal duration AND past one silent
// window, for every profiled silent-until-done tool.
func TestNormalRunUnkillableLaneB(t *testing.T) {
	os.Unsetenv("SHIKARI_TOOL_STALL_SEC")
	cases := []struct {
		tool       string
		soft       time.Duration
		normalRun  time.Duration // measured/expected healthy run
		wantNormal time.Duration
	}{
		{"naabu", 120 * time.Second, 62700 * time.Millisecond, 100 * time.Second},
		{"nmap", 300 * time.Second, 90 * time.Second, 240 * time.Second},
		{"sigsubs", 120 * time.Second, 63 * time.Second, 100 * time.Second},
		{"amass", 300 * time.Second, 398 * time.Second, 360 * time.Second},
	}
	for _, tc := range cases {
		if got := normalDurationFor(tc.tool, tc.soft); got != tc.wantNormal {
			t.Fatalf("%s normal=%s want %s", tc.tool, got, tc.wantNormal)
		}
		earliest := earliestStallKill(tc.tool, tc.soft)
		if earliest <= tc.normalRun {
			t.Fatalf("%s earliest stall kill %s <= normal run %s: normal run killable",
				tc.tool, earliest, tc.normalRun)
		}
		if earliest < tc.wantNormal+DefaultToolStall {
			t.Fatalf("%s earliest stall kill %s < normal+window %s",
				tc.tool, earliest, tc.wantNormal+DefaultToolStall)
		}
	}
	// Path/.exe forms resolve to the same profile.
	if got := normalDurationFor(`D:\tools\shikari\dist\tools\naabu.exe`, 120*time.Second); got != 100*time.Second {
		t.Fatalf("naabu.exe path normal=%s want 100s", got)
	}
}

// Lane B: silent output but CPU activity (rate-limited
// scanner) is progress: no stall kill past normal+window,
// and the soft timeout extends instead of killing.
func TestCPUActivityIsProgressLaneB(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	var cpu atomic.Int64
	stop := watchToolBound(ctx, cancel, "naabu",
		300*time.Millisecond, // soft
		100*time.Millisecond, // normal
		60*time.Millisecond,  // silent window
		func() toolActivity { return toolActivity{Bytes: 0, CPUMillis: cpu.Load()} })
	// CPU ticks steadily, output stays 0 (naabu -silent shape),
	// well past normal+window (160ms) and past soft (300ms).
	deadline := time.Now().Add(380 * time.Millisecond)
	for time.Now().Before(deadline) {
		cpu.Add(20)
		time.Sleep(20 * time.Millisecond)
	}
	if ctx.Err() != nil {
		t.Fatal("CPU-active silent tool killed: CPU activity not counted as progress")
	}
	res := stop()
	if !res.Extended {
		t.Fatal("CPU-active tool past soft must earn progress extension")
	}
	if res.Reason != "" {
		t.Fatalf("reason=%q want empty (tool still running)", res.Reason)
	}
}

// Lane B: truly hung tool (no output, no CPU) is still
// stall-killed, but only after normal+window, never before.
func TestHungToolStallKilledAfterNormalLaneB(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	start := time.Now()
	stop := watchToolBound(ctx, cancel, "nmap",
		5*time.Second,        // soft
		150*time.Millisecond, // normal
		100*time.Millisecond, // silent window
		func() toolActivity { return toolActivity{Bytes: 640, CPUMillis: 50} })
	select {
	case <-ctx.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("hung tool not stall-killed")
	}
	elapsed := time.Since(start)
	if elapsed < 250*time.Millisecond {
		t.Fatalf("stall kill at %s, before normal+window 250ms", elapsed)
	}
	if res := stop(); res.Reason != "stalled" {
		t.Fatalf("reason=%q want stalled", res.Reason)
	}
}

// Lane B: inside its normal duration a silent tool that
// finishes on its own is untouched even past the old flat
// 60s-class bound (scaled: normal 200ms, window 50ms, tool
// finishes at 180ms silent with zero CPU).
func TestSilentNormalFinishUntouchedLaneB(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	stop := watchToolBound(ctx, cancel, "naabu",
		400*time.Millisecond, 200*time.Millisecond, 50*time.Millisecond,
		func() toolActivity { return toolActivity{Bytes: 0, CPUMillis: 0} })
	time.Sleep(180 * time.Millisecond) // normal silent run, then finishes
	if ctx.Err() != nil {
		t.Fatal("silent tool inside normal duration was killed")
	}
	if res := stop(); res.Reason != "" {
		t.Fatalf("reason=%q want empty", res.Reason)
	}
}
