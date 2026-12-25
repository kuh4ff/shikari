package main

import (
	"context"
	"strings"
	"testing"
	"time"

	"shikari/core"
)

// Suitefix-D: hunt deadline + unwind. The lab hunt died rc124
// because (a) no overall hunt deadline existed and (b) deepOpts
// replaced the hunt stop context with the watchdog context, so
// stop/deadline never reached deep-runner loops.

func TestParseHuntTimeout(t *testing.T) {
	t.Setenv("SHIKARI_HUNT_TIMEOUT_SEC", "")
	if d, err := parseHuntTimeout(nil); err != nil || d != 0 {
		t.Fatalf("unset = %v,%v want 0,nil", d, err)
	}
	if d, err := parseHuntTimeout([]string{"--hunt-timeout", "90s"}); err != nil || d != 90*time.Second {
		t.Fatalf("flag 90s = %v,%v", d, err)
	}
	t.Setenv("SHIKARI_HUNT_TIMEOUT_SEC", "45")
	if d, err := parseHuntTimeout(nil); err != nil || d != 45*time.Second {
		t.Fatalf("env 45 = %v,%v", d, err)
	}
	// Flag wins over env; invalid values refuse, never ignore.
	if d, err := parseHuntTimeout([]string{"--hunt-timeout", "10m"}); err != nil || d != 10*time.Minute {
		t.Fatalf("flag over env = %v,%v", d, err)
	}
	for _, bad := range [][]string{{"--hunt-timeout", "soon"}, {"--hunt-timeout", "-5s"}, {"--hunt-timeout", "99h"}} {
		if _, err := parseHuntTimeout(bad); err == nil {
			t.Fatalf("%v must error", bad)
		}
	}
	t.Setenv("SHIKARI_HUNT_TIMEOUT_SEC", "abc")
	if _, err := parseHuntTimeout(nil); err == nil {
		t.Fatal("bad env must error")
	}
}

func TestMergeContextsEitherParentCancels(t *testing.T) {
	a, cancelA := context.WithCancel(context.Background())
	b, cancelB := context.WithCancel(context.Background())
	merged := mergeContexts(a, b)
	cancelB() // hunt stop/deadline side
	select {
	case <-merged.Done():
	case <-time.After(2 * time.Second):
		t.Fatal("merged ctx must cancel when hunt-side parent cancels")
	}
	cancelA()
}

// deepOpts must carry BOTH the watchdog ctx and the hunt
// deadline: cancelling the deadline alone must cancel the
// runner's opts.Ctx (the exact unwind failure in the lab hunt).
func TestDeepOptsHonoursHuntDeadline(t *testing.T) {
	defer armHuntDeadline(50 * time.Millisecond)()
	watchdogCtx := context.Background() // watchdog not fired
	opts := deepOpts(watchdogCtx, core.RunOptions{})
	if opts.Cancelled() {
		t.Fatal("opts must not start cancelled")
	}
	deadline := time.After(3 * time.Second)
	for !opts.Cancelled() {
		select {
		case <-deadline:
			t.Fatal("deep runner opts.Ctx never cancelled at hunt deadline")
		case <-time.After(10 * time.Millisecond):
		}
	}
	if !huntDeadlineExceeded() {
		t.Fatal("huntDeadlineExceeded must report the fired deadline")
	}
}

// A deep runner not yet started at the deadline skips by name
// immediately instead of opening a fresh watchdog window.
func TestWatchedDeepSkipsAfterHuntDeadline(t *testing.T) {
	defer armHuntDeadline(time.Millisecond)()
	time.Sleep(20 * time.Millisecond)
	ran := false
	start := time.Now()
	_, _, skips := watchedDeep("hunt", "sqli-deep", 10*time.Minute, nil,
		func(ctx context.Context) ([]core.Candidate, int, []string) {
			ran = true
			return nil, 0, nil
		})
	if ran {
		t.Fatal("runner must not start after hunt deadline")
	}
	if time.Since(start) > 5*time.Second {
		t.Fatalf("deadline skip took %s, want immediate", time.Since(start))
	}
	if len(skips) != 1 || !strings.Contains(skips[0], "hunt-deadline") {
		t.Fatalf("skips = %v, want one hunt-deadline skip", skips)
	}
}
