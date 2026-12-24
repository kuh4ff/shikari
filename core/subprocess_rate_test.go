package core

import (
	"context"
	"errors"
	"testing"
	"time"
)

// Lane B: subprocess leases can never sum past the host cap; a lane
// that cannot get 1 req/sec waits instead of bursting.
func TestSubprocessLeaseAggregateCap(t *testing.T) {
	resetCountersForTest()
	ctx := context.Background()
	a, err := AcquireSubprocessRate(ctx, []string{"agg.test"}, 5, 3)
	if err != nil || a.Rate != 3 {
		t.Fatalf("lease A = %+v err %v, want rate 3", a, err)
	}
	b, err := AcquireSubprocessRate(ctx, []string{"agg.test"}, 5, 3)
	if err != nil || b.Rate != 2 {
		t.Fatalf("lease B = %+v err %v, want rate 2 (3+2 = cap 5, never 6)", b, err)
	}
	if got := SubprocessReserved("agg.test"); got != 5 {
		t.Fatalf("reserved = %d, want 5", got)
	}
	// Budget full: a third lane waits and times out, never bursts.
	short, cancel := context.WithTimeout(ctx, 400*time.Millisecond)
	defer cancel()
	if _, err := AcquireSubprocessRate(short, []string{"agg.test"}, 5, 1); err == nil {
		t.Fatal("third lease granted past aggregate cap")
	}
	b.Release()
	b.Release() // idempotent
	if got := SubprocessReserved("agg.test"); got != 3 {
		t.Fatalf("reserved after double release = %d, want 3", got)
	}
	c, err := AcquireSubprocessRate(ctx, []string{"agg.test"}, 5, 5)
	if err != nil || c.Rate != 2 {
		t.Fatalf("lease C = %+v err %v, want rate 2", c, err)
	}
	a.Release()
	c.Release()
	if got := SubprocessReserved("agg.test"); got != 0 {
		t.Fatalf("reserved after all releases = %d, want 0", got)
	}
}

// Scope rate below the hardcoded 5 wins: a scope cap of 2 grants 2.
func TestSubprocessLeaseScopeRateWins(t *testing.T) {
	resetCountersForTest()
	l, err := AcquireSubprocessRate(context.Background(), []string{"slow.test"}, 2, 5)
	if err != nil || l.Rate != 2 {
		t.Fatalf("lease = %+v err %v, want rate 2 (scope cap)", l, err)
	}
	l.Release()
}

// Multi-host lease grants the minimum free slice across hosts.
func TestSubprocessLeaseMultiHostMin(t *testing.T) {
	resetCountersForTest()
	ctx := context.Background()
	a, err := AcquireSubprocessRate(ctx, []string{"h1.test"}, 5, 4)
	if err != nil || a.Rate != 4 {
		t.Fatalf("lease A = %+v err %v", a, err)
	}
	defer a.Release()
	b, err := AcquireSubprocessRate(ctx, []string{"h1.test", "h2.test"}, 5, 5)
	if err != nil || b.Rate != 1 {
		t.Fatalf("lease B = %+v err %v, want rate 1 (min free across hosts)", b, err)
	}
	defer b.Release()
	if SubprocessReserved("h1.test") != 5 || SubprocessReserved("h2.test") != 1 {
		t.Fatalf("reserved h1=%d h2=%d, want 5/1", SubprocessReserved("h1.test"), SubprocessReserved("h2.test"))
	}
}

// While a subprocess holds the whole budget, the in-process client
// waits too - aggregate means aggregate, not per-lane.
func TestCoreClientWaitsWhileSubprocessHoldsBudget(t *testing.T) {
	resetCountersForTest()
	l, err := AcquireSubprocessRate(context.Background(), []string{"hold.test"}, 5, 5)
	if err != nil {
		t.Fatal(err)
	}
	done := make(chan error, 1)
	go func() { done <- hostGateWait("hold.test", 5) }()
	select {
	case err := <-done:
		t.Fatalf("core request passed while subprocess held full budget: %v", err)
	case <-time.After(600 * time.Millisecond):
	}
	l.Release()
	select {
	case err := <-done:
		if err != nil {
			t.Fatalf("core wait after release: %v", err)
		}
	case <-time.After(3 * time.Second):
		t.Fatal("core request still blocked after lease release")
	}
}

// An open 429 breaker refuses a subprocess launch; a subprocess 429
// feeds the same gate.
func TestSubprocessBreakerAnd429Feed(t *testing.T) {
	resetCountersForTest()
	if !ReportSubprocessOutcome([]string{"feed.test"}, "GET /x status code: 429 Too Many Requests") {
		t.Fatal("429 output not detected")
	}
	if ReportSubprocessOutcome([]string{"feed.test"}, "template cve-2024-4290 matched, 14290 bytes") {
		t.Fatal("bare 429 substring falsely detected")
	}
	for i := 0; i < breakerThreshold; i++ {
		hostGateReport("feed.test", 429, "")
	}
	// Lane L: lease waits out the cooldown (bounded); shrink
	// the bound so the test still proves the fast-fail end.
	oldWait := subprocessBreakerWait
	subprocessBreakerWait = 300 * time.Millisecond
	defer func() { subprocessBreakerWait = oldWait }()
	_, err := AcquireSubprocessRate(context.Background(), []string{"feed.test"}, 5, 1)
	if !errors.Is(err, ErrCircuitOpen) {
		t.Fatalf("acquire during breaker = %v, want ErrCircuitOpen", err)
	}
}

// Tool traffic is a separate labelled estimate, never merged into
// the exact request count.
func TestToolRequestsEstimateSeparateCounter(t *testing.T) {
	resetCountersForTest()
	AddToolRequestsEstimate(120)
	AddToolRequestsEstimate(-5)
	c := Counters()
	if c.ToolRequestsEstimate != 120 {
		t.Fatalf("tool estimate = %d, want 120", c.ToolRequestsEstimate)
	}
	if c.Requests != 0 {
		t.Fatalf("exact requests = %d, want 0 (estimate must not merge)", c.Requests)
	}
}

// Regression (18 Dec 2026 final suite): an exact lease carries the
// tool's argv rate, not the scope cap. A slow tool (naabu rate-low
// -rate 2) must not permanently lower the host cap, or every later
// rate-5 tool exact-waits the full bound and never launches. And an
// exact slice above a recorded scope cap fails fast, never waits.
func TestExactLeaseDoesNotLowerHostCap(t *testing.T) {
	resetCountersForTest()
	ctx := context.Background()
	slow, err := AcquireSubprocessRateExact(ctx, []string{"exactcap.test"}, 2)
	if err != nil || slow.Rate != 2 {
		t.Fatalf("slow exact lease = %+v err %v, want rate 2", slow, err)
	}
	slow.Release()
	fastCtx, cancel := context.WithTimeout(ctx, 3*time.Second)
	defer cancel()
	fast, err := AcquireSubprocessRateExact(fastCtx, []string{"exactcap.test"}, 5)
	if err != nil || fast.Rate != 5 {
		t.Fatalf("fast exact lease after slow tool = %+v err %v, want rate 5 (host cap was lowered by the slow tool)", fast, err)
	}
	fast.Release()
	// A recorded scope cap of 2 still binds: exact 5 fails fast.
	capped, err := AcquireSubprocessRate(ctx, []string{"scopecap.test"}, 2, 1)
	if err != nil {
		t.Fatalf("scope-cap lease: %v", err)
	}
	capped.Release()
	start := time.Now()
	if _, err := AcquireSubprocessRateExact(ctx, []string{"scopecap.test"}, 5); err == nil {
		t.Fatal("exact lease above recorded scope cap succeeded, want fast failure")
	} else if time.Since(start) > 3*time.Second {
		t.Fatalf("exact lease above scope cap took %v, want fail-fast", time.Since(start))
	}
}
