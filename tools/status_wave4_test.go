package tools

import (
	"fmt"
	"sync/atomic"
	"testing"
	"time"
)

// Wave4 blockage: tools status verified 100+ binaries
// sequentially (10s/flag + 30s retry each) after a full repair
// pass - it ran >5 minutes with no output. Verification is now
// bounded-parallel with order preserved.
func TestWave4VerifyParallelBoundedOrdered(t *testing.T) {
	names := make([]string, 24)
	for i := range names {
		names[i] = fmt.Sprintf("tool-%02d", i)
	}
	var inFlight, maxInFlight atomic.Int32
	verify := func(name string) VerifyResult {
		n := inFlight.Add(1)
		for {
			m := maxInFlight.Load()
			if n <= m || maxInFlight.CompareAndSwap(m, n) {
				break
			}
		}
		time.Sleep(50 * time.Millisecond)
		inFlight.Add(-1)
		return VerifyResult{Name: name, OK: true}
	}
	start := time.Now()
	results := verifyToolsParallel(names, 8, verify)
	elapsed := time.Since(start)
	if len(results) != len(names) {
		t.Fatalf("results=%d want %d", len(results), len(names))
	}
	for i, r := range results {
		if r.Name != names[i] {
			t.Fatalf("order broken at %d: %s != %s", i, r.Name, names[i])
		}
	}
	if maxInFlight.Load() > 8 {
		t.Fatalf("concurrency %d exceeds bound 8", maxInFlight.Load())
	}
	if elapsed > 900*time.Millisecond {
		t.Fatalf("24x50ms at 8 workers took %s - not parallel", elapsed)
	}
}
