package orchestrate

import (
	"context"
	"fmt"
	"testing"
	"time"
)

// Lane C: a toolwatch stall/timeout kill is never retried
// with the same argv — one attempt, straight to fallback.
func TestWatchKillNotRetriedLaneC(t *testing.T) {
	calls := 0
	fb := NamedRunner{Name: "amass", Run: okRunner(4)}
	d := testDAG(t, nil, map[StepID][]NamedRunner{StepSubdomains: {fb}})
	d.Steps[0].Primary = func(_ context.Context, _ *State) (*StepOutput, error) {
		calls++
		return nil, fmt.Errorf("%w: subfinder stalled", ErrToolWatchKill)
	}
	d.Steps[0].MaxRetries = 5
	d.Sleep = func(time.Duration) {}
	res := d.Run(ctx(), NewState("example.test", "https://example.test"))
	if calls != 1 {
		t.Fatalf("watch-killed primary called %d times, want 1 (no same-argv retry)", calls)
	}
	if sub := byID(res.Steps)[StepSubdomains]; sub.Status != StatusOK || !sub.FallbackUsed {
		t.Fatalf("subdomains %+v, want ok via fallback", sub)
	}
}
