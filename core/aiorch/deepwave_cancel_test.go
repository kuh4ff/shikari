package aiorch

import (
	"context"
	"testing"

	"shikari/core/multiflow"
)

// Deepwave: context-cancelled fallback drained the whole
// queue deterministically (every queued job ran AFTER the
// stop). Now it defers by name and the runner sees nothing.
func TestDeepwaveCancelledContextDefersNotDrains(t *testing.T) {
	var ran []string
	runner := func(j multiflow.Job) multiflow.Result {
		ran = append(ran, j.FlowID)
		return multiflow.Result{}
	}
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	wl := multiflow.New(fixtureVariants(), multiflow.Options{})
	res := Run(ctx, fixtureVariants(), wl, fixtureSeed(), runner, aiOpts(pickAll()))
	if len(ran) != 0 {
		t.Fatalf("cancelled AI run executed %v, want ran 0", ran)
	}
	if res.Fallback != "ai-fallback:context-cancelled" {
		t.Fatalf("fallback = %q", res.Fallback)
	}
	for _, r := range res.Records {
		if r.State == multiflow.StateRan {
			t.Fatalf("record %s ran after cancel", r.Job.FlowID)
		}
	}
}
