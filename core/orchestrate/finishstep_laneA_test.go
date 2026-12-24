package orchestrate

// Lane A T5 (19 Dec 2026): finishStep outcome truth.

import (
	"errors"
	"testing"

	"shikari/core/store"
	"shikari/core/strategy"
)

func TestFinishStepOutcomeLaneA(t *testing.T) {
	r := &runnerEnv{cfg: Config{RunDir: t.TempDir()}}
	sel := func() *strategy.Selection {
		return &strategy.Selection{
			Strategy: strategy.Strategy{Tool: "katana", Variants: []string{"S1"}},
			Context:  strategy.InvocationContext{Tool: "katana", TargetType: "e-commerce"},
		}
	}
	cases := []struct {
		name string
		out  *StepOutput
		base int
		want string
	}{
		{"count above baseline productive", &StepOutput{Count: 12, Note: "katana: 12 urls"}, 1, store.StrategyProductive},
		{"degraded note", &StepOutput{Count: 0, Note: "x (DEGRADED-EMPTY: not proof)"}, 0, store.StrategyDegraded},
		{"blocked note skipped", &StepOutput{Count: 0, Note: "webanalyze: BLOCKED:dep-missing technologies.json"}, 0, store.StrategySkipped},
		{"hint error", &StepOutput{Count: 0, Note: "boom", OutcomeHint: store.StrategyError}, 0, store.StrategyError},
		// Lane G (19 Dec NO-EMPTY order): a note alone is not
		// channel proof -- unproven empty records degraded.
		// Empty is earned with the empty-proof marker.
		{"unproven empty degraded", &StepOutput{Count: 0, Note: "httpx -td: no technologies detected"}, 0, store.StrategyDegraded},
		{"proven empty", &StepOutput{Count: 0, Note: "httpx -td: no technologies detected empty-proof: raw=raw/httpx.out parser=ran control=n/a"}, 0, store.StrategyEmpty},
	}
	for _, c := range cases {
		s := sel()
		out := r.finishStep(c.out, s, c.base)
		if s.Outcome != c.want {
			t.Errorf("%s: outcome %q, want %q", c.name, s.Outcome, c.want)
		}
		if len(out.StrategySelections) != 1 {
			t.Errorf("%s: selection not in audit output", c.name)
		}
		if c.want == store.StrategySkipped && s.OutcomeReason == "" {
			t.Errorf("%s: skipped without reason", c.name)
		}
	}
	// finishStepError: error record, selection stays in audit.
	s := sel()
	out := r.finishStepError(s, errors.New("tool katana failed: exit status 1"))
	if s.Outcome != store.StrategyError || s.OutcomeReason == "" {
		t.Errorf("finishStepError outcome=%q reason=%q", s.Outcome, s.OutcomeReason)
	}
	if len(out.StrategySelections) != 1 {
		t.Errorf("finishStepError dropped the selection")
	}
}
