package tui

import (
	"strings"
	"testing"

	"shikari/core/hunters"
)

// NEXT146 K2: PlanBudget production consumer (TUI chain
// pane, hunt_flow ChainLines se) production-shape se
// sabit; FeedbackQueue production consumer chain_loop_laneA
// me pehle se bandha hai -- yahan usi event-shape ka
// vyavhar pin hai (stage-once, cap).
func TestNext146K2PlanBudgetFeedbackQueueConsumer(t *testing.T) {
	lines := RenderChainLines(hunters.StoreState{})
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "chain plan budget estimate") ||
		!strings.Contains(joined, "estimate only") {
		t.Fatalf("PlanBudget production line gayab:\n%s", joined)
	}
	queued, distinct, dropped := hunters.FeedbackQueue(
		"candidate-evidenced", []string{"cand-1", "cand-1"}, map[string]bool{}, 1, 64)
	if distinct != 1 || dropped != 0 || len(queued) == 0 {
		t.Fatalf("FeedbackQueue shape galat queued=%v distinct=%d dropped=%d", queued, distinct, dropped)
	}
	ran := map[string]bool{}
	for _, q := range queued {
		ran["cand-1|"+q] = true
	}
	again, _, _ := hunters.FeedbackQueue("candidate-evidenced", []string{"cand-1"}, ran, 1, 64)
	if len(again) != 0 {
		t.Fatalf("FeedbackQueue already-run dobara queue: %v", again)
	}
}
