package tui

import (
	"strings"
	"testing"

	"shikari/core/hunters"
)

func TestWave9Phase3ChainVizCountsPerArrow(t *testing.T) {
	lines := RenderChainLines(hunters.StoreState{
		Predicates: map[string]int{"endpoint:url-like-param": 6},
		Tech:       map[string]bool{"cloud-hosted": true},
		Sessions:   2,
		Approve:    map[string]bool{},
	})
	// NEXT146: PlanBudgetLine production consumer ek line
	// aur jodta hai (header+22+budget-estimate=24).
	if len(lines) != 24 {
		t.Fatalf("chain lines %d want 24 (header+22+budget-estimate)", len(lines))
	}
	joined := strings.Join(lines, "\n")
	if !strings.Contains(joined, "chain.ssrf-cloud") || !strings.Contains(joined, "-[6]->") {
		t.Fatalf("per-arrow count missing:\n%s", joined)
	}
	if !strings.Contains(joined, "BLOCKED:") {
		t.Fatal("blocked chains must name missing preconditions")
	}
	strip := RenderLaneStrip(map[string]int{hunters.FamInject: 3})
	if len(strip) != 7 || !strings.Contains(strings.Join(strip, "\n"), "F2-injection: 3") {
		t.Fatalf("lane strip %v", strip)
	}
}
