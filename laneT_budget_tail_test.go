package main

import (
	"testing"
	"time"
)

// Lane T (23 Dec): deep-js/deep-pages/getJS budget-tail runner
// registered + endpoint-yield priority + min-remaining gate.
func TestLaneTBudgetTailDeepJSOrderAndGate(t *testing.T) {
	ordered := budgetTailOrder([]string{"uro", "deep-pages", "webanalyze", "getJS", "deep-js"})
	want := []string{"deep-js", "deep-pages", "getJS", "webanalyze", "uro"}
	if len(ordered) != len(want) {
		t.Fatalf("ordered=%v want %v", ordered, want)
	}
	for i := range want {
		if ordered[i] != want[i] {
			t.Fatalf("ordered=%v want %v", ordered, want)
		}
	}
	for _, tool := range []string{"deep-js", "deep-pages", "getJS"} {
		if got := budgetTailMinRemaining(tool); got != 60*time.Second {
			t.Fatalf("%s minRemaining=%s want 60s", tool, got)
		}
	}
}
