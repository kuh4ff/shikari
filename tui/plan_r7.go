package tui

import "fmt"

// planStatusLine renders the R7 planner status line for the
// dashboard strip (DESIGN.md §2.5): `plan: <n>
// hypothesis/hypotheses`. Quiet (empty) when no
// hypothesis_planned events have arrived — the line appears
// only while a plan is being generated or consumed. It is a
// pure function of the model field so the TUI test can feed
// events and assert the line appears/disappears without a
// running planner.
//
// NOTE (R7): the counter state lives in tui/live.go
// (evPlanHypotheses, applyEvent case, readEvents reset),
// mirroring the R8 counter. The dashboardParts() hookup is
// the block in tui/resphasec2.go mirroring the R8
// apiStatusLine block.
func planStatusLine(n int) string {
	if n <= 0 {
		return ""
	}
	if n == 1 {
		return "plan: 1 hypothesis"
	}
	return fmt.Sprintf("plan: %d hypotheses", n)
}
