package tui

import "fmt"

// flowStatusLine renders the R3 flow deviation count for
// the dashboard strip (DESIGN.md §2.5): `flow: N
// deviations`. Quiet (empty) when no flow deviation has
// arrived — the line appears only while an R3 run has
// produced a candidate. It is a pure function of the model
// field so the TUI test can feed events and assert the line
// appears/disappears without a running replay.
func flowStatusLine(deviations int) string {
	if deviations <= 0 {
		return ""
	}
	return fmt.Sprintf("flow: %d deviations", deviations)
}
