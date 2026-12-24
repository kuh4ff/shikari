package tui

import "fmt"

// raceStatusLine renders the R5 race-won round count for
// the dashboard strip (DESIGN.md §2.5): `race: N won`.
// Quiet (empty) when no race round has been won — the line
// appears only while an R5 run has produced a race-won
// round. It is a pure function of the model field so the
// TUI test can feed events and assert the line
// appears/disappears without a running race.
func raceStatusLine(won int) string {
	if won <= 0 {
		return ""
	}
	return fmt.Sprintf("race: %d won", won)
}
