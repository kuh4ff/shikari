package tui

import "fmt"

// browserStatusLine renders the R6 browser capture count for
// the dashboard strip (DESIGN.md §2.5): `browser: N captured`.
// Quiet (empty) when no browse run has finished — the line
// appears only while an R6 run has produced rows. It is a pure
// function of the model field so the TUI test can feed events
// and assert the line appears/disappears without a running
// browser.
func browserStatusLine(captured int) string {
	if captured <= 0 {
		return ""
	}
	return fmt.Sprintf("browser: %d captured", captured)
}
