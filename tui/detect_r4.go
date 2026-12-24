package tui

import "fmt"

// detectStatusLine renders the R4 differential status line for
// the dashboard strip (DESIGN.md §2.5): `diff: <n> candidate(s)`.
// Quiet (empty) when no diff_candidate events have arrived —
// the line appears only while a diff run has confirmed
// candidates. It is a pure function of the model field so the
// TUI test can feed events and assert the line
// appears/disappears without a running diff.
func detectStatusLine(candidates int) string {
	if candidates == 0 {
		return ""
	}
	if candidates == 1 {
		return "diff: 1 candidate"
	}
	return fmt.Sprintf("diff: %d candidates", candidates)
}
