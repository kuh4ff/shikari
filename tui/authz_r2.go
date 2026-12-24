package tui

import "fmt"

// authzStatusLine renders the R2 authz candidate count for
// the dashboard strip (DESIGN.md §2.5): `authz: N
// candidates`. Quiet (empty) when no authz candidate has
// arrived — the line appears only while an R2 run has
// produced a candidate. It is a pure function of the model
// field so the TUI test can feed events and assert the line
// appears/disappears without a running replay.
func authzStatusLine(candidates int) string {
	if candidates <= 0 {
		return ""
	}
	return fmt.Sprintf("authz: %d candidates", candidates)
}
