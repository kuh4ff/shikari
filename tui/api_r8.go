package tui

import "fmt"

// apiStatusLine renders the R8 API-surface status line for
// the dashboard strip (DESIGN.md §2.5): `api: <n>
// finding(s)`. Quiet (empty) when no api_finding events
// have arrived — the line appears only while an api run has
// produced findings. It is a pure function of the model
// field so the TUI test can feed events and assert the line
// appears/disappears without a running api engine.
//
// NOTE (R8 Worker C): the counter state lives in
// tui/live.go (evAPIFindings, applyEvent case, readEvents
// reset), mirroring the R4 counter. The dashboardParts()
// hookup — the 4-line block in tui/resphasec2.go mirroring
// the R4 detectStatusLine block — is NOT in this change:
// resphasec2.go is shared with R5, so the coordinator
// applies that block at merge (see PACKAGING-NOTES.md).
// Until then the counter is tracked but not rendered.
func apiStatusLine(findings int) string {
	if findings <= 0 {
		return ""
	}
	if findings == 1 {
		return "api: 1 finding"
	}
	return fmt.Sprintf("api: %d findings", findings)
}
