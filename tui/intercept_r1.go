package tui

import "fmt"

// interceptStatusLine renders the R1 proxy status line for the
// dashboard strip (DESIGN.md §2.5): `proxy: listening <addr> ·
// <n> recorded`. Quiet (empty) when no intercept events have
// arrived — the line appears only while a proxy run is live.
// It is a pure function of the two model fields so the TUI
// test can feed events and assert the line appears/disappears
// without a running proxy.
func interceptStatusLine(addr string, recorded int) string {
	if addr == "" && recorded == 0 {
		return ""
	}
	if addr == "" {
		return fmt.Sprintf("proxy: %d recorded", recorded)
	}
	return fmt.Sprintf("proxy: listening %s · %d recorded", addr, recorded)
}
