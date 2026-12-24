// NOTE (3 Dec 2026 ~19:15 IST): this file restores the two helpers
// that tui/sessions_screen.go held at 18:08 IST, recovered VERBATIM
// from the cookie wave's copy (cookie-fix/ck-sessions_screen.go).
// The TUI completeness wave's F7 copy overwrote the laptop's
// sessions_screen.go with the new Sessions screen dialog; the
// helpers now live here instead, behavior unchanged. The dialog
// itself stays in tui/sessions_screen.go.
package tui

// Sessions screen helpers (3 Dec 2026, DESIGN.md §3.1): the
// second-account slot. The store already holds two accounts;
// what was missing was the surface: which roles exist, which
// auth cookie each holds, and which role the add-account form
// should offer next. Pure functions — testable without a
// terminal. No cookie values here, ever: names + confidence +
// expiry state only.

import (
	"fmt"

	"shikari/core/sessions"
)

// NextSessionRole is the guided multi-account order:
// test-a, test-b, test-c, test-admin (wave4-C — the wizard
// asked only for test-a; IDOR needs the full loop).
func NextSessionRole(storedRoles []string) string {
	taken := map[string]bool{}
	for _, r := range storedRoles {
		taken[r] = true
	}
	for _, role := range []string{"test-a", "test-b", "test-c", "test-admin"} {
		if !taken[role] {
			return role
		}
	}
	return "test-extra"
}

// NextFreeRole returns the role the add-account form should
// offer next: test-a, test-b, test-c, test-admin, then
// test-d, ... — the first unused name.
func NextFreeRole(stored []sessions.Session) string {
	taken := map[string]bool{}
	for _, s := range stored {
		taken[s.Role] = true
	}
	for _, role := range []string{"test-a", "test-b", "test-c", "test-admin"} {
		if !taken[role] {
			return role
		}
	}
	for i := 0; i < 24; i++ {
		role := fmt.Sprintf("test-%c", 'd'+i)
		if !taken[role] {
			return role
		}
	}
	return "test-extra"
}

// SessionsSummaryLines renders the stored sessions for display
// before a hunt starts: role, cookie count, identified auth
// cookie + confidence, expiry state, and the A/B pair the rule
// engine will use once live-checked. Pure — the caller prints
// the lines.
func SessionsSummaryLines(stored []sessions.Session) []string {
	if len(stored) == 0 {
		return []string{"sessions: none stored — IDOR replay will be skipped (guest probe still runs)"}
	}
	lines := []string{fmt.Sprintf("sessions: %d stored", len(stored))}
	for _, s := range stored {
		auth := "auth cookie unidentified (run `shikari auth identify`)"
		if s.IdentifiedAuthCookie != "" {
			auth = fmt.Sprintf("auth cookie %s (%s)", s.IdentifiedAuthCookie, s.AuthConfidence)
		}
		state := "expiry unknown"
		if s.Expired() {
			state = "EXPIRED by recorded expiry"
		}
		lines = append(lines, fmt.Sprintf("  %s: %d cookie(s), %s, %s", s.Role, len(s.Cookies), auth, state))
	}
	if len(stored) >= 2 {
		lines = append(lines, fmt.Sprintf("  pair (if both live): A=%s, B=%s — first two live in file order", stored[0].Role, stored[1].Role))
	} else {
		lines = append(lines, "  pair: only one session — one-account mode (harvest + baseline-first, L1 at best)")
	}
	return lines
}
