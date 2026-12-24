package tui

// Lane D authenticated coverage-hole banner (fix-wave 19 Dec
// 2026): the TUI summary names the hole the live run hid -
// authenticated surface 0 behind 6,111 unauthenticated 401s.
// Folded from the run dir journal (auth_coverage verdict +
// 401/403 bucket), so the dashboard, report and console can
// never disagree. No session is ever invented here.

import (
	"shikari/core/events"
)

// AuthCoverageBannerLine returns the coverage-hole banner for a
// run dir, or "" when a live session covered the auth surface
// (or the journal has no auth evidence at all).
func AuthCoverageBannerLine(dir string) string {
	evs, err := events.ReadAll(dir)
	if err != nil || len(evs) == 0 {
		return ""
	}
	sessions := -1
	for _, ev := range evs {
		if ev.Type != events.TypeAuthCoverage {
			continue
		}
		if ev.Verdict == "coverage-hole" {
			sessions = 0
		} else {
			sessions = 1
		}
	}
	if sessions != 0 {
		return ""
	}
	patterns, raw := events.FoldAuthSurface(evs)
	return events.AuthCoverageBanner(0, raw, len(patterns))
}
