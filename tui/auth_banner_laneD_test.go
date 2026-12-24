package tui

import (
	"strings"
	"testing"

	"shikari/core/events"
)

// E2: TUI summary banner present without session, absent with.
func TestAuthCoverageBannerLineLaneD(t *testing.T) {
	events.ResetProgress()
	dir := t.TempDir()
	em, err := events.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	events.SetCurrent(em)
	events.SetStep("hunt")
	events.Emit(events.Request("GET", "https://example.test/api/me", 401, 1))
	events.Emit(events.AuthCoverage(0, 1, 1))
	_ = em.Close()
	events.SetCurrent(nil)
	events.ResetProgress()

	banner := AuthCoverageBannerLine(dir)
	if !strings.Contains(banner, "Authenticated surface NOT tested") {
		t.Fatalf("banner=%q", banner)
	}
	sum := Summary{Dir: dir, AutoTargets: -1}
	if !strings.Contains(sum.PlainText(), "Authenticated surface NOT tested") {
		t.Fatal("PlainText summary missing auth banner")
	}

	// Authenticated verdict: no banner.
	dir2 := t.TempDir()
	em2, err := events.Open(dir2)
	if err != nil {
		t.Fatal(err)
	}
	events.SetCurrent(em2)
	events.Emit(events.AuthCoverage(2, 0, 0))
	_ = em2.Close()
	events.SetCurrent(nil)
	if got := AuthCoverageBannerLine(dir2); got != "" {
		t.Fatalf("banner with session=%q want empty", got)
	}
}
