// Paused-confirmation banner (cred-lane Batch 7, DESIGN.md
// §7.7): the raised banner that docks above the NOW strip while
// a run is paused for confirmation. It is a component on the
// dialog-adjacent layer, not a dialog itself: esc does NOT
// dismiss it — only a decision (through the gate card dialog)
// clears it. While paused, the NOW strip freezes with the pause
// mark (LiveModel.nowLine) and the tail stops scrolling
// (LiveModel.applyEvent drops events while paused) — the frozen
// frame is the proof the run is paused, not dead.
package tui

import (
	"strings"

	"shikari/core/gate"
)

// PausedBannerTitle is the banner's first line, verbatim.
const PausedBannerTitle = "PAUSED — confirmation needed"

// RenderPausedBanner renders the banner for one paused gate
// card at the given terminal width: the title, the operation
// in plain words, the exact target, the expected effect, and
// the current allow table for the run. The banner is text, not
// a dialog: the gate card dialog below it carries the buttons.
func RenderPausedBanner(width int, card gate.Card, allowSummary string) string {
	lines := []string{
		PausedBannerTitle,
		"  " + card.Tool + " / " + card.Operation + " — " + card.Effect,
		"  " + card.Method + " " + card.URL + "  (param: " + card.Param + ")",
		"  expected effect: " + card.ExpectedEffect,
		"  " + allowSummary,
	}
	out := make([]string, 0, len(lines))
	for _, ln := range lines {
		if width > 0 && len(ln) > width {
			ln = ln[:width]
		}
		out = append(out, ln)
	}
	return strings.Join(out, "\n")
}

// PausedBannerLines returns the banner as lines (for tests and
// for hosts that join lines themselves).
func PausedBannerLines(card gate.Card, allowSummary string) []string {
	return strings.Split(RenderPausedBanner(0, card, allowSummary), "\n")
}
