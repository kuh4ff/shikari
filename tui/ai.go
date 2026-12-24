// AI status banner (plan/81): one honest line on the session and
// new-session screens. The probe is a real model call (see
// core/ai Probe): "AI: ON" only when it succeeds, otherwise OFF
// with the exact measured reason, and the fallback that actually
// runs (deterministic rule engine + lexical RAG) is named. The key
// itself is never printed. The probe runs async so a slow gateway
// never blocks the TUI start; the banner reads "probing…" until
// the result lands.
package tui

import (
	tea "charm.land/bubbletea/v2"

	"shikari/core/ai"
)

// AIProbingLine is the banner while the probe is in flight.
const AIProbingLine = "AI: probing… (one live model call; rule engine runs either way)"

// ProbeAICmd runs the liveness probe off the UI thread and
// delivers the rendered line as an AIProbeMsg.
func ProbeAICmd() tea.Cmd {
	return func() tea.Msg {
		return AIProbeMsg{Line: ai.Probe().Line()}
	}
}

// ProbeAILine runs the probe synchronously (non-TTY path) and
// returns the rendered line.
func ProbeAILine() string {
	return ai.Probe().Line()
}
