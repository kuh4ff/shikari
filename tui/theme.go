// Theme: the one theme object for the TUI — statuses as words
// + color (never color alone), severity chips, focus border in
// the shell Focus token, inactive shell Border, selected row
// inverse. Live-hunt re-skin (17 Dec 2026): every colour here
// is a MutedProductionTokens shell token (shell_lane1.go) —
// the old ANSI-82 green focus chrome / 205 magenta title /
// 226/51 chips are gone, so the live hunt, dashboard and app
// shell read as one professional design. Monospace-safe glyphs
// only (✓ ● ○ ✗ ▸ …), no emoji, no Nerd Font.
package tui

import (
	"charm.land/lipgloss/v2"
)

// Shell token hexes (MutedProductionTokens), named once so the
// live panels and the app shell can never drift apart again.
const (
	shellTextHex    = "#e6edf3"
	shellMutedHex   = "#8b949e"
	shellBorderHex  = "#30363d"
	shellFocusHex   = "#58a6ff"
	shellAccentHex  = "#39c5cf"
	shellSuccessHex = "#3fb950"
	shellWarnHex    = "#d29922"
	shellFailHex    = "#f85149"
)

var (
	titleStyle = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(shellAccentHex))
	statStyle  = lipgloss.NewStyle().Foreground(lipgloss.Color(shellTextHex))
	dimStyle   = lipgloss.NewStyle().Foreground(lipgloss.Color(shellMutedHex))

	// Panel chrome: focused border shell Focus, inactive shell
	// Border; the focused panel's title is bold Focus, others
	// muted. (Was ANSI 82 green / 238 / 241.)
	panelBorderFocused = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color(shellFocusHex))
	panelBorderPlain   = lipgloss.NewStyle().Border(lipgloss.RoundedBorder()).BorderForeground(lipgloss.Color(shellBorderHex))
	panelTitleFocused  = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(shellFocusHex))
	panelTitlePlain    = lipgloss.NewStyle().Foreground(lipgloss.Color(shellMutedHex))

	// Status chips: [CONFIRMED] shell Success bold, [candidate]
	// shell Warn, [rejected] muted.
	chipConfirmed = lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color(shellSuccessHex))
	chipCandidate = lipgloss.NewStyle().Foreground(lipgloss.Color(shellWarnHex))
	chipRejected  = lipgloss.NewStyle().Foreground(lipgloss.Color(shellMutedHex))

	// Selected row: inverse/bright background, never color-only.
	selectedStyle = lipgloss.NewStyle().Bold(true).Reverse(true)

	// Failed tool/hunter: shell Fail text (the ✗ glyph carries
	// the meaning; the color is reinforcement, never the signal).
	failStyle = lipgloss.NewStyle().Foreground(lipgloss.Color(shellFailHex))
)

// statusChip renders a finding status label with its color:
// [CONFIRMED] Success bold, [candidate] Warn, [rejected] muted.
func statusChip(status string) string {
	switch status {
	case "CONFIRMED":
		return chipConfirmed.Render("[CONFIRMED]")
	case "candidate":
		return chipCandidate.Render("[candidate]")
	case "rejected":
		return chipRejected.Render("[rejected]")
	default:
		return "[" + status + "]"
	}
}

// severityChip renders a severity label with its shell-token
// color: Critical Fail, High Warn, Medium Warn, Low Accent,
// Info muted. The word always carries the meaning.
func severityChip(sev string) string {
	var color string
	switch sev {
	case "Critical":
		color = shellFailHex
	case "High", "Medium":
		color = shellWarnHex
	case "Low":
		color = shellAccentHex
	case "Info":
		color = shellMutedHex
	default:
		color = shellTextHex
	}
	return lipgloss.NewStyle().Foreground(lipgloss.Color(color)).Render("[" + sev + "]")
}
