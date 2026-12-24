// P8 theme tokens (cred-lane DESIGN.md §7.3): the lipgloss style
// palette with NAMED ROLES. Components use roles, never raw
// colours — so a retheme touches this file only, and a colour
// always means the same thing everywhere it appears.
//
// Roles (DESIGN.md §7.3 P8):
//   - feedback: outcome/status feedback ONLY (status pills, toast
//     variants, inline vendor errors). Never used for decoration.
//   - formfield: form controls (huh fields, paste inputs).
//   - action: actions (buttons, focused chrome).
//   - text / muted / border: body text, secondary text, chrome.
//   - danger / warning / ok: severity signals (always paired
//     with a word or glyph — never colour alone, plan/86 §5).
//
// The older styles in theme.go (titleStyle, panel borders,
// severity chips) predate this palette and still carry raw
// colour numbers; new Batch-4 components read DefaultTheme.
// Migrating the old styles onto roles is a Batch-10 cleanup,
// not this batch.
package tui

import (
	"charm.land/lipgloss/v2"
)

// Theme is the role palette. Every field is a lipgloss style;
// components pick a field by role name, never a colour number.
type Theme struct {
	// Text roles.
	Text  lipgloss.Style
	Muted lipgloss.Style
	// Border is the chrome colour for inactive panel/dialog borders.
	Border lipgloss.Style
	// Action roles: buttons and focused chrome.
	Action        lipgloss.Style
	ActionFocused lipgloss.Style
	// FormField roles: form controls, idle and focused.
	FormField        lipgloss.Style
	FormFieldFocused lipgloss.Style
	// Feedback roles: outcome/status feedback ONLY.
	FeedbackOK      lipgloss.Style
	FeedbackWarning lipgloss.Style
	FeedbackError   lipgloss.Style
	FeedbackInfo    lipgloss.Style
	// Severity signals (always paired with a word/glyph).
	Danger  lipgloss.Style
	Warning lipgloss.Style
	OK      lipgloss.Style
	// Dialog roles.
	DialogTitle lipgloss.Style
	FooterBand  lipgloss.Style
	// Backdrop dims the base view behind an open dialog.
	Backdrop lipgloss.Style
}

// DefaultTheme is the one palette the TUI reads. Colour numbers
// match the existing plan/86 palette (82 green, 226 yellow,
// 196 red, 241 dim, 252 light, 205 title magenta, 51 cyan)
// so the new components sit visually with the old panels.
var DefaultTheme = Theme{
	Text:  lipgloss.NewStyle().Foreground(lipgloss.Color("252")),
	Muted: lipgloss.NewStyle().Foreground(lipgloss.Color("241")),

	Border: lipgloss.NewStyle().Foreground(lipgloss.Color("238")),

	Action:        lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("82")),
	ActionFocused: lipgloss.NewStyle().Bold(true).Reverse(true).Foreground(lipgloss.Color("82")),

	FormField:        lipgloss.NewStyle().Foreground(lipgloss.Color("252")).BorderForeground(lipgloss.Color("238")),
	FormFieldFocused: lipgloss.NewStyle().Foreground(lipgloss.Color("252")).BorderForeground(lipgloss.Color("82")),

	FeedbackOK:      lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("82")),
	FeedbackWarning: lipgloss.NewStyle().Foreground(lipgloss.Color("226")),
	FeedbackError:   lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("196")),
	FeedbackInfo:    lipgloss.NewStyle().Foreground(lipgloss.Color("51")),

	Danger:  lipgloss.NewStyle().Foreground(lipgloss.Color("196")),
	Warning: lipgloss.NewStyle().Foreground(lipgloss.Color("226")),
	OK:      lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("82")),

	DialogTitle: lipgloss.NewStyle().Bold(true).Foreground(lipgloss.Color("205")),
	FooterBand:  lipgloss.NewStyle().Background(lipgloss.Color("236")).Foreground(lipgloss.Color("252")),
	Backdrop:    dimStyle,
}

// StatusPill renders a credential/status word with its feedback
// role only: ok green, expired/quota amber, invalid red,
// missing/unknown muted. The WORD carries the meaning; the
// colour is reinforcement, never the signal (plan/86 §5).
func StatusPill(status string) string {
	return DefaultTheme.StatusPill(status)
}

// StatusPill renders status with this theme's feedback roles.
func (t Theme) StatusPill(status string) string {
	switch status {
	case "ok":
		return t.FeedbackOK.Render("[ok]")
	case "invalid":
		return t.FeedbackError.Render("[invalid]")
	case "expired":
		return t.FeedbackWarning.Render("[expired]")
	case "quota":
		return t.FeedbackWarning.Render("[quota]")
	case "missing":
		return t.Muted.Render("[missing]")
	case "unknown":
		return t.Muted.Render("[unknown]")
	default:
		return "[" + status + "]"
	}
}
