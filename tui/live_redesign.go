package tui

// Live footer hint clicks (D2): the options line segments
// ([k] keys, [tab] next panel, ...) were drawn like buttons
// but only the buttons line below them hit-tested. Now every
// hint segment registers a span and dispatches the exact same
// key the hint names — click and keyboard can never diverge.

import (
	"strings"

	tea "charm.land/bubbletea/v2"
)

// footerHintParts is footerLine's segment list with the key
// each segment dispatches.
func (m LiveModel) footerHintParts() [][2]string {
	if !m.dialogs.IsEmpty() {
		return [][2]string{{"[esc] close dialog", "esc"}}
	}
	if m.cmdMode {
		return nil
	}
	var parts [][2]string
	if m.viewMode != modeFindings {
		parts = append(parts, [2]string{"[esc] back", "esc"})
	}
	if m.mouseOff {
		parts = append(parts, [2]string{"[mouse: off]", "m"})
	}
	switch focusSections[m.focus] {
	case "tools":
		parts = append(parts, [2]string{"[enter] open tool", "enter"}, [2]string{"[↑↓] select tool", "down"})
	case "hunters":
		parts = append(parts, [2]string{"[enter] open hunter", "enter"}, [2]string{"[↑↓] select hunter", "down"})
	case "findings":
		parts = append(parts, [2]string{"[enter] open finding", "enter"}, [2]string{"[↑↓] select finding", "down"})
	case "brain":
		parts = append(parts, [2]string{"[enter] open brain", "enter"})
	case "log":
		parts = append(parts, [2]string{"[enter] open log", "enter"}, [2]string{"[g/G] top/live", "G"})
	}
	parts = append(parts,
		[2]string{"[k] keys", "k"},
		[2]string{"[tab] next panel", "tab"},
		[2]string{"[1-4] jump", "1"},
		[2]string{"[s] sidebar", "s"},
		[2]string{"[v] verbose", "v"},
		[2]string{"[ctrl+k] palette", "ctrl+k"},
		[2]string{"[q] detach", "q"},
		[2]string{"[ctrl+c] stop", "ctrl+c"},
	)
	return parts
}

// footerLineStyled renders the options line, registering a
// span per kept segment in m.hintSpans (key -> [x0,x1)).
// Hovered segment underlines; pressed segment reverses.
func (m LiveModel) footerLineStyled() string {
	if m.cmdMode {
		return ":" + m.cmdInput.View()
	}
	for k := range m.hintSpans {
		delete(m.hintSpans, k)
	}
	w := m.width
	if w <= 0 {
		w = defaultWidth
	}
	p := activePalette()
	var kept []string
	x := 0
	// NEXT24: persistent install-fail segment first (classic
	// layout too), hints shift right by its width.
	if m.installNote != "" {
		noteW := w - 24
		if noteW > 64 {
			noteW = 64
		}
		if noteW < 16 {
			noteW = 16
		}
		note := footerNoteText(m.installNote, noteW)
		kept = append(kept, p.style(p.Focus, true).Render(note))
		x += len([]rune(note)) + 3
	}
	for _, part := range m.footerHintParts() {
		seg, key := part[0], part[1]
		sw := len([]rune(seg))
		if x+sw > w && len(kept) > 0 {
			break
		}
		if m.hintSpans != nil {
			m.hintSpans[key] = [2]int{x, x + sw}
		}
		switch {
		case m.pressedAction == "hint:"+key:
			kept = append(kept, p.style(p.Focus, true).Reverse(true).Render(seg))
		case m.hoverAction == "hint:"+key:
			kept = append(kept, p.style(p.Focus, true).Underline(true).Render(seg))
		default:
			kept = append(kept, p.style(p.Muted, false).Render(seg))
		}
		x += sw + 3
	}
	return strings.Join(kept, p.style(p.Muted, false).Render(" · "))
}

// clickFooterHint dispatches the hint segment at x by feeding
// its key through Update — identical path to the keyboard.
func (m *LiveModel) clickFooterHint(x int) tea.Cmd {
	for key, span := range m.hintSpans {
		if x >= span[0] && x < span[1] {
			m.pressedAction = "hint:" + key
			nm, cmd := m.Update(tea.KeyPressMsg{Text: key})
			if lm, ok := nm.(LiveModel); ok {
				*m = lm
			}
			return cmd
		}
	}
	return nil
}

// footerHintAt returns the hint action id at x (hover).
func (m *LiveModel) footerHintAt(x int) string {
	for key, span := range m.hintSpans {
		if x >= span[0] && x < span[1] {
			return "hint:" + key
		}
	}
	return ""
}
