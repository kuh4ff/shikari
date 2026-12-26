package tui

// Animated auto-approve toggle (user order 22 Dec 2026): the
// per-run auto-approve question as a sliding toggle on the
// existing anim core — 50ms tick, EaseInOutCubic slide,
// Transition banner reveal, pulse badge, and the same
// reduced-motion contract (static end-state, no tick).
//
// Safety contract is exactly the old confirm's: default
// No/OFF, per-run only, never saved anywhere, and this widget
// only returns a bool — scope/OOS, destructive-ban and rate
// guards plus per-gate audit live downstream and are
// untouched by how the question is drawn.

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"
)

// autoApproveSlideFrames is the knob slide length: 4 frames
// at the 50ms anim tick = 200ms, inside the anim core's
// 100-200ms transition rule. Input flips state instantly;
// only the knob drawing eases behind it.
const autoApproveSlideFrames = 4

// AutoApproveToggle is the pure widget: a function of
// (state, frame, width), like every anim-core widget.
type AutoApproveToggle struct {
	prefs MotionPrefs
	on    bool
	pos   float64 // knob position 0 (OFF) .. 1 (ON)
	frame int

	slideFrom float64
	slideT    int // frames elapsed in the current slide
	sliding   bool
	banner    Transition
}

// NewAutoApproveToggle starts OFF (default No), settled and
// calm: no tick runs until the user turns it ON.
func NewAutoApproveToggle(prefs MotionPrefs) *AutoApproveToggle {
	return &AutoApproveToggle{prefs: prefs, banner: NewTransition(prefs.Reduced)}
}

// On reports the chosen state (flips instantly on input).
func (t *AutoApproveToggle) On() bool { return t.on }

// SetOn flips the state and starts the knob slide + banner
// reveal. Reduced motion snaps straight to the end-state.
func (t *AutoApproveToggle) SetOn(on bool) {
	if on == t.on && !t.sliding {
		return
	}
	t.on = on
	if on {
		t.banner.Start("off", "on")
	}
	if t.prefs.Reduced {
		t.pos = boolPos(on)
		t.sliding = false
		return
	}
	t.slideFrom = t.pos
	t.slideT = 0
	t.sliding = true
}

// Toggle flips the state.
func (t *AutoApproveToggle) Toggle() { t.SetOn(!t.on) }

func boolPos(on bool) float64 {
	if on {
		return 1
	}
	return 0
}

// Animating reports a slide or banner reveal in flight.
func (t *AutoApproveToggle) Animating() bool {
	return t.sliding || t.banner.Active()
}

// NeedsTick: tick while animating, and while ON so the badge
// pulses for as long as the prompt is open. Settled OFF and
// reduced motion never tick.
func (t *AutoApproveToggle) NeedsTick() bool {
	if t.prefs.Reduced {
		return false
	}
	return t.Animating() || t.on
}

// Step advances one 50ms anim frame.
func (t *AutoApproveToggle) Step() {
	t.frame++
	t.banner.Step()
	if !t.sliding {
		return
	}
	t.slideT++
	frac := EaseInOutCubic(float64(t.slideT) / autoApproveSlideFrames)
	t.pos = t.slideFrom + (boolPos(t.on)-t.slideFrom)*frac
	if t.slideT >= autoApproveSlideFrames {
		t.pos = boolPos(t.on)
		t.sliding = false
	}
}

// pulseGlyph is the ON badge/knob pulse: same 20-frame cycle
// as PulseDot, static under reduced motion. Glyph + word,
// never colour alone.
func (t *AutoApproveToggle) pulseGlyph() string {
	if t.prefs.Reduced || !t.on {
		return "●"
	}
	switch (t.frame / 5) % 4 {
	case 0:
		return "●"
	case 1, 3:
		return "◉"
	default:
		return "○"
	}
}

// track renders the sliding switch: knob travels a 10-cell
// track, filled behind it as it moves.
func (t *AutoApproveToggle) track() string {
	const cells = 10
	knob := int(t.pos*float64(cells-1) + 0.5)
	var b strings.Builder
	b.WriteString("[")
	for i := 0; i < cells; i++ {
		switch {
		case i == knob:
			b.WriteString(t.pulseGlyph())
		case i < knob:
			b.WriteString("━")
		default:
			b.WriteString("─")
		}
	}
	b.WriteString("]")
	return b.String()
}

// Render draws the whole prompt at width cells. Pure in
// (state, frame, width); every line fits width.
func (t *AutoApproveToggle) Render(width int) string {
	if width < 10 {
		width = 10
	}
	pal := activePalette()
	if t.prefs.NoColor {
		pal = palettes["mono"]
	}
	type line struct {
		text  string
		style func(string) string
	}
	plain := func(s string) string { return s }
	lines := []line{}
	if hdr := HuntSetupHeader(); hdr != "" {
		lines = append(lines,
			line{hdr, plain},
			line{HuntSetupSequenceLine, plain})
	}
	lines = append(lines, line{"Auto-approve ALL gates for this run?",
		func(s string) string { return pal.style(pal.Accent, true).Render(s) }})
	if t.on {
		lines = append(lines, line{
			t.track() + "  ON — auto-approve THIS run only",
			func(s string) string { return pal.style(pal.Warning, true).Render(s) },
		})
		badge := t.pulseGlyph() + " AUTO-APPROVE ON — every gate this run, audited;"
		badge = strings.TrimRight(t.banner.Reveal(badge, width), " ")
		lines = append(lines,
			line{badge, func(s string) string { return pal.style(pal.Warning, true).Render(s) }},
			line{"  scope, destructive ban and rate cap unchanged; never saved", plain},
		)
	} else {
		lines = append(lines,
			line{
				t.track() + "  OFF — ask per gate (default)",
				func(s string) string { return pal.style(pal.Muted, false).Render(s) },
			},
			line{"  a Yes auto-approves payloads/graphql/race/exploit/write/replay", plain},
		)
	}
	lines = append(lines, line{
		"  ←/→/space/click toggle · y/n · enter confirm · esc/q abort",
		func(s string) string { return pal.style(pal.Muted, false).Render(s) },
	})
	out := make([]string, len(lines))
	for i, ln := range lines {
		out[i] = ln.style(truncate(ln.text, width))
	}
	return strings.Join(out, "\n")
}

// autoApproveModel is the standalone bubbletea prompt around
// the toggle. Inline (no alt screen), like the huh confirm it
// replaces; the final frame left in scrollback states the
// choice plainly.
type autoApproveModel struct {
	toggle  *AutoApproveToggle
	width   int
	ticking bool
	done    bool
	aborted bool
	note    string // invalid-key feedback (NEXT23: z was silent)
}

func newAutoApproveModel(prefs MotionPrefs) autoApproveModel {
	return autoApproveModel{toggle: NewAutoApproveToggle(prefs), width: 80}
}

// Init starts nothing: the OFF default is calm, no tick.
func (m autoApproveModel) Init() tea.Cmd { return nil }

func (m autoApproveModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		if msg.Width > 0 {
			m.width = msg.Width
		}
		return m, nil
	case animTickMsg:
		m.toggle.Step()
		if m.toggle.NeedsTick() {
			return m, animTickCmd()
		}
		m.ticking = false
		return m, nil
	case tea.MouseClickMsg:
		// The drawn switch is clickable (audit 24 Dec 2026:
		// it rendered as a toggle but clicks were dead and
		// mouse reporting was never enabled). A click on the
		// toggle line flips it; enter still confirms, so a
		// stray click alone never auto-approves anything.
		if msg.Button != tea.MouseLeft || msg.Y != 1 {
			return m, nil
		}
		m.toggle.Toggle()
		if m.toggle.NeedsTick() && !m.ticking {
			m.ticking = true
			return m, animTickCmd()
		}
		return m, nil
	case tea.KeyPressMsg:
		switch msg.String() {
		case "enter":
			m.done = true
			return m, tea.Quit
		case "esc", "ctrl+c", "q":
			m.aborted = true
			m.toggle.SetOn(false)
			return m, tea.Quit
		case "left", "h", "n", "N":
			m.toggle.SetOn(false)
		case "right", "l", "y", "Y":
			m.toggle.SetOn(true)
		case " ", "space", "tab", "t":
			m.toggle.Toggle()
		default:
			// Invalid keys used to be silent on this card
			// (NEXT23 live: z, nothing changed, nothing
			// said). Name the keys; state stays as drawn.
			m.note = "key " + msg.String() + ": no action here — y/n or space toggles, enter confirms (OFF is the safe default), esc/q aborts"
			return m, nil
		}
		m.note = ""
		if m.toggle.NeedsTick() && !m.ticking {
			m.ticking = true
			return m, animTickCmd()
		}
		return m, nil
	}
	return m, nil
}

// View renders the prompt, or the one-line final state once
// answered/aborted (what stays in the scrollback).
func (m autoApproveModel) View() tea.View {
	switch {
	case m.aborted:
		return tea.NewView("○ Auto-approve prompt aborted — OFF, ask per gate")
	case m.done && m.toggle.On():
		return tea.NewView("● AUTO-APPROVE ON — this run only, audited; scope/destructive/rate guards unchanged; never saved")
	case m.done:
		return tea.NewView("○ Auto-approve OFF — ask per gate (default)")
	}
	body := m.toggle.Render(m.width)
	if m.note != "" {
		body += "\n  " + truncate(m.note, m.width-2)
	}
	v := tea.NewView(body)
	v.MouseMode = tea.MouseModeCellMotion
	return v
}

// runAutoApproveToggle runs the animated prompt and returns
// the per-run choice. Abort is an error with OFF, matching
// the old confirm's contract with its caller.
func runAutoApproveToggle(prefs MotionPrefs) (bool, error) {
	if !IsTTY() {
		return false, fmt.Errorf("auto-approve prompt needs a terminal (stdout is not a TTY) — staying OFF")
	}
	final, err := tea.NewProgram(WrapObserver(newAutoApproveModel(prefs)), ProgramOptions()...).Run()
	if err != nil {
		return false, err
	}
	m, ok := UnwrapObserver(final).(autoApproveModel)
	if !ok || m.aborted {
		return false, fmt.Errorf("auto-approve prompt aborted — nothing auto-approved")
	}
	return m.toggle.On(), nil
}
