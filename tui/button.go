// P2 real button component + DialogLayout/DialogFooter
// (cred-lane DESIGN.md §7.3): buttons are real components with
// visible states, not text rows the user hopes are clickable.
// A button has four states — focused / hovered / disabled /
// loading (spinner in the button) — plus its idle state, and
// every state renders distinctly. DialogLayout is
// header/body/footer with an inset body and a raised footer
// band; DialogFooter holds primary/secondary action groups with
// disabled states, hover states, and key hints resolved from
// the keymap registry (P5), never hardcoded twice.
package tui

import (
	"strconv"
	"strings"

	"charm.land/bubbles/v2/spinner"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// ButtonState is a button's visual state. Precedence at render
// time is Disabled > Loading > Focused > Hovered > Normal: a
// disabled button never looks focused, and a loading button
// shows its spinner even when focused.
type ButtonState int

const (
	// ButtonNormal is the idle button: "[ Label ]".
	ButtonNormal ButtonState = iota
	// ButtonFocused is the keyboard-focused button (reverse video).
	ButtonFocused
	// ButtonHovered is the button under the mouse (action colour, underlined).
	ButtonHovered
	// ButtonDisabled is a button that cannot act; its reason is
	// shown inline, never hidden.
	ButtonDisabled
	// ButtonLoading is a button running an async action; it
	// shows a spinner in place of the brackets.
	ButtonLoading
)

// String names the state (used in tests and diagnostics).
func (s ButtonState) String() string {
	switch s {
	case ButtonNormal:
		return "normal"
	case ButtonFocused:
		return "focused"
	case ButtonHovered:
		return "hovered"
	case ButtonDisabled:
		return "disabled"
	case ButtonLoading:
		return "loading"
	default:
		return "unknown"
	}
}

// Button is one real button: a label, an action id the owner
// dispatches on, a state, and an optional key hint (resolved
// from the keymap registry by DialogFooter).
type Button struct {
	Label          string
	Action         string
	State          ButtonState
	DisabledReason string
	Hint           string
	spin           spinner.Model
}

// NewButton returns an idle button.
func NewButton(label, action string) Button {
	return Button{
		Label:  label,
		Action: action,
		State:  ButtonNormal,
		spin:   spinner.New(spinner.WithSpinner(spinner.MiniDot)),
	}
}

// SetLoading switches the loading state. It returns the spinner
// tick command when loading starts so the spinner animates.
func (b *Button) SetLoading(loading bool) tea.Cmd {
	if loading {
		b.State = ButtonLoading
		return b.spin.Tick
	}
	if b.State == ButtonLoading {
		b.State = ButtonNormal
	}
	return nil
}

// viewAs renders the button in the given effective state. The
// spinner frame is part of the loading render.
func (b Button) viewAs(state ButtonState) string {
	label := b.Label
	if b.Hint != "" {
		label += " " + DefaultTheme.Muted.Render(b.Hint)
	}
	switch state {
	case ButtonDisabled:
		if b.DisabledReason != "" {
			label = b.Label + ": " + b.DisabledReason
		}
		return DefaultTheme.Muted.Render("[" + label + "]")
	case ButtonLoading:
		return DefaultTheme.Muted.Render(b.spin.View() + " " + label + "…")
	case ButtonFocused:
		return DefaultTheme.ActionFocused.Render("[ " + label + " ]")
	case ButtonHovered:
		return lipgloss.NewStyle().Underline(true).Foreground(lipgloss.Color("82")).Render("[ " + label + " ]")
	default:
		return "[ " + label + " ]"
	}
}

// View renders the button in its stored state. ButtonRow
// renders with an effective state instead (focus/hover live on
// the row); use View for standalone buttons and tests.
func (b Button) View() string {
	return b.viewAs(b.State)
}

// Width is the button's rendered width in cells.
func (b Button) Width() int {
	return lipgloss.Width(b.View())
}

// Update advances the loading spinner. Other messages are
// ignored — keyboard/mouse handling lives on ButtonRow.
func (b Button) Update(msg tea.Msg) (Button, tea.Cmd) {
	if b.State != ButtonLoading {
		return b, nil
	}
	switch msg := msg.(type) {
	case spinner.TickMsg:
		var cmd tea.Cmd
		b.spin, cmd = b.spin.Update(msg)
		return b, cmd
	default:
		return b, nil
	}
}

// ButtonRow is a row of buttons with one keyboard focus and one
// hover target. Focus skips disabled buttons; Enter/Space
// activates the focused button; Left/Right (and Tab/Shift+Tab)
// move the focus. Mouse clicks and motion are routed by the
// host through HandleClick/HandleMotion with row-local x.
//
// OnActivate, when set, runs when a button activates; Update
// also returns the activated action id so owners that prefer
// the return value (dialogs closing themselves) need no callback.
type ButtonRow struct {
	Buttons    []Button
	Focused    int // index of the keyboard-focused button, -1 when none
	Hovered    int // index under the mouse, -1 when none
	OnActivate func(action string) tea.Cmd
}

// NewButtonRow returns a row with focus on the first enabled
// button (or -1 when every button is disabled).
func NewButtonRow(buttons ...Button) ButtonRow {
	r := ButtonRow{Buttons: buttons, Focused: -1, Hovered: -1}
	r.Focused = r.firstEnabled(0)
	return r
}

// firstEnabled returns the first enabled index at or after from
// (wrapping once), or -1 when no button is enabled.
func (r ButtonRow) firstEnabled(from int) int {
	n := len(r.Buttons)
	if n == 0 {
		return -1
	}
	for i := 0; i < n; i++ {
		j := (from + i) % n
		if r.Buttons[j].State != ButtonDisabled {
			return j
		}
	}
	return -1
}

// lastEnabled returns the last enabled index at or before from
// (wrapping once), or -1 when no button is enabled.
func (r ButtonRow) lastEnabled(from int) int {
	n := len(r.Buttons)
	if n == 0 {
		return -1
	}
	for i := 0; i < n; i++ {
		j := (from - i + n*2) % n
		if r.Buttons[j].State != ButtonDisabled {
			return j
		}
	}
	return -1
}

// FocusedButton returns the focused button, if any is focused
// and enabled.
func (r ButtonRow) FocusedButton() (Button, bool) {
	if r.Focused < 0 || r.Focused >= len(r.Buttons) {
		return Button{}, false
	}
	b := r.Buttons[r.Focused]
	if b.State == ButtonDisabled {
		return Button{}, false
	}
	return b, true
}

// effectiveState is the state a button renders in: the row's
// focus/hover override the stored idle state, while Disabled
// and Loading (stored on the button) always win.
func (r ButtonRow) effectiveState(i int) ButtonState {
	b := r.Buttons[i]
	switch b.State {
	case ButtonDisabled, ButtonLoading:
		return b.State
	}
	if i == r.Focused {
		return ButtonFocused
	}
	if i == r.Hovered {
		return ButtonHovered
	}
	return ButtonNormal
}

// Render returns the row as one line plus each button's rect
// (row-local: X is the cell offset in the line, Y is always 0,
// Width is the rendered button width). The gap between buttons
// is two spaces.
func (r ButtonRow) Render() (string, []Rect) {
	var parts []string
	rects := make([]Rect, len(r.Buttons))
	x := 0
	for i, b := range r.Buttons {
		rendered := b.viewAs(r.effectiveState(i))
		rects[i] = Rect{X: x, Y: 0, Width: lipgloss.Width(rendered), Height: 1}
		parts = append(parts, rendered)
		x += lipgloss.Width(rendered) + 2
	}
	return strings.Join(parts, "  "), rects
}

// View renders the row (rects discarded — use Render when the
// host routes mouse clicks).
func (r ButtonRow) View() string {
	s, _ := r.Render()
	return s
}

// Update handles focus movement, activation, and spinner ticks.
// It returns the updated row, the activated action id ("" when
// nothing activated), and any command.
func (r ButtonRow) Update(msg tea.Msg) (ButtonRow, string, tea.Cmd) {
	switch m := msg.(type) {
	case tea.KeyPressMsg:
		switch m.String() {
		case "right", "tab":
			if next := r.firstEnabled(r.Focused + 1); next >= 0 {
				r.Focused = next
			}
			return r, "", nil
		case "left", "shift+tab":
			if prev := r.lastEnabled(r.Focused - 1); prev >= 0 {
				r.Focused = prev
			}
			return r, "", nil
		case "enter", " ", "space":
			if b, ok := r.FocusedButton(); ok {
				if r.OnActivate != nil {
					return r, b.Action, r.OnActivate(b.Action)
				}
				return r, b.Action, nil
			}
			return r, "", nil
		}
	case spinner.TickMsg:
		var cmds []tea.Cmd
		for i, b := range r.Buttons {
			nb, cmd := b.Update(m)
			r.Buttons[i] = nb
			if cmd != nil {
				cmds = append(cmds, cmd)
			}
		}
		return r, "", tea.Batch(cmds...)
	}
	return r, "", nil
}

// HandleClick activates the button containing row-local x.
// It returns the updated row, the action id ("" when the click
// hit no enabled button), and the activation command. A click
// on a disabled or loading button does nothing.
func (r ButtonRow) HandleClick(x int) (ButtonRow, string, tea.Cmd) {
	_, rects := r.Render()
	for i, rc := range rects {
		if x >= rc.X && x < rc.X+rc.Width {
			b := r.Buttons[i]
			if b.State == ButtonDisabled || b.State == ButtonLoading {
				return r, "", nil
			}
			r.Focused = i
			if r.OnActivate != nil {
				return r, b.Action, r.OnActivate(b.Action)
			}
			return r, b.Action, nil
		}
	}
	return r, "", nil
}

// HandleMotion updates the hover target for row-local x (-1
// when the pointer is over no button).
func (r *ButtonRow) HandleMotion(x int) {
	_, rects := r.Render()
	r.Hovered = -1
	for i, rc := range rects {
		if x >= rc.X && x < rc.X+rc.Width {
			if r.Buttons[i].State != ButtonDisabled {
				r.Hovered = i
			}
			return
		}
	}
}

// DialogFooter is a dialog's footer: a primary action group
// (left) and a secondary action group (right), with key hints
// resolved from the keymap registry. HintCommands maps a
// button's Action id to the keymap command whose key is shown
// as the button's hint (e.g. "close" -> dialog.close -> "esc").
type DialogFooter struct {
	Primary      ButtonRow
	Secondary    ButtonRow
	Keymap       *Keymap
	HintCommands map[string]CommandID
	// FocusSecondary is the ONE focus-tracking bit for the
	// whole footer (NEXT151 gate fix): exactly one row owns
	// keyboard focus at a time. false = Primary row focused
	// (the default for credentials/AI/help dialogs), true =
	// Secondary row focused (the gate dialog's Deny button).
	// Enter/space activate ONLY the focused row — before
	// NEXT151 enter went to both rows and Primary won, so
	// focus-Deny + enter still approved.
	FocusSecondary bool
}

// FocusedButton returns the footer's one keyboard-focused
// button: the focused row's focused button. A footer with an
// empty Primary row focuses its Secondary row.
func (f DialogFooter) FocusedButton() (Button, bool) {
	if f.FocusSecondary || len(f.Primary.Buttons) == 0 {
		return f.Secondary.FocusedButton()
	}
	return f.Primary.FocusedButton()
}

// focusPos is one enabled button position in combined
// primary-then-secondary order, for footer navigation.
type focusPos struct {
	secondary bool
	index     int
}

func (f DialogFooter) focusPositions() []focusPos {
	var out []focusPos
	for i, b := range f.Primary.Buttons {
		if b.State != ButtonDisabled {
			out = append(out, focusPos{false, i})
		}
	}
	for i, b := range f.Secondary.Buttons {
		if b.State != ButtonDisabled {
			out = append(out, focusPos{true, i})
		}
	}
	return out
}

// setFocusPos moves the one footer focus to pos; the other
// row's focus clears so exactly one button renders focused.
func (f *DialogFooter) setFocusPos(pos focusPos) {
	f.FocusSecondary = pos.secondary
	if pos.secondary {
		f.Secondary.Focused = pos.index
		f.Primary.Focused = -1
	} else {
		f.Primary.Focused = pos.index
		f.Secondary.Focused = -1
	}
}

// FocusAction moves the footer focus to the named button
// (gate default Deny / stage-1 default No). Returns false
// when no enabled button carries that action.
func (f *DialogFooter) FocusAction(action string) bool {
	for _, pos := range f.focusPositions() {
		row := f.Primary
		if pos.secondary {
			row = f.Secondary
		}
		if row.Buttons[pos.index].Action == action {
			f.setFocusPos(pos)
			return true
		}
	}
	return false
}

// ResolveHints fills each button's Hint from the keymap via
// HintCommands. Buttons without a mapping keep the hint they
// were built with (usually "").
func (f *DialogFooter) ResolveHints() {
	if f.Keymap == nil {
		return
	}
	resolve := func(row *ButtonRow) {
		for i := range row.Buttons {
			if cmd, ok := f.HintCommands[row.Buttons[i].Action]; ok {
				row.Buttons[i].Hint = f.Keymap.Hint(cmd)
			}
		}
	}
	resolve(&f.Primary)
	resolve(&f.Secondary)
}

// Render returns the footer line plus each button's rect
// (footer-local: X is the cell offset in the line, Y is 0).
// Primary sits left, secondary right, with at least two spaces
// between them; on a narrow footer the groups simply join.
func (f DialogFooter) Render(width int) (string, []Rect) {
	// Exactly one row renders a focused button (NEXT151):
	// the unfocused row's stored focus is ignored here so a
	// freshly built footer never shows two focused buttons.
	if f.FocusSecondary || len(f.Primary.Buttons) == 0 {
		f.Primary.Focused = -1
	} else {
		f.Secondary.Focused = -1
	}
	primary, pRects := f.Primary.Render()
	secondary, sRects := f.Secondary.Render()
	var line string
	var rects []Rect
	if secondary == "" {
		line = primary
		rects = pRects
	} else if primary == "" {
		line = secondary
		rects = sRects
	} else {
		gap := width - lipgloss.Width(primary) - lipgloss.Width(secondary)
		if gap < 2 {
			gap = 2
		}
		line = primary + strings.Repeat(" ", gap) + secondary
		rects = append(rects, pRects...)
		offset := lipgloss.Width(primary) + gap
		for _, rc := range sRects {
			rc.X += offset
			rects = append(rects, rc)
		}
	}
	return line, rects
}

// Update routes a message to the footer and returns the
// activated action id ("" when nothing activated).
//
// NEXT151: keyboard focus is ONE position across both rows.
// left/right/tab/shift+tab move that single focus in combined
// primary-then-secondary order (clamped, no wrap — matching
// ButtonRow); enter/space activate ONLY the focused row.
// Before this, enter went to both rows and Primary won, so a
// user who navigated to Deny and pressed enter still
// approved. Spinner ticks still reach both rows (animation,
// never activation).
func (f DialogFooter) Update(msg tea.Msg) (DialogFooter, string, tea.Cmd) {
	if m, ok := msg.(tea.KeyPressMsg); ok {
		switch m.String() {
		case "right", "tab", "left", "shift+tab":
			positions := f.focusPositions()
			if len(positions) == 0 {
				return f, "", nil
			}
			cur := 0
			for i, pos := range positions {
				row := f.Primary
				if pos.secondary {
					row = f.Secondary
				}
				if pos.secondary == f.FocusSecondary && pos.index == row.Focused {
					cur = i
					break
				}
				if f.FocusSecondary && pos.secondary {
					cur = i
				}
			}
			next := cur
			if m.String() == "right" || m.String() == "tab" {
				if cur+1 < len(positions) {
					next = cur + 1
				}
			} else if cur-1 >= 0 {
				next = cur - 1
			}
			f.setFocusPos(positions[next])
			return f, "", nil
		case "enter", " ", "space":
			if f.FocusSecondary || len(f.Primary.Buttons) == 0 {
				row, act, cmd := f.Secondary.Update(msg)
				f.Secondary = row
				return f, act, cmd
			}
			row, act, cmd := f.Primary.Update(msg)
			f.Primary = row
			return f, act, cmd
		}
		return f, "", nil
	}
	var cmds []tea.Cmd
	row, _, cmd := f.Primary.Update(msg)
	f.Primary = row
	if cmd != nil {
		cmds = append(cmds, cmd)
	}
	row, _, cmd = f.Secondary.Update(msg)
	f.Secondary = row
	if cmd != nil {
		cmds = append(cmds, cmd)
	}
	return f, "", tea.Batch(cmds...)
}

// DialogLayoutGeometry is the rendered dialog's geometry, for
// mouse routing: the footer buttons line and every button's
// rect, all in box-local cells (0,0 = the box's top-left
// border cell).
type DialogLayoutGeometry struct {
	FooterRow int // 0-indexed line of the footer buttons, -1 when no footer
	Buttons   []Rect
	Width     int
	Height    int
}

// DialogLayout is header/body/footer for a dialog (DESIGN.md
// §7.3 P2): a bold title, an inset body (2-space inset, long
// lines wrapped, never truncated), and a raised footer band
// (a distinct background strip carrying the footer buttons).
//
// Scroll (Batch 10, B4 follow-up) is the body's scroll offset
// in lines: pgup/pgdn (and ScrollUp/ScrollDown) move a window
// over the body instead of truncating it with a "… N more"
// note. A dialog taller than the terminal keeps its header
// and footer visible and scrolls the body — the footer (Close
// / primary action) is never the part that gets cut, and no
// body line is unreachable.
type DialogLayout struct {
	Title  string
	Body   []string
	Footer DialogFooter
	Scroll int
}

// ScrollUp moves the body window one line up (clamped at 0).
func (l *DialogLayout) ScrollUp() {
	if l.Scroll > 0 {
		l.Scroll--
	}
}

// ScrollDown moves the body window one line down. The upper
// bound depends on the visible height, so Render clamps it;
// this only steps, never overshoots by more than Render
// allows (Render clamps on the next frame).
func (l *DialogLayout) ScrollDown() { l.Scroll++ }

// MaxScroll returns the largest scroll offset for a body of
// the given fitted length at the given visible height.
func MaxScroll(bodyLen, visible int) int {
	if m := bodyLen - visible; m > 0 {
		return m
	}
	return 0
}

// Render renders the dialog box at the given outer width
// (including its border) and max outer height (0 = unbounded),
// and returns the box plus its geometry. The box is exactly
// width columns wide. When maxHeight bounds the box, body
// lines are dropped from the bottom (with a "… N more lines"
// note) so the header and the footer band stay visible — a
// dialog must never hide its own Close button.
func (l DialogLayout) Render(width, maxHeight int) (string, DialogLayoutGeometry) {
	if width < 10 {
		width = 10
	}
	innerW := width - 2
	geom := DialogLayoutGeometry{FooterRow: -1, Width: width}
	body := fitLines(l.Body, innerW-2)
	footerLine, footerRects := l.Footer.Render(innerW - 2)
	// Fixed chrome: title + divider + divider + footer band +
	// top/bottom border = 6 lines when a footer exists, 4 without.
	fixed := 4
	if footerLine != "" {
		fixed = 6
	}
	if maxHeight > 0 && len(body)+fixed > maxHeight {
		// Batch 10: scroll instead of only truncating — the
		// window starts at Scroll (clamped), and the note
		// reports the window so the user knows more lines
		// exist above/below. The note is part of the capped
		// height, so its own wrap is counted: iterate from
		// the final note text (its length depends on the
		// window) until the visible count is stable, so the
		// box is exactly maxHeight lines.
		visible := maxHeight - fixed - 1
		if visible < 1 {
			visible = 1
		}
		var shown []string
		var noteLines []string
		for iter := 0; iter < 3; iter++ {
			if l.Scroll > MaxScroll(len(body), visible) {
				l.Scroll = MaxScroll(len(body), visible)
			}
			if l.Scroll < 0 {
				l.Scroll = 0
			}
			end := l.Scroll + visible
			if end > len(body) {
				end = len(body)
			}
			shown = body[l.Scroll:end]
			dropped := len(body) - len(shown)
			note := "… " + strconv.Itoa(dropped) + " more line(s) — ↑↓/pgup/pgdn to scroll, line " +
				strconv.Itoa(l.Scroll+1) + "–" + strconv.Itoa(end) + " of " + strconv.Itoa(len(body))
			noteLines = fitLines([]string{note}, innerW-2)
			want := maxHeight - fixed - len(noteLines)
			if want < 1 {
				want = 1
			}
			if want == visible {
				break
			}
			visible = want
		}
		body = append(shown, noteLines...)
	}
	var lines []string
	lines = append(lines, DefaultTheme.DialogTitle.Render(truncate(l.Title, innerW)))
	lines = append(lines, DefaultTheme.Muted.Render(strings.Repeat("─", innerW)))
	for _, ln := range body {
		if strings.TrimSpace(stripANSI(ln)) == "" {
			// Blank rows carry no indent spaces (spacing
			// scale: a padded blank reads as a dirty gutter
			// and breaks golden width checks).
			lines = append(lines, "")
			continue
		}
		lines = append(lines, "  "+ln)
	}
	if footerLine != "" {
		lines = append(lines, DefaultTheme.Muted.Render(strings.Repeat("─", innerW)))
		// Box-relative row: +1 for the top border the lipgloss
		// box adds around these lines.
		geom.FooterRow = len(lines) + 1
		// The band spans the full inner width: Width(innerW)
		// with 1-cell side padding leaves innerW-2 for the
		// footer text, which is what Footer.Render laid out.
		band := DefaultTheme.FooterBand.Width(innerW).Padding(0, 1).Render(footerLine)
		lines = append(lines, band)
		for _, rc := range footerRects {
			// Footer rects are relative to the footer content
			// area: +1 for the border, +1 for the band padding.
			rc.X += 2
			rc.Y = geom.FooterRow
			geom.Buttons = append(geom.Buttons, rc)
		}
	}
	box := lipgloss.NewStyle().
		Border(lipgloss.RoundedBorder()).
		BorderForeground(lipgloss.Color("238")).
		Width(width).
		Render(strings.Join(lines, "\n"))
	geom.Height = len(strings.Split(box, "\n"))
	return box, geom
}
