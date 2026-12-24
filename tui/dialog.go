// P1 dialog stack (cred-lane DESIGN.md §7.3): one host for every
// popup. The root model holds a []Dialog stack; Update routes
// messages to the top dialog; View renders the base + stacked
// dialogs. Sizes medium 60 / large 88 / xlarge 116, responsive
// to the terminal width. Dimmed backdrop + click-outside-to-close
// with the text-selection guard (see the limitation note on
// dialogPress), an esc/ctrl+c modal keymap layer, and focus
// save/restore on close.
package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"
)

// DialogSize is a dialog width in columns (DESIGN.md §7.3 P1).
type DialogSize int

const (
	// DialogMedium is the 60-column dialog (help, confirmations).
	DialogMedium DialogSize = 60
	// DialogLarge is the 88-column dialog (credentials popup, §7.5).
	DialogLarge DialogSize = 88
	// DialogXLarge is the 116-column dialog (gate card, wide tables).
	DialogXLarge DialogSize = 116
)

// Rect is a dialog's placed bounds in terminal cells
// (0-based, top-left origin). Click routing compares mouse
// coordinates against it.
type Rect struct {
	X, Y, Width, Height int
}

// Contains reports whether the terminal cell (x, y) lies inside
// the rect.
func (r Rect) Contains(x, y int) bool {
	return x >= r.X && x < r.X+r.Width && y >= r.Y && y < r.Y+r.Height
}

// Dialog is one popup on the stack. Later batches build their
// dialogs (credentials popup, gate card, Keys screen) on this
// interface; the stack never knows what a dialog contains.
//
// Update convention: returning a nil Dialog means "close me" —
// the stack pops the dialog immediately and reports it as
// closed (with the saved focus). A dialog that closes
// asynchronously returns CloseDialogCmd instead, which delivers
// a DialogCloseMsg the stack handles the same way.
type Dialog interface {
	// Title is the dialog's header (also the close-announcement text).
	Title() string
	// Size is the dialog's width class; the stack clamps it to
	// the terminal width.
	Size() DialogSize
	// Dismissible reports whether esc/ctrl+c may close the
	// dialog. A gate card (Batch 7) returns false: a gate must
	// be decided, not dismissed.
	Dismissible() bool
	// CloseOnClickOutside reports whether a click outside the
	// dialog closes it (only consulted when Dismissible).
	CloseOnClickOutside() bool
	// Update handles a message routed to the top dialog.
	Update(msg tea.Msg) (Dialog, tea.Cmd)
	// View renders the dialog box at the given box width
	// (including its border) and max box height. A height of 0
	// means unbounded. When the content would exceed height,
	// the dialog truncates its BODY and keeps the header and
	// footer visible — the footer (Close / primary action) is
	// never the part that gets cut.
	View(width, height int) string
	// HandleClick handles a mouse click at dialog-local
	// coordinates (0,0 = the box's top-left border cell).
	// Returning a nil Dialog closes the dialog. handled=false
	// means the click hit no control.
	HandleClick(x, y int) (Dialog, tea.Cmd, bool)
	// HandleMotion handles mouse motion at dialog-local
	// coordinates (hover states). It is called on every motion
	// event while the dialog is on top.
	HandleMotion(x, y int) (Dialog, tea.Cmd)
	// OnClose runs when the dialog leaves the stack (esc,
	// click-outside, or self-close). It may return a command.
	OnClose() tea.Cmd
}

// dialogNeedsSpinner reports whether the top dialog has a
// loading animation that needs the live screen's spinner tick
// (credential/AI test, keys row test, tool install, manual run).
// Idle dialogs return false so the finished screen can stop
// ticking instead of rendering forever.
func dialogNeedsSpinner(d Dialog) bool {
	if d == nil {
		return false
	}
	if h, ok := d.(interface{ NeedsSpinner() bool }); ok {
		return h.NeedsSpinner()
	}
	return false
}

// DialogCloseMsg asks the stack to close the top dialog. It is
// what CloseDialogCmd delivers; dialogs that close
// asynchronously return that command from Update.
type DialogCloseMsg struct{}

// CloseDialogCmd returns a command that closes the top dialog
// on the stack.
func CloseDialogCmd() tea.Cmd {
	return func() tea.Msg { return DialogCloseMsg{} }
}

// dialogPress records a mouse press outside the top dialog while
// the stack waits for the release to decide whether the gesture
// was a click (close) or a drag (text selection — do not close).
//
// LIMITATION (recorded per DESIGN.md §7.3 P1): Bubble Tea
// v2.1.2 exposes no text-selection event and no press event —
// a press arrives as MouseClickMsg and a release as
// MouseReleaseMsg, and a drag as MouseMotionMsg with the button
// held. The guard is therefore an approximation: a press
// outside the dialog arms the close, any motion with the button
// held between press and release disarms it (the user was
// dragging, most likely selecting text), and a release with no
// intervening motion closes. A drag that starts inside the
// dialog and ends outside it, and a press/release pair with no
// motion that the terminal meant as selection, are both
// misclassified — the first closes a dialog the user may have
// wanted open, the second is indistinguishable from a click
// at this layer. Pressing `m` (mouse off) restores native
// selection/copy-paste as before.
type dialogPress struct {
	x, y    int
	dragged bool
}

// DialogStack is the []Dialog host. It is deliberately free of
// any LiveModel knowledge: the host pushes dialogs with a saved
// focus value (any) and gets it back when the dialog closes, so
// focus save/restore stays the host's business.
type DialogStack struct {
	dialogs []Dialog
	saved   []any
	press   *dialogPress
	width   int
	height  int
}

// NewDialogStack returns an empty stack sized for the default
// 120x40 geometry until the host forwards a WindowSizeMsg.
func NewDialogStack() DialogStack {
	return DialogStack{width: defaultWidth, height: defaultHeight}
}

// SetSize records the terminal size the stack lays dialogs out
// in. The host forwards every WindowSizeMsg here (Render also
// records the size it was given).
func (s *DialogStack) SetSize(width, height int) {
	if width > 0 {
		s.width = width
	}
	if height > 0 {
		s.height = height
	}
}

// Len returns the number of open dialogs.
func (s *DialogStack) Len() int { return len(s.dialogs) }

// IsEmpty reports whether no dialog is open.
func (s *DialogStack) IsEmpty() bool { return len(s.dialogs) == 0 }

// Top returns the top dialog, or nil when the stack is empty.
func (s *DialogStack) Top() Dialog {
	if len(s.dialogs) == 0 {
		return nil
	}
	return s.dialogs[len(s.dialogs)-1]
}

// Push opens a dialog, remembering savedFocus for the host to
// restore when the dialog closes.
func (s *DialogStack) Push(d Dialog, savedFocus any) {
	s.dialogs = append(s.dialogs, d)
	s.saved = append(s.saved, savedFocus)
	s.press = nil
}

// Pop closes the top dialog and returns it with the focus value
// Push saved for it. ok is false when the stack is empty.
func (s *DialogStack) Pop() (Dialog, any, bool) {
	if len(s.dialogs) == 0 {
		return nil, nil, false
	}
	i := len(s.dialogs) - 1
	d, saved := s.dialogs[i], s.saved[i]
	s.dialogs = s.dialogs[:i]
	s.saved = s.saved[:i]
	s.press = nil
	return d, saved, true
}

// Replace swaps the top dialog for a new one, keeping the saved
// focus of the replaced dialog. It returns the replaced dialog.
func (s *DialogStack) Replace(d Dialog) (Dialog, bool) {
	old, saved, ok := s.Pop()
	if !ok {
		s.Push(d, nil)
		return nil, false
	}
	s.Push(d, saved)
	return old, true
}

// Clear closes every dialog and returns them top-first.
func (s *DialogStack) Clear() []Dialog {
	var out []Dialog
	for len(s.dialogs) > 0 {
		d, _, _ := s.Pop()
		out = append(out, d)
	}
	return out
}

// DialogWidth clamps a size class to the terminal width: at most
// the size, at most width-4 (a 2-cell margin each side), and
// never below 10 columns on a degenerate terminal.
func DialogWidth(size DialogSize, termWidth int) int {
	w := int(size)
	if avail := termWidth - 4; avail < w {
		w = avail
	}
	if w < 20 {
		w = termWidth - 2
	}
	if w < 10 {
		w = termWidth
	}
	if w < 1 {
		w = 1
	}
	return w
}

// Layout returns the top dialog's placed bounds at the stack's
// recorded terminal size: centered, width from DialogWidth,
// height from the rendered box capped at height-2.
func (s *DialogStack) Layout() (Rect, bool) {
	rect, _, ok := s.layoutBox()
	return rect, ok
}

// layoutBox renders the top dialog ONCE and returns its rect
// plus the rendered box, so Render does not pay a second
// full dialog View() for the same frame.
func (s *DialogStack) layoutBox() (Rect, string, bool) {
	top := s.Top()
	if top == nil {
		return Rect{}, "", false
	}
	boxW := DialogWidth(top.Size(), s.width)
	box := top.View(boxW, s.height-2)
	lines := strings.Split(strings.TrimRight(box, "\n"), "\n")
	boxH := len(lines)
	if max := s.height - 2; boxH > max {
		boxH = max
	}
	if boxH < 1 {
		boxH = 1
	}
	x := (s.width - boxW) / 2
	if x < 0 {
		x = 0
	}
	y := (s.height - boxH) / 2
	if y < 0 {
		y = 0
	}
	return Rect{X: x, Y: y, Width: boxW, Height: boxH}, box, true
}

// Update routes a message to the top dialog. It returns the
// dialog that closed (if any) with its saved focus, plus any
// command. The esc/ctrl+c modal layer runs here, before the
// dialog sees the key: a dismissible top dialog closes on
// either key and the key never leaks to the base view. A
// non-dismissible dialog receives the key itself.
func (s *DialogStack) Update(msg tea.Msg) (closed Dialog, savedFocus any, cmd tea.Cmd) {
	top := s.Top()
	if top == nil {
		return nil, nil, nil
	}
	switch m := msg.(type) {
	case DialogCloseMsg:
		d, saved, _ := s.Pop()
		if d == nil {
			return nil, nil, nil
		}
		return d, saved, d.OnClose()
	case tea.KeyPressMsg:
		key := m.String()
		// A dialog with internal esc semantics (manual panel
		// detail/mode: esc = back/cancel) claims esc via
		// HandlesEsc; the stack delivers it instead of
		// popping. ctrl+c always closes a dismissible dialog.
		claimsEsc := false
		if h, ok := top.(interface{ HandlesEsc() bool }); ok && h.HandlesEsc() {
			claimsEsc = true
		}
		if (key == "ctrl+c" || (key == "esc" && !claimsEsc)) && top.Dismissible() {
			d, saved, _ := s.Pop()
			return d, saved, d.OnClose()
		}
	}
	// Wheel: dialogs scroll on pgup/pgdown; synthesize
	// that key so every dialog scrolls with the wheel
	// instead of the host moving state behind it. A dialog
	// that implements HandlesWheel receives the raw wheel
	// message instead (audit 24 Dec 2026: the manual panel's
	// pgdn is a 10-row page jump, so one wheel tick used to
	// jump 10 rows).
	if _, ok := msg.(tea.MouseWheelMsg); ok {
		if h, ok := top.(interface{ HandlesWheel() bool }); ok && h.HandlesWheel() {
			updated, c := top.Update(msg)
			if updated == nil {
				d, saved, _ := s.Pop()
				return d, saved, d.OnClose()
			}
			s.dialogs[len(s.dialogs)-1] = updated
			return nil, nil, c
		}
	}
	if wm, ok := msg.(tea.MouseWheelMsg); ok {
		code := tea.KeyPgDown
		if wm.Button == tea.MouseWheelUp {
			code = tea.KeyPgUp
		} else if wm.Button != tea.MouseWheelDown {
			return nil, nil, nil
		}
		msg = tea.KeyPressMsg{Code: code}
	}
	updated, c := top.Update(msg)
	if updated == nil {
		d, saved, _ := s.Pop()
		return d, saved, d.OnClose()
	}
	s.dialogs[len(s.dialogs)-1] = updated
	return nil, nil, c
}

// HandleClick handles a mouse press (MouseClickMsg) at terminal
// coordinates. A press inside the top dialog goes to the
// dialog; a press outside arms the click-outside close (the
// release decides — see dialogPress). It returns a closed
// dialog only when the dialog closed itself via the click.
func (s *DialogStack) HandleClick(x, y int) (closed Dialog, savedFocus any, cmd tea.Cmd) {
	top := s.Top()
	if top == nil {
		return nil, nil, nil
	}
	rect, ok := s.Layout()
	if !ok {
		return nil, nil, nil
	}
	if rect.Contains(x, y) {
		s.press = nil
		updated, c, _ := top.HandleClick(x-rect.X, y-rect.Y)
		if updated == nil {
			d, saved, _ := s.Pop()
			return d, saved, d.OnClose()
		}
		s.dialogs[len(s.dialogs)-1] = updated
		return nil, nil, c
	}
	if top.Dismissible() && top.CloseOnClickOutside() {
		s.press = &dialogPress{x: x, y: y}
	}
	return nil, nil, nil
}

// HandleRelease handles a mouse release (MouseReleaseMsg). A
// release after an outside press with no intervening drag
// closes the top dialog; a drag disarms the close (the user
// was selecting text).
func (s *DialogStack) HandleRelease(x, y int) (closed Dialog, savedFocus any, cmd tea.Cmd) {
	if s.press == nil || s.Top() == nil {
		s.press = nil
		return nil, nil, nil
	}
	press := s.press
	s.press = nil
	if press.dragged {
		return nil, nil, nil
	}
	d, saved, _ := s.Pop()
	if d == nil {
		return nil, nil, nil
	}
	return d, saved, d.OnClose()
}

// HandleMotion handles mouse motion at terminal coordinates: it
// arms the selection guard (motion with the button held after
// an outside press = a drag, not a click) and forwards hover
// to the top dialog when the pointer is inside it.
func (s *DialogStack) HandleMotion(x, y int, button tea.MouseButton) tea.Cmd {
	if s.press != nil && button != tea.MouseNone && (x != s.press.x || y != s.press.y) {
		s.press.dragged = true
	}
	top := s.Top()
	if top == nil {
		return nil
	}
	rect, ok := s.Layout()
	if !ok || !rect.Contains(x, y) {
		return nil
	}
	updated, cmd := top.HandleMotion(x-rect.X, y-rect.Y)
	if updated != nil {
		s.dialogs[len(s.dialogs)-1] = updated
	}
	return cmd
}

// Render overlays the top dialog on the base view: the base is
// dimmed (the backdrop), the dialog box is centered on top.
// With no dialog open it returns the base unchanged, so the
// 3-column live view renders exactly as before.
func (s *DialogStack) Render(base string, width, height int) string {
	if s.IsEmpty() {
		return base
	}
	s.SetSize(width, height)
	rect, box, ok := s.layoutBox()
	if !ok {
		return base
	}
	boxLines := strings.Split(strings.TrimRight(box, "\n"), "\n")
	if len(boxLines) > rect.Height {
		boxLines = boxLines[:rect.Height]
	}
	return overlayAt(base, boxLines, rect.X, rect.Y, width, height)
}

// overlayAt splices block lines into base lines at (x, y): the
// block keeps its own styling, the base around it is dimmed
// (the backdrop). Lines are handled as runes so ANSI-styled
// block lines splice on visible width.
func overlayAt(base string, block []string, x, y, width, height int) string {
	baseLines := strings.Split(base, "\n")
	for len(baseLines) < height {
		baseLines = append(baseLines, "")
	}
	if len(baseLines) > height {
		baseLines = baseLines[:height]
	}
	// Pad block lines to the block's own width so a short line
	// never leaves an undimmed hole inside the dialog box.
	blockW := 0
	for _, ln := range block {
		if w := lipgloss.Width(ln); w > blockW {
			blockW = w
		}
	}
	padded := make([]string, len(block))
	for i, ln := range block {
		if w := lipgloss.Width(ln); w < blockW {
			ln += strings.Repeat(" ", blockW-w)
		}
		padded[i] = ln
	}
	block = padded
	out := make([]string, 0, len(baseLines))
	for i, ln := range baseLines {
		plain := []rune(stripANSI(ln))
		if lipgloss.Width(string(plain)) < width {
			plain = append(plain, []rune(strings.Repeat(" ", width-lipgloss.Width(string(plain))))...)
		}
		bi := i - y
		if bi < 0 || bi >= len(block) {
			out = append(out, DefaultTheme.Backdrop.Render(string(plain)))
			continue
		}
		overlay := block[bi]
		ow := lipgloss.Width(overlay)
		if x+ow > width {
			ow = width - x
			if ow < 0 {
				ow = 0
			}
		}
		var left, right []rune
		if x < len(plain) {
			left = plain[:x]
		} else {
			left = plain
		}
		if end := x + ow; end < len(plain) {
			right = plain[end:]
		}
		out = append(out, dimPart(left)+overlay+dimPart(right))
	}
	return strings.Join(out, "\n")
}

// dimPart renders a run of base-view cells dimmed, skipping the
// style entirely for an empty run (lipgloss renders "" as "").
func dimPart(runes []rune) string {
	if len(runes) == 0 {
		return ""
	}
	return DefaultTheme.Backdrop.Render(string(runes))
}
