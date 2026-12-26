// Help dialog (Batch 4, cred-lane DESIGN.md §7.4 step 2): the
// existing `?` help modal, migrated onto the P1 dialog stack
// with identical behaviour — same title, same content
// (helpLines, verbatim), `?`/esc close, no other key leaks
// through while it is open. The only differences are the ones
// the stack buys: a real Close button (keyboard + mouse), a
// dimmed backdrop, and click-outside-to-close.
package tui

import (
	"strings"

	tea "charm.land/bubbletea/v2"
)

// HelpDialog is the `?` help view as a Dialog. It is the
// stack's proof dialog (DESIGN.md §7.4 step 2): if this dialog
// behaves exactly like the old modal overlay, the stack works
// and later dialogs (credentials popup, gate card) can build
// on it.
type HelpDialog struct {
	footer    DialogFooter
	lastWidth int
	geom      DialogLayoutGeometry
	scroll    int // Batch 10: body scroll offset (pgup/pgdn)
	note      string
}

// NewHelpDialog builds the help dialog. The Close button's hint
// comes from the keymap registry (dialog.close → "esc"), never
// from a hardcoded string.
func NewHelpDialog(km *Keymap) *HelpDialog {
	closeBtn := NewButton("Close", "close")
	if km != nil {
		closeBtn.Hint = km.Hint(CmdDialogClose)
	}
	return &HelpDialog{
		footer: DialogFooter{
			Primary: NewButtonRow(closeBtn),
		},
	}
}

// Title is the help title the old overlay showed.
func (d *HelpDialog) Title() string {
	if d.note != "" {
		return "help — " + d.note
	}
	return "help — ? to close"
}

// Size is the medium (60-column) dialog.
func (d *HelpDialog) Size() DialogSize { return DialogMedium }

// Dismissible reports true: esc/ctrl+c close help.
func (d *HelpDialog) Dismissible() bool { return true }

// CloseOnClickOutside reports true: a click outside closes help.
func (d *HelpDialog) CloseOnClickOutside() bool { return true }

// Update handles keys: "?" closes (as before), Tab/Shift+Tab
// and Left/Right move the button focus, Enter activates Close.
// esc/ctrl+c never reach here — the stack's modal layer closes
// the dialog first.
func (d *HelpDialog) Update(msg tea.Msg) (Dialog, tea.Cmd) {
	switch m := msg.(type) {
	case tea.KeyPressMsg:
		switch m.String() {
		case "?":
			return nil, nil
		case "pgup":
			// Batch 10: true dialog scrolling — pgup/pgdn
			// move the body window; the footer stays put.
			if d.scroll > 0 {
				d.scroll--
				d.note = ""
			} else {
				d.note = "pgup: already at the top — pgdn scrolls, esc/? closes"
			}
			return d, nil
		case "pgdn", "pgdown":
			d.scroll++
			d.note = ""
			return d, nil
		case "left", "right", "tab", "shift+tab", "enter", " ", "space":
			footer, activated, cmd := d.footer.Update(m)
			d.footer = footer
			if activated == "close" {
				return nil, nil
			}
			return d, cmd
		}
		// Other keys were silent inside help (NEXT19 live).
		d.note = "key " + m.String() + ": help is pgup/pgdn scroll, esc/?/enter closes"
		return d, nil
	}
	// Spinner ticks (none of this dialog's buttons load, but
	// the footer forwards them so a future loading button
	// would animate) and anything else: no-op.
	footer, activated, cmd := d.footer.Update(msg)
	d.footer = footer
	if activated == "close" {
		return nil, nil
	}
	return d, cmd
}

// helpDialogMarkdown builds the help document from helpLines
// (lane B): sections become headings, each "key — action"
// row a list item with the key as a code span. helpLines
// stays the single wording source; only rendering changes.
func helpDialogMarkdown() string {
	var d mdDoc
	for _, ln := range helpLines() {
		trim := strings.TrimSpace(ln)
		if trim == "" {
			d.blank()
			continue
		}
		if !strings.HasPrefix(ln, "  ") && strings.HasSuffix(trim, ":") {
			d.h2(trim)
			continue
		}
		if key, desc, ok := strings.Cut(trim, " — "); ok && len([]rune(key)) <= 24 {
			d.itemMD(mdCodeSpan(key) + " — " + mdEscape(desc))
			continue
		}
		d.para(trim)
	}
	return d.String()
}

// View renders the dialog box at the given box width and max
// box height: the help title, the markdown help body
// (wrapped, never truncated — capped with a "… more" note
// instead), and the raised footer band with the Close button.
func (d *HelpDialog) View(width, height int) string {
	d.lastWidth = width
	body := MarkdownDialogLines(helpDialogMarkdown(), width)
	if height > 0 {
		if max := MaxScroll(len(body), height-7); d.scroll > max {
			d.scroll = max
		}
	}
	if d.scroll < 0 {
		d.scroll = 0
	}
	layout := DialogLayout{
		Title:  d.Title(),
		Body:   body,
		Footer: d.footer,
		Scroll: d.scroll,
	}
	box, geom := layout.Render(width, height)
	d.geom = geom
	return box
}

// HandleClick activates the Close button when the click lands
// on it (dialog-local coordinates). Any other click inside the
// dialog is a no-op (handled, so the stack does not treat it
// as an outside click).
func (d *HelpDialog) HandleClick(x, y int) (Dialog, tea.Cmd, bool) {
	if d.geom.FooterRow < 0 {
		return d, nil, true
	}
	if y != d.geom.FooterRow {
		return d, nil, true
	}
	row, action, cmd := d.footer.Primary.HandleClick(x - 2)
	d.footer.Primary = row
	if action == "close" {
		return nil, nil, true
	}
	_ = cmd
	return d, nil, true
}

// HandleMotion updates the Close button's hover state when the
// pointer is over the footer line.
func (d *HelpDialog) HandleMotion(x, y int) (Dialog, tea.Cmd) {
	if d.geom.FooterRow >= 0 && y == d.geom.FooterRow {
		d.footer.Primary.HandleMotion(x - 2)
	} else {
		d.footer.Primary.HandleMotion(-1)
	}
	return d, nil
}

// OnClose runs when help leaves the stack; there is nothing to
// clean up.
func (d *HelpDialog) OnClose() tea.Cmd { return nil }
