// Credentials popup (cred-lane Phase 2, Batch 5; DESIGN.md
// §3.3, §7.5).
//
// A large (88-col) dialog on the B4 stack, opened from a Keys
// screen row (or from a pre-flight toast's "Open keys" action,
// via the Keys screen). Header: provider name + what the key
// unlocks (one line, §1). Body: the signup link as a
// full-width selectable row (`o` opens it in the browser; the
// URL is shown in full, never hidden behind "click here" — the
// TUI never fetches the page itself). Below it a masked paste
// field with a show/hide toggle and a LIVE SHAPE HINT that
// turns green when the pasted value matches the shape — shape
// only, never validity. Footer (B4 P2): primary Test & save
// (loading spinner while the live validation runs, disabled
// while the field is empty or shape-invalid), secondary Cancel
// (esc). On failure the dialog STAYS OPEN, the vendor's error
// is shown inline in the feedback error role, and the pasted
// value is kept for correction. On success the dialog closes,
// the host posts a success toast with the validation detail,
// and the Keys-screen row flips to the `ok` pill. Saving goes
// through Batch 1's Store.Put path (keys.add's save-only-after-
// live-validation rule) — it is reused, not re-implemented.
//
// Two deliberate deviations from the letter of §7.5, recorded
// here so the parent can overrule them:
//   - The paste field is a masked field built on the dialog
//     itself, not a huh password input: Batch 4 left no
//     huh-in-dialog plumbing (its open question 5), and a huh
//     form needs its own tea program inside a dialog. The
//     behaviour is the same (masked, show/hide, paste by
//     typing/pasting into the focused field).
//   - `o` opens the signup link only when the signup row is
//     focused (tab cycles signup → paste → footer). If `o`
//     typed into the paste field as well, a key containing
//     the letter o could never be pasted. Clicking the signup
//     row opens it too.
package tui

import (
	"fmt"
	"strings"

	tea "charm.land/bubbletea/v2"

	"shikari/core/keys"
)

// maxPasteLen caps a pasted value (a key is never longer;
// an over-long paste truncates with a note, never drops).
const maxPasteLen = 4096

// CredentialPopup is the credentials popup as a Dialog.
type CredentialPopup struct {
	ident     keys.Identity
	store     *keys.Store
	validator KeysValidator

	// Paste fields. Single-token identities use value; pair
	// identities (censys_legacy, fofa) use idValue/secretValue.
	value       string
	idValue     string
	secretValue string
	field       int // 0 = first field, 1 = second (pair only)
	zone        int // 0 = signup row, 1 = paste field, 2 = footer

	show    bool
	rotate  bool // F3: rotate mode — keep the old value as previous_value
	errMsg  string
	noteMsg string // transient paste hint (ctrl+v without a PasteMsg, truncation)
	testing bool

	saved       bool
	savedDetail string
	savedStatus keys.Status

	footer    DialogFooter
	geom      DialogLayoutGeometry
	lastWidth int
	scroll    int // Batch 10: body scroll offset (pgup/pgdn)
	signupY   int // box-local y of the signup row in the last View
	fieldY0   int
	fieldY1   int
}

// NewCredentialPopup builds the popup for an identity. The
// paste field starts empty: a stored value is never shown back
// (even masked) in an edit field — the user pastes a fresh key.
func NewCredentialPopup(ident keys.Identity, st *keys.Store, v KeysValidator, km *Keymap) *CredentialPopup {
	p := &CredentialPopup{
		ident: ident, store: st, validator: v, zone: 1,
	}
	p.footer = DialogFooter{
		Primary:   NewButtonRow(NewButton("Test & save", "test-save")),
		Secondary: NewButtonRow(NewButton("Cancel", "cancel")),
		Keymap:    km,
		HintCommands: map[string]CommandID{
			"cancel": CmdDialogClose,
		},
	}
	p.footer.ResolveHints()
	return p
}

// Identity returns the popup's identity (tests).
func (p *CredentialPopup) Identity() keys.Identity { return p.ident }

// SetValue sets the paste field (tests drive the popup through
// this instead of keystrokes for long values).
func (p *CredentialPopup) SetValue(v string) { p.value = v }

// SetPair sets the pair fields (tests).
func (p *CredentialPopup) SetPair(id, secret string) {
	p.idValue, p.secretValue = id, secret
}

// Value returns the current paste value (tests only — the
// value never leaves the popup in production except into the
// validator and the store).
func (p *CredentialPopup) Value() string { return p.value }

// Note returns the transient paste hint, "" when none.
func (p *CredentialPopup) Note() string { return p.noteMsg }

// ErrMsg returns the inline vendor error, "" when none.
func (p *CredentialPopup) ErrMsg() string { return p.errMsg }

// IsTesting reports the loading state.
func (p *CredentialPopup) IsTesting() bool { return p.testing }

// NeedsSpinner: loading button animates on the spinner tick.
func (p *CredentialPopup) NeedsSpinner() bool { return p.testing }

// ShapeOK reports whether the pasted value matches the shape
// (shape only — never validity).
func (p *CredentialPopup) ShapeOK() bool { return ShapeMatches(p.ident.ID, p.entry()) }

// Title is the provider name (§7.5 header: name + unlocks —
// the unlocks line is body line 0, so it wraps instead of
// truncating off the dialog title).
func (p *CredentialPopup) Title() string {
	if p.rotate {
		return "Rotate " + p.ident.Name
	}
	return p.ident.Name
}

// SetRotate arms rotate mode (F3): saving keeps the old value as
// previous_value until the new one has one successful use.
func (p *CredentialPopup) SetRotate(on bool) { p.rotate = on }

// Size is the large (88-col) dialog (§7.5).
func (p *CredentialPopup) Size() DialogSize { return DialogLarge }

// Dismissible reports true: esc closes without saving.
func (p *CredentialPopup) Dismissible() bool { return true }

// CloseOnClickOutside reports true.
func (p *CredentialPopup) CloseOnClickOutside() bool { return true }

// entry builds the candidate entry from the paste fields.
func (p *CredentialPopup) entry() keys.Entry {
	if p.ident.Pair {
		return keys.Entry{ID: p.idValue, Secret: p.secretValue}
	}
	return keys.Entry{Value: p.value}
}

// mask renders a pasted value masked (• per rune), or in the
// clear when show is on.
func (p *CredentialPopup) mask(v string) string {
	if p.show {
		return v
	}
	return strings.Repeat("•", len([]rune(v)))
}

// bodyLines builds the dialog body.
func (p *CredentialPopup) bodyLines() []string {
	lines := []string{p.ident.Unlocks}
	signup := "Sign up: "
	if p.ident.SignupURL != "" {
		signup += p.ident.SignupURL
	} else {
		signup += "(no single signup page — see the unlocks line)"
	}
	if p.zone == 0 {
		signup = "▸ " + signup
	}
	lines = append(lines, signup, "")
	if p.ident.Pair {
		lines = append(lines, p.fieldLine(0, p.ident.IDLabel, p.idValue))
		lines = append(lines, p.fieldLine(1, p.ident.SecretLabel, p.secretValue))
	} else {
		lines = append(lines, p.fieldLine(0, "Key", p.value))
	}
	// Live shape hint: green when the pasted value matches
	// the shape, muted otherwise. Shape only, never validity.
	hint := ShapeHintText(p.ident.ID)
	if p.ShapeOK() {
		hint = DefaultTheme.FeedbackOK.Render(hint + " ✓")
	} else {
		hint = DefaultTheme.Muted.Render(hint)
	}
	lines = append(lines, hint)
	if !p.ShapeOK() {
		if err := keys.ValidateShape(p.ident.ID, p.entry()); err != nil && p.entry().HasMaterial() {
			lines = append(lines, "shape: "+err.Error())
		}
	}
	if p.errMsg != "" {
		lines = append(lines, DefaultTheme.FeedbackError.Render("Error: "+p.errMsg))
	}
	if p.noteMsg != "" {
		lines = append(lines, DefaultTheme.Muted.Render(p.noteMsg))
	}
	lines = append(lines, "", "[ctrl+h] show/hide   [tab] move   [o] open signup (on signup row)   [enter] Test & save")
	return lines
}

// fieldLine renders one paste field: a focus marker, the label,
// and the masked (or shown) value.
func (p *CredentialPopup) fieldLine(idx int, label, v string) string {
	marker := "  "
	if p.zone == 1 && p.field == idx {
		marker = "▸ "
	}
	shown := p.mask(v)
	if shown == "" {
		shown = "<paste here>"
	}
	return marker + label + ": " + shown
}

// syncFooter sets the Test & save button state from the paste
// state: loading while validating, disabled while the field is
// empty or shape-invalid, enabled otherwise.
func (p *CredentialPopup) syncFooter() {
	btn := &p.footer.Primary.Buttons[0]
	switch {
	case p.testing:
		btn.State = ButtonLoading
		btn.DisabledReason = ""
	case !p.entry().HasMaterial():
		btn.State = ButtonDisabled
		btn.DisabledReason = "paste a key first"
	case !p.ShapeOK():
		btn.State = ButtonDisabled
		btn.DisabledReason = "shape invalid"
	default:
		btn.State = ButtonNormal
		btn.DisabledReason = ""
	}
}

// View renders the popup at the given box width / max height.
func (p *CredentialPopup) View(width, height int) string {
	p.lastWidth = width
	p.syncFooter()
	body := p.bodyLines()
	// Lane B: unlocks intro as markdown; signup/field click
	// rows recompute from the rendered intro length.
	var introLen int
	body, introLen = markdownIntroSplice(body, 1,
		PlainLinesMarkdown(body[:1]), width)
	if len(body) > introLen {
		body[introLen] = RowMarkdownLine(body[introLen])
	}
	p.signupY = 3 + introLen
	if p.ident.Pair {
		p.fieldY0 = p.signupY + 2
		p.fieldY1 = p.signupY + 3
	} else {
		p.fieldY0 = p.signupY + 2
		p.fieldY1 = -1
	}
	layout := DialogLayout{Title: p.Title(), Body: body, Footer: p.footer, Scroll: p.scroll}
	box, geom := layout.Render(width, height)
	p.geom = geom
	return box
}

// submit starts a live validation (Test & save). It is a
// no-op while the button is disabled (empty / shape-invalid)
// or a validation is already running.
func (p *CredentialPopup) submit() tea.Cmd {
	if p.testing || !p.entry().HasMaterial() || !p.ShapeOK() {
		return nil
	}
	if p.validator == nil {
		p.errMsg = "no validator wired — cannot test this key"
		return nil
	}
	p.testing = true
	p.errMsg = ""
	p.syncFooter()
	id := p.ident.ID
	entry := p.entry()
	return ValidateCmd(p.validator, id, entry, func(r keys.Result) tea.Msg {
		return KeysValidationDoneMsg{Identity: id, Result: r}
	})
}

// Update handles keys, spinner ticks and validation results.
func (p *CredentialPopup) Update(msg tea.Msg) (Dialog, tea.Cmd) {
	switch m := msg.(type) {
	case KeysBrowserOpenedMsg:
		if m.Err != nil {
			p.errMsg = "could not open the browser: " + m.Err.Error()
		}
		return p, nil
	case KeysValidationDoneMsg:
		d, cmd := p.applyValidation(m.Result)
		return d, cmd
	case tea.PasteMsg:
		// Resilience Phase A (A4): bracketed paste
		// arrives as one PasteMsg (Bubble Tea v2 enables
		// bracketed paste by default; there is no
		// WithBracketedPaste option in v2.1.2). The paste
		// goes to the focused field - or, from the signup
		// / footer zones, to the paste field after moving
		// there. The shape hint updates on the next View
		// (ShapeOK reads the field live).
		if p.zone != 1 {
			p.zone = 1
		}
		if strings.TrimSpace(m.Content) == "" {
			p.noteMsg = "paste: nothing to insert - clipboard text was empty or whitespace only"
			return p, nil
		}
		p.appendString(m.Content)
		return p, nil
	case tea.KeyPressMsg:
		key := m.String()
		switch key {
		case "pgup":
			// Batch 10: true dialog scrolling.
			if p.scroll > 0 {
				p.scroll--
			} else {
				p.noteMsg = "pgup: already at the top - pgdn scrolls, tab moves zone, esc cancels"
			}
			return p, nil
		case "pgdn", "pgdown":
			p.scroll++
			p.noteMsg = "pgdn: scrolled - pgup goes back, tab moves zone, esc cancels"
			return p, nil
		case "ctrl+h":
			p.show = !p.show
			return p, nil
		case "ctrl+v":
			// Windows Terminal sometimes sends Ctrl+V as a
			// key instead of a bracketed paste: there is
			// no text to take from the key itself, so say
			// how to paste (the PasteMsg case above
			// handles a real paste).
			p.noteMsg = "paste with right-click or Ctrl+Shift+V (terminal paste)"
			return p, nil
		case "tab":
			p.zone = (p.zone + 1) % 3
			return p, nil
		case "shift+tab":
			p.zone = (p.zone + 2) % 3
			return p, nil
		}
		switch p.zone {
		case 0: // signup row: `o` (or enter) opens the URL.
			if key == "o" || key == "enter" {
				if p.ident.SignupURL == "" {
					p.errMsg = "this identity has no single signup page"
					return p, nil
				}
				return p, OpenBrowserCmd(p.ident.SignupURL)
			}
			// Other keys here were silent (NEXT19 audit).
			p.noteMsg = "key " + key + ": signup row - o/enter opens the signup page, tab to the paste field, esc cancels"
			return p, nil
		case 2: // footer: move / activate the buttons.
			footer, activated, cmd := p.footer.Update(m)
			p.footer = footer
			switch activated {
			case "cancel":
				return nil, nil
			case "test-save":
				return p, p.submit()
			}
			return p, cmd
		default: // paste field.
			switch key {
			case "backspace":
				if p.focusedValue() == "" {
					p.noteMsg = "backspace: field is already empty - paste or type the key, esc cancels"
					return p, nil
				}
				p.deleteRune()
				return p, nil
			case "ctrl+u":
				if p.focusedValue() == "" {
					p.noteMsg = "ctrl+u: field is already empty - paste or type the key, esc cancels"
					return p, nil
				}
				p.clearField()
				return p, nil
			case "enter":
				if p.ident.Pair && p.field == 0 {
					p.field = 1
					return p, nil
				}
				return p, p.submit()
			}
			// Resilience Phase A (A4): a paste that arrives
			// unbracketed comes as one multi-rune key (or
			// a burst of single-rune keys). The old len==1
			// check dropped the multi-rune event entirely.
			// m.Text is the raw text; named keys (enter,
			// tab, ...) were handled above, so anything
			// left with text is paste/typing input.
			if m.Text != "" {
				p.appendString(m.Text)
			} else {
				// Named keys (left/delete/home/ctrl+w/
				// f1...) were silent in the paste field.
				p.noteMsg = "key " + key + ": editing is backspace / ctrl+u clear / ctrl+h show-hide, tab zone, enter test+save, esc cancels"
			}
			return p, nil
		}
	}
	// Spinner ticks animate the loading button; anything else
	// is a no-op.
	footer, activated, cmd := p.footer.Update(msg)
	p.footer = footer
	if activated == "cancel" {
		return nil, nil
	}
	if activated == "test-save" {
		return p, p.submit()
	}
	return p, cmd
}

// applyValidation consumes a live-validation result.
//   - ok: save (Batch 1's keys.add path: UpdateValidation +
//     Store.Put, which saves 0600) and close. The host posts
//     the success toast from OnClose → KeysSavedMsg.
//   - unknown-by-design (no verifier / needs a tool call, no
//     network error): save as unknown with the warning —
//     refusing would make the identity un-addable at all
//     (the same rule as `keys add`, cmd_keys.go). The toast
//     carries the validator's note.
//   - invalid / expired / quota / network-unknown: the dialog
//     STAYS OPEN, the vendor's error is shown inline, and the
//     pasted value is kept for correction. Nothing is saved.
func (p *CredentialPopup) applyValidation(r keys.Result) (Dialog, tea.Cmd) {
	p.testing = false
	switch r.Status {
	case keys.StatusOK:
		// Save below.
	case keys.StatusUnknown:
		if r.NetworkError {
			p.errMsg = r.Detail
			p.syncFooter()
			return p, nil
		}
		// Unknown-by-design: save as unknown (see above).
	default:
		p.errMsg = r.Detail
		p.syncFooter()
		return p, nil
	}
	if p.store == nil {
		p.errMsg = "no credential store wired — cannot save"
		p.syncFooter()
		return p, nil
	}
	ent := p.entry()
	ent.UpdateValidation(r)
	if p.rotate {
		// F3: keep the old value until the new one has one
		// successful use (same rule as `keys rotate`).
		if old, ok := p.store.Get(p.ident.ID); ok && old.HasMaterial() {
			ent.PreviousValue = old.Value
			ent.PreviousID = old.ID
			ent.PreviousSecret = old.Secret
		}
	}
	if err := p.store.Put(p.ident.ID, &ent); err != nil {
		p.errMsg = "live validation passed but saving failed: " + err.Error()
		p.syncFooter()
		return p, nil
	}
	p.saved = true
	p.savedDetail = r.Detail
	p.savedStatus = r.Status
	return nil, nil
}

// appendString appends pasted text to the focused field,
// capped at maxPasteLen (an over-long paste truncates with
// a note instead of being dropped or overflowing the field).
func (p *CredentialPopup) appendString(s string) {
	if s == "" {
		return
	}
	rs := []rune(p.focusedValue() + s)
	if len(rs) > maxPasteLen {
		rs = rs[:maxPasteLen]
		p.noteMsg = fmt.Sprintf("pasted value truncated to %d characters", maxPasteLen)
	}
	p.setFocusedValue(string(rs))
}

// focusedValue returns the focused field's value.
func (p *CredentialPopup) focusedValue() string {
	if p.ident.Pair {
		if p.field == 0 {
			return p.idValue
		}
		return p.secretValue
	}
	return p.value
}

// setFocusedValue sets the focused field's value.
func (p *CredentialPopup) setFocusedValue(v string) {
	if p.ident.Pair {
		if p.field == 0 {
			p.idValue = v
		} else {
			p.secretValue = v
		}
		return
	}
	p.value = v
}

// appendRune appends a typed/pasted rune to the focused field.
func (p *CredentialPopup) appendRune(r rune) {
	if p.ident.Pair {
		if p.field == 0 {
			p.idValue += string(r)
		} else {
			p.secretValue += string(r)
		}
		return
	}
	p.value += string(r)
}

// deleteRune deletes the last rune of the focused field.
func (p *CredentialPopup) deleteRune() {
	del := func(s string) string {
		rs := []rune(s)
		if len(rs) == 0 {
			return s
		}
		return string(rs[:len(rs)-1])
	}
	if p.ident.Pair {
		if p.field == 0 {
			p.idValue = del(p.idValue)
		} else {
			p.secretValue = del(p.secretValue)
		}
		return
	}
	p.value = del(p.value)
}

// clearField clears the focused field.
func (p *CredentialPopup) clearField() {
	if p.ident.Pair {
		if p.field == 0 {
			p.idValue = ""
		} else {
			p.secretValue = ""
		}
		return
	}
	p.value = ""
}

// HandleClick routes clicks: the signup row opens the browser,
// a paste-field row focuses that field, a footer button
// activates (Test & save / Cancel).
func (p *CredentialPopup) HandleClick(x, y int) (Dialog, tea.Cmd, bool) {
	if p.geom.FooterRow >= 0 && y == p.geom.FooterRow {
		actions := make([]string, 0, len(p.footer.Primary.Buttons)+len(p.footer.Secondary.Buttons))
		for _, b := range p.footer.Primary.Buttons {
			actions = append(actions, b.Action)
		}
		for _, b := range p.footer.Secondary.Buttons {
			actions = append(actions, b.Action)
		}
		for i, rc := range p.geom.Buttons {
			if i >= len(actions) {
				break
			}
			if x >= rc.X && x < rc.X+rc.Width {
				switch actions[i] {
				case "cancel":
					return nil, nil, true
				case "test-save":
					return p, p.submit(), true
				}
				return p, nil, true
			}
		}
		return p, nil, true
	}
	if y == p.signupY {
		p.zone = 0
		if p.ident.SignupURL != "" {
			return p, OpenBrowserCmd(p.ident.SignupURL), true
		}
		return p, nil, true
	}
	if y == p.fieldY0 {
		p.zone, p.field = 1, 0
		return p, nil, true
	}
	if p.fieldY1 >= 0 && y == p.fieldY1 {
		p.zone, p.field = 1, 1
		return p, nil, true
	}
	return p, nil, true
}

// HandleMotion updates the footer buttons' hover state.
func (p *CredentialPopup) HandleMotion(x, y int) (Dialog, tea.Cmd) {
	if p.geom.FooterRow >= 0 && y == p.geom.FooterRow {
		p.footer.Primary.HandleMotion(x - 2)
		p.footer.Secondary.HandleMotion(x - 2)
	} else {
		p.footer.Primary.HandleMotion(-1)
		p.footer.Secondary.HandleMotion(-1)
	}
	return p, nil
}

// OnClose runs when the popup leaves the stack. On a
// successful save it delivers KeysSavedMsg so the host can
// flip the Keys-screen row and post the success toast; on any
// other close (esc / Cancel / click-outside) it delivers
// nothing and nothing was saved.
func (p *CredentialPopup) OnClose() tea.Cmd {
	if !p.saved {
		return nil
	}
	id, detail, status := p.ident.ID, p.savedDetail, p.savedStatus
	return func() tea.Msg {
		return KeysSavedMsg{Identity: id, Detail: detail, Status: status}
	}
}
