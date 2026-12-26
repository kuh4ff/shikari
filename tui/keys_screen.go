// Keys screen (cred-lane Phase 2, Batch 5; DESIGN.md §7.6).
//
// One row per credential identity (registry rows): name, status pill
// (P8 feedback roles only), last_validated ("just now", "2h
// ago", "never"), expiry ("expires in 6d" when known), source
// (store / env / tool-config — Batch 3 adds the tool-config
// leg; this batch never claims a source it has not verified).
// Rows are real focusable components (B4 P2 buttons in the
// footer, the row list itself is keyboard-driven): arrow keys
// move, enter opens the credentials popup for the row, `t`
// tests the row in place (the row shows a loading state and
// updates without leaving the screen).
//
// The screen is a Dialog on the B4 stack (XLarge, 116 cols —
// the rows are wide), so esc closes it, focus is trapped while
// open, and focus returns to the panel that opened it via the
// stack's save/restore (pushDialog). Focus returns to the ROW
// that opened a popup because the screen keeps its own
// selection across the nested popup: the popup is pushed on
// top, the screen stays underneath with its selection intact.
//
// The top line is the pre-flight status strip: the Batch 2
// report's summary when a report is available, else the same
// summary computed from the rows themselves.
package tui

import (
	"context"
	"fmt"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"shikari/core/keys"
	"shikari/core/preflight"
)

// KeysScreen is the Keys screen as a Dialog.
type KeysScreen struct {
	rows          []KeyRow
	sel           int
	confirmRemove string // identity id awaiting a second x (F3 remove confirm)
	store         *keys.Store
	validator     KeysValidator
	report        *preflight.Report
	testing       int // row index under test, -1 when none
	note          string
	zone          int // 0 = rows, 1 = footer
	footer        DialogFooter
	geom          DialogLayoutGeometry
	lastWidth     int
	rowYs         []int // box-local y of each row in the last View
	scroll        int   // Batch 10: body scroll offset (pgup/pgdn)
	now           func() time.Time
}

// NewKeysScreen builds the screen from a store (may be nil —
// an empty store means all rows missing), a validator (may be
// nil — `t` then reports that no validator is wired) and a
// pre-flight report (may be nil — the strip is computed from
// the rows instead).
func NewKeysScreen(st *keys.Store, v KeysValidator, rep *preflight.Report, km *Keymap) *KeysScreen {
	s := &KeysScreen{
		store: st, validator: v, report: rep, testing: -1,
		now: time.Now,
	}
	s.footer = DialogFooter{
		Primary:   NewButtonRow(NewButton("Add / edit key", "add-key"), NewButton("Test row (t)", "test-row"), NewButton("Remove (x)", "remove-key"), NewButton("Rotate (R)", "rotate-key"), NewButton("Import (i)", "import-key")),
		Secondary: NewButtonRow(NewButton("Close", "close")),
		Keymap:    km,
		HintCommands: map[string]CommandID{
			"close": CmdDialogClose,
		},
	}
	s.footer.ResolveHints()
	s.Refresh()
	return s
}

// Refresh rebuilds the rows from the store (and report),
// preserving the selection and any in-flight test.
func (s *KeysScreen) Refresh() {
	testingID := ""
	if s.testing >= 0 && s.testing < len(s.rows) {
		testingID = s.rows[s.testing].IdentityID
	}
	s.rows = BuildKeyRows(s.store, s.report, s.now())
	if s.sel >= len(s.rows) {
		s.sel = len(s.rows) - 1
	}
	if s.sel < 0 {
		s.sel = 0
	}
	s.testing = -1
	for i, r := range s.rows {
		if r.IdentityID == testingID {
			s.testing = i
			s.rows[i].Testing = true
		}
	}
}

// SelectIdentity moves the selection to an identity (used
// when the screen is opened for a specific key, e.g. from an
// invalid-key toast's "Open keys" action).
func (s *KeysScreen) SelectIdentity(id string) {
	for i, r := range s.rows {
		if r.IdentityID == id {
			s.sel = i
			return
		}
	}
}

// Selected returns the selected row.
func (s *KeysScreen) Selected() (KeyRow, bool) {
	if s.sel < 0 || s.sel >= len(s.rows) {
		return KeyRow{}, false
	}
	return s.rows[s.sel], true
}

// Rows returns the rows (tests).
func (s *KeysScreen) Rows() []KeyRow {
	out := make([]KeyRow, len(s.rows))
	copy(out, s.rows)
	return out
}

// Selection returns the selected index (tests).
func (s *KeysScreen) Selection() int { return s.sel }

// Note returns the transient note line (tests).
func (s *KeysScreen) Note() string { return s.note }

// Title is the screen title.
func (s *KeysScreen) Title() string { return "Keys — credentials" }

// Size is the XLarge (116-col) dialog: the rows are wide.
func (s *KeysScreen) Size() DialogSize { return DialogXLarge }

// Dismissible reports true: esc closes the screen.
func (s *KeysScreen) Dismissible() bool { return true }

// NeedsSpinner: a row test in flight animates on the spinner tick.
func (s *KeysScreen) NeedsSpinner() bool { return s.testing >= 0 }

// CloseOnClickOutside reports true.
func (s *KeysScreen) CloseOnClickOutside() bool { return true }

// stripLine is the pre-flight status strip (§7.6): the Batch 2
// report's summary when a report is present, else the same
// summary over the rows. Either way it counts DISTINCT
// identities, never pre-flight rows.
func (s *KeysScreen) stripLine() string {
	// F1/F2: the resolved store path rides the strip, so a
	// disagreement with `keys list` is visible, not silent.
	store := ""
	if s.store != nil && s.store.Path != "" {
		store = "  ·  store: " + s.store.Path
	}
	if s.report != nil && len(s.report.Rows) > 0 {
		return KeysSummary(s.rows) + "  ·  pre-flight: " + s.report.Command + store
	}
	return KeysSummary(s.rows) + store
}

// bodyLines builds the dialog body: strip, header, rows, note.
func (s *KeysScreen) bodyLines() []string {
	lines := []string{s.stripLine(), ""}
	lines = append(lines, "  "+padTo("name", 30)+padTo("status", 12)+padTo("last validated", 15)+padTo("expiry", 17)+"source")
	for i, r := range s.rows {
		marker := "  "
		if i == s.sel {
			marker = "▸ "
		}
		testing := ""
		if r.Testing {
			testing = " testing…"
		}
		line := marker + padTo(r.Name, 30) + padTo(r.PillText(), 12) + padTo(r.LastValidatedRel(s.now()), 15) + padTo(r.ExpiryRel(s.now()), 17) + r.SourceNote() + testing
		if i == s.sel {
			line = DefaultTheme.ActionFocused.Render(line)
		} else if r.Status == keys.StatusOK {
			// The pill word carries the status; the selected
			// row is the only styled row, so an ok row reads
			// plain — colour is reinforcement, never the signal.
			_ = lipgloss.Width
		}
		lines = append(lines, line)
	}
	// Wave4-C: selected identity detail — what it unlocks,
	// distinct status, guided add. Status words are distinct
	// per identity: [ok] [missing] [unknown] [invalid]
	// [expired] [quota] — never merged into one count here.
	if r, ok := s.Selected(); ok {
		lines = append(lines, "", "selected: "+r.Name+" "+r.PillText())
		unlocks := r.Unlocks
		if unlocks == "" {
			unlocks = "see `shikari keys list`"
		}
		lines = append(lines, fitLines([]string{"unlocks: " + unlocks}, 100)...)
		lines = append(lines, "guided add: enter opens the no-echo paste field, then Test & save runs a live test signal before storing")
	}
	if s.note != "" {
		lines = append(lines, "", s.note)
	}
	lines = append(lines, "", "↑↓ move · enter add/edit key · t test this row · x remove · R rotate · i import · esc close")
	return lines
}

// View renders the screen at the given box width / max height.
func (s *KeysScreen) View(width, height int) string {
	s.lastWidth = width
	body := s.bodyLines()
	// Lane B: strip intro, table header and the selected
	// identity detail as markdown; row offsets recompute.
	var introLen int
	body, introLen = markdownIntroSplice(body, 1,
		PlainLinesMarkdown(body[:1]), width)
	if len(body) > introLen+1 {
		body[introLen+1] = boldTableHeader(
			tableCol{"name", 30}, tableCol{"status", 12},
			tableCol{"last validated", 15}, tableCol{"expiry", 17},
			tableCol{"source", 0})
	}
	for i, ln := range body {
		if len(ln) >= 10 && ln[:10] == "selected: " {
			end := i + 1
			for end < len(body) && body[end] != "" {
				end++
			}
			detail := MarkdownDialogLines(
				PlainLinesMarkdown(body[i:end]), width)
			body = append(append(append([]string{}, body[:i]...), detail...), body[end:]...)
			break
		}
	}
	// Record each row's box-local y for click routing: the
	// layout is title(1) + divider(1) + body lines, plus the
	// top border, so body line i sits at box y 3+i. Rows start
	// at body line 3 (strip, blank, header, then rows), so
	// row i sits at box y 6+i — minus the scroll offset.
	// Rows scrolled out of the visible window get -1 so a
	// click on their old y never selects the wrong row.
	// Clamp scroll to the body (audit 24 Dec 2026): pgdn/wheel
	// used to grow it unbounded, leaving a pgup dead zone.
	if height > 0 {
		if max := MaxScroll(len(body), height-7); s.scroll > max {
			s.scroll = max
		}
	}
	if s.scroll < 0 {
		s.scroll = 0
	}
	s.rowYs = make([]int, len(s.rows))
	visBody := height - 6
	if height > 0 && len(body)+6 > height {
		visBody = height - 7 // the scroll note takes a line
	}
	for i := range s.rows {
		if i < s.scroll || i-s.scroll >= visBody-3 {
			s.rowYs[i] = -1
			continue
		}
		s.rowYs[i] = 3 + introLen + 2 + i - s.scroll
	}
	layout := DialogLayout{Title: s.Title(), Body: body, Footer: s.footer, Scroll: s.scroll}
	box, geom := layout.Render(width, height)
	s.geom = geom
	return box
}

// Update handles keys and async test results.
func (s *KeysScreen) Update(msg tea.Msg) (Dialog, tea.Cmd) {
	switch m := msg.(type) {
	case KeysImportDoneMsg:
		return s, s.applyImportDone(m)
	case KeysTestDoneMsg:
		return s, s.applyTestDone(m)
	case tea.PasteMsg:
		// Resilience Phase A (A4): a paste that lands on
		// the Keys screen itself (no popup open) has
		// nowhere to go - it is not dropped silently.
		// The screen says where to paste; the value
		// itself is never kept or shown here.
		s.note = "paste works inside the key field — press enter on a row to open it"
		return s, nil
	case tea.KeyPressMsg:
		key := m.String()
		// Footer zone: left/right move the button focus,
		// enter activates it, tab returns to the rows.
		if s.zone == 1 {
			switch key {
			case "tab", "shift+tab":
				s.zone = 0
				s.note = "rows focus - up/down move, enter add/edit, tab footer, esc close"
				return s, nil
			case "left", "right", "enter", " ", "space":
				footer, activated, cmd := s.footer.Update(m)
				s.footer = footer
				switch activated {
				case "close":
					return nil, nil
				case "add-key":
					return s, s.openPopupCmd()
				case "test-row":
					return s, s.testSelectedCmd()
				case "remove-key":
					return s, s.removeSelectedCmd()
				case "rotate-key":
					return s, s.openPopupRotateCmd()
				case "import-key":
					return s, s.importSelectedCmd()
				}
				return s, cmd
			}
			// NEXT18: other keys in the footer zone were
			// silent. Name the exits.
			s.note = "key " + key + ": footer focus - left/right move, enter activates, tab back to rows, esc close"
			return s, nil
		}
		if key != "x" {
			s.confirmRemove = ""
		}
		switch key {
		case "pgup":
			// Batch 10: true dialog scrolling — pgup/pgdn
			// move the body window; the footer stays put.
			if s.scroll > 0 {
				s.scroll--
			} else {
				s.note = "pgup: already at the top - pgdn scrolls, esc close"
			}
			return s, nil
		case "pgdn", "pgdown":
			s.scroll++
			s.note = "pgdn: scrolled - pgup goes back, esc close"
			return s, nil
		case "up", "k":
			if s.sel > 0 {
				s.sel--
			} else {
				s.note = "already at the first key row - down/j move, enter add/edit, esc close"
			}
			return s, nil
		case "down", "j":
			if s.sel < len(s.rows)-1 {
				s.sel++
			} else {
				s.note = "already at the last key row - up/k move, enter add/edit, esc close"
			}
			return s, nil
		case "tab", "shift+tab":
			s.zone = 1
			// NEXT18 live: footer focus was ANSI-only,
			// text capture identical. Name the zone.
			s.note = "footer focus - left/right move, enter activates, tab back to rows, esc close"
			return s, nil
		case "t":
			return s, s.testSelectedCmd()
		case "x":
			return s, s.removeSelectedCmd()
		case "R":
			return s, s.openPopupRotateCmd()
		case "i":
			return s, s.importSelectedCmd()
		case "enter":
			return s, s.openPopupCmd()
		}
		// NEXT18: tab/left/slash/unknown keys were silent
		// here (live). esc/q close is DialogStack-owned;
		// name every other key's exits. Never echo a
		// credential-shaped key string.
		s.note = "key " + key + ": no action on keys - up/down move, enter add/edit, t test, x remove, R rotate, i import, tab footer, esc close"
		return s, nil
	}
	// Spinner ticks (none of this screen's buttons load, but
	// the footer forwards them) and anything else: no-op.
	footer, activated, cmd := s.footer.Update(msg)
	s.footer = footer
	if activated == "close" {
		return nil, nil
	}
	if activated == "add-key" {
		return s, s.openPopupCmd()
	}
	if activated == "test-row" {
		return s, s.testSelectedCmd()
	}
	if activated == "remove-key" {
		return s, s.removeSelectedCmd()
	}
	if activated == "rotate-key" {
		return s, s.openPopupRotateCmd()
	}
	if activated == "import-key" {
		return s, s.importSelectedCmd()
	}
	return s, cmd
}

// openPopupCmd asks the host to push the popup for the
// selected row.
func (s *KeysScreen) openPopupCmd() tea.Cmd {
	row, ok := s.Selected()
	if !ok {
		return nil
	}
	id := row.IdentityID
	return func() tea.Msg { return OpenKeysPopupMsg{Identity: id} }
}

// testSelectedCmd starts an in-place test of the selected row:
// the button/row shows loading, the row updates without
// leaving the screen. A row with no credential material has
// nothing to test — that is a note, not a network call.
func (s *KeysScreen) testSelectedCmd() tea.Cmd {
	row, ok := s.Selected()
	if !ok || s.testing >= 0 {
		return nil
	}
	if s.validator == nil {
		s.note = "no validator wired — cannot test " + row.Name
		return nil
	}
	var entry keys.Entry
	var found bool
	if s.store != nil {
		if resolved, err := s.store.Resolve(row.IdentityID); err == nil && resolved.Source != "missing" {
			entry, found = resolved.Entry, true
		}
	}
	if !found {
		s.note = row.Name + ": missing — nothing to test (add a key first)"
		return nil
	}
	s.testing = s.sel
	s.rows[s.sel].Testing = true
	s.note = ""
	id := row.IdentityID
	return ValidateCmd(s.validator, id, entry, func(r keys.Result) tea.Msg {
		return KeysTestDoneMsg{Identity: id, Result: r}
	})
}

// applyTestDone consumes a row-test result: it updates the
// stored verdict (Batch 2 rule — a network-unknown result is
// never persisted and never marks a key invalid), refreshes
// the row, and clears the loading state.
func (s *KeysScreen) applyTestDone(m KeysTestDoneMsg) tea.Cmd {
	idx := -1
	for i, r := range s.rows {
		if r.IdentityID == m.Identity {
			idx = i
			break
		}
	}
	if idx < 0 {
		return nil
	}
	if s.testing == idx {
		s.testing = -1
	}
	if m.Result.NetworkError {
		s.note = fmt.Sprintf("%s: could not validate (network) — kept the previous verdict", s.rows[idx].Name)
		s.rows[idx].Testing = false
		return nil
	}
	if s.store != nil {
		if e, ok := s.store.Get(m.Identity); ok {
			e.UpdateValidation(m.Result)
			if err := s.store.Save(); err != nil {
				s.note = fmt.Sprintf("%s: validated (%s) but could not save: %v", s.rows[idx].Name, m.Result.Status, err)
			} else {
				s.note = fmt.Sprintf("%s: %s", s.rows[idx].Name, m.Result.Detail)
			}
			// A first successful use clears a kept rotation
			// value (Batch 1/2 hook).
			if m.Result.Status == keys.StatusOK {
				_ = s.store.ClearPrevious(m.Identity)
			}
		} else {
			// Env-resolved key: no stored entry to update.
			// The verdict is shown as a transient note only;
			// the key is never written into the store silently.
			s.note = fmt.Sprintf("%s (env): %s", s.rows[idx].Name, m.Result.Detail)
		}
	}
	s.Refresh()
	// Refresh rebuilds rows (dropping Testing); re-apply the
	// note, which Refresh preserves via the field.
	return nil
}

// HandleClick selects a row (click) or activates a footer
// button. A click on the already-selected row opens the
// popup (same as enter): select-only on every click read as
// a dead row in the 23 Dec audit (row click x7, no effect).
func (s *KeysScreen) HandleClick(x, y int) (Dialog, tea.Cmd, bool) {
	if s.geom.FooterRow >= 0 && y == s.geom.FooterRow {
		// Footer buttons: geom.Buttons are box-local rects in
		// order (primary buttons, then secondary), so a click
		// maps by rect, not by row-local x.
		actions := make([]string, 0, len(s.footer.Primary.Buttons)+len(s.footer.Secondary.Buttons))
		for _, b := range s.footer.Primary.Buttons {
			actions = append(actions, b.Action)
		}
		for _, b := range s.footer.Secondary.Buttons {
			actions = append(actions, b.Action)
		}
		for i, rc := range s.geom.Buttons {
			if i >= len(actions) {
				break
			}
			if x >= rc.X && x < rc.X+rc.Width {
				switch actions[i] {
				case "add-key":
					return s, s.openPopupCmd(), true
				case "test-row":
					return s, s.testSelectedCmd(), true
				case "remove-key":
					return s, s.removeSelectedCmd(), true
				case "rotate-key":
					return s, s.openPopupRotateCmd(), true
				case "import-key":
					return s, s.importSelectedCmd(), true
				case "close":
					return nil, nil, true
				}
				return s, nil, true
			}
		}
		return s, nil, true
	}
	for i, ry := range s.rowYs {
		if y == ry && i < len(s.rows) {
			already := s.sel == i && s.zone == 0
			s.sel = i
			s.zone = 0
			if already {
				return s, s.openPopupCmd(), true
			}
			return s, nil, true
		}
	}
	return s, nil, true
}

// HandleMotion updates the footer buttons' hover state.
func (s *KeysScreen) HandleMotion(x, y int) (Dialog, tea.Cmd) {
	if s.geom.FooterRow >= 0 && y == s.geom.FooterRow {
		s.footer.Primary.HandleMotion(x - 2)
		s.footer.Secondary.HandleMotion(x - 2)
	} else {
		s.footer.Primary.HandleMotion(-1)
		s.footer.Secondary.HandleMotion(-1)
	}
	return s, nil
}

// OnClose runs when the screen leaves the stack; nothing to
// clean up.
func (s *KeysScreen) OnClose() tea.Cmd { return nil }

// padTo pads s to w visible cells (plain text only — the
// screen builds rows in plain text and styles the selected
// row as a whole, so ANSI widths never skew the columns).
func padTo(s string, w int) string {
	if len([]rune(s)) >= w {
		return s
	}
	return s + strings.Repeat(" ", w-len([]rune(s)))
}

// openPopupRotateCmd asks the host to push the credentials popup
// for the selected row in rotate mode (F3).
func (s *KeysScreen) openPopupRotateCmd() tea.Cmd {
	row, ok := s.Selected()
	if !ok {
		return nil
	}
	id := row.IdentityID
	return func() tea.Msg { return OpenKeysPopupMsg{Identity: id, Rotate: true} }
}

// removeSelectedCmd removes the selected row's stored key (F3).
// First x arms the confirm (with the vendor revoke URL — SHIKARI
// cannot revoke vendor-side); a second x on the same row removes
// it locally. A missing stored entry is a note, not an error.
func (s *KeysScreen) removeSelectedCmd() tea.Cmd {
	row, ok := s.Selected()
	if !ok {
		return nil
	}
	if s.confirmRemove != row.IdentityID {
		s.confirmRemove = row.IdentityID
		revoke := row.SignupURL
		if ident, ok := keys.Lookup(row.IdentityID); ok && ident.RevokeURL != "" {
			revoke = ident.RevokeURL
		}
		if revoke != "" {
			s.note = "remove " + row.Name + "? revoke the key at the vendor first: " + revoke + " — press x again to remove it locally"
		} else {
			s.note = "remove " + row.Name + "? press x again to remove it locally (revoke it on the vendor's API-keys page first)"
		}
		return nil
	}
	s.confirmRemove = ""
	if s.store == nil {
		s.note = "no credential store wired — cannot remove " + row.Name
		return nil
	}
	found, err := s.store.Remove(row.IdentityID)
	if err != nil {
		s.note = "could not remove " + row.Name + ": " + err.Error()
		return nil
	}
	if !found {
		s.note = row.Name + ": no stored key — nothing removed (an env or tool-config value is untouched)"
	} else {
		s.note = row.Name + " removed from the local store"
	}
	s.Refresh()
	return nil
}

// KeysImportDoneMsg carries the outcome of an async tool-config
// import (F3): the value found in the tool's own config file plus
// its live validation, or the reason nothing was imported.
type KeysImportDoneMsg struct {
	Identity string
	Src      string
	Entry    keys.Entry
	Result   keys.Result
	Found    bool // a tool-config value existed and passed the shape check
	Detail   string
}

// importSelectedCmd imports the selected identity from the tool's
// own config file (F3 — the CLI `keys import` path, same rules:
// live validation first, never overwrites a stored key, unknown-
// by-design saves as unknown). The already-stored check runs on
// the UI thread; the file read + validation run off it.
func (s *KeysScreen) importSelectedCmd() tea.Cmd {
	row, ok := s.Selected()
	if !ok {
		return nil
	}
	if s.validator == nil {
		s.note = "no validator wired — cannot import " + row.Name
		return nil
	}
	if s.store != nil {
		if old, ok := s.store.Get(row.IdentityID); ok && old.HasMaterial() {
			s.note = row.Name + " is already stored (" + old.Masked() + "); nothing to import — use R to rotate it"
			return nil
		}
	}
	id := row.IdentityID
	return func() tea.Msg {
		ident, _ := keys.Lookup(id)
		ent, src, found := keys.ReadToolConfig(id)
		if src == "" {
			return KeysImportDoneMsg{Identity: id, Detail: ident.Name + " has no tool-owned config file; nothing to import"}
		}
		if !found {
			return KeysImportDoneMsg{Identity: id, Detail: ident.Name + ": no value in " + keys.ToolConfigPath(id) + " (source: " + src + "); nothing to import"}
		}
		if err := keys.ValidateShape(id, ent); err != nil {
			return KeysImportDoneMsg{Identity: id, Detail: ident.Name + ": value in " + keys.ToolConfigPath(id) + " (source: " + src + ") refused — " + err.Error() + " (nothing saved)"}
		}
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		r := s.validator.Validate(ctx, id, ent)
		return KeysImportDoneMsg{Identity: id, Src: src, Entry: ent, Result: r, Found: true}
	}
}

// applyImportDone consumes an import result: only an ok or
// unknown-by-design verdict is saved (the same rule as `keys
// import`); anything else is a note and nothing is stored.
func (s *KeysScreen) applyImportDone(m KeysImportDoneMsg) tea.Cmd {
	if !m.Found {
		s.note = m.Detail
		return nil
	}
	if m.Result.NetworkError {
		s.note = m.Identity + ": could not validate (network): " + m.Result.Detail + " — nothing saved"
		return nil
	}
	switch m.Result.Status {
	case keys.StatusOK, keys.StatusUnknown:
		// Save below (unknown-by-design saves as unknown).
	default:
		s.note = m.Identity + ": live validation failed (" + string(m.Result.Status) + ": " + m.Result.Detail + ") — nothing saved"
		return nil
	}
	ent := m.Entry
	ent.UpdateValidation(m.Result)
	if s.store == nil {
		s.note = "no credential store wired — cannot save the import"
		return nil
	}
	if err := s.store.Put(m.Identity, &ent); err != nil {
		s.note = "import validated but could not save: " + err.Error()
		return nil
	}
	s.note = m.Identity + " imported from " + keys.ToolConfigPath(m.Identity) + " (source: " + m.Src + ") — " + ent.Masked() + " (" + string(m.Result.Status) + ")"
	s.Refresh()
	return nil
}
