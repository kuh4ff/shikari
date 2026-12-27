// Sessions manager (F7, 3 Dec 2026): the TUI had an add-one-role
// form only — no way to list stored roles, test one, or remove
// one. This screen lists the roles in <sessionDir>/config/
// sessions.json (names + hashes only, never values), live-tests
// one role (t), removes one (x, confirm once), and adds/edits one
// (a / enter: role + paste, saved through the shared store — the
// same parse + 0600 save as `tui auth`, in-dialog). Add/edit via
// the standalone `tui auth` form is still available outside the
// live screen; the note says so.
package tui

import (
	"fmt"
	"path/filepath"
	"strings"

	"charm.land/bubbles/v2/textinput"
	tea "charm.land/bubbletea/v2"

	"shikari/core"
	"shikari/core/sessions"
)

// sessionRow is one stored role for the Sessions screen.
type sessionRow struct {
	Role    string
	Target  string
	Cookies int
	Names   string // cookie names only, never values
	Live    string // live | expired | unknown | — (untested)
}

// buildSessionRows builds display rows from stored sessions plus
// live-check results keyed by role.
func buildSessionRows(stored []sessions.Session, live map[string]sessions.LiveResult) []sessionRow {
	rows := make([]sessionRow, 0, len(stored))
	for _, s := range stored {
		v := s.View()
		names := make([]string, 0, len(v.Cookies))
		for _, c := range v.Cookies {
			names = append(names, c.Name)
		}
		r := sessionRow{Role: s.Role, Target: v.Target, Cookies: len(v.Cookies), Names: strings.Join(names, ", "), Live: "—"}
		if res, ok := live[s.Role]; ok {
			r.Live = string(res.State)
		}
		rows = append(rows, r)
	}
	return rows
}

// SessionsScreen is the :sessions dialog.
type SessionsScreen struct {
	dir           string
	target        string // scope target sessions bind to (wave8-B)
	skipped       map[string]bool
	store         *sessions.Store
	rows          []sessionRow
	live          map[string]sessions.LiveResult
	sel           int
	note          string
	confirmRemove string // role awaiting a second x
	testing       string // role under live-test, "" when idle
	// add/edit form (a / enter): role + paste, in-dialog.
	editing    bool
	editRole   string // "" = new role, else the role being edited
	roleInput  textinput.Model
	pasteInput textinput.Model
	focus      int // 0 = role, 1 = paste
	footer     DialogFooter
	geom       DialogLayoutGeometry
	rowYs      []int
}

// NewSessionsScreen builds the screen over a session dir.
func NewSessionsScreen(dir string) *SessionsScreen {
	s := &SessionsScreen{
		dir:     dir,
		target:  scopeTargetFor(dir),
		skipped: map[string]bool{},
		store:   sessions.NewStore(sessions.DefaultPath(dir)),
		live:    map[string]sessions.LiveResult{},
		footer: DialogFooter{
			Primary:   NewButtonRow(NewButton("Add (a)", "add"), NewButton("Test role (t)", "test-role")),
			Secondary: NewButtonRow(NewButton("Close", "close")),
			HintCommands: map[string]CommandID{
				"close": CmdDialogClose,
			},
		},
	}
	s.footer.ResolveHints()
	roleIn := textinput.New()
	roleIn.Placeholder = "test-a"
	roleIn.CharLimit = 40
	roleIn.SetWidth(30)
	pasteIn := textinput.New()
	pasteIn.Placeholder = "session=…; other=… (or JSON / Set-Cookie)"
	// 4096 silently truncated normal multi-cookie headers
	// mid-value and stored a wrong cookie (P0-6). 64KiB covers
	// real pastes; echo is masked — the value is a credential.
	pasteIn.CharLimit = 65536
	pasteIn.EchoMode = textinput.EchoPassword
	pasteIn.SetWidth(60)
	s.roleInput, s.pasteInput = roleIn, pasteIn
	s.refresh()
	return s
}

// refresh rebuilds the rows from the store.
func (s *SessionsScreen) refresh() {
	stored, err := s.store.Load()
	if err != nil {
		s.note = "cannot read sessions: " + err.Error()
		s.rows = nil
		return
	}
	s.rows = buildSessionRows(stored, s.live)
	if s.sel >= len(s.rows) {
		s.sel = len(s.rows) - 1
	}
	if s.sel < 0 {
		s.sel = 0
	}
}

// Rows returns the rows (tests).
func (s *SessionsScreen) Rows() []sessionRow {
	out := make([]sessionRow, len(s.rows))
	copy(out, s.rows)
	return out
}

// Selection returns the selected index (tests).
func (s *SessionsScreen) Selection() int { return s.sel }

// Note returns the transient note line (tests).
func (s *SessionsScreen) Note() string { return s.note }

// Title is the screen title.
func (s *SessionsScreen) Title() string { return "Sessions — login sessions" }

// Size is the XLarge (116-col) dialog: the rows are wide.
func (s *SessionsScreen) Size() DialogSize { return DialogXLarge }

// Dismissible reports true except while editing: esc during
// capture means "skip this role" (wave8-B), so the dialog stack
// must let the screen see it instead of closing outright.
func (s *SessionsScreen) Dismissible() bool { return !s.editing }

// CloseOnClickOutside reports true.
func (s *SessionsScreen) CloseOnClickOutside() bool { return true }

// sessionTestDoneMsg carries one role's live-test outcome.
type sessionTestDoneMsg struct {
	Role   string
	Result sessions.LiveResult
	Err    string
}

// testSelectedCmd live-tests the selected role off the UI thread:
// the same scope-guarded probe the pre-scan re-prompt uses (one
// GET with the session's Cookie header, in-scope hosts only).
func (s *SessionsScreen) testSelectedCmd() tea.Cmd {
	if s.testing != "" || s.sel < 0 || s.sel >= len(s.rows) {
		return nil
	}
	role := s.rows[s.sel].Role
	rowTarget := s.rows[s.sel].Target
	stored, err := s.store.Load()
	if err != nil {
		s.note = "cannot read sessions: " + err.Error()
		return nil
	}
	sess, ok := sessions.FindForTarget(stored, rowTarget, role)
	if !ok {
		s.note = role + ": no longer stored"
		return nil
	}
	scope, err := core.LoadScope(filepath.Join(s.dir, "config", "scope.yaml"))
	if err != nil {
		s.note = "cannot live-test: no scope.yaml in this session (" + err.Error() + ")"
		return nil
	}
	c := core.NewClient(scope)
	// NEXT21: header-aware probe. The cookie-only probe read
	// a Bearer-token session (browser capture stores both, but
	// token-only logins exist) as expired/unknown in the TUI
	// while CLI auth test said live -- same session, two
	// verdicts. Guest arm sends no headers (control).
	probe := func(u string, headers map[string]string) (int, error) {
		res, err := c.GetWithHeaders(u, headers)
		if err != nil {
			return 0, err
		}
		return res.Status, nil
	}
	target := scope.Target
	s.testing = role
	s.note = "testing " + role + "…"
	return func() tea.Msg {
		res := sessions.LiveCheckHeadersWithRoutes(probe, sessions.BaseURLFor(target), sess, nil)
		return sessionTestDoneMsg{Role: role, Result: res}
	}
}

// applyTestDone consumes a live-test outcome.
func (s *SessionsScreen) applyTestDone(m sessionTestDoneMsg) {
	s.testing = ""
	if m.Err != "" {
		s.note = m.Role + ": test failed — " + m.Err
		return
	}
	if s.live == nil {
		s.live = map[string]sessions.LiveResult{}
	}
	s.live[m.Role] = m.Result
	s.note = fmt.Sprintf("%s: %s (probe HTTP %d)", m.Role, m.Result.State, m.Result.StatusCode)
	if m.Result.State == sessions.Expired {
		s.note += " - " + sessions.RecaptureMessage(m.Role, s.target) + " (or press enter on the role to paste fresh cookies here)"
	}
	// Keep the readiness verdict visible after the live-test
	// lands too: the probe result alone does not say whether
	// the required pair is complete.
	if strings.Contains(s.idorReadinessLine(), "IDOR READY") {
		s.note += " - " + s.idorReadinessLine()
	}
	s.refresh()
}

// removeSelectedCmd removes the selected role (x, confirm once).
func (s *SessionsScreen) removeSelectedCmd() tea.Cmd {
	if s.sel < 0 || s.sel >= len(s.rows) {
		return nil
	}
	role := s.rows[s.sel].Role
	rowTarget := s.rows[s.sel].Target
	if s.confirmRemove != role {
		s.confirmRemove = role
		s.note = "remove session " + role + "? press x again to remove it (the cookies are deleted locally)"
		return nil
	}
	s.confirmRemove = ""
	// Only the selected (target, role) — never every target.
	found, err := s.store.RemoveTarget(rowTarget, role)
	if err != nil {
		s.note = "could not remove " + role + ": " + err.Error()
		return nil
	}
	if !found {
		s.note = role + ": no longer stored — nothing removed"
	} else {
		s.note = role + " removed"
	}
	delete(s.live, role)
	s.refresh()
	return nil
}

// startEdit opens the add/edit form: a = new role, enter = edit the
// selected role's cookies (role locked, paste fresh cookies).
func (s *SessionsScreen) startEdit(role string) {
	s.editing = true
	s.editRole = role
	s.focus = 0
	if role == "" {
		// Guided loop prefill for THIS target (wave8-B):
		// test-a, then test-b, then test-c, then test-admin.
		stored, _ := s.store.Load()
		role = sessions.NextMissingRole(stored, s.target, s.skipped)
		if role == "" {
			roles := make([]string, 0, len(s.rows))
			for _, r := range s.rows {
				roles = append(roles, r.Role)
			}
			role = NextSessionRole(roles)
		}
	}
	s.roleInput.SetValue(role)
	s.pasteInput.SetValue("")
	if role != "" {
		s.focus = 1
		s.roleInput.Blur()
		_ = s.pasteInput.Focus()
	} else {
		s.pasteInput.Blur()
		_ = s.roleInput.Focus()
	}
}

// nextRequiredMissing returns the next REQUIRED role (test-a/
// test-b) still missing, or "". Master-wave IDOR lane: the
// guided loop auto-advances only through the required pair.
// Optional test-c/test-admin forms opening by themselves after
// test-b were the user's "enter-enter bekar" complaint - the
// loop kept demanding captures IDOR does not need. Optional
// roles stay one explicit 'a' press away.
func (s *SessionsScreen) nextRequiredMissing() string {
	stored, _ := s.store.Load()
	for _, role := range []string{"test-a", "test-b"} {
		if s.skipped[role] {
			continue
		}
		if _, ok := sessions.FindForTarget(stored, s.target, role); !ok {
			return role
		}
	}
	return ""
}

// idorReadinessLine is the one-line verdict the screen always
// shows: IDOR ready or blocked, and the single next action.
func (s *SessionsScreen) idorReadinessLine() string {
	stored, _ := s.store.Load()
	_, hasA := sessions.FindForTarget(stored, s.target, "test-a")
	_, hasB := sessions.FindForTarget(stored, s.target, "test-b")
	switch {
	case hasA && hasB:
		return "IDOR READY: test-a + test-b captured for " + s.target + " - hunt runs discovery + swap matrix + two-signal confirm automatically (optional test-c/test-admin: press a)"
	case hasA:
		return "IDOR BLOCKED: test-b missing - capture a SECOND, different account (same account twice proves nothing)"
	case hasB:
		return "IDOR BLOCKED: test-a missing - capture the first account"
	default:
		return "IDOR BLOCKED: no sessions - capture test-a, then test-b (two different own accounts)"
	}
}

// saveEdit parses the pasted cookie and stores it (add or replace
// by role — Store.Add upserts). Values are never shown or logged.
// Returns a live-test command when the required pair just
// completed, so capture ends with proof, not another form.
func (s *SessionsScreen) saveEdit() tea.Cmd {
	role := strings.TrimSpace(s.roleInput.Value())
	paste := strings.TrimSpace(s.pasteInput.Value())
	if role == "" {
		s.note = "role is required (e.g. test-a)"
		return nil
	}
	// Guided/edit role is LOCKED: editing test-b's role field
	// to test-a must never overwrite test-a (audit case 19).
	if s.editRole != "" && role != s.editRole {
		s.note = fmt.Sprintf("role is locked to %s for this capture — paste %s cookies, or esc to skip", s.editRole, s.editRole)
		s.roleInput.SetValue(s.editRole)
		return nil
	}
	if paste == "" {
		s.note = "nothing saved - paste " + role + " cookie first: browser me " + s.target + " par " + role + " account se login -> DevTools (F12) -> Network -> koi request -> Request Headers -> Cookie value copy -> yaha paste -> enter"
		return nil
	}
	sess, warnings, err := sessions.ParseSessionInputWithWarnings([]byte(paste), role)
	if err != nil {
		s.note = "cookie rejected: " + err.Error()
		return nil
	}
	existing, _ := s.store.Load()
	if err := sessions.ValidateCapture(sess, s.target, existing); err != nil {
		s.note = err.Error() + " (esc to skip)"
		s.pasteInput.SetValue("")
		return nil
	}
	if sess.Target == "" {
		sess.Target = s.target
	}
	warnNote := ""
	if len(warnings) > 0 {
		warnNote = " — warnings: " + strings.Join(warnings, "; ")
	}
	_ = warnNote
	if err := s.store.Add(sess); err != nil {
		s.note = "could not save: " + err.Error()
		return nil
	}
	view := sess.View()
	saved := fmt.Sprintf("saved session %s for %s (%d cookie(s), stored 0600, distinct + domain verified - value never shown)%s", role, s.target, len(view.Cookies), warnNote)
	s.editing = false
	s.editRole = ""
	s.refresh()
	// Auto-advance ONLY through the required pair (test-a ->
	// test-b). After test-b the loop STOPS: readiness verdict
	// + automatic live-test of the just-saved role. Optional
	// test-c/test-admin never open by themselves.
	if next := s.nextRequiredMissing(); next != "" {
		s.note = saved + " - next: capture " + next + " (DIFFERENT account; esc = skip " + next + ": " + sessions.SkipConsequence(next) + ")"
		s.startEdit(next)
		return nil
	}
	for i, r := range s.rows {
		if r.Role == role {
			s.sel = i
		}
	}
	cmd := s.testSelectedCmd()
	// testSelectedCmd overwrites s.note with "testing <role>…",
	// which erased the readiness verdict the capture loop just
	// earned (wave8-B: after test-b the note must carry IDOR
	// READY). Restore the verdict alongside the live-test state;
	// a refused live-test (cmd nil) keeps its named reason.
	if cmd != nil {
		s.note = saved + " - " + s.idorReadinessLine() + " - live-testing " + role + " now"
	}
	return cmd
}

// skipEdit skips the role being captured (esc while editing),
// states the consequence, and advances to the next missing role.
func (s *SessionsScreen) skipEdit() {
	role := strings.TrimSpace(s.roleInput.Value())
	if role == "" {
		role = s.editRole
	}
	if s.skipped == nil {
		s.skipped = map[string]bool{}
	}
	if role != "" {
		s.skipped[role] = true
	}
	s.editing = false
	s.editRole = ""
	s.refresh()
	note := "skipped " + role + " - consequence: " + sessions.SkipConsequence(role)
	if next := s.nextRequiredMissing(); next != "" {
		s.note = note + " - next: capture " + next + " (esc = skip)"
		s.startEdit(next)
	} else {
		s.note = note + " - " + s.idorReadinessLine()
	}
}

// bodyLines builds the dialog body: rows, add/edit form, note.
func (s *SessionsScreen) bodyLines() []string {
	// Wave4-C guided multi-account loop: a -> b -> c -> admin,
	// each distinct-verified; skipping b blocks IDOR, skipping
	// c/admin only narrows the matrix (stated, never silent).
	roles := make([]string, 0, len(s.rows))
	for _, r := range s.rows {
		roles = append(roles, r.Role)
	}
	next := NextSessionRole(roles)
	// NEXT21: pair complete used to still say "next to
	// capture: test-c" -- the enter-enter bekar loop. Next
	// step after capture is proof + hunt, optional roles are
	// one explicit press, never the headline.
	nextLine := "next to capture: " + next + " — press a (skip test-b = IDOR blocked; skip test-c/admin = narrower matrix)"
	if s.nextRequiredMissing() == "" {
		nextLine = "next: press t to live-test the selected role (`shikari auth test`), then start the hunt - sessions auto-use, IDOR swap runs in hunt (optional test-c/test-admin: press a)"
	}
	lines := []string{
		"IDOR accounts for " + s.target + ": test-a + test-b required (distinct), test-c + test-admin optional",
		s.idorReadinessLine(),
		nextLine,
		"",
	}
	if len(s.rows) == 0 {
		lines = append(lines, "no login sessions stored yet — press a to add the first one.")
	} else {
		lines = append(lines, "  "+padTo("role", 14)+padTo("cookies", 10)+padTo("live", 10)+"names (hashes only, never values)")
		for i, r := range s.rows {
			marker := "  "
			if i == s.sel {
				marker = "▸ "
			}
			line := marker + padTo(r.Role, 14) + padTo(fmt.Sprintf("%d", r.Cookies), 10) + padTo(r.Live, 10) + r.Names
			if r.Target != "" {
				line += "  [" + r.Target + "]"
			}
			if s.testing == r.Role {
				line += " testing…"
			}
			if i == s.sel {
				line = DefaultTheme.ActionFocused.Render(line)
			}
			lines = append(lines, line)
		}
	}
	if s.editing {
		role := s.roleInput.Value()
		lines = append(lines, "", "capture "+role+" (same parse + 0600 save as `tui auth`):")
		lines = append(lines, "  1. browser me "+s.target+" kholo, "+role+" wale OWN account se login karo")
		lines = append(lines, "  2. DevTools F12 -> Network -> page reload -> koi request -> Request Headers -> Cookie: poori value copy")
		lines = append(lines, "     (ya Authorization: Bearer <token> paste karo; value yaha masked dikhegi, kabhi print nahi hoti)")
		lines = append(lines, "  3. neeche paste -> enter. test-a/test-b ALAG account hone chahiye - same account FAIL hoga")
		lines = append(lines, "  role: "+s.roleInput.View())
		lines = append(lines, "  paste cookie: "+s.pasteInput.View())
		lines = append(lines, "  tab next field · enter save · esc skip this role (consequence shown)")
	}
	if s.note != "" {
		lines = append(lines, "", s.note)
	}
	lines = append(lines, "", "↑↓ move · a add · enter edit selected · t test role · x remove · esc close")
	lines = append(lines, "add/edit also works outside the live screen: `shikari tui auth --dir <session>`")
	return lines
}

// View renders the screen at the given box width / max height.
// Rows start at body line 1 (header is line 0), so row i sits at
// box y 4+i (title + divider + top border = 3, plus the body line).
func (s *SessionsScreen) View(width, height int) string {
	body := s.bodyLines()
	// Lane B: guided-loop intro as markdown, header bold;
	// row offsets recompute from the rendered intro.
	var introLen int
	body, introLen = markdownIntroSplice(body, 2,
		PlainLinesMarkdown(body[:2]), width)
	if len(body) > introLen+1 && len(s.rows) > 0 {
		body[introLen+1] = boldTableHeader(
			tableCol{"role", 14}, tableCol{"cookies", 10},
			tableCol{"live", 10},
			tableCol{"names (hashes only, never values)", 0})
	}
	s.rowYs = make([]int, len(s.rows))
	for i := range s.rows {
		s.rowYs[i] = 3 + introLen + 2 + i
	}
	layout := DialogLayout{Title: s.Title(), Body: body, Footer: s.footer}
	box, geom := layout.Render(width, height)
	s.geom = geom
	return box
}

// Update handles keys and async test results.
func (s *SessionsScreen) Update(msg tea.Msg) (Dialog, tea.Cmd) {
	switch m := msg.(type) {
	case sessionTestDoneMsg:
		s.applyTestDone(m)
		return s, nil
	case tea.KeyPressMsg:
		key := m.String()
		if s.editing {
			switch key {
			case "esc":
				s.skipEdit()
				return s, nil
			case "tab", "shift+tab":
				if s.focus == 0 {
					s.focus = 1
					s.roleInput.Blur()
					_ = s.pasteInput.Focus()
				} else {
					s.focus = 0
					s.pasteInput.Blur()
					_ = s.roleInput.Focus()
				}
				return s, nil
			case "enter":
				return s, s.saveEdit()
			}
			var cmd tea.Cmd
			if s.focus == 0 {
				s.roleInput, cmd = s.roleInput.Update(msg)
			} else {
				s.pasteInput, cmd = s.pasteInput.Update(msg)
			}
			return s, cmd
		}
		if key != "x" {
			s.confirmRemove = ""
		}
		switch key {
		case "up", "k":
			if s.sel > 0 {
				s.sel--
			} else {
				s.note = "already at the first session role - down/j move, enter edit, esc close"
			}
			return s, nil
		case "down", "j":
			if s.sel < len(s.rows)-1 {
				s.sel++
			} else {
				s.note = "already at the last session role - up/k move, enter edit, esc close"
			}
			return s, nil
		case "a":
			s.startEdit("")
			return s, nil
		case "enter":
			if s.sel >= 0 && s.sel < len(s.rows) {
				s.startEdit(s.rows[s.sel].Role)
			} else {
				s.note = "enter: no session role selected - a adds one, esc close"
			}
			return s, nil
		case "t":
			return s, s.testSelectedCmd()
		case "x":
			return s, s.removeSelectedCmd()
		case "tab", "shift+tab", "left", "right", " ", "space":
			footer, activated, cmd := s.footer.Update(m)
			s.footer = footer
			switch activated {
			case "close":
				return nil, nil
			case "add":
				s.startEdit("")
				return s, nil
			case "test-role":
				return s, s.testSelectedCmd()
			}
			return s, cmd
		default:
			s.note = "key " + key + ": no action on sessions - up/down select, enter edit, a add, t test, x remove, tab footer, esc close"
			return s, nil
		}
	}
	footer, activated, cmd := s.footer.Update(msg)
	s.footer = footer
	if activated == "close" {
		return nil, nil
	}
	if activated == "add" {
		s.startEdit("")
		return s, nil
	}
	if activated == "test-role" {
		return s, s.testSelectedCmd()
	}
	return s, cmd
}

// HandleClick selects a row (click) or activates a footer button.
func (s *SessionsScreen) HandleClick(x, y int) (Dialog, tea.Cmd, bool) {
	if s.geom.FooterRow >= 0 && y == s.geom.FooterRow {
		actions := []string{}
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
				case "add":
					s.startEdit("")
					return s, nil, true
				case "test-role":
					return s, s.testSelectedCmd(), true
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
			s.sel = i
			return s, nil, true
		}
	}
	return s, nil, true
}

// HandleMotion updates the footer buttons' hover state.
func (s *SessionsScreen) HandleMotion(x, y int) (Dialog, tea.Cmd) {
	if s.geom.FooterRow >= 0 && y == s.geom.FooterRow {
		s.footer.Primary.HandleMotion(x - 2)
		s.footer.Secondary.HandleMotion(x - 2)
	} else {
		s.footer.Primary.HandleMotion(-1)
		s.footer.Secondary.HandleMotion(-1)
	}
	return s, nil
}

// OnClose runs when the screen leaves the stack; nothing to clean up.
func (s *SessionsScreen) OnClose() tea.Cmd { return nil }

// openSessionsScreen pushes the :sessions screen on the live screen.
func (m *LiveModel) openSessionsScreen() {
	m.pushDialog(NewSessionsScreen(m.dir))
}
