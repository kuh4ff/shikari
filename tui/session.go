// Session screen (plan/81): `shikari tui` opens HERE first, never
// the old dashboard. A session is one scan run directory under
// <base>/sessions/<timestamp>-<host>/ — a fresh session starts
// EMPTY (zero stale data), an old session is opened only when the
// user picks it from this list. This is the opencode-style
// session picker, in our own words: new / resume list / quit.
//
// A session directory holds its own config/scope.yaml,
// inventory/candidates/findings, checkpoints and shikari.db, so
// resuming one shows ONLY that run's data. Deleting a session
// removes its directory (with one confirm keypress).
package tui

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"shikari/core/runlock"
	"shikari/core/store"
)

// SessionsDirName is the directory under a base dir that holds
// scan sessions.
const SessionsDirName = "sessions"

// SessionEntry is one row of the session screen.
type SessionEntry struct {
	ID         string // directory base name, e.g. 20261123-213000-kuashal.tech
	Dir        string // absolute-ish path of the session dir
	Target     string
	Started    string // "2026-11-23 21:30" or ""
	Status     string // new | running | interrupted | done | failed | skipped
	DeadPID    int    // interrupted only: the dead owner pid named in .running
	Endpoints  int
	Candidates int
	Confirmed  int
	Rejected   int
}

// SessionsDir returns the sessions directory for a base dir.
func SessionsDir(base string) string {
	if base == "" {
		base = "."
	}
	return filepath.Join(base, SessionsDirName)
}

// NewSessionDir creates a fresh session directory for host:
// <base>/sessions/<YYYYMMDD-HHMMSS>-<host>/. The name is the
// session ID; the directory starts empty (no scan outputs yet).
func NewSessionDir(base, host string) (string, error) {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return "", fmt.Errorf("session host is empty")
	}
	ts := time.Now().Format("20060102-150405")
	dir := filepath.Join(SessionsDir(base), ts+"-"+host)
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		return "", err
	}
	abs, err := filepath.Abs(dir)
	if err != nil {
		return dir, nil
	}
	return abs, nil
}

// ListSessions reads every session directory under base. A
// directory that is not a session (no scope.yaml, no outputs, no
// store) still lists as status "new" — it was created but never
// ran. Missing/corrupt files never fail the list; they read as
// zero. Sessions sort newest first.
func ListSessions(base string) []SessionEntry {
	root := SessionsDir(base)
	dirs, err := os.ReadDir(root)
	if err != nil {
		return nil
	}
	var out []SessionEntry
	for _, d := range dirs {
		if !d.IsDir() {
			continue
		}
		dir := filepath.Join(root, d.Name())
		e := SessionEntry{ID: d.Name(), Dir: dir, Status: "new"}
		// Target: the host this session was created for — the
		// dir-name suffix after the "<ts>-" prefix — is the
		// session's target (the scan runs with --target for it,
		// even though the copied scope.yaml still names the
		// base target). Fall back to scope/inventory target
		// when the dir name has no such shape.
		if prefix := sessionIDPrefix(d.Name()); prefix != "" {
			e.Target = strings.TrimPrefix(d.Name(), prefix)
		}
		if e.Target == "" {
			if sc, err := os.ReadFile(filepath.Join(dir, "config", "scope.yaml")); err == nil {
				for _, line := range strings.Split(string(sc), "\n") {
					if strings.HasPrefix(line, "target:") {
						e.Target = strings.TrimSpace(strings.TrimPrefix(line, "target:"))
						break
					}
				}
			}
		}
		sum := LoadSummary(dir)
		if e.Target == "" {
			e.Target = sum.Target
		}
		e.Endpoints, e.Candidates, e.Confirmed, e.Rejected =
			sum.Endpoints, sum.Candidates, sum.Confirmed, sum.Rejected
		// Lane C: a finished hunt's leftover lock/marker
		// (dead pid + finished manifest) is cleaned before
		// status is read, so the list never says "running"
		// for a hunt that ended hours ago. Live hunts are
		// never touched (pid-alive proof inside).
		_, _ = runlock.CleanupStale(dir)
		// Status: liveness is a pid check, not marker
		// existence (NEXT24): a killed hunt's leftover
		// .running reads "interrupted" with the dead pid
		// named, never "running" forever. Else the latest
		// store run row (done/failed/skipped); else files.
		if live, pid := runlock.Liveness(dir); live != "" {
			e.Status = live
			e.DeadPID = pid
		} else if st, err := latestRun(dir); err == nil && st != nil {
			e.Status = st.Status
			e.Started = shortTime(st.Started)
			if e.Target == "" {
				e.Target = st.Target
			}
			// Store counts are the run's own; file counts are
			// the dir's current truth — prefer the files.
		} else if sum.Scanned || len(sum.CandidatesArr) > 0 || len(sum.Findings) > 0 {
			e.Status = "done"
		}
		if e.Started == "" {
			e.Started = shortTime(dirModTime(dir))
		}
		if e.Target == "" {
			e.Target = strings.TrimPrefix(d.Name(), sessionIDPrefix(d.Name()))
		}
		out = append(out, e)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].ID > out[j].ID })
	return out
}

// sessionIDPrefix returns the "<ts>-" prefix of a session dir
// name ("20261123-213000-"), or "" when the name has no such shape.
func sessionIDPrefix(name string) string {
	if len(name) > 16 && name[8] == '-' && name[15] == '-' {
		return name[:16]
	}
	return ""
}

func dirModTime(dir string) string {
	if fi, err := os.Stat(dir); err == nil {
		return fi.ModTime().Format(time.RFC3339)
	}
	return ""
}

// latestRun returns the newest run row in dir's store, or nil
// when the dir has no store file yet. It never creates a store.
func latestRun(dir string) (*store.Run, error) {
	dbPath := store.DefaultPath(dir)
	if _, err := os.Stat(dbPath); err != nil {
		return nil, err
	}
	st, err := store.Open(dbPath)
	if err != nil {
		return nil, err
	}
	defer st.Close()
	runs, err := st.Runs("", 1)
	if err != nil || len(runs) == 0 {
		return nil, err
	}
	return &runs[0], nil
}

// shortTime renders an RFC3339 timestamp as "2006-01-02 15:04"
// in local time; unparsable input passes through unchanged.
func shortTime(ts string) string {
	if ts == "" {
		return ""
	}
	if t, err := time.Parse(time.RFC3339, ts); err == nil {
		return t.Local().Format("2006-01-02 15:04")
	}
	return ts
}

// SetupIncomplete reports whether the guided setup wizard
// should be offered for this base: no config/setup-state.json,
// a corrupt one, or complete=false. The TUI only OFFERS the
// wizard (press s); bare `shikari` still opens this screen and
// nothing is forced (wave3-W1).
func SetupIncomplete(base string) bool {
	data, err := os.ReadFile(filepath.Join(base, "config", "setup-state.json"))
	if err != nil {
		return true
	}
	// Wave8-A migration: recompute from the CURRENT setup steps
	// so an old state whose only PENDING/FAIL step is the
	// removed "sessions" IDOR step is not incomplete.
	var st struct {
		Complete bool `json:"complete"`
		Steps    map[string]struct {
			Status string `json:"status"`
		} `json:"steps"`
	}
	if err := json.Unmarshal(data, &st); err == nil && len(st.Steps) > 0 {
		for _, id := range []string{"target", "chrome", "ca", "oast", "keys", "ai", "wsl", "tools", "report"} {
			s := st.Steps[id].Status
			if s == "PENDING" || s == "FAIL" || s == "" {
				return true
			}
		}
		return false
	}
	return !strings.Contains(string(data), `"complete": true`) &&
		!strings.Contains(string(data), `"complete":true`)
}

// SessionSummaryText is the non-TTY session screen: new-session
// hint + the past-sessions list, plain text, no escape codes. It
// NEVER dumps a scan dashboard — that was the stale-data bug
// (plan/81): a fresh `shikari tui` in a pipe used to print the
// repo's old kuashal.tech numbers.
func SessionSummaryText(base string, aiLine string) string {
	var b strings.Builder
	b.WriteString("SHIKARI — sessions (" + base + ")\n")
	if aiLine != "" {
		b.WriteString(aiLine + "\n")
	}
	b.WriteString("New session: run `shikari tui new --target <host|URL>` (or pick New session in the TUI)\n")
	if SetupIncomplete(base) {
		b.WriteString("Setup incomplete: run `shikari setup` for the guided wizard (Chrome, CA, OAST, keys, AI, WSL, tools - each skippable), or press s in the TUI.\n")
	}
	entries := ListSessions(base)
	if len(entries) == 0 {
		b.WriteString("No previous sessions yet — a new session starts clean, with no old data.\n")
		if _, err := os.Stat(filepath.Join(base, "config", "scope.yaml")); err != nil {
			b.WriteString("First run: SHIKARI tests only hosts you own or are authorized to test.\n")
			b.WriteString("  1. `shikari setup`  guided wizard: target, Chrome, CA, OAST, keys, AI, WSL, tools (skippable)\n")
			b.WriteString("  2. `shikari doctor`                      check this install end to end\n")
			b.WriteString("  3. `shikari tui new --target <your-host>` start your first session (IDOR test-account capture is offered after the target is chosen)\n")
			b.WriteString("Optional later: `shikari tools install all`, `shikari keys list`. AI is optional; the rule engine runs without it.\n")
		}
		return b.String()
	}
	b.WriteString("Previous sessions (open one only by choosing it):\n")
	for i, e := range entries {
		fmt.Fprintf(&b, "  [%d] %s  %s  %s  %d endpoints, %d candidates, %d confirmed, %d rejected  (%s)\n",
			i+1, e.Target, e.Started, e.Status, e.Endpoints, e.Candidates, e.Confirmed, e.Rejected, e.ID)
		if e.Status == "interrupted" {
			fmt.Fprintf(&b, "      hunt process (pid %d) died mid-run - partial results only; open it for what landed, or re-run with `shikari resume --run %s --safe`\n", e.DeadPID, e.Dir)
		}
	}
	return b.String()
}

// SessionChoice is what the session screen returns.
type SessionChoice struct {
	// Kind: "new", "resume", "quit".
	Kind string
	// Entry is set when Kind == "resume".
	Entry *SessionEntry
}

// SessionModel is the interactive session picker: "New session"
// first, then one row per past session, then quit. Keys: ↑↓
// move, enter open, n new, d delete (asks once), q quit.
type SessionModel struct {
	base    string
	entries []SessionEntry
	cursor  int // 0 = New session, 1..len(entries) = session rows
	aiLine  string
	// setupIncomplete is probed once at construction: View
	// used to re-read config/setup-state.json on every frame
	// (audit 24 Dec 2026, idle CPU/IO).
	setupIncomplete bool
	confirm         string // non-empty while asking "delete <id>? y/N"
	note            string // visible outcome of the last action (delete refused/failed)
	showHelp        bool
	// TUI redesign: hit registry rebuilt per frame, hover/
	// pressed action ids, palette/search/theme overlays.
	hits    *HitRegistry
	hover   string
	pressed string
	overlay string // "" | palette | theme | help-md
	palQ    string
	palSel  int
	themeIx int
	// themePreviewIx is the theme row last clicked for preview
	// (-1 = none); clicking it again applies, as the note says.
	themePreviewIx int
	searchQ        string
	search         bool
	choice         SessionChoice
	quit           bool
	width          int
	height         int
}

func NewSessionModel(base, aiLine string) SessionModel {
	return SessionModel{base: base, entries: ListSessions(base), aiLine: aiLine, hits: &HitRegistry{}, themePreviewIx: -1, setupIncomplete: SetupIncomplete(base)}
}

// AIProbeMsg carries the async AI probe result into the model.
type AIProbeMsg struct{ Line string }

func (m SessionModel) Init() tea.Cmd { return ProbeAICmd() }

func (m SessionModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case AIProbeMsg:
		m.aiLine = msg.Line
		return m, nil
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
		return m, nil
	case tea.MouseClickMsg:
		if msg.Button != tea.MouseLeft {
			return m, nil
		}
		if m.confirm != "" {
			// Delete confirm is keyboard-only; a click must
			// not act behind it (open/new/quit while the
			// destructive question is pending).
			return m, nil
		}
		// Rebuild regions for the current frame geometry so a
		// click before the first View still resolves.
		ensureHits(&m.hits)
		_ = m.View()
		if r, ok := m.hits.Hit(msg.X, msg.Y); ok && r.Enabled {
			m.pressed = r.Action
			return m.sessionAction(r.Action)
		}
		return m, nil
	case tea.MouseReleaseMsg:
		m.pressed = ""
		return m, nil
	case tea.MouseMotionMsg:
		ensureHits(&m.hits) // hover resolves against the last rendered frame; a full View() per motion cell was the CPU cost
		m.hover = ""
		if r, ok := m.hits.Hit(msg.X, msg.Y); ok {
			m.hover = r.Action
		}
		return m, nil
	case tea.MouseWheelMsg:
		if m.confirm != "" || m.overlay != "" {
			return m, nil // never move the list behind a modal
		}
		if msg.Button == tea.MouseWheelDown && m.cursor < len(m.visibleEntries()) {
			m.cursor++
		} else if msg.Button == tea.MouseWheelUp && m.cursor > 0 {
			m.cursor--
		}
		return m, nil
	case tea.KeyPressMsg:
		if m.confirm != "" {
			switch msg.String() {
			case "y", "Y":
				id := m.confirm
				m.confirm = ""
				if err := DeleteSession(m.base, id); err != nil {
					m.note = "delete failed for " + id + ": " + err.Error()
				} else {
					m.note = "deleted session " + id
				}
				m.entries = ListSessions(m.base)
				if m.cursor > len(m.entries) {
					m.cursor = len(m.entries)
				}
				return m, nil
			default:
				m.confirm = ""
				m.note = "delete cancelled"
				return m, nil
			}
		}
		if nm, cmd, handled := m.sessionOverlayKey(msg.String()); handled {
			return nm, cmd
		}
		switch msg.String() {
		case "q", "ctrl+c":
			m.quit = true
			m.choice = SessionChoice{Kind: "quit"}
			return m, tea.Quit
		case "up", "k":
			if m.cursor > 0 {
				m.cursor--
				m.note = ""
			} else {
				m.note = "already at the top row (New session) - down/j move, enter opens, q quit"
			}
			return m, nil
		case "down", "j":
			if m.cursor < len(m.visibleEntries()) {
				m.cursor++
				m.note = ""
			} else {
				m.note = "already at the last session row - up/k move, enter opens, q quit"
			}
			return m, nil
		case "K":
			// F2 (3 Dec 2026): add API keys BEFORE starting —
			// the Keys screen against the base store. Lowercase
			// k is cursor-up on this screen, so this is K.
			m.choice = SessionChoice{Kind: "keys"}
			return m, tea.Quit
		case "s":
			// Wave3-W1: offer the guided setup wizard. The
			// caller runs it in the terminal, then returns
			// here - never a forced block.
			m.choice = SessionChoice{Kind: "setup"}
			return m, tea.Quit
		case "n":
			m.choice = SessionChoice{Kind: "new"}
			return m, tea.Quit
		case "?":
			m.overlay = "help-md"
			return m, nil
		case "d":
			if m.cursor == 0 {
				m.note = "d: nothing to delete on the New session row - down to a saved session first, q quit"
				return m, nil
			}
			if m.cursor > 0 && m.cursor-1 < len(m.visibleEntries()) {
				e := m.visibleEntries()[m.cursor-1]
				if e.Status == "running" {
					m.note = "session " + e.ID + " is running - stop it (Ctrl+C in its live screen) before deleting"
					return m, nil
				}
				m.note = ""
				m.confirm = e.ID
			}
			return m, nil
		case "enter":
			if m.cursor == 0 {
				m.choice = SessionChoice{Kind: "new"}
			} else if m.cursor-1 < len(m.visibleEntries()) {
				e := m.visibleEntries()[m.cursor-1]
				m.choice = SessionChoice{Kind: "resume", Entry: &e}
			} else {
				// Stale cursor (entries shrank): never quit
				// with an empty choice the host misreads.
				m.entries = ListSessions(m.base)
				m.cursor = len(m.visibleEntries())
				m.note = "that session is gone - list refreshed"
				return m, nil
			}
			return m, tea.Quit
		default:
			// NEXT32 human FAIL 6: z (and every other
			// unlisted key) was silent in the picker,
			// unlike every other screen's named note.
			m.note = "key " + msg.String() + ": no action in session picker - up/down select, enter open, n new, / search, ctrl+k palette, T theme, ? help, q quit"
			return m, nil
		}
	}
	return m, nil
}

// DeleteSession removes one session directory (and everything in
// it: outputs, store, scope). Called only after the confirm
// keypress in the session screen.
func DeleteSession(base, id string) error {
	if id == "" || id == "." || strings.Contains(id, "/") || strings.Contains(id, `\`) || strings.Contains(id, "..") {
		return fmt.Errorf("refusing to delete session %q: bad id", id)
	}
	dir := SessionsDir(base)
	target := filepath.Join(dir, id)
	// The resolved target must be a direct child of the sessions
	// dir: "." or any traversal that lands on the store itself
	// (or outside it) is refused, never RemoveAll'd.
	if filepath.Dir(target) != filepath.Clean(dir) {
		return fmt.Errorf("refusing to delete session %q: not a direct child of the sessions dir", id)
	}
	return os.RemoveAll(target)
}

// sessionClip truncates one plain-text line to width cells
// (unicode-width aware via lipgloss), with an ellipsis marker.
func sessionClip(line string, width int) string {
	if width <= 0 || lipgloss.Width(line) <= width {
		return line
	}
	runes := []rune(line)
	for len(runes) > 0 && lipgloss.Width(string(runes))+1 > width {
		runes = runes[:len(runes)-1]
	}
	return string(runes) + "…"
}

func (m SessionModel) View() tea.View { return m.sessionView() }

// Choice returns the session-screen outcome after the model quits.
func (m SessionModel) Choice() SessionChoice { return m.choice }

// Quit reports whether the model received q / ctrl+c.
func (m SessionModel) Quit() bool { return m.quit }
