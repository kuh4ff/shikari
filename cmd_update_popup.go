package main

// Update popup (NEXT25, user order: "purana version open karke
// dekho ki new version ka popup deta hai ya nahi, aur popup se
// update bhi karke dekho"). Bare `shikari` on a TTY now opens a
// real TUI card BEFORE the app shell when a newer release is
// known — the old behaviour was one stderr line, and only from
// the second start (cold cache refreshed in the background, so
// the first start said nothing). The card shows old -> new,
// the release link, and three choices:
//
//	Update now        download + SHA-256 checksum verify +
//	                  staged-version proof + atomic replace
//	                  (applyReleaseUpdate, rollback copy kept),
//	                  then a done card: Enter re-execs into the
//	                  new binary, q continues on the old one.
//	Later             snooze this version for 24h (persisted).
//	Skip this version never pop up for this version again
//	                  (persisted; a newer release still pops).
//
// Fresh cache (<24h): no network at startup. Stale/missing
// cache: ONE bounded check (default 3s, named on failure) so a
// first-ever start can pop up too; it never blocks a hunt —
// the popup lives at bare start, before any hunt exists, and
// every failure path lands back in the TUI on the old binary
// with the reason named. SHIKARI_NO_UPDATE_CHECK=1 disables
// the popup entirely (explicit `shikari update` still works).
// Non-TTY keeps the plain stderr notice (scripts unchanged).

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"strconv"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"
)

// updatePopupCheckTimeout bounds the cold/stale-cache startup
// check. SHIKARI_UPDATE_POPUP_TIMEOUT_MS overrides (tests /
// slow links); the bound is named in the failure line.
func updatePopupCheckTimeout() time.Duration {
	if v := strings.TrimSpace(os.Getenv("SHIKARI_UPDATE_POPUP_TIMEOUT_MS")); v != "" {
		if ms, err := strconv.Atoi(v); err == nil && ms > 0 {
			return time.Duration(ms) * time.Millisecond
		}
	}
	return 3 * time.Second
}

const updateLaterSnooze = 24 * time.Hour

// updateChoiceSuppresses reports whether a persisted Skip/Later
// choice silences the popup/notice for latest.
func updateChoiceSuppresses(c ghUpdateCache, latest string) bool {
	if c.SkippedVersion != "" && c.SkippedVersion == latest {
		return true
	}
	if c.LaterVersion == latest && ghUpdateNow().Before(c.LaterUntil) {
		return true
	}
	return false
}

// saveUpdateChoice persists a Skip/Later choice into the cache
// file (creating it from the known latest when absent).
func saveUpdateChoice(latest, releaseURL, choice string) error {
	c, ok := loadUpdateCache()
	if !ok {
		c = ghUpdateCache{CheckedAt: ghUpdateNow().UTC(), Latest: latest, ReleaseURL: releaseURL}
	}
	switch choice {
	case "skip":
		c.SkippedVersion = latest
	case "later":
		c.LaterVersion = latest
		c.LaterUntil = ghUpdateNow().Add(updateLaterSnooze).UTC()
	default:
		return fmt.Errorf("update popup: unknown choice %q", choice)
	}
	path := ghUpdateCachePath()
	if path == "" {
		return fmt.Errorf("update popup: no cache path to persist %q choice", choice)
	}
	data, err := json.Marshal(c)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, data, 0o644); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

type updatePopupInfo struct {
	Current    string
	Latest     string
	ReleaseURL string
	Source     string // "cache" | "fresh check" | "stale cache (refresh failed)"
	Note       string // named offline/refresh detail, shown on the card
}

// decideUpdatePopup resolves whether the popup should open.
// It may do ONE bounded network check (stale/missing cache);
// checkErr is the named failure when that check could not run
// and no usable cache exists (caller prints it, TUI continues).
func decideUpdatePopup(ctx context.Context) (info *updatePopupInfo, checkErr error) {
	if ghUpdateOptedOut() {
		return nil, nil
	}
	// Loop guard: a process re-exec'd by the popup for version X
	// never pops up again for X (the new binary is X anyway;
	// this covers a mirror whose latest moved mid-update).
	reexeced := strings.TrimSpace(os.Getenv("SHIKARI_UPDATE_POPUP_REEXECED"))
	c, haveCache := loadUpdateCache()
	fresh := haveCache && ghUpdateNow().Sub(c.CheckedAt) <= ghUpdateCacheTTL
	if fresh {
		if compareSemver(version, c.Latest) < 0 &&
			!updateChoiceSuppresses(c, c.Latest) && reexeced != c.Latest {
			return &updatePopupInfo{Current: version, Latest: c.Latest,
				ReleaseURL: c.ReleaseURL, Source: "cache"}, nil
		}
		return nil, nil
	}
	// Stale/missing: bounded synchronous check so the FIRST
	// start pops up too (the cold-cache gap). Timeout named.
	timeout := updatePopupCheckTimeout()
	cctx, cancel := context.WithTimeout(ctx, timeout)
	rel, err := refreshUpdateCache(cctx)
	cancel()
	if err != nil {
		if haveCache && compareSemver(version, c.Latest) < 0 &&
			!updateChoiceSuppresses(c, c.Latest) && reexeced != c.Latest {
			return &updatePopupInfo{Current: version, Latest: c.Latest,
				ReleaseURL: c.ReleaseURL, Source: "stale cache (refresh failed)",
				Note: fmt.Sprintf("%s: refresh failed within %s (%v) — showing the cached result; Update now will retry the download", updateCheckFailureKind(err), timeout, err)}, nil
		}
		return nil, fmt.Errorf("update check: %s within %s (%v) — continuing on shikari %s, no update applied; `shikari update --check` retries", updateCheckFailureKind(err), timeout, err, version)
	}
	latest := rel.version()
	if compareSemver(version, latest) >= 0 {
		return nil, nil
	}
	if nc, ok := loadUpdateCache(); ok && updateChoiceSuppresses(nc, latest) {
		return nil, nil
	}
	if reexeced == latest {
		return nil, nil
	}
	return &updatePopupInfo{Current: version, Latest: latest,
		ReleaseURL: rel.HTMLURL, Source: "fresh check"}, nil
}

// resolveUpdateExe locates the running binary, following a
// symlink to its target (the file that must be replaced).
func resolveUpdateExe() (string, error) {
	exe, err := os.Executable()
	if err != nil {
		return "", fmt.Errorf("update: cannot locate current binary: %w", err)
	}
	if resolved, rerr := filepath.EvalSymlinks(exe); rerr == nil {
		exe = resolved
	}
	return exe, nil
}

// popupApplyUpdate is the Update-now action: fetch the release
// (assets + checksums), then the proven apply path. Injectable
// for tests. Returns the apply log lines for the done card.
var popupApplyUpdate = func(ctx context.Context, info updatePopupInfo) (string, error) {
	rel, err := fetchLatestRelease(ctx)
	if err != nil {
		return "", err
	}
	saveUpdateCache(rel)
	exe, err := resolveUpdateExe()
	if err != nil {
		return "", err
	}
	var buf bytes.Buffer
	if err := applyReleaseUpdate(ctx, rel, exe, &buf); err != nil {
		return buf.String(), err
	}
	// Post-replace proof: the file on disk now reports the new
	// version (apply already proved the staged binary pre-swap).
	out, verr := exec.CommandContext(ctx, exe, "version").CombinedOutput()
	if verr != nil {
		return buf.String(), fmt.Errorf("update: installed binary at %s does not run `version` (%v): %s — rollback copy is %s.bak-prev", exe, verr, strings.TrimSpace(string(out)), exe)
	}
	first := strings.SplitN(strings.TrimSpace(string(out)), "\n", 2)[0]
	fmt.Fprintf(&buf, "update: on-disk proof: %s\n", first)
	return buf.String(), nil
}

// --- popup model -------------------------------------------------------

type updatePopupState int

const (
	popupChoose updatePopupState = iota
	popupUpdating
	popupDone
	popupFailed
)

type updatePopupDoneMsg struct {
	log string
	err error
}

type updatePopupModel struct {
	info     updatePopupInfo
	state    updatePopupState
	selected int // 0 update, 1 later, 2 skip
	width    int
	height   int
	log      string
	failErr  error
	choice   string // final: later|skip|restart|continue|quit
	note     string
}

var updatePopupChoices = []struct{ label, hint string }{
	{"Update now", "download + checksum-verify + replace, then restart into the new version"},
	{"Later", "remind me in 24h (this version only)"},
	{"Skip this version", "never pop up for this version again"},
}

func newUpdatePopupModel(info updatePopupInfo) updatePopupModel {
	// width/height stay 0 until the first WindowSizeMsg: a
	// guessed-size first frame followed by a resize repaint
	// left border remnants of the narrow card on screen
	// (NEXT25 PTY screenshot proof).
	return updatePopupModel{info: info}
}

func (m updatePopupModel) Init() tea.Cmd { return nil }

func (m *updatePopupModel) startUpdate() tea.Cmd {
	m.state = popupUpdating
	m.failErr = nil
	info := m.info
	return func() tea.Msg {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Minute)
		defer cancel()
		log, err := popupApplyUpdate(ctx, info)
		return updatePopupDoneMsg{log: log, err: err}
	}
}

func (m updatePopupModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		changed := (msg.Width > 0 && msg.Width != m.width) ||
			(msg.Height > 0 && msg.Height != m.height)
		if msg.Width > 0 {
			m.width = msg.Width
		}
		if msg.Height > 0 {
			m.height = msg.Height
		}
		if changed {
			// Force a full repaint: the diff renderer left
			// border remnants of the previous-size card on
			// screen when the first size report (80x24
			// default) gave way to the real terminal size
			// (NEXT25 PTY screenshot proof).
			return m, tea.ClearScreen
		}
		return m, nil
	case updatePopupDoneMsg:
		m.log = msg.log
		if msg.err != nil {
			m.state = popupFailed
			m.failErr = msg.err
		} else {
			m.state = popupDone
		}
		return m, tea.ClearScreen
	case tea.MouseClickMsg:
		if m.state == popupChoose && msg.Button == tea.MouseLeft {
			if idx := m.choiceAtRow(msg.Y); idx >= 0 {
				m.selected = idx
				return m.confirmChoice()
			}
		}
		return m, nil
	case tea.KeyPressMsg:
		key := msg.String()
		switch m.state {
		case popupChoose:
			switch key {
			case "up", "k":
				m.selected = (m.selected + len(updatePopupChoices) - 1) % len(updatePopupChoices)
			case "down", "j", "tab":
				m.selected = (m.selected + 1) % len(updatePopupChoices)
			case "u", "U":
				m.selected = 0
				return m.confirmChoice()
			case "l", "L":
				m.selected = 1
				return m.confirmChoice()
			case "s", "S":
				m.selected = 2
				return m.confirmChoice()
			case "enter":
				return m.confirmChoice()
			case "esc", "q":
				m.selected = 1
				return m.confirmChoice()
			case "ctrl+c":
				m.choice = "quit"
				return m, tea.Quit
			default:
				m.note = "key " + key + ": no action here — up/down + enter, or u update / l later / s skip"
			}
		case popupUpdating:
			// No keys mid-download: interrupting could leave the
			// swap half-done; the apply path itself is atomic.
			m.note = "update in progress — keys are paused until it finishes or fails by name"
		case popupDone:
			switch key {
			case "enter", "r", "R":
				m.choice = "restart"
				return m, tea.Quit
			case "q", "esc":
				m.choice = "continue"
				return m, tea.Quit
			case "ctrl+c":
				m.choice = "quit"
				return m, tea.Quit
			}
		case popupFailed:
			switch key {
			case "r", "R", "u", "U":
				return m, tea.Batch(tea.ClearScreen, m.startUpdate())
			case "enter", "q", "esc":
				m.choice = "continue"
				return m, tea.Quit
			case "ctrl+c":
				m.choice = "quit"
				return m, tea.Quit
			}
		}
		return m, nil
	}
	return m, nil
}

func (m updatePopupModel) confirmChoice() (tea.Model, tea.Cmd) {
	switch m.selected {
	case 0:
		return m, tea.Batch(tea.ClearScreen, m.startUpdate())
	case 1:
		m.choice = "later"
	default:
		m.choice = "skip"
	}
	return m, tea.Quit
}

// cardLines builds the card body; choiceRow indexes (into the
// returned slice) mark where each choice sits, for mouse hits.
func (m updatePopupModel) cardLines() (lines []string, choiceRows []int) {
	lines = append(lines,
		"SHIKARI update available",
		"",
		fmt.Sprintf("  shikari %s  ->  %s", m.info.Current, m.info.Latest),
	)
	if m.info.ReleaseURL != "" {
		lines = append(lines, "  "+m.info.ReleaseURL)
	}
	lines = append(lines, "  (known from: "+m.info.Source+")")
	if m.info.Note != "" {
		lines = append(lines, "  "+m.info.Note)
	}
	lines = append(lines, "")
	switch m.state {
	case popupChoose:
		for i, c := range updatePopupChoices {
			marker := "  "
			if i == m.selected {
				marker = "> "
			}
			choiceRows = append(choiceRows, len(lines))
			lines = append(lines, marker+c.label+"  —  "+c.hint)
		}
		lines = append(lines, "",
			"up/down + enter · u update · l later · s skip · esc later · ctrl+c quit")
	case popupUpdating:
		lines = append(lines,
			"Updating: downloading the release archive, verifying its",
			"SHA-256 checksum, proving the staged binary's version,",
			"then atomically replacing this binary (rollback kept)...",
			"Do not close this terminal until it finishes or fails by name.")
	case popupDone:
		lines = append(lines,
			fmt.Sprintf("Updated: shikari %s -> %s installed.", m.info.Current, m.info.Latest))
		for _, l := range strings.Split(strings.TrimSpace(m.log), "\n") {
			if l != "" {
				lines = append(lines, "  "+l)
			}
		}
		lines = append(lines, "",
			"[Enter] Restart into shikari "+m.info.Latest+" now",
			"[q]     Continue this session on "+m.info.Current+" (next start uses "+m.info.Latest+")")
	case popupFailed:
		lines = append(lines,
			"Update FAILED — you are still on shikari "+m.info.Current+".",
			"Reason: "+m.failErr.Error())
		for _, l := range strings.Split(strings.TrimSpace(m.log), "\n") {
			if l != "" {
				lines = append(lines, "  "+l)
			}
		}
		lines = append(lines, "",
			"[r] Retry update    [Enter/q] Continue on "+m.info.Current)
	}
	if m.note != "" {
		lines = append(lines, "", m.note)
	}
	return lines, choiceRows
}

// wrapCardLines word-wraps card lines to maxInner so a long
// failure reason or release URL is never truncated away (the
// first live journey cut the quota reason mid-path). Returns
// the wrapped lines and the remapped choice row indexes.
func wrapCardLines(lines []string, choiceRows []int, maxInner int) ([]string, []int) {
	if maxInner < 20 {
		maxInner = 20
	}
	var out []string
	rows := make([]int, len(choiceRows))
	choiceAt := map[int]int{}
	for i, r := range choiceRows {
		choiceAt[r] = i
	}
	for li, l := range lines {
		if idx, isChoice := choiceAt[li]; isChoice {
			rows[idx] = len(out)
		}
		rest := l
		for len([]rune(rest)) > maxInner {
			r := []rune(rest)
			cut := maxInner
			for cut > maxInner/2 && r[cut] != ' ' {
				cut--
			}
			if r[cut] != ' ' {
				cut = maxInner
			}
			out = append(out, string(r[:cut]))
			rest = "    " + strings.TrimSpace(string(r[cut:]))
		}
		out = append(out, rest)
	}
	return out, rows
}

func (m updatePopupModel) maxInner() int {
	maxInner := m.width - 6
	if maxInner > 96 {
		maxInner = 96
	}
	if maxInner < 20 {
		maxInner = 20
	}
	return maxInner
}

// renderCard draws the bordered card centered in width x height.
func (m updatePopupModel) renderCard() string {
	rawLines, rawRows := m.cardLines()
	lines, _ := wrapCardLines(rawLines, rawRows, m.maxInner())
	inner := 0
	for _, l := range lines {
		if len([]rune(l)) > inner {
			inner = len([]rune(l))
		}
	}
	var b strings.Builder
	b.WriteString("┌" + strings.Repeat("─", inner+2) + "┐\n")
	for _, l := range lines {
		r := []rune(l)
		if len(r) > inner {
			r = r[:inner]
		}
		b.WriteString("│ " + string(r) + strings.Repeat(" ", inner-len(r)) + " │\n")
	}
	b.WriteString("└" + strings.Repeat("─", inner+2) + "┘")
	card := b.String()
	// Center horizontally; vertical centering via blank lines.
	cardW := inner + 4
	pad := (m.width - cardW) / 2
	if pad < 0 {
		pad = 0
	}
	cardLines := strings.Split(card, "\n")
	top := (m.height - len(cardLines)) / 2
	if top < 0 {
		top = 0
	}
	var out strings.Builder
	out.WriteString(strings.Repeat("\n", top))
	for i, l := range cardLines {
		if i > 0 {
			out.WriteString("\n")
		}
		out.WriteString(strings.Repeat(" ", pad) + l)
	}
	return out.String()
}

// choiceAtRow maps a mouse Y to a choice index, or -1. Layout
// mirrors renderCard: top pad + border + card lines.
func (m updatePopupModel) choiceAtRow(y int) int {
	rawLines, rawRows := m.cardLines()
	lines, choiceRows := wrapCardLines(rawLines, rawRows, m.maxInner())
	top := (m.height - (len(lines) + 2)) / 2
	if top < 0 {
		top = 0
	}
	for i, row := range choiceRows {
		if y == top+1+row {
			return i
		}
	}
	return -1
}

func (m updatePopupModel) View() tea.View {
	if m.width <= 0 || m.height <= 0 {
		v := tea.NewView("")
		v.AltScreen = true
		return v
	}
	v := tea.NewView(m.renderCard())
	v.AltScreen = true
	v.MouseMode = tea.MouseModeCellMotion
	return v
}

// maybeUpdatePopup is the bare-start gate, replacing the old
// stderr-only notice. Returns "quit" when the user ctrl+c'd the
// popup (caller exits instead of opening the TUI); "" otherwise.
// A restart choice re-execs into the new binary and never
// returns on success; a failed re-exec is named and the TUI
// continues on the old process (new binary on disk for next run).
func stdoutIsTerminal() bool {
	fi, err := os.Stdout.Stat()
	return err == nil && fi.Mode()&os.ModeCharDevice != 0
}

func maybeUpdatePopup() string {
	if ghUpdateOptedOut() {
		return ""
	}
	if !stdinIsTerminal() || !stdoutIsTerminal() {
		bareUpdateNotice() // non-TTY: plain line, scripts unchanged
		return ""
	}
	info, checkErr := decideUpdatePopup(context.Background())
	if checkErr != nil {
		fmt.Fprintln(os.Stderr, checkErr.Error())
		return ""
	}
	if info == nil {
		return ""
	}
	final, err := tea.NewProgram(newUpdatePopupModel(*info)).Run()
	if err != nil {
		fmt.Fprintf(os.Stderr, "update popup: TUI failed (%v) — %s; run `shikari update` to update\n",
			err, updateNoticeLine(info.Current, info.Latest, info.ReleaseURL))
		return ""
	}
	m, ok := final.(updatePopupModel)
	if !ok {
		return ""
	}
	switch m.choice {
	case "later", "skip":
		if err := saveUpdateChoice(info.Latest, info.ReleaseURL, m.choice); err != nil {
			fmt.Fprintf(os.Stderr, "update popup: could not persist %q choice (%v) — popup may return next start\n", m.choice, err)
		}
	case "restart":
		exe, err := resolveUpdateExe()
		if err != nil {
			fmt.Fprintf(os.Stderr, "update: restart failed (%v) — close and run `shikari` again to use %s\n", err, info.Latest)
			return ""
		}
		fmt.Fprintf(os.Stderr, "update: restarting into shikari %s...\n", info.Latest)
		if err := reexecSelf(exe, info.Latest); err != nil {
			fmt.Fprintf(os.Stderr, "update: restart failed (%v) — close and run `shikari` again to use %s\n", err, info.Latest)
			return ""
		}
	case "quit":
		return "quit"
	}
	return ""
}
