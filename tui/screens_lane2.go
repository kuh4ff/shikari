package tui

// Lane-2 screens (additive, side candidate): the nine setup /
// navigation surfaces composed on the lane-1 shell contract
// (RenderShell). Each builder is a pure function from real
// display state (KeyRow, sessionRow, PaletteEntry, the shared
// paletteCommands registry) to a ShellState, so frame tests can
// render every screen at every breakpoint without a terminal,
// a network, or a hunt.
//
// Honest-label contract (no false positives):
//   - OK       only when the caller supplies proof detail
//              (a PASS with no detail is DEGRADED, unverified).
//   - DEGRADED the capability runs reduced / is unchecked /
//              optional-and-absent; the row says what it costs.
//   - BLOCKED  the named capability cannot run at all; the row
//              says why and what unblocks it.
// A missing input is never rendered as PASS, a missing key is
// never counted ok, an untested session is never "live", and
// no builder ever receives a credential value: KeyRow carries
// display state only and LunaInput carries KeySet bool only.

import (
	"fmt"
	"regexp"
	"runtime"
	"strings"
	"time"

	tea "charm.land/bubbletea/v2"

	"shikari/core/keys"
)

// HonestLabel is the word every lane-2 row carries; colour is
// reinforcement only, the word is the meaning.
type HonestLabel string

const (
	LabelOK       HonestLabel = "OK"
	LabelDegraded HonestLabel = "DEGRADED"
	LabelBlocked  HonestLabel = "BLOCKED"
)

// Lane2ScreenDef is one lane-2 surface in sidebar order.
type Lane2ScreenDef struct {
	ID     string
	Title  string
	Short  string // sidebar label: fits the 18-col narrow rail
	Action string
}

// Lane2Screens is the canonical lane-2 screen list. The
// sidebar, the palette rows and the frame tests all derive
// from this one list so they cannot drift apart.
func Lane2Screens() []Lane2ScreenDef {
	// Keys count derives from the registry catalog, never a
	// hard-coded number: the label said 15 long after the
	// catalog dropped to 14 (23 Dec deep audit).
	nKeys := len(keys.Registry)
	return []Lane2ScreenDef{
		{"start", "Start / main menu", "Start", "nav.start"},
		{"keys", fmt.Sprintf("API keys (%d)", nKeys), fmt.Sprintf("API keys %d", nKeys), "nav.keys"},
		{"luna", "Luna AI setup", "Luna AI", "nav.luna"},
		{"setup", "Setup: Chrome/CA/OAST/WSL/tools", "Setup gates", "nav.setup"},
		{"sessions", "Sessions test-a/b/c", "Sessions a/b/c", "nav.sessions"},
		{"windows", "Windows / panes / modal", "Windows", "nav.windows"},
		{"palette", "Command palette", "Palette", "nav.palette"},
		{"graphs", "Graphs / flows / commands", "Graphs/flows", "nav.graphs"},
		{"book", "Session book", "Session book", "nav.book"},
		{"lanea", "All screens (35 dedicated)", "All screens", "nav.lanea"},
		{"targets", "Multi-target tabs", "Targets", "nav.targets"},
	}
}

func lane2Sidebar(active string) []SidebarItem {
	defs := Lane2Screens()
	items := make([]SidebarItem, 0, len(defs))
	for i, d := range defs {
		key := fmt.Sprintf("%d", i+1)
		if i == 9 {
			key = "0" // All screens: the key that actually jumps there
		}
		if i == 10 {
			key = "T" // Targets: ditto, never a fake "11" key
		}
		items = append(items, SidebarItem{
			Num: i + 1, Key: key, Label: d.Short, Action: d.Action,
			Active: d.ID == active,
		})
	}
	return items
}

// lane2Footer is generated from the action registry the key
// handler dispatches through (registryKeyAction), so a hint
// shown is a key that works with the same ActionID as the
// click. No [enter open]: enter only exists where a button
// registers it. q says quit only where q actually quits.
func lane2Footer(active string, extra ...FooterAction) []FooterAction {
	qLabel := "back"
	if active == "start" {
		qLabel = "quit"
	}
	base := []FooterAction{
		{Key: "ctrl+k", Label: "palette", Action: "palette", Enabled: true},
		{Key: ":", Label: "command", Action: "command.mode", Enabled: true},
		{Key: "/", Label: "search", Action: "search", Enabled: true},
		{Key: "v", Label: "verbose", Action: "verbose.cycle", Enabled: true},
		{Key: "?", Label: "help", Action: "help", Enabled: true},
		{Key: "q", Label: qLabel, Action: "back", Enabled: true},
	}
	return append(extra, base...)
}

func lane2Base(active, target string, pills []string) ShellState {
	return ShellState{
		Title: "SHIKARI", Target: target, Pills: pills,
		Sidebar: lane2Sidebar(active),
		Phases:  phaseNames, ActivePhase: 0,
		Footer: lane2Footer(active),
	}
}

// lane2Window keeps the selected row visible when a list is
// longer than one frame: the shell draws rows top-down, so a
// selection below the fold would otherwise be invisible.
func lane2Window(rows []string, sel, max int) ([]string, int) {
	if max <= 0 || len(rows) <= max {
		return rows, sel
	}
	start := sel - max/2
	if start < 0 {
		start = 0
	}
	if start+max > len(rows) {
		start = len(rows) - max
	}
	out := append([]string{}, rows[start:start+max]...)
	out = append(out, fmt.Sprintf("... %d rows total, showing %d-%d (filter / arrows to move)",
		len(rows), start+1, start+max))
	return out, sel - start
}

// --- 1. Start / main menu -----------------------------------

// StartInput is the real state the start screen summarises.
// Empty strings mean "not checked yet", never PASS.
type StartInput struct {
	Target       string
	Sessions     int    // stored hunt sessions on disk
	SetupSummary string // e.g. "setup 6/8 PASS" or ""
	KeysSummary  string // KeysSummary(rows) or ""
	AILine       string // probe line or ""
	// Counts behind the summaries (P1-4): the [OK]/[DEGRADED]/
	// [BLOCKED] label derives from these, never from a summary
	// string merely being non-empty. Total 0 = not counted; the
	// label then falls back to parsing "a/b" out of the summary,
	// and an unparseable summary is DEGRADED, never OK.
	SetupPass, SetupTotal int
	KeysOK, KeysTotal     int
	AuthSessions          int // captured test-a/b/c roles (P2-5 label split)
}

// startCountLabel derives the honest label from a pass/total
// count: all pass = OK, some = DEGRADED, none = BLOCKED,
// uncounted = DEGRADED (unchecked is never OK).
func startCountLabel(pass, total int, summary string) HonestLabel {
	if total <= 0 {
		pass, total = parseCountPair(summary)
	}
	switch {
	case total <= 0:
		return LabelDegraded
	case pass >= total:
		return LabelOK
	case pass <= 0:
		return LabelBlocked
	default:
		return LabelDegraded
	}
}

// parseCountPair extracts the first "a/b" count pair from a
// summary string ("setup 2/8 PASS", "keys 3/15 ok"); 0,0 when
// the string carries no counts.
func parseCountPair(s string) (int, int) {
	m := countPairRe.FindStringSubmatch(s)
	if m == nil {
		return 0, 0
	}
	var a, b int
	fmt.Sscanf(m[1], "%d", &a)
	fmt.Sscanf(m[2], "%d", &b)
	return a, b
}

var countPairRe = regexp.MustCompile(`(\d+)\s*/\s*(\d+)`)

func StartMenuState(in StartInput) ShellState {
	target := in.Target
	if target == "" {
		target = "no target yet"
	}
	resumeLabel, resumeOK := LabelOK, true
	if in.Sessions <= 0 {
		resumeLabel, resumeOK = LabelBlocked, false
	}
	// NEXT20-TUI: guided setup and API keys are OPTIONAL —
	// 0 passing gates / 0 keys must never read BLOCKED (a fresh
	// user read it as "tool cannot run"). DEGRADED + the plain
	// consequence; only resume-with-nothing is truly blocked.
	setupLabel, setupNote := LabelDegraded, "setup state not checked yet - open setup to verify each gate"
	if in.SetupSummary != "" {
		setupLabel = startCountLabel(in.SetupPass, in.SetupTotal, in.SetupSummary)
		if setupLabel == LabelBlocked {
			setupLabel = LabelDegraded
		}
		setupNote = in.SetupSummary + " - optional, hunt still runs; finish gates anytime with s"
	}
	keysLabel, keysNote := LabelDegraded, "keys not checked yet - key-gated hunters may skip"
	if in.KeysSummary != "" {
		keysLabel = startCountLabel(in.KeysOK, in.KeysTotal, in.KeysSummary)
		if keysLabel == LabelBlocked {
			keysLabel = LabelDegraded
		}
		keysNote = in.KeysSummary + " - optional, key-gated hunters skip with a reason"
	}
	aiLabel, aiNote := LabelDegraded, "AI not probed yet - deterministic engine runs either way"
	if in.AILine != "" {
		aiNote = in.AILine
		if strings.Contains(in.AILine, "AI: ON") {
			aiLabel = LabelOK
		}
	}
	st := lane2Base("start", target, []string{"start", string(aiLabel) + " ai"})
	st.Tabs = []string{"menu", "sessions", "setup"}
	// Availability rows (new hunt / palette / help) carry no
	// [OK] proof label: being openable is not proof supplied.
	st.Rows = []string{
		"new hunt - pick a target, scope is asked first",
		fmt.Sprintf("[%s] resume hunt session - %d hunt sessions stored, %d auth roles captured", resumeLabel, in.Sessions, in.AuthSessions),
		fmt.Sprintf("[%s] guided setup - %s", setupLabel, setupNote),
		fmt.Sprintf("[%s] API keys - %s", keysLabel, keysNote),
		fmt.Sprintf("[%s] Luna AI (advisory only) - %s", aiLabel, aiNote),
		"command palette - ctrl+k, every command with its precondition",
		"help / commands reference",
		"report / session book - open the latest bundle (enter/o), never a stale path claim",
		"sessions test-a/b/c - own test accounts only, cookie values masked, capture after target choice",
	}
	if !resumeOK {
		st.Rows[1] += " - BLOCKED: nothing to resume, start a new hunt"
	}
	st.Rows = append(st.Rows,
		"",
		"how a hunt runs: discover -> live hosts -> endpoints -> fingerprint -> hunt -> validate -> report",
		"scope guard: only in-scope hosts are ever requested; out-of-scope is listed, never tested",
		"exploitation is approval-gated per run, never default, never destructive",
	)
	// Enter opens the SELECTED row (same action as clicking
	// it), never a fixed resume: with the cursor on "new hunt"
	// and 0 sessions, enter used to hit the disabled resume
	// button and only show a BLOCKED note - the target form
	// never opened (human test 25 Dec, FAIL 3). Resume keeps
	// its own key/chip and its row (down + enter).
	st.Buttons = []FooterAction{
		{Key: "n", Label: "new hunt", Action: "new", Enabled: true},
		{Key: "enter", Label: "open selected", Action: "open.selected", Enabled: true},
		{Key: "R", Label: "resume", Action: "resume", Enabled: resumeOK},
		{Key: "s", Label: "setup", Action: "setup", Enabled: true},
		{Key: "K", Label: "keys", Action: "keys.add", Enabled: true},
	}
	st.Footer = lane2Footer("start",
		FooterAction{Key: "enter", Label: "open selected", Action: "open.selected", Enabled: true})
	st.InspectorMD = "# Start\n\nBare `shikari` lands here. " +
		"Setup gates are target-independent; test-a/b/c capture is " +
		"offered only after a target is chosen, never in setup.\n\n" +
		"- **OK** proof supplied\n- **DEGRADED** runs reduced / unchecked\n" +
		"- **BLOCKED** cannot run, row says why\n"
	return st
}

// --- 2. API keys (14 identities) -----------------------------

// Keys15State renders the registry identities from real
// KeyRow display state. A row count other than the catalog
// size is itself DEGRADED (registry drift), never silently
// padded. (Name kept from the 15-identity era; the count
// derives from keys.Registry.)
func Keys15State(rows []KeyRow, sel int) ShellState {
	st := lane2Base("keys", "credentials", []string{KeysSummary(rows)})
	st.Tabs = []string{"identities", "summary"}
	if len(rows) != len(keys.Registry) {
		st.Rows = append(st.Rows, fmt.Sprintf(
			"[%s] registry drift: %d identities shown, %d expected - do not trust the count",
			LabelDegraded, len(rows), len(keys.Registry)))
	}
	for _, r := range rows {
		label := LabelOK
		switch r.Status {
		case keys.StatusOK:
		case keys.StatusInvalid, keys.StatusExpired:
			label = LabelBlocked
		default: // missing, unknown, quota, never-validated
			label = LabelDegraded
		}
		st.Rows = append(st.Rows, fmt.Sprintf("[%s] %s (%s) - unlocks %s - %s",
			label, r.Name, strings.Trim(r.PillText(), "[]"), r.Unlocks, r.SourceNote()))
	}
	if sel < 0 || sel >= len(rows) {
		sel = 0
	}
	st.SelectedRow = sel
	if len(rows) != len(keys.Registry) {
		st.SelectedRow = sel + 1 // drift row is row 0
	}
	selMissing := len(rows) == 0 || rows[sel].Status == keys.StatusMissing
	st.Buttons = []FooterAction{
		// Enter opens the selected row (same as clicking it):
		// before this, enter on the keys screen did nothing
		// at all (23 Dec audit, row click x7 + enter x3 dead).
		{Key: "enter", Label: "open selected", Action: "keys.add", Enabled: len(rows) > 0},
		{Key: "a", Label: "add", Action: "keys.add", Enabled: len(rows) > 0},
		{Key: "t", Label: "test", Action: "keys.test", Enabled: !selMissing},
		{Key: "r", Label: "rotate", Action: "keys.rotate", Enabled: !selMissing},
		{Key: "i", Label: "import", Action: "keys.import", Enabled: len(rows) > 0},
	}
	if len(rows) > 0 {
		r := rows[sel]
		st.InspectorMD = fmt.Sprintf("# %s\n\n- status %s\n- source %s\n"+
			"- unlocks %s\n- signup %s\n\nValue is never shown, "+
			"logged or rendered. Missing/unknown is DEGRADED: "+
			"key-gated hunters skip with a reason, the rest run. "+
			"Invalid/expired is BLOCKED for that identity until rotated.",
			r.Name, r.PillText(), r.SourceNote(), r.Unlocks, r.SignupURL)
	}
	return st
}

// --- 3. Luna AI setup (advisory) ------------------------------

// LunaInput carries setup state only - never the key value.
type LunaInput struct {
	Provider   string
	Model      string
	BaseURLSet bool
	KeySet     bool
	ProbeOn    *bool // nil = never probed
	Reason     string
}

func LunaSetupState(in LunaInput) ShellState {
	label, note := LabelDegraded, "not probed yet - unverified, deterministic engine is the core"
	switch {
	case !in.KeySet:
		label, note = LabelBlocked, "no API key set - Luna cannot run; core hunt is unaffected"
	case in.ProbeOn != nil && *in.ProbeOn:
		label, note = LabelOK, "probe ON - advisory only, never a verdict"
	case in.ProbeOn != nil && !*in.ProbeOn:
		label, note = LabelDegraded, "probe OFF - deterministic fallback"
		if in.Reason != "" {
			note += ": " + lane2Redact(in.Reason)
		}
	}
	provider, model := in.Provider, in.Model
	if provider == "" {
		provider = "(not set)"
	}
	if model == "" {
		model = "(not set)"
	}
	keyState, baseState := "not set", "default"
	if in.KeySet {
		keyState = "set (masked, env-only, never shown)"
	}
	if in.BaseURLSet {
		baseState = "custom endpoint set"
	}
	st := lane2Base("luna", "Luna AI", []string{string(label), "advisory only"})
	st.Tabs = []string{"setup", "limits"}
	st.Rows = []string{
		fmt.Sprintf("[%s] Luna - %s", label, note),
		fmt.Sprintf("provider: %s", provider),
		fmt.Sprintf("model: %s", model),
		fmt.Sprintf("base URL: %s", baseState),
		fmt.Sprintf("API key: %s", keyState),
		"advisory only: Luna suggests, the deterministic engine decides",
		"third-party relay is not private: no sensitive target data",
	}
	st.Buttons = []FooterAction{
		{Key: "enter", Label: "test & save", Action: "luna.test", Enabled: in.KeySet},
		{Key: "e", Label: "edit fields", Action: "luna.edit", Enabled: true},
		{Key: "x", Label: "clear", Action: "luna.clear", Enabled: in.KeySet},
	}
	st.InspectorMD = "# Luna (advisory)\n\nOptional AI layer. " +
		"OFF or BLOCKED never blocks a hunt: the deterministic " +
		"rule engine is the core and runs 100% without AI. " +
		"Key is env-only for this session, never written to disk, " +
		"never shown. A relay endpoint sees what is sent to it - " +
		"keep target secrets out."
	return st
}

// --- 4. Setup gates: Chrome / CA / OAST / WSL / tools --------

// SetupGate is one setup signal as the wizard records it.
// Status: PASS | WARN | FAIL | SKIP | PENDING.
type SetupGate struct {
	ID, Name, Status, Detail, Consequence string
}

// CanonicalSetupGates is the lane-2 gate order. A gate absent
// from the caller's input renders PENDING/DEGRADED - the
// screen never invents a PASS for a gate it was not given.
var CanonicalSetupGates = []struct{ ID, Name, Consequence string }{
	{"chrome", "Chrome browser", "browse/JS recon cannot run; static crawling still works"},
	{"ca", "Intercept CA trust + proxy MITM", "proxy cannot MITM in-scope HTTPS in your browser"},
	{"oast", "OAST collaborator", "blind findings stay needs-review; SSRF ceiling stays Medium"},
	{"wsl", "WSL for linux-only tools", "linux-only catalog tools cannot run on this machine"},
	{"tools", "Recon tool pack", "missing tools skip honestly per hunter; present = on disk, not run-verified"},
}

func gateLabel(g SetupGate) (HonestLabel, string) {
	switch strings.ToUpper(strings.TrimSpace(g.Status)) {
	case "PASS":
		if strings.TrimSpace(g.Detail) == "" {
			return LabelDegraded, "PASS claimed with no proof detail - unverified"
		}
		return LabelOK, lane2Redact(g.Detail)
	case "FAIL":
		return LabelBlocked, lane2Redact(firstNonEmpty(g.Detail, "gate failed"))
	case "WARN":
		return LabelDegraded, lane2Redact(firstNonEmpty(g.Detail, "gate warning"))
	case "SKIP":
		return LabelDegraded, "skipped by choice - " + g.Consequence
	default: // PENDING or anything unknown
		return LabelDegraded, "not checked yet - " + g.Consequence
	}
}

var lane2SecretRe = regexp.MustCompile(
	`(?i)(sk-[A-Za-z0-9_-]{8,}|ghp_[A-Za-z0-9]{8,}|glpat-[A-Za-z0-9_-]{8,}|xox[bap]-[A-Za-z0-9-]{8,})`)

// lane2Redact scrubs credential-shaped tokens from caller
// free text (probe reasons, gate details) before render, on
// top of the lane-1 label redactor. The screen is never the
// leak path even if a caller passes a raw error string.
func lane2Redact(s string) string {
	return lane2SecretRe.ReplaceAllString(RedactVerboseLine(s), "[redacted]")
}

func firstNonEmpty(a, b string) string {
	if strings.TrimSpace(a) != "" {
		return a
	}
	return b
}

func SetupGatesState(gates []SetupGate, sel int) ShellState {
	byID := map[string]SetupGate{}
	for _, g := range gates {
		byID[g.ID] = g
	}
	pass := 0
	st := lane2Base("setup", "guided setup", nil)
	st.Tabs = []string{"gates", "detail"}
	for _, c := range CanonicalSetupGates {
		g, ok := byID[c.ID]
		if !ok {
			g = SetupGate{ID: c.ID, Name: c.Name, Status: "PENDING", Consequence: c.Consequence}
		}
		// NEXT27-FE: WSL is a Windows-only gate. On Linux the
		// row read PENDING/"linux-only tools cannot run on
		// this machine" — false, they run natively (doctor
		// already PASSes it). Not-needed is the truth here.
		if c.ID == "wsl" && runtime.GOOS != "windows" &&
			(g.Status == "PENDING" || g.Status == "SKIP" || g.Status == "") {
			g.Status = "PASS"
			g.Detail = "not needed on " + runtime.GOOS + " (linux-only tools run natively)"
		}
		if g.Name == "" {
			g.Name = c.Name
		}
		if g.Consequence == "" {
			g.Consequence = c.Consequence
		}
		label, note := gateLabel(g)
		if label == LabelOK {
			pass++
		}
		st.Rows = append(st.Rows, fmt.Sprintf("[%s] %s (%s) - %s",
			label, g.Name, strings.ToUpper(firstNonEmpty(g.Status, "PENDING")), note))
	}
	st.Rows = append(st.Rows,
		"",
		"each gate is live-tested, not file-checked: Chrome CDP, CA MITM leaf, OAST callback, WSL boot, tool resolve",
		"a FAIL blocks only its own capability - the rest of the hunt still runs, labelled",
		"tool install consent: asked ONCE at hunt start (missing count + size, default No); No = named skips, download 0; consent never grants approve gates",
		"auth capture is NOT setup: test-a/test-b are asked after a target is chosen, values masked (screen 5)",
	)
	st.Pills = []string{fmt.Sprintf("setup %d/%d OK", pass, len(CanonicalSetupGates))}
	if sel < 0 || sel >= len(st.Rows) {
		sel = 0
	}
	st.SelectedRow = sel
	st.Buttons = []FooterAction{
		{Key: "enter", Label: "fix selected", Action: "setup.fix", Enabled: pass < len(CanonicalSetupGates)},
		{Key: "r", Label: "recheck all", Action: "setup.recheck", Enabled: true},
		{Key: "s", Label: "skip gate", Action: "setup.skip", Enabled: true},
	}
	st.InspectorMD = "# Setup gates\n\nTarget-independent gates, " +
		"each live-tested. FAIL is BLOCKED for that capability " +
		"only; WARN/PENDING/SKIP is DEGRADED with the cost on " +
		"the row. Sessions are not a setup gate: test-a/b/c " +
		"capture happens after a target is chosen."
	return st
}

// --- 5. Sessions test-a / test-b / test-c ---------------------

// SessionsABCState renders the IDOR account slots from real
// sessionRow state. sameAccount is the caller's identical-
// cookie verdict (the store rejects it at capture; if it ever
// reaches the screen it is BLOCKED, never a pair).
func SessionsABCState(rows []sessionRow, target string, sameAccount bool) ShellState {
	byRole := map[string]sessionRow{}
	var roles []string
	for _, r := range rows {
		byRole[r.Role] = r
		roles = append(roles, r.Role)
	}
	if target == "" {
		target = "no target chosen"
	}
	st := lane2Base("sessions", target, nil)
	st.Tabs = []string{"accounts", "capture"}
	blocked := false
	for _, role := range []string{"test-a", "test-b", "test-c"} {
		r, ok := byRole[role]
		switch {
		case !ok && role == "test-c":
			st.Rows = append(st.Rows, fmt.Sprintf(
				"[%s] %s - not captured (optional third account)", LabelDegraded, role))
		case !ok:
			blocked = true
			st.Rows = append(st.Rows, fmt.Sprintf(
				"[%s] %s - not captured; IDOR swap needs test-a AND test-b, different accounts",
				LabelBlocked, role))
		case r.Live == "expired":
			blocked = true
			st.Rows = append(st.Rows, fmt.Sprintf(
				"[%s] %s - %d cookie(s) %s - live check: expired, re-capture",
				LabelBlocked, role, r.Cookies, r.Names))
		case r.Live == "live":
			st.Rows = append(st.Rows, fmt.Sprintf(
				"[%s] %s - %d cookie(s) %s - live check: live",
				LabelOK, role, r.Cookies, r.Names))
		default:
			st.Rows = append(st.Rows, fmt.Sprintf(
				"[%s] %s - %d cookie(s) %s - live check: untested, not proven live",
				LabelDegraded, role, r.Cookies, r.Names))
		}
	}
	if sameAccount {
		blocked = true
		st.Rows = append(st.Rows, fmt.Sprintf(
			"[%s] same account captured twice - IDOR would prove nothing; re-capture as a different test account",
			LabelBlocked))
	}
	st.Rows = append(st.Rows,
		"",
		"swap engine: every role combination x method, deterministic, no AI dependence",
		"guest-vs-guest proves nothing: roles must be different own test accounts",
		"capture UX: browser login or masked paste; names+hashes only on screen, identical cookies hard-fail, skip names the IDOR cost",
	)
	pill := "idor pair ready"
	if blocked {
		pill = "BLOCKED idor"
	}
	st.Pills = []string{pill, "next: " + NextSessionRole(roles)}
	st.Buttons = []FooterAction{
		{Key: "enter", Label: "capture " + NextSessionRole(roles), Action: "sessions.capture", Enabled: true},
		{Key: "a", Label: "capture " + NextSessionRole(roles), Action: "sessions.capture", Enabled: true},
		{Key: "t", Label: "test role", Action: "sessions.test", Enabled: len(rows) > 0},
		{Key: "x", Label: "remove", Action: "sessions.remove", Enabled: len(rows) > 0},
	}
	st.InspectorMD = "# Sessions\n\nOwn test accounts only. " +
		"Cookie names + hashes only, never values. Capture is " +
		"offered after a target is chosen (test-a, then test-b, " +
		"then optional test-c/admin) and saved per target. " +
		"Untested is DEGRADED, expired/missing/same-account is BLOCKED."
	return st
}

// --- 6. Windows / panes / modal -------------------------------

// WindowsPanesState is the layout reference screen: exact pane
// rects from the lane-1 solver at the current size, plus the
// modal stack state. Inspector hidden under 100 cols is
// DEGRADED (content moves, nothing is lost silently).
func WindowsPanesState(w, h int, modal string, dialogDepth int) ShellState {
	l := SolveShellLayout(w, h)
	st := lane2Base("windows", fmt.Sprintf("%dx%d", l.W, l.H), nil)
	st.Tabs = []string{"panes", "modal"}
	rect := func(name string, r HitRect) string {
		return fmt.Sprintf("[%s] %s pane x=%d y=%d %dx%d", LabelOK, name, r.X, r.Y, r.W, r.H)
	}
	st.Rows = []string{
		rect("header", l.Header),
		rect("sidebar", l.Sidebar),
		rect("main", l.Main),
		rect("footer", l.Footer),
	}
	if l.ShowInspector {
		st.Rows = append(st.Rows, rect("inspector", l.Inspector))
	} else {
		st.Rows = append(st.Rows, fmt.Sprintf(
			"[%s] inspector hidden under 100 cols - detail opens as modal instead", LabelDegraded))
	}
	if dialogDepth > 0 && modal != "" {
		st.Rows = append(st.Rows, fmt.Sprintf(
			"[%s] modal open: %s (depth %d) - esc closes top only, clicks outside follow the dialog rule",
			LabelOK, modal, dialogDepth))
	} else {
		st.Rows = append(st.Rows, fmt.Sprintf(
			"[%s] no modal open - palette/help/keys open as modal over this frame", LabelDegraded))
	}
	st.Pills = []string{fmt.Sprintf("%dx%d", l.W, l.H)}
	st.Buttons = []FooterAction{
		{Key: "tab", Label: "next pane", Action: "windows.next", Enabled: true},
		{Key: "i", Label: "inspector", Action: "windows.inspector", Enabled: l.ShowInspector},
		{Key: "esc", Label: "close modal", Action: "windows.close", Enabled: dialogDepth > 0},
	}
	st.InspectorMD = "# Windows\n\nHeader/sidebar/main/inspector/" +
		"footer tile the frame exactly at 80/120/150/200 cols. " +
		"Every drawn button, tab, row and footer segment " +
		"registers a hit region in the same frame it is drawn."
	return st
}

// --- 7. Command palette ---------------------------------------

// PaletteScreenState renders the real palette registry with
// preconditions: a disabled entry is BLOCKED with its reason,
// never a dead click.
func PaletteScreenState(entries []PaletteEntry, query string, sel int) ShellState {
	return PaletteScreenStateTab(entries, query, sel, 0)
}

// PaletteScreenStateTab is PaletteScreenState with the chip
// row honoured (NEXT32 human FAIL 1): tab 0 = commands,
// tab 1 = settings entries only. Before this the [settings]
// chip rendered but no keyboard path ever activated it and
// the builder ignored the tab entirely, so the chip was dead
// decoration. The filter applies inside the active chip.
func PaletteScreenStateTab(entries []PaletteEntry, query string, sel, tab int) ShellState {
	if tab < 0 || tab > 1 {
		tab = 0
	}
	if tab == 1 {
		var settingsOnly []PaletteEntry
		for _, e := range entries {
			if e.Category == "settings" {
				settingsOnly = append(settingsOnly, e)
			}
		}
		entries = settingsOnly
	}
	filtered := FilterPalette(entries, query)
	st := lane2Base("palette", "command palette", nil)
	st.Tabs = []string{"commands", "settings"}
	st.ActiveTab = tab
	if query != "" {
		st.Pills = []string{"filter: " + query}
	}
	if len(filtered) == 0 {
		st.Rows = append(st.Rows, fmt.Sprintf(
			"[%s] no command matches %q - clear the filter", LabelBlocked, query))
	}
	for _, e := range filtered {
		if e.Enabled {
			hint := e.Hint
			if hint != "" {
				hint = " [" + hint + "]"
			}
			st.Rows = append(st.Rows, fmt.Sprintf("[%s] %s%s - %s",
				LabelOK, e.Title, hint, e.Desc))
		} else {
			st.Rows = append(st.Rows, fmt.Sprintf("[%s] %s - %s",
				LabelBlocked, e.Title, lane2Redact(firstNonEmpty(e.DisabledReason, "precondition unmet"))))
		}
	}
	if sel < 0 || sel >= len(filtered) {
		sel = 0
	}
	runOK := len(filtered) > 0 && filtered[sel].Enabled
	st.Rows, st.SelectedRow = lane2Window(st.Rows, sel, 28)
	st.Buttons = []FooterAction{
		{Key: "enter", Label: "run", Action: "palette.run", Enabled: runOK},
		{Key: "esc", Label: "close", Action: "palette.close", Enabled: true},
	}
	// Palette is a typing surface: q/v/?//: type into the
	// filter, so the footer must not advertise them as
	// shortcuts here (the filter line replaces the footer
	// band while typing). Only enter/esc are live keys.
	st.Footer = []FooterAction{
		{Key: "enter", Label: "run", Action: "palette.run", Enabled: runOK},
		{Key: "esc", Label: "close", Action: "palette.close", Enabled: true},
	}
	st.InspectorMD = "# Palette\n\nctrl+k / ctrl+p, then type to filter " +
		"(the filter line is in the footer). Tab/right switches " +
		"the commands/settings chips (shift+tab/left back); " +
		":settings opens the settings screen. Suggested " +
		"commands first on an empty filter. Disabled rows stay " +
		"visible as BLOCKED with the exact precondition, so the " +
		"palette never offers a dead action silently."
	return st
}

// --- 8. Graphs / flows / commands reference -------------------

// GraphFlowInput is counted state only; zero means "not built
// yet", never "nothing exists on the target".
type GraphFlowInput struct {
	Nodes, Edges           int
	ToolsRun, ToolsMissing int
	PhaseStatus            []string // per phaseNames, "" = unknown
	ChainLines             []string // chain graph lines (hypotheses)
	LaneLines              []string // per-family lane lines
	// Hunt-flow lane: real backend projections (hunt_flow_lane.go).
	// Empty means no run dir was loaded - tabs render BLOCKED.
	LiveLines       []string // recon/crawl/hunt/validate live
	FunnelLines     []string // per-tool funnel drill
	CoverageLines   []string // coverage.json + family coverage
	AccountingLines []string // registry-accounting.json 274-row projection
	GraphPresent    bool     // graph.json existed (0 nodes is then real)
}

// GraphsFlowsState tab: 0 graphs, 1 flows, 2 funnel,
// 3 coverage, 4 accounting (274-row registry), 5 commands.
func GraphsFlowsState(in GraphFlowInput, tab int) ShellState {
	st := lane2Base("graphs", "graphs / flows / funnel / coverage", nil)
	st.Tabs = []string{"graphs", "flows", "funnel", "coverage", "accounting", "commands"}
	if tab < 0 || tab > 5 {
		tab = 0
	}
	st.ActiveTab = tab
	switch tab {
	case 0:
		if in.Nodes == 0 && !in.GraphPresent {
			st.Rows = append(st.Rows, fmt.Sprintf(
				"[%s] attack graph not built yet (no graph.json) - run discover first; this says nothing about the target",
				LabelDegraded))
		} else {
			st.Rows = append(st.Rows, fmt.Sprintf(
				"[%s] attack graph: %d nodes, %d edges", LabelOK, in.Nodes, in.Edges))
		}
		toolsLabel := LabelOK
		if in.ToolsMissing > 0 {
			toolsLabel = LabelDegraded
		}
		st.Rows = append(st.Rows, fmt.Sprintf(
			"[%s] tools run %d, missing %d - missing tools skip honestly per hunter",
			toolsLabel, in.ToolsRun, in.ToolsMissing))
		if len(in.ChainLines) == 0 {
			st.Rows = append(st.Rows, fmt.Sprintf(
				"[%s] no chain plan yet - chains are hypothesised next moves, never findings",
				LabelDegraded))
		}
		for _, ln := range in.ChainLines {
			st.Rows = append(st.Rows, "chain (hypothesis): "+ln)
		}
		st.Rows = append(st.Rows, in.LaneLines...)
	case 2:
		if len(in.FunnelLines) == 0 {
			st.Rows = append(st.Rows, fmt.Sprintf(
				"[%s] tool funnel: no run loaded - start or resume a hunt; routing unproven, not zero",
				LabelBlocked))
		}
		st.Rows = append(st.Rows, in.FunnelLines...)
	case 3:
		if len(in.CoverageLines) == 0 {
			st.Rows = append(st.Rows, fmt.Sprintf(
				"[%s] coverage: no run loaded - start or resume a hunt; coverage unknown, not zero",
				LabelBlocked))
		}
		st.Rows = append(st.Rows, in.CoverageLines...)
	case 4:
		if len(in.AccountingLines) == 0 {
			st.Rows = append(st.Rows, fmt.Sprintf(
				"[%s] registry accounting: no run loaded - 274-row coverage unknown, not zero",
				LabelBlocked))
		}
		st.Rows = append(st.Rows, in.AccountingLines...)
	case 1:
		// Flow nodes from the real per-phase status array
		// (P1-2). No run loaded (every status empty/unknown):
		// pipeline hidden, no pulsing DISCOVER over a BLOCKED
		// row. ActivePhase is the running phase or -1.
		st.PhaseStatus = make([]string, len(phaseNames))
		st.ActivePhase = -1
		anyRecord := false
		for i := range phaseNames {
			s := "unknown"
			if i < len(in.PhaseStatus) && in.PhaseStatus[i] != "" {
				s = in.PhaseStatus[i]
			}
			st.PhaseStatus[i] = s
			if s != "unknown" {
				anyRecord = true
			}
			if s == "running" && st.ActivePhase < 0 {
				st.ActivePhase = i
			}
		}
		st.ShowPipeline = anyRecord
		if len(in.LiveLines) == 0 {
			st.Rows = append(st.Rows, fmt.Sprintf(
				"[%s] live hunt flow: no run loaded - recon/crawl/hunt/validate state unknown, not idle",
				LabelBlocked))
		}
		st.Rows = append(st.Rows, in.LiveLines...)
		for i, name := range phaseNames {
			status := "unknown"
			if i < len(in.PhaseStatus) && in.PhaseStatus[i] != "" {
				status = in.PhaseStatus[i]
			}
			label := LabelDegraded
			if status == "done" || status == "running" {
				label = LabelOK
			}
			what := ""
			if i < len(flowWhat) {
				what = flowWhat[i]
			}
			st.Rows = append(st.Rows, fmt.Sprintf("[%s] %s (%s) - %s",
				label, name, status, what))
		}
	default:
		for _, c := range paletteCommands() {
			st.Rows = append(st.Rows, fmt.Sprintf("[%s] :%s - %s",
				LabelOK, c.name, c.desc))
		}
	}
	st.Rows, st.SelectedRow = lane2Window(st.Rows, 0, 28)
	st.Buttons = []FooterAction{
		{Key: "tab", Label: "next tab", Action: "graphs.tab", Enabled: true},
		{Key: "ctrl+k", Label: "palette", Action: "palette", Enabled: true},
	}
	st.InspectorMD = "# Graphs / flows\n\nCounts come from " +
		"graph.json / coverage of the selected run. A chain is a " +
		"hypothesised next move with its blocked state shown - " +
		"it is never rendered as a finding."
	return st
}

// --- 9. Session book integration ------------------------------

// BookInput is the session-book state of the selected run.
type BookInput struct {
	Present   bool
	Path      string // bundle index.html path, "" if none
	Chapters  int
	URLs      int
	Exchanges int
	Retained  int
	CaptureOn bool
	BookVer   int
}

func SessionBookState(in BookInput) ShellState {
	st := lane2Base("book", "session book", nil)
	st.Tabs = []string{"book", "chapters", "next steps"}
	switch {
	case in.Present && in.CaptureOn && in.Chapters > 0:
		st.Rows = append(st.Rows, fmt.Sprintf(
			"[%s] session book v%d: %d chapters, %d URLs, %d exchanges (%d retained evidence)",
			LabelOK, in.BookVer, in.Chapters, in.URLs, in.Exchanges, in.Retained))
	case in.Present && in.CaptureOn:
		st.Rows = append(st.Rows, fmt.Sprintf(
			"[%s] report bundle present (book v%d) - chapter/exchange counts not read here, enter opens it, o opens its folder",
			LabelDegraded, in.BookVer))
	case in.Present && !in.CaptureOn:
		st.Rows = append(st.Rows, fmt.Sprintf(
			"[%s] book built from inventory/scorecard only - capture was off, exchanges are NOT invented",
			LabelDegraded))
	default:
		st.Rows = append(st.Rows, fmt.Sprintf(
			"[%s] no session book for this run yet - it is written into the report bundle at hunt end",
			LabelDegraded))
	}
	if !in.CaptureOn {
		st.Rows = append(st.Rows, fmt.Sprintf(
			"[%s] exchange archive: capture off (--no-session-book / SHIKARI_SESSION_BOOK=0)",
			LabelBlocked))
	} else {
		st.Rows = append(st.Rows, fmt.Sprintf(
			"[%s] capture on: redaction at capture, metadata for every exchange, body excerpts sampled",
			LabelOK))
	}
	st.Rows = append(st.Rows,
		"chapters: cover/scope, timeline, per-tool, per-hunter, findings, next-steps, appendix",
		"search + URL/exchange viewers load from local JS shards (file:// safe, no fetch)",
		"hashes in SHA256SUMS verify byte identity, not authorship",
	)
	if in.Path != "" {
		st.Rows = append(st.Rows, "open: "+in.Path)
	}
	st.Pills = []string{fmt.Sprintf("book v%d", in.BookVer)}
	st.Buttons = []FooterAction{
		{Key: "enter", Label: "open book", Action: "book.open", Enabled: in.Present && in.Path != ""},
		{Key: "o", Label: "open folder", Action: "book.folder", Enabled: in.Present},
		{Key: "n", Label: "next steps", Action: "book.next", Enabled: in.Present},
	}
	st.InspectorMD = "# Session book\n\nPer-session deep folder " +
		"in the Downloads report bundle: exact payload " +
		"request/response archive (redacted at capture), " +
		"per-tool and per-hunter chapters for what actually " +
		"ran, and a next-steps chapter. Tools/hunters that did " +
		"not run get appendix rows only."
	return st
}

// --- Lane-2 host model ----------------------------------------
//
// Lane2Model is the runnable host for the nine screens: sidebar
// number keys / clicks switch screens, ctrl+k opens the palette
// screen, esc/q returns to start (q on start quits), arrows move
// the row selection, tab cycles the graphs tabs, v cycles the
// verbose level. Actions that belong to the wider tool (new
// hunt, keys.add, book.open, ...) are recorded in LastAction for
// the integrating host to dispatch - this model never fakes
// running them, and a disabled region explains itself in Note.

type Lane2Data struct {
	Base        string // data root; "r" refresh rebuilds from here in-shell (P1-8)
	Start       StartInput
	Keys        []KeyRow
	Luna        LunaInput
	Gates       []SetupGate
	Sessions    []sessionRow
	Target      string
	SameAccount bool
	Palette     []PaletteEntry
	Graph       GraphFlowInput
	Book        BookInput
	LaneA       LaneAData
	Targets     MultiTargetInput // frame 34 tabs; empty = BLOCKED
	// InitialNote is shown as the shell note on entry: host
	// guidance printed between shell exits used to be hidden
	// by the alt-screen re-entry, so luna.edit / lane-A
	// guidance clicks looked dead (NEXT19 live).
	InitialNote string
	// MouseOff mirrors the model's live mouse toggle into
	// lane-A builders (NEXT182): frame 58 / guidance rows
	// must not claim clickability while View withholds
	// MouseMode. State() overwrites it from the model on
	// every render; snapshot builders leave it false (mouse
	// on is the shell default).
	MouseOff bool
}

type Lane2Model struct {
	Data        Lane2Data
	Screen      string
	Sel         int
	GraphTab    int
	TargetTab   int // active multi-target tab index
	Verbose     VerboseLevel
	LastAction  string
	Note        string
	Quit        bool
	LaneAFrame  int        // 0 = hub, else final kept-60 frame number
	LaneATab    int        // hub group / screen tab
	Query       string     // search screen (frame 56) filter
	PalQuery    string     // palette screen type-to-filter query
	CmdMode     bool       // ":" command line open (footer line visible)
	CmdInput    string     // ":" command line text, without the colon
	returnStack []navEntry // overlay esc/q return points (advanced_next7.go)

	width, height int
	hits          *HitRegistry
	hover         string
	pressed       string
	frame         int  // animation clock (globe + flow nodes)
	mouseOff      bool // m toggles mouse reporting (keymap mouse.toggle)
	phaseSel      int  // flow node last clicked (graphs/flows)
	phaseSelSet   bool
	blurred       bool // terminal unfocused: animation tick paused
	shellTab      int  // clicked tab on screens without own tab state
}

// shellTickMsg is the shell animation clock. Before this the
// bare-shikari shell had NO tick at all: ShellState.Frame was
// always 0, so the header globe and flow nodes were frozen
// pictures. 100ms = pulse/spinner rate; reduced motion = no
// tick, static end-state.
type shellTickMsg time.Time

func shellTickCmd() tea.Cmd {
	if currentMotionPrefs().Reduced {
		return nil
	}
	return tea.Tick(100*time.Millisecond, func(t time.Time) tea.Msg { return shellTickMsg(t) })
}

func NewLane2Model(data Lane2Data) Lane2Model {
	return Lane2Model{Data: data, Screen: "start", Note: data.InitialNote,
		width: defaultWidth, height: defaultHeight, hits: &HitRegistry{}}
}

func (m Lane2Model) Init() tea.Cmd { return shellTickCmd() }

// State builds the current screen's ShellState.
func (m Lane2Model) State() ShellState {
	var st ShellState
	switch m.Screen {
	case "keys":
		st = Keys15State(m.Data.Keys, m.Sel)
	case "luna":
		st = LunaSetupState(m.Data.Luna)
	case "setup":
		st = SetupGatesState(m.Data.Gates, m.Sel)
	case "sessions":
		st = SessionsABCState(m.Data.Sessions, m.Data.Target, m.Data.SameAccount)
	case "windows":
		modal, depth := "", 0
		if m.Note != "" {
			modal, depth = m.Note, 1
		}
		st = WindowsPanesState(m.width, m.height, modal, depth)
	case "palette":
		// The typed filter must reach the builder: this used
		// to pass "" always, so palette typing filtered
		// nothing (human test 25 Dec, FAIL 3).
		st = PaletteScreenStateTab(m.Data.Palette, m.PalQuery, m.Sel, m.shellTab)
	case "graphs":
		st = GraphsFlowsState(m.Data.Graph, m.GraphTab)
	case "book":
		st = SessionBookState(m.Data.Book)
	case "targets":
		st = MultiTargetState(m.Data.Targets, m.TargetTab)
	case "lanea":
		data := m.Data
		data.MouseOff = m.mouseOff
		st = LaneAState(data, m.LaneAFrame, m.LaneATab, m.Sel, m.Query)
	default:
		st = StartMenuState(m.Data.Start)
	}
	for _, d := range Lane2Screens() {
		if d.ID == m.Screen {
			st.ScreenTitle = d.Title
		}
	}
	if m.Screen == "lanea" {
		if def, ok := LaneADef(m.LaneAFrame); ok {
			st.ScreenTitle = def.Title
		} else {
			st.ScreenTitle = "All screens"
		}
	}
	// Screens whose builder does not own tab state (start,
	// keys, luna, setup, sessions, windows, palette, book):
	// the clicked tab still selects visually. Before this,
	// tab clicks there were silent and the marker never
	// moved (NEXT19 live).
	if m.Screen != "graphs" && m.Screen != "targets" && m.Screen != "lanea" {
		if m.shellTab >= 0 && m.shellTab < len(st.Tabs) {
			st.ActiveTab = m.shellTab
		}
	}
	if m.Screen == "graphs" && m.GraphTab == 1 && m.phaseSelSet &&
		m.phaseSel >= 0 && m.phaseSel < len(phaseNames) {
		// Mark the clicked flow node's row (found by name, so a
		// long LiveLines block cannot shift the marker onto a
		// wrong row).
		needle := "] " + phaseNames[m.phaseSel] + " ("
		for i, r := range st.Rows {
			if strings.Contains(r, needle) {
				st.SelectedRow = i
				break
			}
		}
	}
	// Visible input line in the footer band: ":" command
	// mode and the palette filter both render what was
	// typed, with the cursor - never a blind mode.
	switch {
	case m.CmdMode:
		st.CommandLine = ":" + m.CmdInput + "▌  enter run · esc cancel · ctrl+u clear · try :new :keys :setup :auth :report :help"
	case m.Screen == "palette":
		st.CommandLine = "> " + m.PalQuery + "▌  type to filter · tab/right settings chip · enter run · esc close"
	}
	if lbl := m.returnLabel(); lbl != "" {
		st.Pills = append(st.Pills, "esc back: "+lbl)
		if len(st.Breadcrumb) == 0 {
			st.Breadcrumb = []string{lbl, st.ScreenTitle}
			st.BreadcrumbAction = "back"
		}
	}
	st.MouseOff = m.mouseOff
	st.Verbose = m.Verbose
	st.Frame = m.frame
	st.Reduced = currentMotionPrefs().Reduced
	st.Hover, st.Pressed = m.hover, m.pressed
	if m.Sel > 0 && m.Screen != "keys" && m.Screen != "setup" && m.Screen != "palette" && m.Screen != "lanea" {
		if m.Sel < len(st.Rows) {
			st.SelectedRow = m.Sel
		}
	}
	return st
}

// paletteFiltered is the palette rows for the active chip
// (commands/settings) under the current filter — the single
// list keyboard, enter and rendering all agree on (NEXT32).
func (m Lane2Model) paletteFiltered() []PaletteEntry {
	entries := m.Data.Palette
	if m.shellTab == 1 {
		var settingsOnly []PaletteEntry
		for _, e := range entries {
			if e.Category == "settings" {
				settingsOnly = append(settingsOnly, e)
			}
		}
		entries = settingsOnly
	}
	return FilterPalette(entries, m.PalQuery)
}

func (m Lane2Model) View() tea.View {
	ensureHits(&m.hits)
	w, h := m.width, m.height
	if w <= 0 {
		w = defaultWidth
	}
	if h <= 0 {
		h = defaultHeight
	}
	v := tea.NewView(RenderShell(m.State(), w, h, m.hits))
	v.AltScreen = true
	if !m.mouseOff {
		v.MouseMode = tea.MouseModeCellMotion
	}
	v.ReportFocus = true
	return v
}

func (m Lane2Model) gotoScreen(id string) Lane2Model {
	already := m.Screen == id && !m.CmdMode
	if id == "palette" && m.Screen != "palette" {
		m.pushReturn() // esc returns to the origin screen
	} else if id != "palette" {
		m.returnStack = nil // top-level jump: q means start/quit again
	}
	m.Screen, m.Sel, m.Note, m.shellTab = id, 0, "", 0
	if already {
		// Digit/:command jump to the screen already
		// showing used to be a silent no-op (NEXT18
		// live: 1 on start). Selection still resets.
		m.Note = "already on " + m.screenTitleOf() + " - selection reset to the top row, q back, ? help"
	}
	m.PalQuery, m.CmdMode, m.CmdInput = "", false, ""
	if id == "lanea" {
		m.LaneAFrame, m.LaneATab, m.Query = 0, 0, ""
	}
	return m
}

// rowClickAction maps a clicked row to the action it runs.
// Only screens whose rows ARE menu entries act on click
// (start, keys); every other screen's rows stay select-only
// so browsing a list never fires a host action by accident.
// A blocked row returns a note instead of silence.
func (m Lane2Model) rowClickAction(idx int) (action, note string) {
	switch m.Screen {
	case "start":
		// Row order is StartMenuState's: new hunt, resume,
		// guided setup, API keys, Luna, palette, help.
		// Rows past help are info text - select only.
		switch idx {
		case 0:
			return "new", ""
		case 1:
			if m.Data.Start.Sessions > 0 {
				return "resume", ""
			}
			return "", "resume is BLOCKED here - 0 hunt sessions stored, start a new hunt"
		case 2:
			return "setup", ""
		case 3:
			return "nav.keys", ""
		case 4:
			return "nav.luna", ""
		case 5:
			return "palette", ""
		case 6:
			return "help", ""
		case 7:
			return "nav.book", ""
		case 8:
			return "nav.sessions", ""
		}
	case "keys":
		rows := m.Data.Keys
		// A drift row sits at index 0 when the row count
		// disagrees with the catalog; it is not an identity.
		ident := idx
		if len(rows) != len(keys.Registry) {
			ident = idx - 1
		}
		if ident >= 0 && ident < len(rows) {
			// Host opens the native keys screen (add/edit/
			// test there). Identity preselect is not wired
			// through the host action yet - named, not faked.
			return "keys.add", ""
		}
		if idx == 0 && len(rows) != len(keys.Registry) {
			return "", "registry drift row - count disagrees with the catalog, see the row"
		}
	}
	return "", ""
}

// runShellCommand executes one typed ":" / palette command
// name in the shell. Only commands with a real shell/host
// destination run; live-hunt commands (validate, hunter,
// endpoints...) name where they run instead of fake-running
// here, and unknown names list what does work.
func (m Lane2Model) runShellCommand(raw string) Lane2Model {
	name := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(raw), ":")))
	args := ""
	if fields := strings.Fields(name); len(fields) > 0 {
		name = fields[0] // args belong to the live screen
		if len(fields) > 1 {
			args = strings.Join(fields[1:], " ")
		}
	}
	m.CmdMode, m.CmdInput = false, ""
	out := m.runShellCommandName(name)
	if args != "" && out.LastAction == "" && !out.Quit {
		// An arg the shell command does not take used to be
		// dropped silently (":keys foo" opened keys, foo
		// lost - NEXT19 live). Name it on the landing
		// screen; live-screen args stay live-screen args.
		note := ":" + name + " takes no argument here - \"" + args + "\" ignored in the shell (args belong to the live hunt screen)"
		if out.Note != "" {
			note += " · " + out.Note
		}
		out.Note = note
	}
	return out
}

func (m Lane2Model) runShellCommandName(name string) Lane2Model {
	switch name {
	case "":
		m.Note = "empty command - try :new :keys :setup :help"
	case "new", "newhunt", "hunt", "target-new":
		return m.Dispatch("new") // host: target form
	case "resume":
		if m.Data.Start.Sessions > 0 {
			return m.Dispatch("resume")
		}
		m.Note = "resume is BLOCKED here - 0 hunt sessions stored, start a new hunt (:new)"
	case "setup":
		return m.Dispatch("setup")
	case "keys":
		return m.gotoScreen("keys")
	case "ai", "luna":
		return m.gotoScreen("luna")
	case "sessions", "auth", "capture":
		return m.gotoScreen("sessions")
	case "install", "tools-install":
		m = m.gotoScreen("setup")
		m.Note = "install consent is asked at hunt start (count+size, default No) - setup gates below; no download runs from this screen"
		return m
	case "doctor":
		m.pushReturn()
		m.Screen, m.LaneAFrame, m.LaneATab, m.Sel, m.Note = "lanea", 12, 0, 0, ""
		return m
	case "tools":
		// The setup-tools detail frame (9) already exists in
		// all-screens; :tools from main used to dead-end in a
		// "runs on the live hunt screen" note instead of
		// opening it (NEXT14 human lane). Open the frame;
		// install/run actions still belong to the live screen
		// and the note says so.
		m.pushReturn()
		m.Screen, m.LaneAFrame, m.LaneATab, m.Sel = "lanea", 9, 0, 0
		m.Note = "tools detail below - install consent is asked at hunt start (default No); per-tool run/install actions run on the live hunt screen"
		return m
	case "settings", "theme", "themes":
		// NEXT32 human FAIL 1: :settings was an unknown
		// command and the palette [settings] chip was
		// keyboard-dead; settings were reachable only via
		// the picker T theme overlay. Open the settings
		// screen (lane-A frame 13, theme + palette settings
		// registry) as an overlay: esc returns to origin.
		m.pushReturn()
		m.Screen, m.LaneAFrame, m.LaneATab, m.Sel, m.Note = "lanea", 13, 0, 0, ""
		return m
	case "windows":
		return m.gotoScreen("windows")
	case "palette":
		return m.gotoScreen("palette")
	case "graphs", "flow", "phases":
		return m.gotoScreen("graphs")
	case "book", "report":
		return m.gotoScreen("book")
	case "targets", "target":
		return m.gotoScreen("targets")
	case "screens", "all":
		return m.gotoScreen("lanea")
	case "start", "home", "menu":
		return m.gotoScreen("start")
	case "help":
		return m.Dispatch("help")
	case "search":
		return m.Dispatch("search")
	case "verbose":
		return m.Dispatch("verbose.cycle")
	case "refresh":
		if m.Data.Base != "" {
			return m.Dispatch("lanea.refresh")
		}
		m.Note = "refresh BLOCKED here - no data root loaded in this shell"
	case "quit", "q":
		return m.Dispatch("back")
	case "mouse":
		// m toggles the mouse in the shell, so :mouse must
		// too - it used to claim live-only (NEXT19 live).
		return m.Dispatch("mouse.toggle")
	case "scope", "oast", "export", "hunter":
		// A dedicated shell frame exists for each: open it
		// (feed/BLOCKED state is real there) and name where
		// the action itself runs, instead of a dead note.
		frame := map[string]int{"scope": 20, "oast": 42, "export": 53, "hunter": 41}[name]
		m.pushReturn()
		m.Screen, m.LaneAFrame, m.LaneATab, m.Sel = "lanea", frame, 0, 0
		m.Note = ":" + name + " detail below - the action itself runs on the live hunt screen (enter on new hunt)"
		return m
	case "reportgen":
		m = m.gotoScreen("book")
		m.Note = ":reportgen generates on a finished hunt (R on the live screen) - session book state below, nothing generated here"
		return m
	case "validate", "reject", "copy", "stop", "pause",
		"tool", "finding", "payloads", "waf",
		"stuck", "proxy", "endpoints", "manual":
		m.Note = ":" + name + " runs on the live hunt screen - start or resume a hunt first (enter on new hunt)"
	default:
		m.Note = "unknown command :" + name + " - try :new :keys :setup :sessions :help (ctrl+k lists every command)"
	}
	return m
}

// Dispatch resolves one action id (click, footer, button, key).
func (m Lane2Model) Dispatch(action string) Lane2Model {
	// RenderShell registers row/tab regions with action row.N /
	// tab.N; normalize so clicks resolve like keyboard dispatch.
	if strings.HasPrefix(action, "row.") {
		action = "row:" + strings.TrimPrefix(action, "row.")
	}
	if strings.HasPrefix(action, "tab.") {
		action = "tab:" + strings.TrimPrefix(action, "tab.")
	}
	for _, d := range Lane2Screens() {
		if action == d.Action {
			return m.gotoScreen(d.ID)
		}
	}
	switch {
	case action == "palette":
		return m.gotoScreen("palette")
	case action == "help":
		// ? help is the keyboard-map screen, not a dead hint.
		// Overlay: esc/q returns to the origin screen.
		m.pushReturn()
		m.Screen, m.LaneAFrame, m.LaneATab, m.Sel, m.Note = "lanea", 58, 0, 0, ""
	case action == "search":
		// / search is the search screen (type to filter,
		// down/up select, enter opens the result).
		m.pushReturn()
		m.Screen, m.LaneAFrame, m.LaneATab, m.Sel, m.Query, m.Note = "lanea", 56, 0, 2, "", ""
	case action == "palette.close" || action == "windows.close":
		m.Note = ""
		if action == "palette.close" {
			m = m.Dispatch("back")
		}
	case action == "open.selected":
		// Enter on a menu row = clicking that row. On start
		// that is new hunt / resume / setup / keys / Luna /
		// palette / help by cursor position; info rows past
		// help explain instead of staying silent.
		if act, note := m.rowClickAction(m.Sel); act != "" {
			return m.Dispatch(act)
		} else if note != "" {
			m.Note = note
		} else {
			m.Note = "info row - nothing to open here; up/down to a menu row, enter opens it (new hunt is first)"
		}
	case action == "command.mode":
		m.CmdMode, m.CmdInput, m.Note = true, "", ""
	case action == "palette.run":
		// Enter in the palette runs the selected filtered
		// command through the same shell mapping ":" uses;
		// live-hunt-only commands say so, never fake-run.
		filtered := m.paletteFiltered()
		if len(filtered) == 0 {
			m.Note = "no command matches the filter - backspace to clear it"
			break
		}
		sel := m.Sel
		if sel < 0 || sel >= len(filtered) {
			sel = 0
		}
		e := filtered[sel]
		if !e.Enabled {
			m.Note = e.Title + " is BLOCKED here - " + firstNonEmpty(e.DisabledReason, "precondition unmet")
			break
		}
		return m.runShellCommand(firstNonEmpty(e.RunName, e.Name))
	case action == "windows.next" || action == "windows.inspector":
		m.Note = action + " BLOCKED in shell - panes tile fixed, inspector is the right pane (overlay under 100 cols is not built)"
	case action == "luna.clear":
		m.Note = "luna.clear BLOCKED here - Luna key is env-only; unset it in your shell, nothing was written to disk"
	case action == "book.next":
		m.pushReturn()
		m.Screen, m.LaneAFrame, m.LaneATab, m.Sel, m.Note = "lanea", 52, 0, 0, ""
	case action == "inspector.copy" || action == "inspector.open":
		m.Note = action + " BLOCKED in shell - copy/open runs from the report bundle, inspector text is redacted display only"
	case action == "verbose.cycle":
		m.Verbose = m.Verbose.Cycle()
	case action == "mouse.toggle":
		// Keymap m = mouse.toggle was a no-action note in
		// the shell while help marked it [OK] (NEXT16B).
		// Real toggle: View drops MouseMode, footer meta
		// flips to "mouse: off"; keyboard parity is full.
		m.mouseOff = !m.mouseOff
		if m.mouseOff {
			m.Note = "mouse off - keyboard only (m toggles back, ? help)"
		} else {
			m.Note = "mouse on - sidebar, rows, buttons, footer clickable (m toggles)"
		}
	case strings.HasPrefix(action, "phase."):
		// Flow-node click: land on graphs/flows with that phase
		// selected and its real status named. Never fakes a
		// drill into a phase screen that does not exist here.
		var idx int
		fmt.Sscanf(strings.TrimPrefix(action, "phase."), "%d", &idx)
		if idx >= 0 && idx < len(phaseNames) {
			m.Screen, m.GraphTab = "graphs", 1
			m.phaseSel, m.phaseSelSet = idx, true
			status := "unknown"
			if idx < len(m.Data.Graph.PhaseStatus) && m.Data.Graph.PhaseStatus[idx] != "" {
				status = m.Data.Graph.PhaseStatus[idx]
			}
			what := ""
			if idx < len(flowWhat) {
				what = flowWhat[idx]
			}
			m.Note = fmt.Sprintf("phase %s (%s) - %s", phaseNames[idx], status, what)
		}
	case action == "lanea.refresh" && m.Data.Base != "":
		// In-shell refresh (P1-8): rebuild the snapshot from
		// disk without quitting to the host. Screen/frame/tab
		// stay put; the pill time moves.
		m.Data = BuildLane2Data(m.Data.Base)
		m.Note = "feeds refreshed - " + laneASnapshotPill(m.Data)
	case action == "shell.refresh":
		return m.refreshShell()
	case action == "graphs.tab":
		m.GraphTab = (m.GraphTab + 1) % 6
	case action == "targets.tab":
		if n := len(m.Data.Targets.Rows); n > 0 {
			m.TargetTab = (m.TargetTab + 1) % n
			m.Note = "target tab changed (tab)"
		} else {
			// NEXT18 live: tab with 0 target tabs was
			// silent (left/right already noted).
			m.Note = "no target tabs loaded - start or resume a hunt first"
		}
	case action == "lanea.hub":
		m.Screen, m.LaneAFrame, m.LaneATab, m.Sel, m.Note = "lanea", 0, 0, 0, ""
	case action == "lanea.tab" || action == "lanea.tabPrev":
		dir := 1
		if action == "lanea.tabPrev" {
			dir = -1
		}
		if m.LaneAFrame == 0 {
			m.LaneATab = (m.LaneATab + dir + len(LaneAHubTabs)) % len(LaneAHubTabs)
			m.Sel = 0
			m.Note = "group: " + LaneAHubTabs[m.LaneATab] + " (tab/right next, shift+tab/left previous, enter opens)"
		} else {
			m.LaneATab = (m.LaneATab + dir + 2) % 2
			if def, ok := LaneADef(m.LaneAFrame); ok {
				tabName := def.Tab
				if m.LaneATab == 1 {
					tabName = "next steps"
				}
				m.Note = "tab: " + tabName + " (tab/left/right switches, q back)"
			}
		}
	case strings.HasPrefix(action, "lanea:"):
		var num int
		fmt.Sscanf(strings.TrimPrefix(action, "lanea:"), "%d", &num)
		if _, ok := LaneADef(num); ok {
			m.pushReturn()
			m.Screen, m.LaneAFrame, m.LaneATab, m.Sel, m.Note = "lanea", num, 0, 0, ""
		} else {
			m.Note = fmt.Sprintf("frame %d BLOCKED - no dedicated screen (26 stays missing)", num)
		}
	case action == "open" && m.Screen == "lanea":
		if m.LaneAFrame == 0 {
			frames := LaneAHubFrames(m.LaneATab)
			if m.Sel >= 0 && m.Sel < len(frames) {
				m.pushReturn()
				m.LaneAFrame, m.LaneATab, m.Sel, m.Note = frames[m.Sel], 0, 0, ""
			}
		} else {
			m.LaneATab = 1 // footer open shows next steps
		}
	case action == "back":
		if m.popReturn() {
			// overlay closed: back on the origin screen
		} else if m.Screen == "lanea" && m.LaneAFrame != 0 {
			m.LaneAFrame, m.LaneATab, m.Sel, m.Note = 0, 0, 0, ""
		} else if m.Screen == "start" {
			m.Quit = true
		} else {
			m = m.gotoScreen("start")
		}
	case strings.HasPrefix(action, "tab:"):
		var idx int
		fmt.Sscanf(strings.TrimPrefix(action, "tab:"), "%d", &idx)
		tabs := m.State().Tabs
		switch {
		case m.Screen == "graphs" && idx >= 0 && idx <= 5:
			m.GraphTab = idx
			m.Note = "graphs tab " + tabs[idx] + " (tab/left/right switches)"
		case m.Screen == "targets" && idx >= 0 && idx < len(m.Data.Targets.Rows):
			m.TargetTab = idx
			m.Note = "target tab changed (click)"
		case m.Screen == "lanea" && m.LaneAFrame == 0 && idx >= 0 && idx < len(LaneAHubTabs):
			m.LaneATab, m.Sel = idx, 0
			m.Note = "group: " + LaneAHubTabs[idx] + " (tab/right next, shift+tab/left previous, enter opens)"
		case m.Screen == "lanea" && m.LaneAFrame != 0 && idx >= 0 && idx <= 1:
			m.LaneATab = idx
			m.Note = "tab: " + tabs[idx] + " (tab/left/right switches, q back)"
		case m.Screen == "palette" && idx >= 0 && idx <= 1:
			// Chip click activates the chip (NEXT32): the
			// settings chip shows settings entries only,
			// enter runs the selected one.
			m.shellTab, m.Sel = idx, 0
			m.Note = "palette chip: " + tabs[idx] + " - type to filter, up/down select, enter run, tab/right next chip, esc close"
		case idx >= 0 && idx < len(tabs):
			// Start/keys/luna/setup/sessions/windows/
			// palette/book tabs used to be silent clicks
			// with a marker that never moved (NEXT19
			// live). Select the tab and say plainly that
			// this screen carries both views' rows.
			m.shellTab = idx
			m.Note = "tab: " + tabs[idx] + " selected on " + m.screenTitleOf() + " - this screen shows its rows below; tab/shift+tab cycles screens, q back"
		default:
			m.Note = "tab click: no such tab on " + m.screenTitleOf() + " - ? help, q back"
		}
	case strings.HasPrefix(action, "row:"):
		var idx int
		fmt.Sscanf(strings.TrimPrefix(action, "row:"), "%d", &idx)
		m.Sel = idx
		if m.Screen == "keys" && len(m.Data.Keys) != len(keys.Registry) && idx > 0 {
			m.Sel = idx - 1 // drift row 0 is not an identity
		}
		// Click = action (23 Dec audit ISSUE-1/2): a row that
		// names an action runs it on click, exactly like its
		// button - "new hunt" row starts a hunt, a keys row
		// opens the native keys screen. Select-only rows
		// (info text, other screens) keep selecting.
		if act, note := m.rowClickAction(idx); act != "" {
			return m.Dispatch(act)
		} else if note != "" {
			m.Note = note
		}
	case action == "setup.recheck" && m.Data.Base != "":
		// Recheck = rebuild the gate snapshot from disk, same
		// in-shell refresh lanea.refresh performs.
		m.Data = BuildLane2Data(m.Data.Base)
		m.Note = "setup gates rechecked - " + laneASnapshotPill(m.Data)
	case action == "setup.skip":
		m.Note = "setup.skip BLOCKED in shell - skipping a gate is a setup-wizard choice (s / setup.fix), never a silent shell toggle"
	case action == "sessions.remove":
		m.Note = "sessions.remove BLOCKED in shell - delete from the sessions screen (d, keyboard confirm), never one click here"
	default:
		if AppHostActions[action] {
			// Tool-owned action: record, never fake-execute.
			m.LastAction = action
			m.Note = action + " - dispatched to host (not run by lane-2 screens)"
		} else {
			// No dispatch case and no host handler: saying
			// "dispatched to host" was a dead click with a
			// lying note (audit 24 Dec 2026).
			m.Note = action + " BLOCKED - no handler in shell or host (dead action, not dispatched)"
		}
	}
	return m
}

// registryKeyAction resolves a keypress through the current
// frame's drawn buttons + footer segments: first segment
// whose advertised Key matches wins (buttons before footer,
// matching visual priority). This is the single source that
// makes footer hints unable to lie.
func (m Lane2Model) registryKeyAction(key string) (FooterAction, bool) {
	st := m.State()
	for _, a := range append(append([]FooterAction{}, st.Buttons...), st.Footer...) {
		// A disabled esc/q segment must never trap the global
		// back/quit keys (windows close-modal when no modal).
		if (key == "esc" || key == "q") && !a.Enabled {
			continue
		}
		if a.Key == key && a.Action != "" {
			return a, true
		}
	}
	return FooterAction{}, false
}

func (m Lane2Model) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.BlurMsg:
		m.blurred = true
		return m, nil
	case tea.FocusMsg:
		was := m.blurred
		m.blurred = false
		if was {
			return m, shellTickCmd()
		}
		return m, nil
	case shellTickMsg:
		if m.blurred {
			return m, nil // paused; FocusMsg re-arms
		}
		m.frame++
		return m, shellTickCmd()
	case tea.WindowSizeMsg:
		m.width, m.height = msg.Width, msg.Height
	case tea.MouseClickMsg:
		if msg.Button != tea.MouseLeft {
			// Right/middle click used to be silent
			// (NEXT18 live): left click is the only
			// activating button here.
			btn := "right"
			if msg.Button == tea.MouseMiddle {
				btn = "middle"
			}
			m.Note = "click " + btn + ": no action - left click activates rows/buttons, wheel scrolls, m toggles mouse"
			return m, nil
		}
		ensureHits(&m.hits)
		_ = m.View()
		if r, ok := m.hits.Hit(msg.X, msg.Y); ok {
			if !r.Enabled {
				m.Note = r.Label + " is BLOCKED here - see the row for why"
				return m, nil
			}
			m.pressed = r.Action
			m = m.Dispatch(r.Action)
		} else {
			m.Note = "click: nothing actionable there on " + m.screenTitleOf() + " - sidebar, rows, buttons and footer are clickable"
		}
	case tea.MouseReleaseMsg:
		m.pressed = ""
	case tea.MouseMotionMsg:
		ensureHits(&m.hits) // hover resolves against the last rendered frame; a full View() per motion cell was the CPU cost
		m.hover = ""
		if r, ok := m.hits.Hit(msg.X, msg.Y); ok {
			m.hover = r.Action
		}
	case tea.PasteMsg:
		// Paste into a typing surface (was lost entirely).
		// Credential-shaped paste is refused, never echoed.
		clean, refused, pasteNote := sanitizePasteInfo(msg.Content)
		switch {
		case refused:
			m.Note = "paste refused: credential-shaped text is never echoed here - use the masked keys/auth screens"
		case clean == "":
			// Empty/whitespace paste used to be silent.
			m.Note = pasteNote
		case m.CmdMode:
			m.CmdInput += clean
			m.Note = pasteNote
		case m.Screen == "palette":
			m.PalQuery += clean
			m.Sel = 0
			m.Note = pasteNote
		case m.Screen == "lanea" && m.LaneAFrame == 56:
			m.Query += clean
			m.Sel = 2
			m.Note = pasteNote
		default:
			m.Note = "paste ignored on " + m.screenTitleOf() + " - open : command, ctrl+k palette or / search to paste text"
		}
		return m, nil
	case tea.KeyPressMsg:
		key := msg.String()
		if key == "ctrl+c" {
			m.Quit = true
			return m, tea.Quit
		}
		// ":" command line: every printable key types into
		// the visible footer line; enter runs it, esc
		// cancels. This must win over registry shortcuts
		// (typing ":keys" must not fire k/e/y/s actions).
		if m.CmdMode {
			switch {
			case key == "esc":
				m.CmdMode, m.CmdInput = false, ""
			case key == "enter":
				m = m.runShellCommand(m.CmdInput)
				if m.Quit {
					return m, tea.Quit
				}
			case key == "backspace" || key == "ctrl+u" || key == "ctrl+w":
				if m.CmdInput == "" {
					m.Note = "key " + key + ": command line is already empty - type a command, enter runs, esc cancels"
				} else {
					m.CmdInput, _ = editText(m.CmdInput, key)
				}
			case key == "space":
				m.CmdInput += " "
			case isPrintableKey(key):
				m.CmdInput += key
			default:
				m.Note = "key " + key + ": editing is backspace / ctrl+w word / ctrl+u clear, enter runs, esc cancels"
			}
			return m, nil
		}
		// Palette screen: typing filters (footer line shows
		// the query), up/down move in the FILTERED list,
		// enter runs the selected command, esc closes.
		// Digits/q/v/? type into the filter here instead of
		// navigating away mid-word.
		if m.Screen == "palette" {
			filtered := m.paletteFiltered()
			switch {
			case key == "ctrl+k":
				// Already open: re-pressing the opener used
				// to gotoScreen("palette") and wipe the
				// typed filter (NEXT16B live). Keep it.
				m.Note = "palette already open - type to filter, ctrl+p/up select, esc closes"
			case key == "tab" || key == "right":
				// NEXT32 human FAIL 1: tab/right never
				// activated the [settings] chip. Cycle
				// chips like every other tabbed screen;
				// filter is kept, selection resets.
				m.shellTab = (m.shellTab + 1) % 2
				m.Sel = 0
				m.Note = "palette chip: " + []string{"commands", "settings"}[m.shellTab] + " - type to filter, up/down select, enter run, shift+tab/left back, esc close"
			case key == "shift+tab" || key == "left":
				m.shellTab = (m.shellTab + 1) % 2
				m.Sel = 0
				m.Note = "palette chip: " + []string{"commands", "settings"}[m.shellTab] + " - type to filter, up/down select, enter run, tab/right next chip, esc close"
			case key == "esc":
				m = m.Dispatch("palette.close")
			case key == "enter":
				m = m.Dispatch("palette.run")
				if m.Quit {
					return m, tea.Quit
				}
			case key == "backspace" || key == "ctrl+u" || key == "ctrl+w":
				if m.PalQuery == "" {
					m.Note = "key " + key + ": palette filter is already empty - type to filter, esc closes"
				} else {
					m.PalQuery, _ = editText(m.PalQuery, key)
				}
				m.Sel = 0
			case key == "down" || key == "ctrl+n":
				if m.Sel < len(filtered)-1 {
					m.Sel++
				} else if len(filtered) == 0 {
					m.Note = "palette: no command matches the filter - backspace to clear it"
				} else {
					m.Note = "palette: already at the last command - enter runs it, esc closes"
				}
			case key == "up" || key == "ctrl+p":
				if m.Sel > 0 {
					m.Sel--
				} else {
					m.Note = "palette: already at the first command - type to filter, enter runs it"
				}
			case key == "pgdn" || key == "pgdown" || key == "pagedown" || key == "ctrl+d":
				// Page keys move the selection a page in the
				// filtered list (filter kept); the pane-behind
				// scroll they used to do was silent (NEXT17).
				if len(filtered) == 0 {
					m.Note = "palette: no command matches the filter - backspace to clear it"
				} else if m.Sel >= len(filtered)-1 {
					m.Note = "palette: already at the last command - enter runs it, esc closes"
				} else {
					m.Sel += 10
					if m.Sel > len(filtered)-1 {
						m.Sel = len(filtered) - 1
					}
					m.Note = "palette pgdn: selection paged down, filter kept - enter runs, esc closes"
				}
			case key == "pgup" || key == "pageup":
				if m.Sel <= 0 {
					m.Note = "palette: already at the first command - type to filter, enter runs it"
				} else {
					m.Sel -= 10
					if m.Sel < 0 {
						m.Sel = 0
					}
					m.Note = "palette pgup: selection paged up, filter kept - enter runs, esc closes"
				}
			case key == "home":
				m.Sel = 0
				m.Note = "palette home: first command selected, filter kept"
			case key == "end":
				if len(filtered) > 0 {
					m.Sel = len(filtered) - 1
				}
				m.Note = "palette end: last command selected, filter kept"
			case m.PalQuery == "" && len(key) == 1 && key[0] >= '0' && key[0] <= '9':
				// Sidebar digit jump survives on an empty
				// filter (no command name starts with a
				// digit); once typing, digits are filter text.
				if key == "0" {
					m = m.gotoScreen("lanea")
				} else {
					m = m.gotoScreen(Lane2Screens()[key[0]-'1'].ID)
				}
			case key == "space":
				m.PalQuery += " "
				m.Sel = 0
			case isPrintableKey(key):
				m.PalQuery += key
				m.Sel = 0
			default:
				// No default here meant left/tab/delete/
				// ctrl+a/f1 were silent dead keys in the
				// palette (NEXT17 live). Name the exits.
				m.Note = "key " + key + ": palette is type to filter / tab-right settings chip / up/down select / enter run / esc close"
			}
			return m, nil
		}
		// Search screen (frame 56): printable keys type the
		// filter; esc returns to the hub. Palette key still wins.
		if m.Screen == "lanea" && m.LaneAFrame == 56 && !IsPaletteKey(key) {
			switch {
			case key == "esc":
				m = m.Dispatch("back")
			case key == "enter":
				m = m.openSearchSelection()
			case key == "down" || key == "ctrl+n":
				if m.Sel < len(m.State().Rows)-1 {
					m.Sel++
				} else {
					m.Note = "search: already at the last result - enter opens it, esc returns"
				}
			case key == "up":
				// ctrl+p is the palette opener here, not up
				// (IsPaletteKey bypass above); the old alias
				// was unreachable dead code (NEXT16B).
				if m.Sel > 2 {
					m.Sel--
				} else {
					m.Sel = 2
					m.Note = "search: first result selected - enter opens it, type to filter"
				}
			case key == "pgdn" || key == "pgdown" || key == "pagedown" || key == "ctrl+d":
				if last := len(m.State().Rows) - 1; m.Sel < last {
					m.Sel += 10
					if m.Sel > last {
						m.Sel = last
					}
					m.Note = "search pgdn: selection paged down, query kept - enter opens it"
				} else {
					m.Note = "search: already at the last result - enter opens it, esc returns"
				}
			case key == "pgup" || key == "pageup":
				if m.Sel > 2 {
					m.Sel -= 10
					if m.Sel < 2 {
						m.Sel = 2
					}
					m.Note = "search pgup: selection paged up, query kept - enter opens it"
				} else {
					m.Sel = 2
					m.Note = "search: first result selected - enter opens it, type to filter"
				}
			case key == "home":
				m.Sel = 2
				m.Note = "search home: first result selected, query kept"
			case key == "end":
				if last := len(m.State().Rows) - 1; last > 2 {
					m.Sel = last
				}
				m.Note = "search end: last result selected, query kept"
			case key == "backspace" || key == "ctrl+u" || key == "ctrl+w":
				if m.Query == "" {
					m.Note = "key " + key + ": search query is already empty - type to filter, esc returns"
				} else {
					m.Query, _ = editText(m.Query, key)
				}
				m.Sel = 2
			case key == "space":
				m.Query += " "
				m.Sel = 2
			case isPrintableKey(key):
				m.Query += key
				m.Sel = 2
			default:
				m.Note = "key " + key + ": search is type / down / up / pgdn / pgup / home / end / enter open / esc back"
			}
			return m, nil
		}
		// Registry truth: a key that a drawn button/footer
		// segment advertises dispatches that segment's exact
		// ActionID (same as clicking it). Disabled segments
		// explain themselves, never silently dead. Explicit
		// cases below only cover keys no segment advertises
		// (arrows, digits, esc where no button registers it).
		if a, ok := m.registryKeyAction(key); ok {
			if !a.Enabled {
				m.Note = a.Label + " is BLOCKED here - see the row for why"
				return m, nil
			}
			m = m.Dispatch(a.Action)
			if m.Quit {
				return m, tea.Quit
			}
			return m, nil
		}
		switch {
		case key == ":":
			// Fallback if a screen's footer ever drops the
			// ":" segment: command mode still opens.
			m = m.Dispatch("command.mode")
		case key == "enter" && m.Screen == "start":
			m = m.Dispatch("open.selected")
		case IsPaletteKey(key):
			m = m.gotoScreen("palette")
		case key == "esc" || key == "q":
			m = m.Dispatch("back")
			if m.Quit {
				return m, tea.Quit
			}
		case key == "v":
			m = m.Dispatch("verbose.cycle")
		case key == "m":
			m = m.Dispatch("mouse.toggle")
		case key == "tab" && m.Screen == "graphs":
			m = m.Dispatch("graphs.tab")
		case key == "tab" && m.Screen == "targets":
			m = m.Dispatch("targets.tab")
		case key == "T":
			m = m.gotoScreen("targets")
		case key == "tab" && m.Screen == "lanea":
			m = m.Dispatch("lanea.tab")
		case key == "enter" && m.Screen == "lanea":
			m = m.Dispatch("open")
		case key == "0":
			m = m.gotoScreen("lanea")
		case key == "r" && m.Screen == "lanea":
			m = m.Dispatch("lanea.refresh")
		case key == "a" && m.Screen == "lanea" && m.LaneAFrame == 22:
			m = m.Dispatch("sessions.capture")
		case key == "t" && m.Screen == "lanea" && m.LaneAFrame == 23:
			m = m.Dispatch("sessions.test")
		case key == "n" && m.Screen == "lanea" && m.LaneAFrame == 27:
			m = m.Dispatch("new")
		case key == "c" && m.Screen == "lanea" && m.LaneAFrame == 3:
			m = m.Dispatch("nav.start")
		case key == "down" || key == "j" || key == "ctrl+n":
			if m.Sel < len(m.State().Rows)-1 {
				m.Sel++
				m.Note = ""
			} else {
				m.Note = "already at the bottom row - g top, q back, ? help"
			}
		case key == "up" || key == "k":
			// ctrl+p opens the palette (case above), it is
			// not an up alias outside the palette itself.
			if m.Sel > 0 {
				m.Sel--
				m.Note = ""
			} else {
				m.Note = "already at the top row - G bottom, q back, ? help"
			}
		case key == "g":
			m.Sel, m.Note = 0, "top row"
		case key == "G":
			if n := len(m.State().Rows); n > 0 {
				m.Sel = n - 1
			}
			m.Note = "bottom row"
		case key == "shift+tab" && m.Screen == "lanea":
			m = m.Dispatch("lanea.tabPrev")
		case key == "shift+tab" && m.Screen == "graphs":
			m.GraphTab = (m.GraphTab + 5) % 6
			m.Note = "graphs tab " + m.State().Tabs[m.GraphTab] + " (shift+tab/left previous, tab/right next)"
		case key == "shift+tab" && m.Screen == "targets":
			if n := len(m.Data.Targets.Rows); n > 0 {
				m.TargetTab = (m.TargetTab + n - 1) % n
				m.Note = "target tab changed (shift+tab)"
			} else {
				m.Note = "no target tabs loaded - start or resume a hunt first"
			}
		case key == "tab":
			m = m.cycleScreen(1)
		case key == "shift+tab":
			m = m.cycleScreen(-1)
		case key == "left" || key == "right":
			dir := 1
			if key == "left" {
				dir = -1
			}
			switch m.Screen {
			case "graphs":
				m.GraphTab = (m.GraphTab + dir + 6) % 6
				m.Note = "graphs tab " + m.State().Tabs[m.GraphTab] + " (left/right or tab)"
			case "targets":
				if n := len(m.Data.Targets.Rows); n > 0 {
					m.TargetTab = (m.TargetTab + dir + n) % n
					m.Note = "target tab changed (left/right)"
				} else {
					m.Note = "no target tabs loaded - start or resume a hunt first"
				}
			case "lanea":
				// Left used to dispatch the same forward
				// tab step as right (NEXT19 live: left
				// from "all" landed on "setup").
				if dir < 0 {
					m = m.Dispatch("lanea.tabPrev")
				} else {
					m = m.Dispatch("lanea.tab")
				}
			default:
				m.Note = "key " + key + ": no local tab on " + m.screenTitleOf() + " - tab/shift+tab cycles screens"
			}
		case key == "ctrl+r" || key == "r":
			m = m.Dispatch("shell.refresh")
		case len(key) == 1 && key[0] >= '1' && key[0] <= '9':
			m = m.gotoScreen(Lane2Screens()[key[0]-'1'].ID)
		case key == "f" || key == "M" || key == "R" || key == "space":
			// Live-hunt keys (keymap registry): honest
			// DEGRADED in the shell, never a fake filter/
			// pause/report. A drawn segment advertising
			// the key (R resume on start) already won
			// above via registryKeyAction.
			what := map[string]string{
				"f":     "verbose.filter cycles the live stream chips",
				"M":     "markdown toggle switches the live log centre",
				"R":     "report generate runs on a finished hunt",
				"space": "live pause freezes the live display",
			}[key]
			m.Note = "key " + key + ": " + what + " - DEGRADED in shell, it runs on the live hunt screen (? help)"
		default:
			// Dead input is never silent: name the key, the
			// screen, and the three exits that always work.
			m.Note = "key " + key + ": no action on " + m.screenTitleOf() + " - ? help, ctrl+k palette, q back"
		}
	}
	return m, nil
}
