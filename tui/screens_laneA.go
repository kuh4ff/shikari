package tui

// Lane-A screens: dedicated shell screens for the 35 kept-60
// frames that final integration left "partial" (backend/CLI
// existed, no dedicated shell screen or live feed). Every
// builder here is a pure function from Lane2Data (real display
// state + file-backed feeds built by BuildLaneAData) to a
// ShellState on the lane-1 RenderShell contract, so clicks,
// scrollbar overlay, markdown inspector and alignment come
// from the shell, not per-screen drawing code.
//
// Honest-label contract (same as lane-2): OK only with proof
// detail, DEGRADED for reduced/unchecked, BLOCKED when the
// named capability/feed cannot run. A missing run dir, gate,
// session pair, Luna probe or artifact renders BLOCKED with
// the unblock step - never a fake PASS, never invented counts.
// No builder receives a credential value: key rows are display
// state, Luna is bool-only, session rows are names/hashes only,
// and every feed line is redacted + capped before render.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// LaneAFeed is one file-backed live feed for a frame. Present
// means the source artifact was really read; absent means the
// screen renders BLOCKED, not zero.
type LaneAFeed struct {
	Present bool
	Source  string
	Lines   []string
}

// LaneAData is the lane-A snapshot BuildLane2Data loads per
// shell entry and on in-shell "r" refresh (P1-8). SnapshotAt
// is when the feeds were read; screens render it as a pill so
// stale counts never read as live.
type LaneAData struct {
	SnapshotAt     time.Time
	Base           string
	RunDir         string
	RunID          string
	Target         string
	SessionsStored int
	Endpoints      int
	Candidates     int
	Confirmed      int
	Rejected       int
	SetupPresent   bool
	SetupComplete  bool
	SetupUpdated   string
	Theme          string
	Feeds          map[int]LaneAFeed
}

// LaneAScreenDef is one dedicated lane-A screen (final kept-60
// numbering; Old is the pre-audit frame number).
type LaneAScreenDef struct {
	Num         int
	Old         int
	ID          string
	Title       string
	Short       string
	Tab         string // main tab label
	Feed        string // where the live feed really comes from
	BlockedWhen string
	Next        string
	MD          string // inspector markdown extra
}

// LaneAScreens is the 35 formerly-partial frames, distinct, in
// final kept-60 order. Frame 26 (multi-target tabs) stays
// the Targets screen (partial) and is not in this list.
func LaneAScreens() []LaneAScreenDef {
	return []LaneAScreenDef{
		{3, 2, "setup-dash", "Setup dashboard", "Setup dash", "gates", "config/setup-state.json + keys/Luna state", "no setup state file yet", "run guided setup (s) - each gate is live-tested, not file-checked", "Gate order Chrome, CA, OAST, keys, Luna, WSL, tools. A FAIL blocks only its own capability."},
		{5, 41, "setup-chrome", "Setup detail Chrome", "Chrome", "chrome", "setup-state chrome step", "chrome step not recorded", "fix via guided setup; isolated profile, launch test", "Without Chrome, browse/JS recon and session capture degrade; static crawling still works."},
		{6, 42, "setup-ca", "Setup detail CA/MITM", "CA/MITM", "ca", "setup-state ca step", "ca step not recorded", "fix via guided setup; trust install needs typed INSTALL, never click-only", "CA trust is security-critical: typed confirm, re-test and remove stay explicit."},
		{7, 43, "setup-oast", "Setup detail OAST", "OAST setup", "oast", "setup-state oast step", "oast step not recorded", "fix via guided setup; OAST auto-restarts, never asks for a URL", "Without OAST, blind findings stay needs-review and the SSRF ceiling stays Medium."},
		{8, 44, "setup-wsl", "Setup detail WSL", "WSL", "wsl", "setup-state wsl step", "wsl step not recorded", "fix via guided setup; per-pack install/disk needs approval", "Linux-only catalog tools cannot run until WSL boots; Windows-native tools still run."},
		{9, 45, "setup-tools", "Setup detail tools", "Tools", "tools", "setup-state tools step + run graph tool counts", "tools step not recorded", "fix via guided setup; checksum-verified per-user install, no admin", "Missing tools skip honestly per hunter; installed ones run."},
		{12, 57, "doctor", "Doctor", "Doctor", "health", "setup gates + sessions/keys/book summary (live doctor not run in shell)", "live doctor probe not run here", "run `shikari doctor` for PATH/DNS/full health + exportable report", "Doctor is broader than setup gates: PATH, DNS, disk and an exportable report."},
		{13, 13, "settings", "Settings/themes", "Settings", "settings", "active theme + palette settings registry", "mouse/animation/rate prefs not read in shell", "change theme/mouse/verbose from palette settings entries", "Preferences only; no setting here widens scope or approves payloads."},
		{14, 56, "update", "Update check", "Update", "update", "executable dir + backup presence (no network check in shell)", "no update check run here", "run the update command outside a hunt; checksum + backup + restart", "Never update mid-hunt. Checksum verifies bytes, backup enables rollback."},
		{15, 58, "backup", "Backup/restore", "Backup", "backup", "executable dir backup files + config dir listing", "no backup file found", "keep the ship backup; restore is hash-verified, config export encrypted", "Restore never overwrites silently; hashes verify byte identity, not authorship."},
		{16, 62, "offline", "Offline bundle", "Offline", "offline", "offline dir + latest report bundle presence", "no offline bundle found", "build the offline bundle before field work; size/checksum/disk guard applies", "Offline tools/templates/book for no-network work; disk guard still applies."},
		{18, 59, "import-scope", "Import scope", "Import scope", "scope", "config/scope.yaml (hostnames only)", "no scope.yaml yet", "import paste/file/program scope; wildcard only if the program grants it", "Import parses and diffs first; scope is never widened silently."},
		{19, 60, "presets", "Program presets", "Presets", "presets", "static preset registry", "preset not applied to a target yet", "pick a preset after target choice; safe defaults, no scope widening", "Com Olho / HackerOne / YesWeHack / lab defaults differ in rate and reporting, not scope."},
		{20, 26, "scope-guard", "Scope guard", "Scope guard", "guard", "config/scope.yaml in/out lists + target", "no scope.yaml yet", "set target + scope first; OOS is listed, never tested", "Every stage re-filters; blocked attempts are audit surface, not findings."},
		{22, 47, "capture", "Session create + capture a/b/c", "Capture a/b/c", "capture", "stored session roles (names/hashes only)", "test-a/test-b not both captured", "choose a target, then capture test-a then test-b (different own accounts)", "Same-account capture is a hard fail: IDOR would prove nothing."},
		{23, 48, "session-health", "Session health check", "Session health", "health", "stored roles + live-check state", "no role live-tested yet", "live-test each role; stale session pauses IDOR and asks re-capture", "Untested is DEGRADED, expired is BLOCKED; principal must be verified distinct."},
		{24, 49, "swap-matrix", "Session swap matrix", "Swap matrix", "matrix", "stored role pair readiness", "test-a/test-b pair incomplete", "complete the pair, then run the deterministic a/b/anon x method matrix", "Distinct-principal hard fail + own-objects-only. Guest-vs-guest proves nothing."},
		{27, 6, "hunt-config", "Hunt config/approve", "Hunt config", "config", "target + sessions + keys + Luna state", "no target chosen", "choose target/scope, review rate/budget/chains, approve payloads per run", "Exploitation is approval-gated per run, never default, never destructive."},
		{33, 54, "log-pane", "Log pane", "Log pane", "log", "latest run events.jsonl tail (redacted)", "no run events yet", "start or resume a hunt; follow-tail beside the work", "Distinct from full verbose: filters + redacted log file open/copy."},
		{34, 20, "chain", "Chain graph", "Chain", "chain", "run graph chain lines (hypotheses)", "no chain plan yet", "run discover/hunt; pause or skip a chain node from live", "A chain is a hypothesised next move, never a finding."},
		{36, 21, "coverage", "Coverage map", "Coverage", "coverage", "run coverage.json + family coverage lines", "no run coverage yet", "run a hunt; gaps drive the next hunt plan", "Host x bug-family tested/partial/gap honesty; unknown is not zero."},
		{37, 22, "budget-rate", "Budget/rate", "Budget/rate", "budget", "run events request/payload/429 counts", "no run events yet; budget config not read in shell", "set budget/rate in hunt config; global per-host limiter smooths only", "Jitter-smoothing only, no IP rotation. 429 means backoff, not evasion."},
		{38, 69, "live-graphs", "Live graphs/sparklines", "Live graphs", "graphs", "run events per-minute buckets", "no run events yet", "run a hunt; freeze/export from live when throttling", "Last-60s trend for throttle decisions; counts are events, not findings."},
		{40, 30, "tool-funnel", "Tool funnel drill", "Tool funnel", "funnel", "run funnel.json / assets.json funnel lines", "no run funnel yet", "run discover; per-tool in/dedupe/in-scope/routed with argv/exit", "Diagnosable tool stage: raw output stays in the session book."},
		{41, 31, "hunter-detail", "Hunter detail", "Hunter detail", "hunters", "run events hunter start/done counts", "no hunter events yet", "run hunt; run scoped or disable a hunter from live", "Inputs/signals/control/runs/FP per hunter; candidates are not confirmed."},
		{42, 23, "oast-inbox", "OAST inbox", "OAST inbox", "inbox", "run dir oast artifacts", "no OAST callbacks recorded", "enable OAST in setup, then hunt; delayed callbacks persist", "Unique-subdomain correlation + delayed-callback persistence. Unmatched stays unmatched."},
		{43, 24, "ai-plan", "AI plan", "AI plan", "plan", "Luna setup/probe state", "Luna OFF or unprobed", "configure Luna (advisory only); queue/reject plan steps, policy rejects unsafe ones", "Luna suggests, the deterministic engine decides. No plan step auto-approves payloads."},
		{44, 25, "replay", "Replay/resend", "Replay", "replay", "run candidates.json replayable rows", "no candidate exchange loaded", "pick a candidate, edit payload/principal, pass scope/rate/approve guards, send once or A/B", "Replay send is approval-gated and scope-guarded; this screen never sends."},
		{48, 18, "inspector", "Request inspector", "Inspector", "exchange", "run candidates.json first exchange (redacted)", "no exchange loaded", "run a hunt or open a finding; replay/copy-curl/diff/save evidence from live", "Waterfall timing lives here; redaction at capture, values never shown."},
		{50, 27, "triage", "Triage workflow", "Triage", "triage", "run candidate/confirmed/rejected counts", "no candidates yet", "validate candidates (two signals + control), then mark ready / needs proof / drop FP", "Severity strip + unread/mark-read live here. Honest ceiling before filing."},
		{51, 29, "timeline", "Timeline scrubber", "Timeline", "timeline", "run events.jsonl key events", "no run events yet", "run a hunt; scrub to finding/429/approve events in the book", "Session audit/replay value; timestamps are event times, not proof."},
		{53, 28, "export", "Export/share", "Export", "export", "latest report bundle listing + SHA256SUMS", "no report bundle yet", "finish a hunt, run redaction scan, then export chosen formats", "Capture, book, redaction, SHA256SUMS. Single-file export warns before sharing."},
		{56, 76, "search", "Search results", "Search", "search", "palette registry + lane-A screens + commands", "no match for the query", "type to filter; esc back to all screens", "Cross-search findings/hunters/tools/commands/book destinations."},
		{58, 78, "keyboard", "Keyboard map", "Keyboard", "keys", "keymap registry bindings", "macro record/replay not in keymap registry", "every button keeps keyboard parity; mouse is never required", "Basic keys first, full map below. Approve/delete/CA stay typed-confirm, esc denies."},
		{59, 33, "notifications", "Notifications", "Notifications", "inbox", "derived from current shell state", "quiet/sound/toast prefs not read in shell", "fix the named gate/session/key; toasts never steal focus", "Toast preview: max 3, never steals focus, open/setup/view actions."},
	}
}

// LaneADef returns the def for a final frame number.
func LaneADef(num int) (LaneAScreenDef, bool) {
	for _, d := range LaneAScreens() {
		if d.Num == num {
			return d, true
		}
	}
	return LaneAScreenDef{}, false
}

// LaneAHubTabs are the hub group filters (tab:N clickable).
var LaneAHubTabs = []string{"all", "setup", "target+sessions", "hunt", "validate", "report+find"}

// LaneAHubFrames lists frame numbers shown under a hub tab.
func LaneAHubFrames(tab int) []int {
	var out []int
	for _, d := range LaneAScreens() {
		if laneAHubGroup(d.Num) == tab || tab == 0 {
			out = append(out, d.Num)
		}
	}
	return out
}

func laneAHubGroup(num int) int {
	switch {
	case num == 3 || (num >= 5 && num <= 16):
		return 1
	case num >= 18 && num <= 24:
		return 2
	case num == 27 || num == 33 || num == 34 || (num >= 36 && num <= 44):
		return 3
	case num == 48 || num == 50 || num == 51:
		return 4
	default:
		return 5
	}
}

func laneAClean(s string) string {
	s = strings.NewReplacer("\n", " ", "\r", " ", "\t", " ").Replace(s)
	s = lane2Redact(strings.TrimSpace(s))
	r := []rune(s)
	if len(r) > 180 {
		s = string(r[:177]) + "..."
	}
	return s
}

func laneARow(label HonestLabel, format string, args ...any) string {
	return laneAClean(fmt.Sprintf("[%s] %s", label, fmt.Sprintf(format, args...)))
}

func laneAFeed(data Lane2Data, num int) LaneAFeed {
	if data.LaneA.Feeds == nil {
		return LaneAFeed{}
	}
	return data.LaneA.Feeds[num]
}

// laneAFeedRows renders a file feed or its BLOCKED row.
func laneAFeedRows(data Lane2Data, def LaneAScreenDef) []string {
	f := laneAFeed(data, def.Num)
	if !f.Present || len(f.Lines) == 0 {
		return []string{laneARow(LabelBlocked, "%s feed: %s - %s; next: %s",
			def.Short, def.BlockedWhen, def.Feed, def.Next)}
	}
	rows := []string{laneARow(LabelOK, "%s feed live from %s (%d lines, redacted, capped)",
		def.Short, f.Source, len(f.Lines))}
	for _, ln := range f.Lines {
		rows = append(rows, laneAClean(ln))
	}
	return rows
}

// laneAFeedPresent reports whether the screen has real feed
// data right now (static registries and read state count;
// absent artifacts do not).
func laneAFeedPresent(data Lane2Data, def LaneAScreenDef) bool {
	switch def.Num {
	case 13, 19, 56, 58, 59: // static/derived registries
		return true
	case 3:
		return data.LaneA.SetupPresent || len(data.Gates) > 0
	case 5, 6, 7, 8, 9:
		_, ok := laneAGate(data, laneAGateID(def.Num))
		return ok
	case 12, 22, 23, 24, 27, 43:
		return true // summary/state read; rows carry BLOCKED parts
	case 34:
		return len(data.Graph.ChainLines) > 0
	case 36:
		return len(data.Graph.CoverageLines) > 0
	case 40:
		return len(data.Graph.FunnelLines) > 0
	default:
		f := laneAFeed(data, def.Num)
		return f.Present && len(f.Lines) > 0
	}
}

func laneAGateID(num int) string {
	switch num {
	case 5:
		return "chrome"
	case 6:
		return "ca"
	case 7:
		return "oast"
	case 8:
		return "wsl"
	case 9:
		return "tools"
	}
	return ""
}

func laneAGate(data Lane2Data, id string) (SetupGate, bool) {
	for _, g := range data.Gates {
		if g.ID == id {
			return g, true
		}
	}
	return SetupGate{}, false
}

func laneAGateRow(data Lane2Data, id string) string {
	name, consequence := id, ""
	for _, c := range CanonicalSetupGates {
		if c.ID == id {
			name, consequence = c.Name, c.Consequence
		}
	}
	g, ok := laneAGate(data, id)
	if !ok {
		return laneARow(LabelBlocked, "%s - not recorded in setup state; %s; next: guided setup fix", name, consequence)
	}
	if g.Name == "" {
		g.Name = name
	}
	if g.Consequence == "" {
		g.Consequence = consequence
	}
	label, note := gateLabel(g)
	return laneARow(label, "%s (%s) - %s", g.Name, strings.ToUpper(firstNonEmpty(g.Status, "PENDING")), note)
}

func laneARole(data Lane2Data, role string) (sessionRow, bool) {
	for _, r := range data.Sessions {
		if r.Role == role {
			return r, true
		}
	}
	return sessionRow{}, false
}

func laneAPairReady(data Lane2Data) (bool, string) {
	if data.SameAccount {
		return false, "same account captured twice - IDOR would prove nothing"
	}
	a, aok := laneARole(data, "test-a")
	b, bok := laneARole(data, "test-b")
	if !aok || !bok {
		return false, "test-a AND test-b (different own accounts) required"
	}
	if a.Live == "expired" || b.Live == "expired" {
		return false, "a role is expired - re-capture before swap"
	}
	return true, "test-a + test-b captured (live state on health screen)"
}

func laneALunaLabel(data Lane2Data) (HonestLabel, string) {
	in := data.Luna
	switch {
	case !in.KeySet:
		return LabelBlocked, "Luna no API key set - AI plan cannot run; core hunt unaffected"
	case in.ProbeOn != nil && *in.ProbeOn:
		return LabelOK, "Luna probe ON - advisory only, never a verdict"
	case in.ProbeOn != nil && !*in.ProbeOn:
		return LabelDegraded, "Luna probe OFF - deterministic fallback"
	default:
		return LabelDegraded, "Luna not probed yet - unverified, deterministic engine is the core"
	}
}

func laneANotifications(data Lane2Data) []string {
	var out []string
	if !data.LaneA.SetupPresent && len(data.Gates) == 0 {
		out = append(out, laneARow(LabelDegraded, "setup not checked yet - open setup dashboard (frame 03)"))
	}
	for _, g := range data.Gates {
		if label, note := gateLabel(g); label != LabelOK {
			out = append(out, laneARow(label, "setup %s - %s", g.ID, note))
		}
	}
	if ok, why := laneAPairReady(data); !ok {
		out = append(out, laneARow(LabelBlocked, "IDOR pair - %s (frames 22-24)", why))
	}
	if label, note := laneALunaLabel(data); label != LabelOK {
		out = append(out, laneARow(label, "%s (frame 43)", note))
	}
	// All-ok derives from the summary's own a/b counts, never
	// a hard-coded "15/15" (catalog is 14 since 0.153).
	if okN, totN := parseCountPair(data.Start.KeysSummary); data.Start.KeysSummary != "" && !(totN > 0 && okN >= totN) {
		out = append(out, laneARow(LabelDegraded, "keys %s - key-gated hunters skip with reason (frame 10)", data.Start.KeysSummary))
	}
	if !data.Book.Present {
		out = append(out, laneARow(LabelDegraded, "no session book yet - built into the report bundle at hunt end (frame 52)"))
	}
	if data.LaneA.SessionsStored == 0 {
		out = append(out, laneARow(LabelBlocked, "resume - 0 stored sessions, start a new hunt"))
	}
	if len(out) == 0 {
		out = append(out, laneARow(LabelOK, "no blocked gate, session, key or book state in this snapshot"))
	}
	return out
}

// laneAButtons is the shared button row: back to hub, refresh
// feed (in-shell reload, P1-8), plus screen actions.
func laneAButtons(extra ...FooterAction) []FooterAction {
	base := []FooterAction{
		{Key: "esc", Label: "back", Action: "back", Enabled: true},
		{Key: "r", Label: "refresh feed", Action: "lanea.refresh", Enabled: true},
	}
	return append(extra, base...)
}

func laneAHostButton(key, label, action string, enabled bool) FooterAction {
	return FooterAction{Key: key, Label: label, Action: action, Enabled: enabled}
}

// LaneAState builds the hub (frame 0) or one dedicated screen.
// tab is the hub group / screen tab; sel the row selection;
// query the search-screen filter.
// laneASnapshotPill is the staleness pill every lane-A screen
// carries: when this snapshot was read and how to refresh it
// without leaving the shell.
func laneASnapshotPill(data Lane2Data) string {
	if data.LaneA.SnapshotAt.IsZero() {
		return "snapshot time unknown, r refresh"
	}
	return "snapshot " + data.LaneA.SnapshotAt.Format("15:04:05") + ", r refresh"
}

func LaneAState(data Lane2Data, frame, tab, sel int, query string) ShellState {
	if frame == 0 {
		return laneAHubState(data, tab, sel)
	}
	def, ok := LaneADef(frame)
	if !ok {
		st := lane2Base("lanea", "all screens", []string{"BLOCKED unknown frame"})
		st.Tabs = []string{"all"}
		st.Rows = []string{laneARow(LabelBlocked, "frame %d is not a lane-A screen - frame 26 multi-target tabs is the Targets screen (key T), partial not faked built", frame)}
		st.Buttons = laneAButtons()
		st.InspectorMD = "# Unknown frame\n\nFrame 26 is the **Targets** screen (key T); it stays **partial** until the parallel hunt loop drives tabs."
		return st
	}
	if tab < 0 || tab > 1 {
		tab = 0
	}
	rows, buttons := laneABuild(data, def, query)
	if tab == 1 {
		rows = []string{
			laneARow(LabelOK, "next step: %s", def.Next),
			laneARow(LabelDegraded, "blocked when: %s - the main tab shows that state, never a fake PASS", def.BlockedWhen),
			"feed source: " + def.Feed,
			"refresh feed (r) reloads this snapshot from disk inside the shell - " + laneASnapshotPill(data),
			"every button here is clickable and keeps its keyboard key; disabled buttons explain themselves",
			"scroll: wheel / drag scrollbar / pgup pgdn home end; inspector is markdown",
		}
	}
	st := lane2Base("lanea", fmt.Sprintf("frame %02d %s", def.Num, def.Title), nil)
	st.Tabs = []string{def.Tab, "next steps"}
	st.ActiveTab = tab
	st.Rows = rows
	if sel < 0 || sel >= len(rows) {
		sel = 0
	}
	st.SelectedRow = sel
	present := laneAFeedPresent(data, def)
	pill := "BLOCKED feed"
	if present {
		pill = "feed live"
	}
	st.Pills = []string{fmt.Sprintf("frame %02d", def.Num), pill, laneASnapshotPill(data)}
	st.Breadcrumb = []string{"All screens", def.Title}
	st.BreadcrumbAction = "lanea.hub"
	st.Buttons = buttons
	st.InspectorMD = fmt.Sprintf("# %02d %s\n\n- feed: %s\n- state: %s\n- blocked when: %s\n\n%s\n\n**Next:** %s\n\nOK needs proof detail. DEGRADED runs reduced/unchecked. BLOCKED cannot run and says why.",
		def.Num, def.Title, def.Feed, pill, def.BlockedWhen, def.MD, def.Next)
	return st
}

func laneAHubState(data Lane2Data, tab, sel int) ShellState {
	if tab < 0 || tab >= len(LaneAHubTabs) {
		tab = 0
	}
	frames := LaneAHubFrames(tab)
	rows := make([]string, 0, len(frames))
	live := 0
	for _, num := range frames {
		def, _ := LaneADef(num)
		if laneAFeedPresent(data, def) {
			live++
			rows = append(rows, laneARow(LabelOK, "%02d %s - dedicated screen, feed live (%s)", def.Num, def.Title, def.Feed))
		} else {
			rows = append(rows, laneARow(LabelDegraded, "%02d %s - dedicated screen, feed BLOCKED: %s", def.Num, def.Title, def.BlockedWhen))
		}
	}
	st := lane2Base("lanea", "all screens (35 dedicated)", nil)
	st.Tabs = append([]string{}, LaneAHubTabs...)
	st.ActiveTab = tab
	st.Rows = rows
	if sel < 0 || sel >= len(rows) {
		sel = 0
	}
	st.SelectedRow = sel
	st.Pills = []string{fmt.Sprintf("%d screens", len(frames)), fmt.Sprintf("%d feeds live", live), "frame 26 partial", laneASnapshotPill(data)}
	st.Buttons = []FooterAction{
		{Key: "enter", Label: "open selected", Action: "open", Enabled: len(frames) > 0},
		{Key: "r", Label: "refresh feeds", Action: "lanea.refresh", Enabled: true},
		{Key: "tab", Label: "next group", Action: "lanea.tab", Enabled: true},
	}
	st.InspectorMD = "# All screens\n\nThe 35 formerly-partial kept-60 frames, each a **dedicated shell screen** with a real feed or an honest BLOCKED row.\n\n- click a row, then open selected (or enter)\n- tabs filter setup / target+sessions / hunt / validate / report+find\n- frame 26 multi-target tabs is the Targets screen (key T), still partial: parallel hunt loop not yet driving tabs\n\nBuilt means screen + feed wiring; a BLOCKED feed is shown, never hidden."
	return st
}

// laneABuild returns main-tab rows + buttons per frame.
func laneABuild(data Lane2Data, def LaneAScreenDef, query string) ([]string, []FooterAction) {
	switch def.Num {
	case 3:
		rows := []string{}
		if data.LaneA.SetupPresent {
			rows = append(rows, laneARow(LabelOK, "setup state recorded %s complete=%v (config/setup-state.json)", firstNonEmpty(data.LaneA.SetupUpdated, "time unknown"), data.LaneA.SetupComplete))
		} else {
			rows = append(rows, laneARow(LabelBlocked, "no setup state file yet - gates below are unrecorded, not PASS"))
		}
		for _, id := range []string{"chrome", "ca", "oast", "wsl", "tools"} {
			rows = append(rows, laneAGateRow(data, id))
		}
		keysNote := data.Start.KeysSummary
		if keysNote == "" {
			rows = append(rows, laneARow(LabelDegraded, "API keys - not checked yet (frame 10)"))
		} else {
			rows = append(rows, laneARow(LabelDegraded, "API keys - %s (frame 10)", keysNote))
		}
		label, note := laneALunaLabel(data)
		rows = append(rows, laneARow(label, "%s (frame 11)", note))
		rows = append(rows, "gate order: Chrome, CA, OAST, keys, Luna, WSL, tools; sessions capture is after target choice, never setup")
		return rows, laneAButtons(
			laneAHostButton("enter", "fix in setup", "setup.fix", true),
			FooterAction{Key: "c", Label: "continue", Action: "nav.start", Enabled: true})
	case 5, 6, 7, 8, 9:
		id := laneAGateID(def.Num)
		rows := []string{laneAGateRow(data, id)}
		switch def.Num {
		case 5:
			rows = append(rows, "isolated Chrome profile; launch test proves CDP, a binary on disk alone is not PASS",
				"skip consequence: JS/DOM recon and Chrome session capture degrade, static crawl runs")
		case 6:
			rows = append(rows, "trust install needs typed INSTALL in capitals - never click-only, never auto-approved",
				"re-test proves a MITM leaf in your browser; remove trust stays available in setup")
		case 7:
			rows = append(rows, "OAST auto-restarts and never asks you for a URL; callback test proves the channel",
				"skip consequence: blind findings stay needs-review, SSRF ceiling stays Medium")
		case 8:
			rows = append(rows, "WSL boot test proves the distro runs; per-pack install/disk needs your approval",
				"skip consequence: linux-only catalog tools cannot run on this machine")
		case 9:
			rows = append(rows, laneARow(LabelDegraded, "run graph tools run %d missing %d (latest run only, not a catalog census)", data.Graph.ToolsRun, data.Graph.ToolsMissing),
				"per-user install, checksum-verified, no admin; missing tools skip honestly per hunter")
		}
		return rows, laneAButtons(laneAHostButton("enter", "fix in setup", "setup.fix", true))
	case 12:
		rows := []string{laneARow(LabelDegraded, "live doctor not run in shell - summary below is snapshot state, not a doctor PASS")}
		for _, id := range []string{"chrome", "ca", "oast", "wsl", "tools"} {
			rows = append(rows, laneAGateRow(data, id))
		}
		rows = append(rows,
			laneARow(LabelDegraded, "sessions stored %d, keys %s, book present=%v", data.LaneA.SessionsStored, firstNonEmpty(data.Start.KeysSummary, "not checked"), data.Book.Present),
			"full doctor adds PATH, DNS, disk and an exportable health report")
		return rows, laneAButtons(laneAHostButton("enter", "run doctor guidance", "doctor", true))
	case 13:
		theme := firstNonEmpty(data.LaneA.Theme, "unknown")
		rows := []string{
			laneARow(LabelOK, "active theme: %s (mono keeps the same words, colour is reinforcement only)", theme),
			laneARow(LabelDegraded, "mouse/animation/rate/telemetry prefs not read in shell - palette settings entries below are the live registry"),
		}
		for _, e := range data.Palette {
			if e.Category == "settings" {
				rows = append(rows, laneARow(LabelOK, "setting %s - %s", e.Title, e.Desc))
			}
		}
		return rows, laneAButtons(FooterAction{Key: "enter", Label: "palette settings", Action: "nav.palette", Enabled: true})
	case 14, 15, 16, 18, 20, 33, 37, 38, 41, 42, 44, 48, 51, 53:
		rows := laneAFeedRows(data, def)
		action := map[int]string{14: "update.check", 15: "backup", 16: "offline", 18: "scope.import", 20: "scope.guard", 33: "log.open", 37: "budget", 38: "graphs.live", 41: "hunter.detail", 42: "oast.inbox", 44: "replay", 48: "exchange.inspect", 51: "timeline", 53: "export"}[def.Num]
		enabled := laneAFeedPresent(data, def)
		if def.Num == 14 || def.Num == 15 || def.Num == 16 || def.Num == 18 {
			enabled = true // guidance dispatch is always honest
		}
		if def.Num == 44 {
			rows = append(rows, laneARow(LabelBlocked, "send from this screen: approval-gated + scope/rate guards - use live replay with typed approve"))
			enabled = false
		}
		return rows, laneAButtons(laneAHostButton("enter", def.Short+" action", action, enabled))
	case 19:
		rows := []string{
			laneARow(LabelOK, "Com Olho preset - safe rate/report defaults, scope from program only"),
			laneARow(LabelOK, "HackerOne preset - safe rate/report defaults, scope from program only"),
			laneARow(LabelOK, "YesWeHack preset - safe rate/report defaults, scope from program only"),
			laneARow(LabelOK, "lab preset - own targets only, still approval-gated exploitation"),
			laneARow(LabelDegraded, "no preset applied in shell - applying one never widens scope or grants wildcard"),
		}
		return rows, laneAButtons(laneAHostButton("enter", "preset guidance", "presets", true))
	case 22:
		rows := []string{}
		if data.Target == "" {
			rows = append(rows, laneARow(LabelBlocked, "no target chosen - capture is offered after target choice, never in setup"))
		}
		for _, role := range []string{"test-a", "test-b", "test-c"} {
			r, ok := laneARole(data, role)
			switch {
			case !ok && role == "test-c":
				rows = append(rows, laneARow(LabelDegraded, "%s - not captured (optional third account)", role))
			case !ok:
				rows = append(rows, laneARow(LabelBlocked, "%s - not captured; capture order test-a then test-b, different own accounts", role))
			default:
				rows = append(rows, laneARow(LabelDegraded, "%s - %d cookie(s) %s, live %s (names only, never values)", role, r.Cookies, r.Names, r.Live))
			}
		}
		if data.SameAccount {
			rows = append(rows, laneARow(LabelBlocked, "same account captured twice - hard fail, re-capture as a different test account"))
		}
		rows = append(rows, "capture via masked cookie/header paste or Chrome; saved per target, hashes only on screen")
		return rows, laneAButtons(laneAHostButton("a", "capture next role", "sessions.capture", true))
	case 23:
		rows := []string{}
		if len(data.Sessions) == 0 {
			rows = append(rows, laneARow(LabelBlocked, "no stored roles - capture test-a/test-b first (frame 22)"))
		}
		for _, role := range []string{"test-a", "test-b", "test-c"} {
			r, ok := laneARole(data, role)
			if !ok {
				continue
			}
			switch r.Live {
			case "live":
				rows = append(rows, laneARow(LabelOK, "%s principal verified live - %d cookie(s) %s", role, r.Cookies, r.Names))
			case "expired":
				rows = append(rows, laneARow(LabelBlocked, "%s expired - IDOR pauses, re-capture this role", role))
			default:
				rows = append(rows, laneARow(LabelDegraded, "%s untested - not proven live, distinctness unproven", role))
			}
		}
		if data.SameAccount {
			rows = append(rows, laneARow(LabelBlocked, "roles are the same account - distinctness FAIL"))
		}
		return rows, laneAButtons(laneAHostButton("t", "test role guidance", "sessions.test", len(data.Sessions) > 0))
	case 24:
		ok, why := laneAPairReady(data)
		label := LabelBlocked
		if ok {
			label = LabelOK
		}
		rows := []string{laneARow(label, "swap matrix readiness: %s", why),
			"distinct-principal hard fail + own-objects-only; anon is the unauthenticated control"}
		for _, pair := range []string{"test-a -> test-b object", "test-b -> test-a object", "anon -> test-a object", "anon -> test-b object"} {
			rows = append(rows, laneARow(label, "%s x GET/POST/PUT/DELETE - deterministic, no AI dependence", pair))
		}
		rows = append(rows, "a swap result is evidence only with the owner control beside it (frame 47 diff)")
		return rows, laneAButtons(laneAHostButton("enter", "matrix guidance", "swap.matrix", ok))
	case 27:
		rows := []string{}
		if data.Target == "" {
			rows = append(rows, laneARow(LabelBlocked, "no target chosen - hunt cannot start safely without target + scope"))
		} else {
			rows = append(rows, laneARow(LabelOK, "target %s - scope asked first, OOS listed never tested", data.Target))
		}
		ok, why := laneAPairReady(data)
		label := LabelDegraded
		if ok {
			label = LabelOK
		}
		rows = append(rows, laneARow(label, "IDOR pair: %s", why))
		rows = append(rows, laneARow(LabelDegraded, "keys %s", firstNonEmpty(data.Start.KeysSummary, "not checked")))
		ll, ln := laneALunaLabel(data)
		rows = append(rows, laneARow(ll, "%s", ln))
		rows = append(rows,
			laneARow(LabelDegraded, "rate/budget/chains are set in the native hunt flow - not read in shell, never guessed here"),
			"payload approve state: per-run typed approve (frame 28), esc denies; auto-approve only via the explicit per-run toggle/flag, audited, never saved")
		return rows, laneAButtons(laneAHostButton("n", "new hunt", "new", true))
	case 34:
		rows := []string{}
		if len(data.Graph.ChainLines) == 0 {
			rows = append(rows, laneARow(LabelBlocked, "no chain plan yet - chains are hypothesised next moves, never findings"))
		}
		for _, ln := range data.Graph.ChainLines {
			rows = append(rows, "chain (hypothesis): "+laneAClean(ln))
		}
		rows = append(rows, data.Graph.LiveLines...)
		for i := range rows {
			rows[i] = laneAClean(rows[i])
		}
		return rows, laneAButtons(FooterAction{Key: "enter", Label: "graphs/flows", Action: "nav.graphs", Enabled: true})
	case 36:
		rows := []string{}
		if len(data.Graph.CoverageLines) == 0 {
			rows = append(rows, laneARow(LabelBlocked, "coverage: no run loaded - coverage unknown, not zero"))
		}
		for _, ln := range data.Graph.CoverageLines {
			rows = append(rows, laneAClean(ln))
		}
		return rows, laneAButtons(FooterAction{Key: "enter", Label: "graphs/flows", Action: "nav.graphs", Enabled: true})
	case 40:
		rows := []string{}
		if len(data.Graph.FunnelLines) == 0 {
			rows = append(rows, laneARow(LabelBlocked, "tool funnel: no run loaded - routing unproven, not zero"))
		}
		for _, ln := range data.Graph.FunnelLines {
			rows = append(rows, laneAClean(ln))
		}
		return rows, laneAButtons(FooterAction{Key: "enter", Label: "graphs/flows", Action: "nav.graphs", Enabled: true})
	case 43:
		label, note := laneALunaLabel(data)
		rows := []string{laneARow(label, "%s", note)}
		if label == LabelOK {
			rows = append(rows, laneARow(LabelDegraded, "plan queue is built in the live hunt - no queued step is shown or auto-run here"))
		} else {
			rows = append(rows, laneARow(LabelBlocked, "AI plan queue empty because Luna is not ON - deterministic engine still hunts"))
		}
		rows = append(rows, "queue/reject is per step; policy rejects unsafe steps; advisory only, never a verdict")
		return rows, laneAButtons(FooterAction{Key: "enter", Label: "Luna setup", Action: "nav.luna", Enabled: true})
	case 50:
		rows := []string{}
		if data.LaneA.SessionsStored == 0 {
			rows = append(rows, laneARow(LabelBlocked, "no run loaded - triage counts unknown, not zero"))
		} else {
			rows = append(rows, laneARow(LabelOK, "latest run %s: candidates %d confirmed %d rejected %d endpoints %d",
				firstNonEmpty(data.LaneA.RunID, "unknown"), data.LaneA.Candidates, data.LaneA.Confirmed, data.LaneA.Rejected, data.LaneA.Endpoints))
			rows = append(rows, laneARow(LabelDegraded, "severity strip needs candidate severities from the run - counts above are states, not severities"))
		}
		rows = append(rows,
			"unread/mark-read lives on this header in live triage; rows here are the honest counts",
			"mark ready only after two-signal validate + control; needs proof / drop FP stay explicit")
		return rows, laneAButtons(laneAHostButton("enter", "triage guidance", "triage", data.LaneA.SessionsStored > 0))
	case 56:
		return laneASearchBuild(data, query)
	case 58:
		rows := []string{
			"basic: 1-9 sidebar screens, 0 all screens, T targets, ctrl+k palette, tab next tab/pane, enter runs the [enter] button, esc back/deny, q back/quit",
			laneARow(LabelDegraded, "macro record [F2] / replay [F3] - preserved from help overlay, not in keymap registry yet"),
			laneARow(LabelDegraded, "shell scope: below is the keymap registry - here j/k move, m mouse, g/G + home/end top/bottom, pgup/pgdn scroll; f/M/R/space + jump run on the live hunt screen"),
		}
		for _, b := range DefaultKeymap().AllBindings() {
			rows = append(rows, laneARow(LabelOK, "%s = %s - %s", strings.Join(b.Keys, " / "), b.Command, b.Description))
		}
		rows = append(rows, "mouse parity: sidebar, tabs, rows, buttons, footer and scrollbar are all clickable")
		return rows, laneAButtons(FooterAction{Key: "enter", Label: "command reference", Action: "nav.graphs", Enabled: true})
	case 59:
		rows := []string{"toast preview: max 3, never steals focus, [open] [setup] [view] actions"}
		rows = append(rows, laneANotifications(data)...)
		rows = append(rows, laneARow(LabelDegraded, "quiet/sound/toast preferences not read in shell - history above is derived from this snapshot"))
		return rows, laneAButtons(FooterAction{Key: "enter", Label: "setup dashboard", Action: "lanea:3", Enabled: true})
	}
	return laneAFeedRows(data, def), laneAButtons()
}

func laneASearchBuild(data Lane2Data, query string) ([]string, []FooterAction) {
	q := strings.ToLower(strings.TrimSpace(query))
	match := func(s string) bool { return q == "" || strings.Contains(strings.ToLower(s), q) }
	rows := []string{laneARow(LabelOK, "query %q - type to filter, backspace deletes, esc back to all screens", query),
		laneARow(LabelDegraded, "findings/hunters/book content search needs a loaded run - destinations and commands only here")}
	n := 0
	for _, d := range LaneAScreens() {
		if match(d.Title) || match(d.Short) || match(fmt.Sprintf("%d", d.Num)) {
			rows = append(rows, laneARow(LabelOK, "screen %02d %s - open from all-screens hub", d.Num, d.Title))
			n++
		}
	}
	for _, e := range FilterPalette(data.Palette, query) {
		rows = append(rows, laneARow(LabelOK, "command :%s - %s", e.Name, e.Desc))
		n++
	}
	if n == 0 {
		rows = append(rows, laneARow(LabelBlocked, "no screen or command matches %q - clear the filter with backspace", query))
	}
	return rows, laneAButtons(FooterAction{Key: "enter", Label: "all screens", Action: "lanea.hub", Enabled: true})
}

// LoadSetupGates reads config/setup-state.json (written by the
// setup wizard) into lane-2 gates. Missing/corrupt file returns
// nil + present=false: gates render unrecorded, never PASS.
// Step ids are matched to canonical gates by substring so wizard
// step naming drift cannot invent a gate.
func LoadSetupGates(base string) (gates []SetupGate, present, complete bool, updated string) {
	data, err := os.ReadFile(filepath.Join(base, "config", "setup-state.json"))
	if err != nil {
		return nil, false, false, ""
	}
	var st struct {
		Updated  string `json:"updated"`
		Complete bool   `json:"complete"`
		Steps    map[string]struct {
			Status string `json:"status"`
			Detail string `json:"detail"`
			At     string `json:"at"`
		} `json:"steps"`
	}
	if json.Unmarshal(data, &st) != nil {
		return nil, false, false, ""
	}
	for _, c := range CanonicalSetupGates {
		for id, step := range st.Steps {
			if strings.Contains(strings.ToLower(id), c.ID) {
				detail := step.Detail
				if step.At != "" {
					detail = strings.TrimSpace(detail + " (recorded " + step.At + ")")
				}
				gates = append(gates, SetupGate{ID: c.ID, Name: c.Name, Status: step.Status, Detail: detail, Consequence: c.Consequence})
				break
			}
		}
	}
	return gates, true, st.Complete, st.Updated
}

type laneAEvent struct {
	Ts     string `json:"ts"`
	Type   string `json:"type"`
	Step   string `json:"step"`
	Item   string `json:"item"`
	Detail string `json:"detail"`
	Method string `json:"method"`
	URL    string `json:"url"`
	Status int    `json:"status"`
	Ms     int64  `json:"ms"`
}

func laneAReadEvents(dir string) []laneAEvent {
	path := filepath.Join(dir, "events.jsonl")
	f, err := os.Open(path)
	if err != nil {
		return nil
	}
	defer f.Close()
	if info, err := f.Stat(); err == nil && info.Size() > 16<<20 {
		_, _ = f.Seek(info.Size()-(4<<20), 0)
	}
	var out []laneAEvent
	buf := make([]byte, 0, 1<<20)
	tmp := make([]byte, 64<<10)
	for {
		n, err := f.Read(tmp)
		buf = append(buf, tmp[:n]...)
		if err != nil {
			break
		}
	}
	for _, line := range strings.Split(string(buf), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var ev laneAEvent
		if json.Unmarshal([]byte(line), &ev) == nil && ev.Type != "" {
			out = append(out, ev)
		}
	}
	if len(out) > 20000 {
		out = out[len(out)-20000:]
	}
	return out
}

func laneAEventLine(ev laneAEvent) string {
	parts := []string{ev.Ts, ev.Type}
	if ev.Step != "" {
		parts = append(parts, ev.Step)
	}
	if ev.Item != "" {
		parts = append(parts, ev.Item)
	}
	if ev.Method != "" || ev.URL != "" {
		parts = append(parts, strings.TrimSpace(ev.Method+" "+ev.URL))
	}
	if ev.Status != 0 {
		parts = append(parts, fmt.Sprintf("status=%d", ev.Status))
	}
	if ev.Ms != 0 {
		parts = append(parts, fmt.Sprintf("%dms", ev.Ms))
	}
	if ev.Detail != "" {
		parts = append(parts, ev.Detail)
	}
	return laneAClean(strings.Join(parts, " "))
}

func laneATailLines(lines []string, n int) []string {
	if len(lines) > n {
		return lines[len(lines)-n:]
	}
	return lines
}

func laneADirLines(dir string, match func(string) bool) []string {
	entries, err := os.ReadDir(dir)
	if err != nil {
		return nil
	}
	var out []string
	for _, e := range entries {
		if match != nil && !match(strings.ToLower(e.Name())) {
			continue
		}
		info, err := e.Info()
		size := int64(0)
		if err == nil {
			size = info.Size()
		}
		kind := "file"
		if e.IsDir() {
			kind = "dir"
		}
		out = append(out, fmt.Sprintf("%s %s %d bytes", kind, e.Name(), size))
	}
	sort.Strings(out)
	return laneATailLines(out, 40)
}

func laneAScopeLines(base string) []string {
	data, err := os.ReadFile(filepath.Join(base, "config", "scope.yaml"))
	if err != nil {
		return nil
	}
	var out []string
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		out = append(out, laneAClean(line))
		if len(out) >= 40 {
			break
		}
	}
	return out
}

func laneACandidateLines(dir string) []string {
	data, err := os.ReadFile(filepath.Join(dir, "candidates.json"))
	if err != nil {
		return nil
	}
	var list []map[string]any
	if json.Unmarshal(data, &list) != nil {
		var wrapped struct {
			Candidates []map[string]any `json:"candidates"`
		}
		if json.Unmarshal(data, &wrapped) != nil {
			return nil
		}
		list = wrapped.Candidates
	}
	var out []string
	for i, c := range list {
		if i >= 30 {
			out = append(out, fmt.Sprintf("... %d candidates total, showing 30", len(list)))
			break
		}
		var parts []string
		for _, k := range []string{"id", "title", "type", "hunter", "severity", "status", "method", "url", "host", "param"} {
			if v, ok := c[k]; ok {
				parts = append(parts, fmt.Sprintf("%s=%v", k, v))
			}
		}
		if len(parts) == 0 {
			parts = append(parts, fmt.Sprintf("candidate %d (fields redacted/unknown)", i+1))
		}
		out = append(out, laneAClean(strings.Join(parts, " ")))
	}
	return out
}

func laneASparkline(buckets []int) string {
	if len(buckets) == 0 {
		return ""
	}
	max := 1
	for _, b := range buckets {
		if b > max {
			max = b
		}
	}
	chars := []rune(" .:-=+*#%@")
	var sb strings.Builder
	for _, b := range buckets {
		sb.WriteRune(chars[b*(len(chars)-1)/max])
	}
	return sb.String()
}

// BuildLaneAData loads the file-backed feeds for the latest
// run. Every feed is bounded and redacted; absent artifacts
// stay absent so screens render BLOCKED. It never probes the
// network, a browser, WSL or OAST - live probes stay in setup.
func BuildLaneAData(base string, entries []SessionEntry, gates []SetupGate, setupPresent, setupComplete bool, setupUpdated string) LaneAData {
	out := LaneAData{
		SnapshotAt: time.Now(),
		Base:       base, SessionsStored: len(entries),
		SetupPresent: setupPresent, SetupComplete: setupComplete, SetupUpdated: setupUpdated,
		Theme: activePalette().Name, Feeds: map[int]LaneAFeed{},
	}
	set := func(num int, source string, lines []string) {
		if len(lines) > 0 {
			out.Feeds[num] = LaneAFeed{Present: true, Source: source, Lines: lines}
		}
	}
	// Executable-dir feeds: update/backup (presence only).
	if exe, err := os.Executable(); err == nil {
		dir := filepath.Dir(exe)
		lines := []string{fmt.Sprintf("executable %s (network update check not run in shell)", exe)}
		if info, err := os.Stat(exe); err == nil {
			lines = append(lines, fmt.Sprintf("size %d bytes modified %s", info.Size(), info.ModTime().Format(time.RFC3339)))
		}
		set(14, "executable dir", lines)
		backups := laneADirLines(dir, func(n string) bool { return strings.Contains(n, "backup") })
		if len(backups) > 0 {
			set(15, "executable dir backups", backups)
		}
	}
	if cfg := laneADirLines(filepath.Join(base, "config"), nil); len(cfg) > 0 {
		if f, ok := out.Feeds[15]; ok {
			f.Lines = append(f.Lines, append([]string{"config dir:"}, cfg...)...)
			out.Feeds[15] = f
		} else {
			set(15, "config dir listing (names/sizes only)", append([]string{"no ship backup file found; config dir:"}, cfg...))
		}
	}
	// Offline bundle candidates.
	offline := laneADirLines(filepath.Join(base, "offline"), nil)
	set(16, "offline dir", offline)
	// Scope feeds.
	if scope := laneAScopeLines(base); len(scope) > 0 {
		set(18, "config/scope.yaml", scope)
		set(20, "config/scope.yaml", append([]string{"in-scope is requested; out-of-scope is listed, never tested; per-stage re-filter enforced in backend"}, scope...))
	}
	if len(entries) == 0 {
		return out
	}
	e := entries[0]
	out.RunDir, out.RunID, out.Target = e.Dir, e.ID, e.Target
	out.Endpoints, out.Candidates, out.Confirmed, out.Rejected = e.Endpoints, e.Candidates, e.Confirmed, e.Rejected
	if _, ok := out.Feeds[16]; !ok {
		if rep := laneADirLines(filepath.Join(e.Dir, "report"), nil); len(rep) > 0 {
			set(16, "latest report bundle (offline book source)", rep)
		}
	}
	events := laneAReadEvents(e.Dir)
	if len(events) > 0 {
		var lines []string
		for _, ev := range events {
			lines = append(lines, laneAEventLine(ev))
		}
		set(33, "events.jsonl tail", laneATailLines(lines, 30))
		var key []string
		for _, ev := range events {
			if ev.Status == 429 || strings.Contains(ev.Type, "validate") || strings.Contains(ev.Type, "phase") || strings.Contains(ev.Type, "approve") || strings.Contains(ev.Type, "finding") {
				key = append(key, laneAEventLine(ev))
			}
		}
		if len(key) == 0 {
			key = laneATailLines(lines, 20)
		}
		set(51, "events.jsonl key events", laneATailLines(key, 30))
		// Budget/rate + graphs + hunter detail from event counts.
		req, payload, limited := 0, 0, 0
		hunters := map[string][2]int{}
		buckets := map[string]int{}
		var bucketKeys []string
		for _, ev := range events {
			switch ev.Type {
			case "request_sent":
				req++
			case "payload_sent":
				payload++
			case "hunter_start":
				h := hunters[ev.Item]
				h[0]++
				hunters[ev.Item] = h
			case "hunter_done":
				h := hunters[ev.Item]
				h[1]++
				hunters[ev.Item] = h
			}
			if ev.Status == 429 {
				limited++
			}
			if len(ev.Ts) >= 16 {
				k := ev.Ts[:16] // minute bucket
				if buckets[k] == 0 {
					bucketKeys = append(bucketKeys, k)
				}
				buckets[k]++
			}
		}
		sort.Strings(bucketKeys)
		var counts []int
		for _, k := range bucketKeys {
			counts = append(counts, buckets[k])
		}
		set(37, "events.jsonl counts", []string{
			fmt.Sprintf("requests %d payloads %d status-429 %d (latest run events)", req, payload, limited),
			"budget total not read in shell - used counts above, limit lives in hunt config",
			"global per-host limiter, jitter-smoothing only, no IP rotation; 429 means backoff",
		})
		set(38, "events.jsonl minute buckets", []string{
			fmt.Sprintf("events/min sparkline [%s] over %d minute bucket(s)", laneASparkline(counts), len(counts)),
			fmt.Sprintf("requests %d payloads %d status-429 %d candidates %d confirmed %d", req, payload, limited, e.Candidates, e.Confirmed),
			"freeze/export from live; this snapshot refreshes on shell re-entry",
		})
		if len(hunters) > 0 {
			var names []string
			for n := range hunters {
				names = append(names, n)
			}
			sort.Strings(names)
			var hl []string
			for _, n := range names {
				hl = append(hl, fmt.Sprintf("hunter %s start %d done %d", n, hunters[n][0], hunters[n][1]))
			}
			set(41, "events.jsonl hunter counts", laneATailLines(hl, 40))
		}
	}
	if cands := laneACandidateLines(e.Dir); len(cands) > 0 {
		set(44, "candidates.json", cands)
		set(48, "candidates.json first exchange", append([]string{"waterfall dns/tls/ttfb/body timing not in candidate record - slowest-stage diagnosis needs live inspector"}, cands[:1]...))
	}
	oast := laneADirLines(e.Dir, func(n string) bool { return strings.Contains(n, "oast") })
	set(42, "run dir oast artifacts", oast)
	if rep := laneADirLines(filepath.Join(e.Dir, "report"), nil); len(rep) > 0 {
		lines := []string{"capture -> book -> redaction scan -> SHA256SUMS -> export"}
		hasSums := false
		for _, ln := range rep {
			if strings.Contains(ln, "SHA256SUMS") {
				hasSums = true
			}
		}
		if hasSums {
			lines = append(lines, "SHA256SUMS present: hashes verify byte identity, not authorship")
		} else {
			lines = append(lines, "SHA256SUMS absent in listing - export must warn before sharing")
		}
		set(53, "report bundle listing", append(lines, rep...))
	}
	return out
}
