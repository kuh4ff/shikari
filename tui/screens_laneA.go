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
	"runtime"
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
		{3, 2, "setup-dash", "Setup dashboard", "Setup dash", "gates", "config/setup-state.json + keys/Luna state", "no setup state file yet", "enter runs the whole wizard (target/scope first, each step do/skip/quit)", "Wizard order target/scope, Chrome, CA, OAST, keys, Luna (ai), WSL, tools, no-skip, report; dashboard rows show 5 gates + keys/Luna only. A FAIL blocks only its own capability. Setup incomplete, completion time unknown, a canonical gate not recorded or not PASS-with-proof is DEGRADED here, never OK/live."},
		{5, 41, "setup-chrome", "Setup detail Chrome", "Chrome", "chrome", "setup-state chrome step", "chrome step not recorded", "enter runs whole wizard; probe launches headless Chrome (throwaway profile, CDP marker), binary alone WARN", "Without Chrome, auth capture (browser login), browse/JS recon (R6) and therefore IDOR cannot run; static crawling still works. Probe only in interactive setup or --probe; without it the browse test is not run (WARN). A recorded chrome gate that is not PASS-with-proof is DEGRADED here, never OK/live."},
		{6, 42, "setup-ca", "Setup detail CA/MITM", "CA/MITM", "ca", "setup-state ca step", "ca step not recorded", "enter runs whole wizard; CA confirm install/yes/y any case or --confirm, undo `shikari ca remove`", "CA trust: confirm install/yes/y (any case) or --confirm; wizard Yes/--ca-install is consent, user trust store only. Probe (--probe) is a local MITM test, no browser/no network: leaf verifies vs CA-only pool, OOS CONNECT raw tunnel. Skip: browser rejects in-scope HTTPS MITM leafs, proxy-recorded browsing degraded, auth capture unaffected. A recorded ca gate that is not PASS-with-proof is DEGRADED here, never OK/live."},
		{7, 43, "setup-oast", "Setup detail OAST", "OAST setup", "oast", "setup-state oast step", "oast step not recorded", "enter runs whole wizard; managed OAST auto-restarts only if previously configured/not stopped, manual --oast-url route exists", "Managed interactsh auto-restarts at tool start only if previously configured, not --oast-stop stopped, no SHIKARI_OAST_URL override; first start consent + install ask. Manual --oast-url own collaborator also works. Callback PASS only with --probe on an observed callback. Without OAST, blind findings stay needs-review and the SSRF ceiling stays Medium. A recorded oast gate that is not PASS-with-proof is DEGRADED here, never OK/live."},
		{8, 44, "setup-wsl", "Setup detail WSL", "WSL", "wsl", "setup-state wsl step", "wsl step not recorded", "enter runs whole wizard; WSL-only route `shikari setup --only wsl` (consent, UAC/reboot your click)", "Distro check is `wsl --list` only, no boot/exec test; without --probe the tool pack is not probed, --probe checks core-pack presence. Install: interactive y/N for kali-linux (UAC/reboot your click, disk guard >=4GB), pack ask or --wsl-install, never kali-linux-default (~13GB). Linux-only tools cannot run without WSL; windows-native still run; not needed off Windows. A recorded wsl gate that is not PASS-with-proof is DEGRADED here, never OK/live."},
		{9, 45, "setup-tools", "Setup detail tools", "Tools", "tools", "setup-state tools step + run graph tool counts", "tools step not recorded", "enter runs whole wizard; tools-only route `shikari setup --only tools --tools-install all` (consent + disk guard)", "Checksum is not unconditional: pinned prebuilt / checksums-entry SHA-256 verified, no checksums file/entry installs unverified, apt/pip/git/npm/go-install have no SHA-256. Per-user dir, never sudo; prerequisites (python3/gcc) may need admin, linux-only tools need WSL on Windows. Present = resolves on disk, not run-verified; `shikari tools status` checks binaries run. Missing tools skip honestly per hunter. A recorded tools gate that is not PASS-with-proof is DEGRADED here, never OK/live."},
		{12, 57, "doctor", "Doctor", "Doctor", "health", "setup gates + sessions/keys/book summary (live doctor not run in shell)", "live doctor probe not run here", "run `shikari doctor` in another terminal for PATH/DNS/disk/full health, stdout only", "Doctor is broader than setup gates: PATH, DNS, disk, update - printed to stdout only, no export file; DNS is config-only without --probe. Snapshot summary only is DEGRADED here: the live doctor never runs in the shell, so the feed never reads OK/live."},
		{13, 13, "settings", "Settings/themes", "Settings", "settings", "active theme + palette settings registry", "mouse/animation/rate prefs not read in shell", "change theme/mouse/verbose from palette settings entries", "Preferences only; no setting here widens scope or approves payloads. Theme unknown/unproven, or mouse/animation/rate prefs not read in shell, is DEGRADED here, never OK/live."},
		{14, 56, "update", "Update check", "Update", "update", "executable dir + backup presence (no network check in shell)", "no update check run here", "run the update command outside a hunt; checksum + backup + restart", "Never update mid-hunt. Checksum verifies bytes, backup enables rollback. Executable presence alone is DEGRADED here: no update check runs in the shell, so the feed never reads OK/live."},
		{15, 58, "backup", "Backup/restore", "Backup", "backup", "executable dir backup files + config dir listing", "no backup file found", "keep the ship backup; restore is hash-verified, config export encrypted", "Restore never overwrites silently; hashes verify byte identity, not authorship. No backup file with only a config-dir listing is DEGRADED, never OK/live."},
		{16, 62, "offline", "Offline bundle", "Offline", "offline", "offline dir + latest report bundle presence", "no offline bundle found", "build the offline bundle before field work; size/checksum/disk guard applies", "Offline tools/templates/book for no-network work; disk guard still applies. No offline bundle with only the latest report bundle present is DEGRADED, never OK/live."},
		{18, 59, "import-scope", "Import scope", "Import scope", "scope", "config/scope.yaml (hostnames only)", "no scope.yaml yet", "import paste/file/program scope; wildcard only if the program grants it", "Import parses and diffs first; scope is never widened silently."},
		{19, 60, "presets", "Program presets", "Presets", "presets", "static preset registry", "preset not applied to a target yet", "pick a preset after target choice; safe defaults, no scope widening", "Com Olho / HackerOne / YesWeHack / lab defaults differ in rate and reporting, not scope. Static registry only is DEGRADED here: no preset is applied in the shell, so the feed never reads OK/live."},
		{20, 26, "scope-guard", "Scope guard", "Scope guard", "guard", "config/scope.yaml in/out lists + target", "no scope.yaml yet", "set target + scope first; OOS is listed, never tested", "Every stage re-filters; blocked attempts are audit surface, not findings. Target not named in the scope.yaml read this snapshot (or no target chosen) is DEGRADED here, never OK/live."},
		{22, 47, "capture", "Session create + capture a/b/c", "Capture a/b/c", "capture", "stored session roles (cookie names/count only, target-binding checked here)", "test-a/test-b not both captured for this target", "start a new hunt (a), choose the target, then capture test-a/test-b (different own accounts) by proxy login or hidden paste; Chrome capture is the separate `auth capture --own-account` CLI", "Same-account capture is a hard fail: IDOR would prove nothing. This screen captures nothing itself - a opens the new-hunt flow where capture is offered after target choice; a stored role for another target does not count here."},
		{23, 48, "session-health", "Session health check", "Session health", "health", "stored roles incl. optional test-admin + live-check state (target-binding checked here)", "no role live-tested for this target yet", "live-test each stored role (test-admin too, when captured) for this target; a role stored for another target does not count here - re-capture it (frame 22); stale session pauses IDOR", "Untested or target-unbound is DEGRADED, expired or stored for another target is BLOCKED; principal must be verified distinct. A live role for another target is not live for this one. Optional test-admin is shown here when stored; absent optional roles are named on frame 22, not here."},
		{24, 49, "swap-matrix", "Session swap matrix", "Swap matrix", "matrix", "stored role pair + optional test-c/test-admin arm readiness (target-binding checked here)", "test-a/test-b pair incomplete, same account, or stored for another target", "live-test pair (frame 23); unbound DEGRADED; arms test-a/test-b + captured test-c deny/test-admin allow + anon - enter guidance only, shell runs nothing", "Distinct-principal hard fail at capture, re-checked from the stored pair in this snapshot; own-objects-only in the hunt engine. A pair stored for another target is BLOCKED here, an unbound pair DEGRADED; only both-live + same-target is OK. Untested pair stays DEGRADED; guest-vs-guest proves nothing. Stored test-c/test-admin arms are named here too: expired or another target BLOCKED, unbound/untested DEGRADED, absent optional DEGRADED narrower matrix."},
		{27, 6, "hunt-config", "Hunt config/approve", "Hunt config", "config", "target + pair + optional test-c/test-admin (target-binding checked here) + keys + Luna state", "no target chosen", "choose target/scope; optional test-c/test-admin here; rate/budget not read here; approve on gate card", "Exploitation is approval-gated per run, never default, never destructive. This screen approves nothing itself - n opens the new-hunt flow; a stored pair for another target does not count here. Optional test-c/test-admin are named here too: expired or another target BLOCKED, unbound/untested DEGRADED, absent DEGRADED narrower swap matrix, live OK expected deny/allow."},
		{33, 54, "log-pane", "Log pane", "Log pane", "log", "latest run events.jsonl tail (redacted)", "no run events yet", "start or resume a hunt; follow-tail beside the work", "Distinct from full verbose: filters + redacted log file open/copy."},
		{34, 20, "chain", "Chain graph", "Chain", "chain", "run graph chain lines (hypotheses)", "no chain plan yet", "run discover/hunt; pause or skip a chain node from live", "A chain is a hypothesised next move, never a finding. A BLOCKED/DEGRADED chain line (session:pair blocked, chains.json absent, 0 chains ready) is DEGRADED here, never OK/live."},
		{36, 21, "coverage", "Coverage map", "Coverage", "coverage", "run coverage.json + family coverage lines", "no run coverage yet", "run a hunt; gaps drive the next hunt plan", "Host x bug-family tested/partial/gap honesty; unknown is not zero. A BLOCKED/DEGRADED coverage line (no coverage.json, family/ledger gap) is DEGRADED here, never OK/live."},
		{37, 22, "budget-rate", "Budget/rate", "Budget/rate", "budget", "run events request/payload/429 counts", "no run events yet; budget config not read in shell", "set budget/rate in hunt config; global per-host limiter smooths only", "Jitter-smoothing only, no IP rotation. 429 means backoff, not evasion. Budget total/limit not read in shell (used counts only) is DEGRADED here, never OK/live."},
		{38, 69, "live-graphs", "Live graphs/sparklines", "Live graphs", "graphs", "run events per-minute buckets", "no run events yet", "run a hunt; freeze/export from live when throttling", "Snapshot per-minute buckets over the run, not a last-60s live trend; counts are events, not findings. Snapshot buckets only is DEGRADED here, never OK/live."},
		{40, 30, "tool-funnel", "Tool funnel drill", "Tool funnel", "funnel", "run funnel.json / assets.json funnel lines", "no run funnel yet", "run discover; per-tool in/dedupe/in-scope/routed with argv/exit", "Diagnosable tool stage: raw output stays in the session book. A BLOCKED/DEGRADED funnel line (no funnel.json, dead-end tool) is DEGRADED here, never OK/live."},
		{41, 31, "hunter-detail", "Hunter detail", "Hunter detail", "hunters", "run events hunter start/done counts", "no hunter events yet", "run hunt; run scoped or disable a hunter from live", "Start/done counts per hunter in this feed; inputs/signals/control/FP are not read in the shell; candidates are not confirmed. Counts only is DEGRADED here, never OK/live."},
		{42, 23, "oast-inbox", "OAST inbox", "OAST inbox", "inbox", "run dir oast artifacts", "no OAST callbacks recorded", "enable OAST in setup, then hunt; delayed callbacks persist", "Artifact listing only in this feed; unique-subdomain correlation is not read in the shell. Unmatched stays unmatched. Listing only is DEGRADED here, never OK/live."},
		{43, 24, "ai-plan", "AI plan", "AI plan", "plan", "Luna key/env state (probe not recorded in shell snapshot)", "Luna OFF or unprobed", "configure Luna (advisory only, enter opens Luna setup); no per-step queue/reject here - deterministic compiler accepts/rejects proposals into ai-queue.json", "Luna suggests, the deterministic engine decides; no plan step auto-approves payloads. This screen shows Luna state only - ai-queue.json is not read here, no per-step queue/reject action; compiler rejects unknown-hunter, out-of-inventory, duplicate, malformed proposals. Luna OFF, unprobed or with no key is DEGRADED here, never OK/live; only probe ON reads live."},
		{44, 25, "replay", "Replay/resend", "Replay", "replay", "run candidates.json replayable rows", "no candidate exchange loaded", "pick a candidate, edit payload/principal, pass scope/rate/approve guards, send once or A/B", "Replay send is approval-gated and scope-guarded; this screen never sends. Candidate rows only is DEGRADED here, never OK/live."},
		{48, 18, "inspector", "Request inspector", "Inspector", "exchange", "run candidates.json first exchange (redacted)", "no exchange loaded", "run a hunt or open a finding; replay/copy-curl/diff/save evidence from live", "Waterfall timing is not in the candidate record; redaction at capture, values never shown. Missing waterfall timing is DEGRADED here, never OK/live."},
		{50, 27, "triage", "Triage workflow", "Triage", "triage", "run candidate/confirmed/rejected counts", "no candidates yet", "validate candidates (two-signal validate + control) before any ready mark; this screen shows counts only - no mark action here, enter prints guidance", "No severity strip and no unread/mark-read state here - counts are candidate/confirmed/rejected states, not severities. Counts only, no mark action, is DEGRADED here, never OK/live. Honest ceiling before filing."},
		{51, 29, "timeline", "Timeline scrubber", "Timeline", "timeline", "run events.jsonl key events", "no run events yet", "run a hunt; scrub to finding/429/approve events in the book", "Session audit/replay value; timestamps are event times, not proof. No key events (plain tail only) is DEGRADED here, never OK/live."},
		{53, 28, "export", "Export/share", "Export", "export", "latest report bundle listing + SHA256SUMS", "no report bundle yet", "finish a hunt, run redaction scan, then export chosen formats", "Capture, book, redaction, SHA256SUMS. Single-file export warns before sharing. SHA256SUMS absent in the bundle listing is DEGRADED here, never OK/live."},
		{56, 76, "search", "Search results", "Search", "search", "palette registry + lane-A screens + commands", "no match for the query", "type to filter; esc back to all screens", "Cross-search findings/hunters/tools/commands/book destinations. Destinations and commands only here - findings/hunters/book content search needs a loaded run, so this feed is DEGRADED, never OK/live."},
		{58, 78, "keyboard", "Keyboard map", "Keyboard", "keys", "keymap registry bindings", "macro record/replay not in keymap registry", "every button keeps keyboard parity; mouse is never required", "Basic keys first, full map below. Approve/delete/CA stay typed-confirm, esc denies. Macro record/replay not in the keymap registry (and mouse OFF) is DEGRADED here, never OK/live."},
		{59, 33, "notifications", "Notifications", "Notifications", "inbox", "derived from current shell state (gates, IDOR pair, stored test-c/test-admin, Luna, keys, book)", "quiet/sound/toast prefs not read in shell", "fix the named gate/session/key; an incomplete setup, a setup gate not recorded and a stored test-c/test-admin expired/other-target/unbound are named here; enter opens the setup dashboard", "Derived notification rows from this snapshot; no toast preview here. Live-hunt toasts show max 3 at once; a click dismisses or runs its one optional action. An incomplete setup (complete=false, or complete with no recorded time) and a setup gate not recorded in setup state each get their own DEGRADED row (WSL off Windows not-needed, quiet) and a stored optional role (test-c/test-admin) that is expired, stored for another target, unbound or untested gets its own row - a live pair never reads as all-clear over any of them; absent optional roles stay quiet (frame 22 names not-captured). A derived BLOCKED notification, or no toast preview with quiet/sound/toast prefs not read in shell, is DEGRADED here, never OK/live."},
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

// laneAGateFeedDegraded binds a recorded setup gate's feed
// label to gateLabel: OK only for PASS with proof detail;
// every other recorded status is DEGRADED with the gate id
// and status named first, so the reason survives the hub
// row cap.
func laneAGateFeedDegraded(g SetupGate) (bool, string) {
	if g.Consequence == "" {
		for _, c := range CanonicalSetupGates {
			if c.ID == g.ID {
				g.Consequence = c.Consequence
			}
		}
	}
	label, note := gateLabel(g)
	if label == LabelOK {
		return false, ""
	}
	status := strings.ToUpper(strings.TrimSpace(g.Status))
	if status == "" {
		status = "PENDING"
	}
	return true, fmt.Sprintf("%s gate %s - %s", g.ID, status, note)
}

// laneAFeedDegraded names a present feed that is presence
// only, never the capability its screen claims (NEXT205):
// frame 14's feed is set whenever the executable exists but
// no update check runs in the shell; frame 15 falls back to
// a config-dir listing when no backup file exists; frame 16
// falls back to the latest report bundle when no offline
// bundle exists. Presence read as [OK] "feed live" on the
// header, pill and hub row over exactly the states the defs'
// BlockedWhen names. Real backup/offline-dir feeds stay OK.
// Same class on the summary/static frames (NEXT206):
// laneAFeedPresent counts 12/43 summary state and the 19
// static registry as present unconditionally, so the pill
// and hub row read [OK] "feed live" over the states the
// defs' BlockedWhen names - live doctor never runs in the
// shell (12), no preset is ever applied here (19), Luna
// OFF/unprobed/no-key cannot plan (43). Luna probe ON
// stays OK. Same class on the setup frames (NEXT207):
// laneAFeedPresent counts frame 3 present on a setup file
// or any one gate and frames 5-9 present on a recorded
// gate, without reading the gate status - so a FAIL gate
// (BLOCKED inside), WARN/SKIP/PENDING, PASS with no proof
// detail, an incomplete setup, or the other canonical
// gates missing all read [OK] "feed live". Record
// presence is not capability; only setup complete with a
// recorded time plus every canonical gate PASS-with-proof
// (frame 3), or that frame's own gate PASS-with-proof
// (5-9), stays OK. An absent gate stays BLOCKED, not
// degraded. Same class on the static/derived frames
// (NEXT208): laneAFeedPresent counts 13/56/58/59 present
// unconditionally, but their own rows always name a
// reduced capability - prefs not read / theme unproven
// (13), destinations and commands only, no content
// search (56), macro record/replay not in the keymap
// registry and mouse OFF (58), no toast preview / prefs
// not read and derived BLOCKED notifications (59). The
// worst current state is named first. Same class on the
// graph frames (NEXT209): BuildGraphFlowInput always
// returns non-empty 34/36/40 lines for a run dir - a
// [BLOCKED] header when the artifact is absent (no
// coverage.json / funnel.json / chains.json, session:pair
// blocked), [DEGRADED] for 0 chains ready, dead-end
// tools or family/ledger gaps - so len(lines)>0 read
// [OK] "feed live" over exactly those states. The worst
// label inside the lines is the feed label; empty lines
// (no run) stay BLOCKED, not degraded. Same class on the
// file feeds (NEXT210): BuildLaneAData always writes the
// reduced capability into the 37/48 lines (budget limit
// not read, waterfall timing not in the candidate record)
// and into 53 when SHA256SUMS is absent, so a present
// feed read [OK] over its own named gap. Same class on
// the remaining file feeds (NEXT211): 38 snapshot buckets
// are not last-60s live, 41 counts carry no
// inputs/signals/control/FP, 42 is an artifact listing
// with no correlation read, 44 candidate rows never send
// from this screen, 20's guard is unproven when the
// target is not in the scope lines, 51's no-key-event
// fallback is a plain tail. 18 (scope lines) and 33 (log
// tail) are exactly what they claim and stay live. Frame 50
// (NEXT212) never had a file feed at all, so a loaded run's
// real counts read BLOCKED on pill/hub while the screen
// row read [OK]; counts-only (no severity strip, unread/
// mark-read or mark action) is DEGRADED, never live, and
// no run / unknown identity stays BLOCKED.
// laneAGraphFeedDegraded binds a graph feed's label to
// the worst label inside its own lines (NEXT209): first
// [BLOCKED] line, else first [DEGRADED] line, else a
// WARN row (funnel dead-end/orphan). All-OK/unlabelled
// lines stay live; empty lines are not degraded (the
// caller renders BLOCKED for no run).
func laneAGraphFeedDegraded(lines []string) (bool, string) {
	for _, ln := range lines {
		if strings.HasPrefix(ln, "[BLOCKED] ") {
			return true, strings.TrimPrefix(ln, "[BLOCKED] ")
		}
	}
	for _, ln := range lines {
		if strings.HasPrefix(ln, "[DEGRADED] ") {
			return true, strings.TrimPrefix(ln, "[DEGRADED] ")
		}
	}
	for _, ln := range lines {
		if strings.Contains(ln, "WARN ") {
			return true, ln
		}
	}
	return false, ""
}

func laneAFeedDegraded(data Lane2Data, def LaneAScreenDef) (bool, string) {
	switch def.Num {
	case 3:
		if !data.LaneA.SetupPresent {
			if len(data.Gates) > 0 {
				return true, "setup state not recorded - gates only, completion unproven"
			}
			return false, ""
		}
		if !data.LaneA.SetupComplete {
			return true, "setup incomplete (complete=false) - finish guided setup"
		}
		if data.LaneA.SetupUpdated == "" {
			return true, "setup complete=true but recorded time unknown - completion unverified"
		}
		for _, c := range CanonicalSetupGates {
			g, ok := laneAGate(data, c.ID)
			if !ok {
				return true, c.ID + " gate not recorded in setup state"
			}
			if degraded, why := laneAGateFeedDegraded(g); degraded {
				return true, why
			}
		}
		return false, ""
	case 5, 6, 7, 8, 9:
		g, ok := laneAGate(data, laneAGateID(def.Num))
		if !ok {
			return false, ""
		}
		return laneAGateFeedDegraded(g)
	case 12:
		return true, "live doctor probe not run in shell - snapshot summary only"
	case 19:
		return true, "no preset applied in shell - static registry only, not applied"
	case 43:
		if label, note := laneALunaLabel(data); label != LabelOK {
			return true, note
		}
		return false, ""
	case 13:
		if row := laneAThemeRow(data); strings.HasPrefix(row, "[DEGRADED] ") {
			return true, strings.TrimPrefix(row, "[DEGRADED] ")
		}
		return true, "mouse/animation/rate/telemetry prefs not read in shell - theme + palette settings registry only"
	case 56:
		return true, "findings/hunters/book content search needs a loaded run - destinations and commands only here"
	case 58:
		if data.MouseOff {
			return true, strings.TrimPrefix(laneAMouseParityRow(true), "[BLOCKED] ")
		}
		return true, "macro record/replay not in keymap registry - keymap bindings only"
	case 59:
		for _, row := range laneANotifications(data) {
			if strings.HasPrefix(row, "[BLOCKED] ") {
				return true, "blocked notification: " + strings.TrimPrefix(row, "[BLOCKED] ")
			}
		}
		return true, "no toast preview, quiet/sound/toast prefs not read in shell - derived rows only"
	case 34:
		return laneAGraphFeedDegraded(data.Graph.ChainLines)
	case 36:
		return laneAGraphFeedDegraded(data.Graph.CoverageLines)
	case 40:
		return laneAGraphFeedDegraded(data.Graph.FunnelLines)
	case 50:
		if _, loaded := laneATriageRunRow(data); !loaded {
			return false, ""
		}
		if data.LaneA.Candidates < 0 || data.LaneA.Confirmed < 0 || data.LaneA.Rejected < 0 || data.LaneA.Endpoints < 0 {
			return true, fmt.Sprintf("invalid counts in snapshot (candidates %d confirmed %d rejected %d endpoints %d) - counts only, refresh feed (r)",
				data.LaneA.Candidates, data.LaneA.Confirmed, data.LaneA.Rejected, data.LaneA.Endpoints)
		}
		return true, "counts only - no severity strip, unread/mark-read or mark action here, enter guidance only"
	}
	f := laneAFeed(data, def.Num)
	if !f.Present || len(f.Lines) == 0 {
		return false, ""
	}
	switch def.Num {
	case 14:
		return true, "update check not run in shell - executable presence only"
	case 15:
		if strings.HasPrefix(f.Source, "config dir listing") {
			return true, "no backup file found - config dir listing only"
		}
	case 16:
		if strings.HasPrefix(f.Source, "latest report bundle") {
			return true, "no offline bundle found - latest report bundle only"
		}
	case 37:
		// BuildLaneAData always writes "budget total not
		// read in shell" into this feed (NEXT210): used
		// counts are real, the limit is never read here,
		// so presence is never the budget capability.
		return true, "budget total/limit not read in shell - used counts only, limit lives in hunt config"
	case 48:
		// First feed line always names the missing
		// waterfall timing (NEXT210): one candidate
		// exchange is shown, slowest-stage diagnosis is
		// not in the record.
		return true, "waterfall timing not in candidate record - slowest-stage diagnosis needs live inspector"
	case 53:
		for _, ln := range f.Lines {
			if strings.Contains(ln, "SHA256SUMS absent") {
				return true, "SHA256SUMS absent in report bundle listing - export must warn before sharing"
			}
		}
	case 20:
		// Scope file present is not a guard proven for
		// this target (NEXT211): frame 27 already reads
		// target-not-in-scope.yaml as DEGRADED
		// (laneAScopeTargetRow); the guard screen itself
		// read [OK] over the same state. Target named
		// in the scope lines read this snapshot stays
		// live, like 18 (scope lines) and 33 (log tail),
		// whose feeds are exactly what they claim.
		target := firstNonEmpty(data.Target, data.LaneA.Target)
		if target == "" {
			return true, "no target chosen - scope lists only, guard unproven for a target"
		}
		for _, ln := range f.Lines {
			if laneALineNamesHost(ln, target) {
				return false, ""
			}
		}
		return true, "target " + target + " not in scope.yaml read this snapshot - guard unproven for this target"
	case 38:
		// Feed line itself says the snapshot refreshes
		// on shell re-entry (NEXT211): per-minute
		// buckets over the whole run, not the def's
		// last-60s live trend; freeze/export lives in
		// the live hunt, not here.
		return true, "snapshot minute buckets only - not last-60s live, freeze/export in live hunt"
	case 41:
		// Start/done counts are real; the def's
		// inputs/signals/control/FP per hunter are not
		// in this feed (NEXT211).
		return true, "hunter start/done counts only - inputs/signals/control/FP not in shell feed"
	case 42:
		// Any oast-named file in the run dir set this
		// feed (NEXT211): names/sizes only, no callback
		// correlation or matched/unmatched state is
		// read in the shell.
		return true, "oast artifact listing only - callback correlation not read in shell"
	case 44:
		// Candidate rows only (NEXT211): the screen
		// itself carries a [BLOCKED] send row and its
		// def says it never sends, so presence was
		// never replay capability.
		return true, "candidate rows only - replay send never from this screen, live replay with typed approve"
	case 51:
		if strings.Contains(f.Source, "no key events") {
			return true, "no key events in run - plain events tail only, nothing to scrub to"
		}
	}
	return false, ""
}

// laneAFeedRows renders a file feed or its BLOCKED row.
func laneAFeedRows(data Lane2Data, def LaneAScreenDef) []string {
	f := laneAFeed(data, def.Num)
	if !f.Present || len(f.Lines) == 0 {
		return []string{laneARow(LabelBlocked, "%s feed: %s - %s; next: %s",
			def.Short, def.BlockedWhen, def.Feed, def.Next)}
	}
	if degraded, why := laneAFeedDegraded(data, def); degraded {
		rows := []string{laneARow(LabelDegraded, "%s feed degraded from %s (%d lines, redacted, capped) - %s; next: %s",
			def.Short, f.Source, len(f.Lines), why, def.Next)}
		for _, ln := range f.Lines {
			rows = append(rows, laneAClean(ln))
		}
		return rows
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
	case 50:
		// No file feed exists for triage (NEXT212): the
		// loaded run's counts are the feed, bound to the
		// same run identity as the screen row.
		_, loaded := laneATriageRunRow(data)
		return loaded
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

// laneASetupStateRow renders the frame-03 setup-state summary.
// The label binds to the recorded completion, never to the file
// merely existing: OK only when setup recorded complete with a
// recorded time; an unfinished wizard (complete=false) or a
// completion with no recorded time is DEGRADED with the reason
// named; no state file is BLOCKED, gates unrecorded not PASS.
func laneASetupStateRow(data Lane2Data) string {
	if !data.LaneA.SetupPresent {
		return laneARow(LabelBlocked, "no setup state file yet - gates below are unrecorded, not PASS")
	}
	recorded := firstNonEmpty(data.LaneA.SetupUpdated, "time unknown")
	switch {
	case !data.LaneA.SetupComplete:
		return laneARow(LabelDegraded, "setup state recorded %s complete=false (config/setup-state.json) - setup incomplete, finish guided setup; gates below show what is missing", recorded)
	case data.LaneA.SetupUpdated == "":
		return laneARow(LabelDegraded, "setup state recorded %s complete=true (config/setup-state.json) - recorded time unknown, completion unverified; re-run guided setup to record it", recorded)
	default:
		return laneARow(LabelOK, "setup state recorded %s complete=%v (config/setup-state.json)", recorded, data.LaneA.SetupComplete)
	}
}

// laneAThemeRow renders the frame-13 active-theme summary.
// The label binds to a known palette name, never to the
// snapshot merely carrying a string: OK only for a real theme
// (dark/light/colorblind/mono, case/space-normalized); an
// empty or literal-"unknown" snapshot theme and any
// unrecognized value are DEGRADED with the reason named.
// DEGRADED, not BLOCKED: settings still runs and the palette
// entries below are the live registry; theme is cosmetic.
func laneAThemeRow(data Lane2Data) string {
	theme := strings.ToLower(strings.TrimSpace(data.LaneA.Theme))
	if _, ok := palettes[theme]; ok {
		return laneARow(LabelOK, "active theme: %s (mono keeps the same words, colour is reinforcement only)", theme)
	}
	if theme == "" || theme == "unknown" {
		return laneARow(LabelDegraded, "active theme: unknown - theme state not recorded in this snapshot, not proven active; change it from the palette settings entries below")
	}
	return laneARow(LabelDegraded, "active theme: %s - not a known theme (dark/light/colorblind/mono), snapshot value unproven; change it from the palette settings entries below", theme)
}

// laneATriageRunRow renders the frame-50 latest-run summary
// and reports whether a run is really loaded. The label binds
// to the actual run identity, never to the SessionsStored
// proxy alone: OK only with stored sessions, a recorded RunID
// and non-negative counts. Stored sessions with an empty or
// literal-"unknown" RunID are BLOCKED (counts unknown, not
// zero — the zero-value counts must not read as a loaded run's
// real counts, same as frames 36/40); a known run with
// negative counts is DEGRADED with the invalid counts named.
func laneATriageRunRow(data Lane2Data) (string, bool) {
	runID := strings.TrimSpace(data.LaneA.RunID)
	if data.LaneA.SessionsStored <= 0 {
		return laneARow(LabelBlocked, "no run loaded - triage counts unknown, not zero"), false
	}
	if runID == "" || strings.EqualFold(runID, "unknown") {
		return laneARow(LabelBlocked, "latest run identity not recorded in this snapshot (%d stored session(s), run id empty/unknown) - triage counts unknown, not zero; refresh feed (r) or resume a run", data.LaneA.SessionsStored), false
	}
	if data.LaneA.Candidates < 0 || data.LaneA.Confirmed < 0 || data.LaneA.Rejected < 0 || data.LaneA.Endpoints < 0 {
		return laneARow(LabelDegraded, "latest run %s: counts invalid in this snapshot (candidates %d confirmed %d rejected %d endpoints %d) - negative count unproven; refresh feed (r)", runID, data.LaneA.Candidates, data.LaneA.Confirmed, data.LaneA.Rejected, data.LaneA.Endpoints), true
	}
	return laneARow(LabelOK, "latest run %s: candidates %d confirmed %d rejected %d endpoints %d", runID, data.LaneA.Candidates, data.LaneA.Confirmed, data.LaneA.Rejected, data.LaneA.Endpoints), true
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

// laneASameTarget compares a stored session's target with
// the snapshot target, tolerating scheme/case/trailing-slash
// spelling differences only (NEXT189).
func laneASameTarget(a, b string) bool {
	norm := func(s string) string {
		s = strings.ToLower(strings.TrimSpace(s))
		s = strings.TrimPrefix(s, "https://")
		s = strings.TrimPrefix(s, "http://")
		return strings.TrimSuffix(s, "/")
	}
	return norm(a) == norm(b)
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

// laneAPairBinding is the pair verdict every screen shares
// (NEXT198): laneAPairReady alone checks neither target
// binding nor live state, so a pair stored for another
// target read OK on frames 23/24 and silent in
// notifications. Contract (frames 22/27, NEXT189/190):
// another target BLOCKED named, unbound DEGRADED, both
// live + same target OK, captured-not-live DEGRADED.
func laneAPairBinding(data Lane2Data) (HonestLabel, string) {
	ok, why := laneAPairReady(data)
	if !ok {
		return LabelBlocked, why
	}
	a, _ := laneARole(data, "test-a")
	b, _ := laneARole(data, "test-b")
	bothLive := a.Live == "live" && b.Live == "live"
	notLive := ""
	if !bothLive {
		notLive = "; not both live-tested - live-test on frame 23"
	}
	switch {
	case data.Target != "" && ((a.Target != "" && !laneASameTarget(a.Target, data.Target)) ||
		(b.Target != "" && !laneASameTarget(b.Target, data.Target))):
		other := a.Target
		if laneASameTarget(a.Target, data.Target) {
			other = b.Target
		}
		return LabelBlocked, fmt.Sprintf("stored pair is for %s - not captured for %s; capture test-a/test-b for this target (frame 22)", other, data.Target)
	case a.Target != "" && b.Target != "" && !laneASameTarget(a.Target, b.Target):
		return LabelBlocked, fmt.Sprintf("stored pair targets differ (%s vs %s) - capture test-a/test-b for one target (frame 22)", a.Target, b.Target)
	case a.Target == "" || b.Target == "":
		return LabelDegraded, "test-a + test-b captured but target unbound (legacy store) - re-capture for this target to bind the pair" + notLive
	case data.Target == "":
		return LabelDegraded, fmt.Sprintf("test-a + test-b stored for %s but no target chosen in this snapshot - choose the target to check the pair", a.Target) + notLive
	case bothLive:
		return LabelOK, "test-a + test-b captured for this target, both live (frame 23)"
	default:
		return LabelDegraded, "test-a + test-b captured for this target but not both live-tested - live-test on frame 23, distinctness unproven until then"
	}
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
	} else {
		// Recorded completion, not just gates: setupComplete
		// needs every wizard step terminal (target/keys/
		// Luna/no-skip/report too), canonical gates are
		// only 5, so all gates PASS can still be
		// complete=false - silent here, all-clear over an
		// unfinished wizard (NEXT204). Same DEGRADED sach
		// as frame 03 (NEXT170), incl. complete with no
		// recorded time.
		if data.LaneA.SetupPresent && !data.LaneA.SetupComplete {
			out = append(out, laneARow(LabelDegraded, "setup incomplete (complete=false) - finish guided setup (frame 03)"))
		} else if data.LaneA.SetupPresent && data.LaneA.SetupUpdated == "" {
			out = append(out, laneARow(LabelDegraded, "setup complete=true but recorded time unknown - completion unverified; re-run guided setup (frame 03)"))
		}
		// Canonical gates, not just present ones:
		// LoadSetupGates returns recorded steps only, so a
		// gate never recorded was silent here and a live
		// pair read as all-clear over it (NEXT203).
		// Absent = DEGRADED named (CanonicalSetupGates
		// contract, frame 03); WSL off Windows is
		// not-needed, never a false row (NEXT27).
		for _, c := range CanonicalSetupGates {
			g, ok := laneAGate(data, c.ID)
			if !ok {
				if c.ID == "wsl" && runtime.GOOS != "windows" {
					continue
				}
				out = append(out, laneARow(LabelDegraded, "setup %s - not recorded in setup state; %s (frame 03)", c.ID, c.Consequence))
				continue
			}
			if g.Consequence == "" {
				g.Consequence = c.Consequence
			}
			if label, note := gateLabel(g); label != LabelOK {
				out = append(out, laneARow(label, "setup %s - %s", g.ID, note))
			}
		}
	}
	// Binding, not mere capture: another target's pair is
	// BLOCKED here, unbound/not-live DEGRADED - never a
	// silent all-clear (NEXT198).
	if label, why := laneAPairBinding(data); label != LabelOK {
		out = append(out, laneARow(label, "IDOR pair - %s (frames 22-24)", why))
	}
	// Stored optional roles are session state too: an
	// expired/other-target/unbound test-c/test-admin was
	// silent here, so a live pair read as all-clear
	// (NEXT200). Same order as frame 23; absent optional
	// roles stay quiet (frame 22 names not-captured) and
	// same-target+live needs no row.
	for _, role := range []string{"test-c", "test-admin"} {
		r, ok := laneARole(data, role)
		if !ok {
			continue
		}
		switch {
		case r.Target != "" && data.Target != "" && !laneASameTarget(r.Target, data.Target):
			out = append(out, laneARow(LabelBlocked, "%s - stored for %s, not captured for %s; capture it for this target (frames 22-23)", role, r.Target, data.Target))
		case r.Live == "expired":
			out = append(out, laneARow(LabelBlocked, "%s expired - re-capture this role (frames 22-23)", role))
		case r.Target == "":
			out = append(out, laneARow(LabelDegraded, "%s - target unbound (legacy), live %s; re-capture for this target to bind (frames 22-23)", role, r.Live))
		case data.Target == "":
			out = append(out, laneARow(LabelDegraded, "%s - stored for %s, no target chosen in this snapshot, live %s (frames 22-23)", role, r.Target, r.Live))
		case r.Live != "live":
			out = append(out, laneARow(LabelDegraded, "%s untested - not proven live (frame 23)", role))
		}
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
		// Guidance tab: def.Next/def.BlockedWhen are static
		// registry text, not state. No honest-state label —
		// [OK] would claim proof the text does not carry
		// (feed BLOCKED or live alike), and the next step is
		// usually the remedial action to run while blocked,
		// so a state label would lie either way.
		// The other plain guidance rows carry the same rule
		// (NEXT184): blocked-when is guidance to check the
		// main tab, not a blanket claim about it; the feed
		// source is registry text, so snapshot presence is
		// named beside it; refresh (r) reloads in-shell only
		// with a data root (Base), otherwise it dispatches
		// to the host for re-entry, and typing (:cmd, frame
		// 56 search) types r instead of refreshing.
		feedState := "absent"
		if laneAFeedPresent(data, def) {
			feedState = "present"
		}
		refreshRow := "refresh feed (r): no data root in this shell - r dispatches to the host, re-entry reloads feeds; typing (:cmd/search) r types instead - " + laneASnapshotPill(data)
		if data.Base != "" {
			refreshRow = "refresh feed (r) reloads this snapshot from disk inside the shell; typing (:cmd/search) r types instead - " + laneASnapshotPill(data)
		}
		rows = []string{
			laneAClean("next step (guidance, not a state): " + def.Next),
			laneAClean("blocked when (guidance, not current state): " + def.BlockedWhen + " - check the main tab for the current labelled state"),
			laneAClean("feed source (registry text, not proof): " + def.Feed + " - feed " + feedState + " in this snapshot"),
			laneAClean(refreshRow),
		}
		rows = append(rows, laneAMouseGuidanceRows(data.MouseOff)...)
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
		if degraded, _ := laneAFeedDegraded(data, def); degraded {
			pill = "feed degraded"
		}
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
		if degraded, why := laneAFeedDegraded(data, def); degraded {
			rows = append(rows, laneARow(LabelDegraded, "%02d %s - dedicated screen, feed degraded: %s", def.Num, def.Title, why))
		} else if laneAFeedPresent(data, def) {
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
		rows := []string{laneASetupStateRow(data)}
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
		// Wizard order (cmd_setup_wizard.go setupStepDefs)
		// starts at target/scope and ends no-skip/report;
		// CanonicalSetupGates is only 5, keys/Luna are
		// separate rows. Enter runs the whole wizard, not
		// one gate (NEXT192).
		rows = append(rows,
			laneARow(LabelDegraded, "wizard order: target/scope, Chrome, CA, OAST, keys, Luna (ai), WSL, tools, no-skip, report - rows above show 5 gates + keys/Luna only"),
			laneARow(LabelDegraded, "enter runs the whole guided setup wizard, not one gate; each step do/skip/quit - sessions capture after target choice, never setup"))
		return rows, laneAButtons(
			laneAHostButton("enter", "fix in setup", "setup.fix", true),
			FooterAction{Key: "c", Label: "continue", Action: "nav.start", Enabled: true})
	case 5, 6, 7, 8, 9:
		id := laneAGateID(def.Num)
		rows := []string{laneAGateRow(data, id)}
		switch def.Num {
		case 5:
			// Probe sirf interactive setup ya --probe par
			// (cmd_setup_wizard.go chromeSignal); bina probe
			// WARN, binary alone PASS nahi. No-Chrome par auth
			// capture + R6 + IDOR cannot run, degrade nahi.
			// Enter poora wizard hai, chrome-only nahi (NEXT193).
			rows = append(rows,
				laneARow(LabelDegraded, "probe (interactive setup or --probe) launches headless Chrome, throwaway profile, local marker via CDP; binary alone is WARN, not PASS; no probe = browse test not run"),
				laneARow(LabelDegraded, "skip/no Chrome: auth capture (browser login), browse/JS recon (R6) and therefore IDOR cannot run; static crawling still works; enter runs whole wizard, not chrome only"))
		case 6:
			// Confirm install/yes/y any-case ya --confirm
			// (cmd_ca.go confirmTypedWord); wizard Yes /
			// --ca-install consent hai. Probe local-only
			// hai, browser nahi (proxyMITMTest). Enter
			// poora wizard hai, CA-only nahi (NEXT194).
			rows = append(rows,
				laneARow(LabelDegraded, "confirm: type install/yes/y (any case) or --confirm; wizard Yes/--ca-install is consent; user trust store only"),
				laneARow(LabelDegraded, "probe only (--probe): local MITM test, no browser/no network - leaf verifies vs CA-only pool, OOS CONNECT raw tunnel"),
				laneARow(LabelDegraded, "skip: browser rejects in-scope HTTPS MITM leafs; proxy-recorded browsing degraded, auth capture unaffected; undo `shikari ca remove`; enter = whole wizard, not CA only"))
		case 7:
			// Auto-restart sirf previously-configured
			// MANAGED interactsh ka hai (ensureManagedOAST):
			// manual/never-configured par spawn nahi,
			// --oast-stop persist, SHIKARI_OAST_URL override
			// par skipped. First start consent + install
			// ask (setupStepOAST); manual --oast-url route
			// hai. Callback sirf --probe par (oastSignal).
			// Enter poora wizard hai, OAST-only nahi
			// (NEXT195).
			rows = append(rows,
				laneARow(LabelDegraded, "managed only: auto-restart at tool start if previously configured, not stopped (--oast-stop), no SHIKARI_OAST_URL override"),
				laneARow(LabelDegraded, "first start needs consent (wizard Yes / --oast-managed; install ask / --oast-install); manual route --oast-url <own-collaborator>"),
				laneARow(LabelDegraded, "callback test only with --probe: PASS only on observed callback; without probe self-test not run (WARN)"),
				laneARow(LabelDegraded, "skip: blind findings stay needs-review, SSRF ceiling Medium; enter = whole wizard, not OAST only"))
		case 8:
			// Boot test hai hi nahi: WSLAvailable sirf
			// `wsl --list --quiet` hai; wslSignal bina
			// --probe pack not probed, --probe core-pack
			// presence batch. Install consent y/N +
			// UAC/reboot user click + disk guard >=4GB
			// (setupStepWSL). Enter poora wizard hai,
			// WSL-only nahi (NEXT196).
			rows = append(rows,
				laneARow(LabelDegraded, "no boot test: distro check is `wsl --list` only; without --probe tool pack not probed, --probe checks core-pack presence"),
				laneARow(LabelDegraded, "install needs consent: interactive y/N for kali-linux (UAC/reboot your click, disk guard >=4GB); pack ask or --wsl-install"),
				laneARow(LabelDegraded, "skip/no WSL: linux-only tools cannot run, windows-native still run; not needed off Windows; enter = whole wizard, not WSL only"))
		case 9:
			// Checksum unconditional nahi hai:
			// installGithubRelease bina checksums
			// file/entry ke "installed unverified"
			// (pin ho to pin-only); apt/pip/git/npm/
			// go-install fallback par SHA-256 nahi.
			// Consent interactive ask ya
			// --tools-install + disk guard
			// (setupStepTools). Present = disk
			// resolve, run-verify nahi. Enter poora
			// wizard hai, tools-only nahi (NEXT197).
			rows = append(rows, laneARow(LabelDegraded, "run graph tools run %d missing %d (latest run only, not a catalog census)", data.Graph.ToolsRun, data.Graph.ToolsMissing),
				laneARow(LabelDegraded, "checksum not unconditional: pinned prebuilt/checksums-entry SHA-256 verified; no checksums file/entry = installed unverified, other methods no SHA-256"),
				laneARow(LabelDegraded, "install needs consent: interactive all/category:<cat>/Enter=skip or --tools-install; disk guard estimate+margin; per-user dir, never sudo"),
				laneARow(LabelDegraded, "present = resolves on disk, not run-verified (`shikari tools status` checks binaries run); linux-only need WSL on Windows"),
				laneARow(LabelDegraded, "missing tools skip honestly per hunter; enter = whole wizard, not tools only (tools-only: `shikari setup --only tools`)"))
		}
		return rows, laneAButtons(laneAHostButton("enter", "fix in setup", "setup.fix", true))
	case 12:
		rows := []string{laneARow(LabelDegraded, "live doctor not run in shell - summary below is snapshot state, not a doctor PASS")}
		for _, id := range []string{"chrome", "ca", "oast", "wsl", "tools"} {
			rows = append(rows, laneAGateRow(data, id))
		}
		// Full doctor (cmd_doctor.go) prints to stdout only:
		// no export flag/file exists, DNS is config-only
		// without --probe, and enter here shows guidance,
		// it does not run the doctor (NEXT191).
		rows = append(rows,
			laneARow(LabelDegraded, "sessions stored %d, keys %s, book present=%v", data.LaneA.SessionsStored, firstNonEmpty(data.Start.KeysSummary, "not checked"), data.Book.Present),
			laneARow(LabelDegraded, "full doctor: run `shikari doctor` in another terminal - version/home/scope/keys/tools/wsl/ai/setup/chrome/ca/oast/dns/disk/path/update, stdout only, no export file"),
			laneARow(LabelDegraded, "DNS config-only without --probe (no network); --probe runs live setup tests; enter shows guidance only, doctor does not run here"))
		return rows, laneAButtons(laneAHostButton("enter", "run doctor guidance", "doctor", true))
	case 13:
		rows := []string{
			laneAThemeRow(data),
			laneARow(LabelDegraded, "mouse/animation/rate/telemetry prefs not read in shell - palette settings entries below are the live registry"),
		}
		for _, e := range data.Palette {
			if e.Category == "settings" {
				// Settings row label binds to the actual
				// Enabled state, same as the search screen: a
				// disabled entry is BLOCKED with its (redacted)
				// reason named, never unconditional green under
				// the prefs-not-read row above.
				if e.Enabled {
					rows = append(rows, laneARow(LabelOK, "setting %s - %s", e.Title, e.Desc))
				} else {
					rows = append(rows, laneARow(LabelBlocked, "setting %s - %s", e.Title,
						lane2Redact(firstNonEmpty(e.DisabledReason, "precondition unmet"))))
				}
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
		// No applied-preset state exists in the shell, so no
		// preset row may claim OK: DEGRADED "not applied" until
		// a real applied state exists to bind the label to.
		rows := []string{
			laneARow(LabelDegraded, "Com Olho preset - not applied; safe rate/report defaults, scope from program only"),
			laneARow(LabelDegraded, "HackerOne preset - not applied; safe rate/report defaults, scope from program only"),
			laneARow(LabelDegraded, "YesWeHack preset - not applied; safe rate/report defaults, scope from program only"),
			laneARow(LabelDegraded, "lab preset - not applied; own targets only, still approval-gated exploitation"),
			laneARow(LabelDegraded, "no preset applied in shell - applying one never widens scope or grants wildcard"),
		}
		return rows, laneAButtons(laneAHostButton("enter", "preset guidance", "presets", true))
	case 22:
		rows := []string{}
		if data.Target == "" {
			rows = append(rows, laneARow(LabelBlocked, "no target chosen - capture is offered after target choice, never in setup"))
		}
		// Guided roles are test-a/test-b required plus
		// test-c/test-admin optional (idorAccountRoles);
		// test-admin was missing here (NEXT189).
		for _, role := range []string{"test-a", "test-b", "test-c", "test-admin"} {
			r, ok := laneARole(data, role)
			optional := role == "test-c" || role == "test-admin"
			switch {
			case !ok && role == "test-c":
				rows = append(rows, laneARow(LabelDegraded, "%s - not captured (optional third account)", role))
			case !ok && optional:
				rows = append(rows, laneARow(LabelDegraded, "%s - not captured (optional account)", role))
			case !ok:
				rows = append(rows, laneARow(LabelBlocked, "%s - not captured; capture order test-a then test-b, different own accounts", role))
			case r.Target != "" && data.Target != "" && !laneASameTarget(r.Target, data.Target):
				// Saved-per-target must be checked, not
				// assumed: another target's role is not
				// captured for this one (NEXT189).
				rows = append(rows, laneARow(LabelBlocked, "%s - stored for %s, not captured for %s; capture it for this target", role, r.Target, data.Target))
			default:
				// Label follows live state like frame 23:
				// live OK, expired BLOCKED, untested
				// DEGRADED (NEXT189). Legacy unbound
				// sessions stay DEGRADED, named.
				label := LabelDegraded
				bind := ""
				switch {
				case r.Target == "":
					bind = ", target unbound (legacy)"
				case data.Target == "":
					bind = ", stored for " + r.Target
				}
				switch r.Live {
				case "live":
					if bind == "" {
						label = LabelOK
					}
				case "expired":
					label = LabelBlocked
				}
				rows = append(rows, laneARow(label, "%s - %d cookie(s) %s, live %s%s (names/count only, never values)", role, r.Cookies, r.Names, r.Live, bind))
			}
		}
		if data.SameAccount {
			rows = append(rows, laneARow(LabelBlocked, "same account captured twice - hard fail, re-capture as a different test account"))
		}
		// This screen captures nothing itself: a opens the
		// new-hunt flow (cmdTUINewSession), capture is
		// offered there after target choice by proxy login
		// or hidden paste; Chrome capture is a separate
		// CLI, not offered in that flow (NEXT189).
		rows = append(rows, laneARow(LabelDegraded, "capture after target choice in new-hunt flow: proxy login (another terminal) or hidden paste; Chrome = separate `auth capture --own-account` CLI; names/count only here"))
		return rows, laneAButtons(laneAHostButton("a", "new hunt (capture offered)", "sessions.capture", true))
	case 23:
		rows := []string{}
		if len(data.Sessions) == 0 {
			rows = append(rows, laneARow(LabelBlocked, "no stored roles - capture test-a/test-b first (frame 22)"))
		}
		// Same guided roles as frame 22, test-admin
		// included: a stored optional role's health is
		// still health (NEXT199). Absent roles skip —
		// frame 22 names not-captured, this screen is
		// stored-role health.
		for _, role := range []string{"test-a", "test-b", "test-c", "test-admin"} {
			r, ok := laneARole(data, role)
			if !ok {
				continue
			}
			// Live is per-target: a role live for another
			// target is not live for this one, and an
			// unbound role is never OK (NEXT198, frame
			// 22 contract).
			switch {
			case r.Target != "" && data.Target != "" && !laneASameTarget(r.Target, data.Target):
				rows = append(rows, laneARow(LabelBlocked, "%s - stored for %s, not captured for %s; capture it for this target (frame 22)", role, r.Target, data.Target))
			case r.Live == "expired":
				rows = append(rows, laneARow(LabelBlocked, "%s expired - IDOR pauses, re-capture this role", role))
			case r.Target == "":
				rows = append(rows, laneARow(LabelDegraded, "%s - target unbound (legacy), live %s; re-capture for this target to bind - %d cookie(s) %s", role, r.Live, r.Cookies, r.Names))
			case data.Target == "":
				rows = append(rows, laneARow(LabelDegraded, "%s - stored for %s, no target chosen in this snapshot, live %s - %d cookie(s) %s", role, r.Target, r.Live, r.Cookies, r.Names))
			case r.Live == "live":
				rows = append(rows, laneARow(LabelOK, "%s principal verified live for %s - %d cookie(s) %s", role, data.Target, r.Cookies, r.Names))
			default:
				rows = append(rows, laneARow(LabelDegraded, "%s untested - not proven live, distinctness unproven", role))
			}
		}
		if data.SameAccount {
			rows = append(rows, laneARow(LabelBlocked, "roles are the same account - distinctness FAIL"))
		}
		return rows, laneAButtons(laneAHostButton("t", "test role guidance", "sessions.test", len(data.Sessions) > 0))
	case 24:
		// Captured is not proven, and another target's
		// pair is not this matrix's pair: shared binding
		// verdict (NEXT187 live, NEXT198 target).
		label, why := laneAPairBinding(data)
		rows := []string{laneARow(label, "swap matrix readiness: %s", why),
			laneARow(label, "distinct-principal hard fail at capture, re-checked from stored pair here; own-objects-only + anon no-session control arm live in hunt engine")}
		for _, pair := range []string{"test-a -> test-b object", "test-b -> test-a object", "anon -> test-a object", "anon -> test-b object"} {
			rows = append(rows, laneARow(label, "%s x GET/POST/PUT/PATCH/DELETE in hunt engine - write cells approve-gated, shell runs nothing", pair))
		}
		// The engine's arms are wider than the pair
		// (core/authz/swap.go runSwapMatrix): test-c is a
		// deny arm and test-admin an allow arm when
		// captured, so a stored optional role's state is
		// matrix state (NEXT201). Frame 23 order; absent
		// optional is DEGRADED narrower, never BLOCKED -
		// the a/b matrix still runs without it.
		for _, role := range []string{"test-c", "test-admin"} {
			expected := "deny"
			if role == "test-admin" {
				expected = "allow"
			}
			r, ok := laneARole(data, role)
			switch {
			case !ok:
				rows = append(rows, laneARow(LabelDegraded, "%s arm absent (optional) - matrix narrower without it; capture on frame 22 to widen", role))
			case r.Target != "" && data.Target != "" && !laneASameTarget(r.Target, data.Target):
				rows = append(rows, laneARow(LabelBlocked, "%s arm - stored for %s, not captured for %s; capture it for this target (frame 22)", role, r.Target, data.Target))
			case r.Live == "expired":
				rows = append(rows, laneARow(LabelBlocked, "%s arm expired - re-capture this role (frame 22)", role))
			case r.Target == "":
				rows = append(rows, laneARow(LabelDegraded, "%s arm - target unbound (legacy), live %s; re-capture for this target to bind (frame 22)", role, r.Live))
			case data.Target == "":
				rows = append(rows, laneARow(LabelDegraded, "%s arm - stored for %s, no target chosen in this snapshot, live %s (frame 22)", role, r.Target, r.Live))
			case r.Live == "live":
				rows = append(rows, laneARow(LabelOK, "%s arm included - expected %s, stored for this target and live in hunt engine", role, expected))
			default:
				rows = append(rows, laneARow(LabelDegraded, "%s arm untested - not proven live (frame 23)", role))
			}
		}
		rows = append(rows, laneARow(LabelDegraded, "no swap results on this screen - a result counts only beside owner self-control baseline (frame 47 diff CLI)"))
		return rows, laneAButtons(laneAHostButton("enter", "matrix guidance", "swap.matrix", label != LabelBlocked))
	case 27:
		rows := []string{}
		if data.Target == "" {
			rows = append(rows, laneARow(LabelBlocked, "no target chosen - hunt cannot start safely without target + scope"))
		} else {
			// A target string alone is not scope proof:
			// BuildLane2Data falls back to the latest stored
			// session's target when scope.yaml yields none.
			// Bind the label to the scope.yaml lines this
			// snapshot really read (feeds 18/20).
			rows = append(rows, laneAScopeTargetRow(data))
		}
		// Shared binding verdict (NEXT190 contract, NEXT198
		// helper): another target BLOCKED, unbound/not-live
		// DEGRADED, both live + same target OK. An uncaptured
		// pair stays DEGRADED on this screen (old behaviour;
		// the no-target row above carries the BLOCKED).
		label, why := laneAPairBinding(data)
		if ok, _ := laneAPairReady(data); !ok {
			label = LabelDegraded
		}
		rows = append(rows, laneARow(label, "IDOR pair: %s", why))
		// Optional roles are hunt state too: the swap
		// engine runs test-c deny / test-admin allow arms
		// when captured (frame 24), so a stored optional
		// role's state belongs on hunt-config beside the
		// pair (NEXT202). Frame 23 order; absent optional
		// is DEGRADED narrower, never BLOCKED - the hunt
		// still starts on the a/b pair, n stays enabled.
		for _, role := range []string{"test-c", "test-admin"} {
			expected := "deny"
			if role == "test-admin" {
				expected = "allow"
			}
			r, ok := laneARole(data, role)
			switch {
			case !ok:
				rows = append(rows, laneARow(LabelDegraded, "%s optional absent - swap matrix narrower without it; capture on frame 22 to widen", role))
			case r.Target != "" && data.Target != "" && !laneASameTarget(r.Target, data.Target):
				rows = append(rows, laneARow(LabelBlocked, "%s optional - stored for %s, not captured for %s; capture it for this target (frame 22)", role, r.Target, data.Target))
			case r.Live == "expired":
				rows = append(rows, laneARow(LabelBlocked, "%s optional expired - re-capture this role (frame 22)", role))
			case r.Target == "":
				rows = append(rows, laneARow(LabelDegraded, "%s optional - target unbound (legacy), live %s; re-capture for this target to bind (frame 22)", role, r.Live))
			case data.Target == "":
				rows = append(rows, laneARow(LabelDegraded, "%s optional - stored for %s, no target chosen in this snapshot, live %s (frame 22)", role, r.Target, r.Live))
			case r.Live == "live":
				rows = append(rows, laneARow(LabelOK, "%s optional ready - expected %s, stored for this target and live (frame 24)", role, expected))
			default:
				rows = append(rows, laneARow(LabelDegraded, "%s optional untested - not proven live (frame 23)", role))
			}
		}
		rows = append(rows, laneARow(LabelDegraded, "keys %s", firstNonEmpty(data.Start.KeysSummary, "not checked")))
		ll, ln := laneALunaLabel(data)
		rows = append(rows, laneARow(ll, "%s", ln))
		// The gate is a card, not typed approve: dialog and
		// CLI prompt both offer 1 once / 2 always-this-run /
		// 3 deny with Deny focused (NEXT190).
		rows = append(rows,
			laneARow(LabelDegraded, "rate/budget/chains are set in the native hunt flow - not read in shell, never guessed here"),
			laneARow(LabelDegraded, "approve gate card per operation: 1 allow once, 2 allow always for this run, 3 deny - default Deny, enter denies, esc denies, q deny+stop"),
			laneARow(LabelDegraded, "auto-approve only via the explicit per-run toggle/flag, audited, never saved; scope/destructive/rate guards unchanged"))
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
			rows = append(rows, laneARow(LabelDegraded, "no queued step shown or auto-run here - ai-queue.json is written by the ai/correlate phase, only surfaced by `shikari plan`; items execute nothing"))
		} else {
			// Queue-empty would lie: AI OFF still writes
			// ai-queue.json from rule-engine proposals
			// (core/ai dag), and this snapshot never reads
			// it, so emptiness is unknown here (NEXT188).
			rows = append(rows, laneARow(LabelBlocked, "no Luna plan steps here - Luna is not ON; ai-queue.json not read in this snapshot (rule-engine items may exist), deterministic engine still hunts"))
		}
		// No per-step user queue/reject action is wired
		// anywhere; accept/reject is the deterministic
		// compiler's per-proposal call into ai-queue.json
		// (NEXT188).
		rows = append(rows, laneARow(LabelDegraded, "no per-step queue/reject action here - compiler accepts/rejects into ai-queue.json (unknown hunter/out-of-inventory/duplicate/malformed); advisory only, never a verdict"))
		return rows, laneAButtons(FooterAction{Key: "enter", Label: "Luna setup", Action: "nav.luna", Enabled: true})
	case 50:
		row, loaded := laneATriageRunRow(data)
		rows := []string{row}
		if loaded {
			rows = append(rows, laneARow(LabelDegraded, "severity strip needs candidate severities from the run - counts above are states, not severities"))
		}
		// No unread/mark-read state and no mark-ready /
		// needs-proof / drop-FP action is wired anywhere in
		// the shell or live triage (NEXT186): enter only
		// prints host guidance, and only once a run is
		// loaded. Name the absence instead of implying a
		// header state or a marking workflow exists here.
		markRow := "no mark-ready / needs-proof / drop-FP action here - enter is guidance only and disabled until a run loads; ready needs two-signal validate + control first"
		if loaded {
			markRow = "no mark-ready / needs-proof / drop-FP action here - enter prints guidance only, no state changes; ready needs two-signal validate + control first"
		}
		rows = append(rows,
			laneARow(LabelDegraded, "no unread/mark-read state here or in live triage - none is recorded; the row above is snapshot state only"),
			laneARow(LabelDegraded, "%s", markRow))
		return rows, laneAButtons(laneAHostButton("enter", "triage guidance", "triage", loaded))
	case 56:
		return laneASearchBuild(data, query)
	case 58:
		rows := []string{
			laneARow(LabelDegraded, "basic: 1-9 sidebar screens, 0 all screens, T targets, ctrl+k palette, tab local tab/chip else next screen, enter drawn [enter] button, esc back, q back"),
			laneARow(LabelDegraded, "basic limits: typing (:cmd/palette/search) keys type, esc leaves typing; disabled [enter] BLOCKED, none: open/run/explained; deny gate-only; q quit only on start"),
			laneARow(LabelDegraded, "macro record [F2] / replay [F3] - preserved from help overlay, not in keymap registry yet"),
			laneARow(LabelDegraded, "shell scope: here j/k move, m mouse, pgup/pgdn main, shift+pgup/pgdn inspector; f/M/R/space + jump run on the live hunt screen"),
		}
		for _, b := range DefaultKeymap().AllBindings() {
			rows = append(rows, laneAKeyBindingRow(b))
		}
		rows = append(rows, laneAMouseParityRow(data.MouseOff))
		return rows, laneAButtons(FooterAction{Key: "enter", Label: "command reference", Action: "nav.graphs", Enabled: true})
	case 59:
		// No toast queue renders on this screen: rows below
		// are snapshot-derived notifications. Max-3 is the
		// live-hunt ToastQueue's cap, and a toast action is
		// one optional label/id (empty = none) — there is no
		// fixed [open]/[setup]/[view] trio wired anywhere
		// (NEXT185). DEGRADED: derived rows run, preview does
		// not exist here.
		rows := []string{laneARow(LabelDegraded, "no toast preview on this screen - rows below are derived from this snapshot; live-hunt toasts show max 3 at once, click dismisses or runs its one optional action")}
		rows = append(rows, laneANotifications(data)...)
		rows = append(rows, laneARow(LabelDegraded, "quiet/sound/toast preferences not read in shell - history above is derived from this snapshot"))
		return rows, laneAButtons(FooterAction{Key: "enter", Label: "setup dashboard", Action: "lanea:3", Enabled: true})
	}
	return laneAFeedRows(data, def), laneAButtons()
}

// laneAMouseParityRow is frame 58's mouse claim bound to the
// live toggle (NEXT182). The old plain row claimed sidebar,
// tabs, rows, buttons, footer and scrollbar "are all
// clickable" unconditionally, but mouse OFF (m) withholds
// MouseMode in View, so nothing is clickable then; and even
// mouse ON only drawn/visible segments respond, only to
// left-click, disabled button/footer segments explain BLOCKED
// instead of acting, narrow widths shed footer segments, and
// typing mode replaces the footer band entirely. BLOCKED with
// the reason when off, DEGRADED with the conditions named
// when on — never a blanket green.
func laneAMouseParityRow(mouseOff bool) string {
	if mouseOff {
		return laneARow(LabelBlocked, "mouse parity: mouse is OFF (m toggles) - sidebar, tabs, rows, buttons, footer and scrollbar are not clickable until mouse is on; keyboard parity stays full")
	}
	return laneARow(LabelDegraded, "mouse parity: left-click drawn sidebar, tabs, visible rows, buttons and footer; scrollbar column click/drag + wheel scroll - disabled button/footer explain BLOCKED, shed or typing-hidden segments stay keyboard-only")
}

// laneAMouseGuidanceRows are the guidance tab's button/scroll
// rows bound to the same live toggle: claiming clickable
// buttons and wheel/drag scroll while mouse is OFF was the
// same false claim on every frame (NEXT182).
func laneAMouseGuidanceRows(mouseOff bool) []string {
	if mouseOff {
		return []string{
			laneARow(LabelBlocked, "mouse is OFF (m toggles) - buttons here are not clickable until mouse is on; every button keeps its keyboard key"),
			laneARow(LabelBlocked, "scroll: mouse is OFF, so no wheel/drag - pgup pgdn home end scroll main, shift+pgup/pgdn inspector; inspector is markdown"),
		}
	}
	return []string{
		"every drawn button here is clickable and keeps its keyboard key; disabled buttons explain themselves",
		"scroll: wheel / drag scrollbar / pgup pgdn home end; inspector is markdown",
	}
}

// laneAKeyBindingRow labels a frame-58 keymap row by where the
// key actually does the described job. Registry presence alone
// is not wired-in-this-shell: the shell key handler gives some
// keys a different job here (j/k move, q back, g/G row
// top/bottom), some only run on the live hunt screen, and the
// dialog.* bindings only run while a dialog is open. OK only
// where the key does the described job in this shell; DEGRADED
// with the real scope named otherwise. An unclassified future
// binding is DEGRADED, never silently green.
func laneAKeyBindingRow(b Binding) string {
	base := fmt.Sprintf("%s = %s - %s", strings.Join(b.Keys, " / "), b.Command, b.Description)
	switch b.Command {
	case CmdHelpShow, CmdPaletteShow, CmdCommandMode,
		CmdMouseToggle, CmdVerboseToggle, CmdRefresh,
		CmdSelectionUp, CmdSelectionDown, CmdSelectionBack:
		return laneARow(LabelOK, "%s", base)
	case CmdSelectionOpen:
		// Enter on frame 58 runs the drawn [enter] button via
		// registryKeyAction (nav.graphs); it opens the selected
		// row only on the hub/start screens. OK here would be
		// a false green (NEXT180).
		return laneARow(LabelDegraded, "%s (shell scope: enter runs the [enter] button here; selected row opens on hub/start)", base)
	case CmdPanelNext, CmdPanelPrev:
		return laneARow(LabelDegraded, "%s (shell scope: tab/shift+tab cycles tab/pane/screen here; live hunt panel focus is the live screen's job)", base)
	case CmdAppStop:
		return laneARow(LabelDegraded, "%s (shell scope: ctrl+c quits this shell here; live hunt stop is the live screen's job)", base)
	case CmdDialogClose, CmdDialogConfirm,
		CmdDialogFocusNext, CmdDialogFocusPrev,
		CmdDialogFocusLeft, CmdDialogFocusRight:
		return laneARow(LabelDegraded, "%s (dialog scope: only while a dialog is open, not on this screen)", base)
	case CmdJumpMode:
		return laneARow(LabelDegraded, "%s (live hunt scope: j moves down here)", base)
	case CmdKeysShow:
		return laneARow(LabelDegraded, "%s (live hunt scope: k moves up here)", base)
	case CmdAppQuit:
		return laneARow(LabelDegraded, "%s (live hunt scope: q goes back here)", base)
	case CmdLogTop, CmdLogLive:
		return laneARow(LabelDegraded, "%s (live hunt scope: g/G move to row top/bottom here)", base)
	case CmdSidebarToggle:
		return laneARow(LabelDegraded, "%s (live hunt scope: s has no shell action here)", base)
	case CmdVerboseFilter, CmdMarkdownToggle,
		CmdReportGenerate, CmdLivePause:
		return laneARow(LabelDegraded, "%s (live hunt scope: runs on the live hunt screen, not here)", base)
	default:
		return laneARow(LabelDegraded, "%s (scope unproven in this shell - registry presence only)", base)
	}
}

func laneASearchBuild(data Lane2Data, query string) ([]string, []FooterAction) {
	q := strings.ToLower(strings.TrimSpace(query))
	match := func(s string) bool { return q == "" || strings.Contains(strings.ToLower(s), q) }
	var results []string
	for _, d := range LaneAScreens() {
		if match(d.Title) || match(d.Short) || match(fmt.Sprintf("%d", d.Num)) {
			results = append(results, laneARow(LabelOK, "screen %02d %s - open from all-screens hub", d.Num, d.Title))
		}
	}
	for _, e := range FilterPalette(data.Palette, query) {
		// Command row label binds to the actual Enabled state,
		// same as the palette screen: a disabled entry is
		// BLOCKED with its (redacted) reason named, never green.
		if e.Enabled {
			results = append(results, laneARow(LabelOK, "command :%s - %s", e.Name, e.Desc))
		} else {
			results = append(results, laneARow(LabelBlocked, "command :%s - %s", e.Name,
				lane2Redact(firstNonEmpty(e.DisabledReason, "precondition unmet"))))
		}
	}
	n := len(results)
	// Query row label binds to the actual match state, never
	// unconditional green: OK only when a typed query really
	// matches, no-match is BLOCKED (reason named here, not
	// green above a blocked row), empty/blank is DEGRADED
	// because no filter is typed and everything is listed.
	var queryRow string
	switch {
	case q == "":
		queryRow = laneARow(LabelDegraded, "query %q - no filter typed yet, all %d destination(s)/command(s) listed; type to filter, esc back to all screens", query, n)
	case n == 0:
		queryRow = laneARow(LabelBlocked, "query %q - no screen or command matches; clear the filter with backspace, esc back to all screens", query)
	default:
		queryRow = laneARow(LabelOK, "query %q - %d match(es); type to filter, backspace deletes, esc back to all screens", query, n)
	}
	rows := []string{queryRow,
		laneARow(LabelDegraded, "findings/hunters/book content search needs a loaded run - destinations and commands only here")}
	rows = append(rows, results...)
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

// laneAScopeTargetRow binds frame 27's target label to the
// scope.yaml state in this snapshot (feeds 18/20, filled by
// BuildLaneAData from config/scope.yaml lines actually read).
// OK only when the target is recorded in that scope.yaml;
// DEGRADED when scope.yaml was read but does not name the
// target; BLOCKED when no scope.yaml was read at all — a
// bare target string (e.g. the stored-session fallback in
// BuildLane2Data) never proves scope was asked/confirmed.
func laneAScopeTargetRow(data Lane2Data) string {
	var lines []string
	for _, num := range []int{18, 20} {
		if f := laneAFeed(data, num); f.Present && len(f.Lines) > 0 {
			lines = f.Lines
			break
		}
	}
	if len(lines) == 0 {
		return laneARow(LabelBlocked, "target %s chosen but no scope.yaml read in this snapshot - scope not confirmed; set/import scope first (frame 18), OOS never tested", data.Target)
	}
	for _, ln := range lines {
		if laneALineNamesHost(ln, data.Target) {
			return laneARow(LabelOK, "target %s recorded in config/scope.yaml read this snapshot - frame 20 guard re-filters, anything OOS there never tested", data.Target)
		}
	}
	return laneARow(LabelDegraded, "target %s not found in scope.yaml read this snapshot - scope for this target unproven; confirm frame 18/20 before hunt", data.Target)
}

// laneALineNamesHost reports whether a scope.yaml line names
// host as a whole token, so "notexample.com" or a longer
// subdomain never proves "example.com" is recorded.
func laneALineNamesHost(line, host string) bool {
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	for _, tok := range strings.FieldsFunc(strings.ToLower(line), func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-' || r == '*')
	}) {
		if tok = strings.Trim(tok, "."); tok == host || tok == "*."+host {
			return true
		}
	}
	return false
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
			// No key event: the fallback is a plain
			// tail and its source must say so, never
			// borrow the "key events" name (NEXT211).
			set(51, "events.jsonl tail (no key events)", laneATailLines(lines, 20))
		} else {
			set(51, "events.jsonl key events", laneATailLines(key, 30))
		}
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
