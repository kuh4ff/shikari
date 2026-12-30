// Live run screen (plan/81, full-verbose plan/83, 3-column layout
// + drill-down plan/86): EVERYTHING visible while a scan runs —
// current phase, per-hunter progress, tools being run right now
// (name + live status), the current request/URL being tested
// (redacted), spinner + counts, payload counts, brain /
// correlation lines, and a scrolling log tail.
// Plan/83 adds the event stream: the model tails events.jsonl
// (written by the scan itself) so the screen MOVES — every
// request, payload and tool landing shows up as a line, with
// counters (requests sent, payloads, responses by status class).
// Plan/86 reshapes the screen into the 3-column layout (left
// rail: phases/tools/hunters; center MAIN: findings table or an
// inspector; right sidebar: session) with a crumbs row under the
// header and a NOW strip showing the current hunter AND tool.
// Drill-down (list → inspector → finding detail) lives in the
// center panel: Enter/click on a hunter opens the hunter
// inspector, Enter/click on a tool opens the tool inspector,
// Enter/click on a finding opens its detail; Esc goes one level
// back along the breadcrumb stack. The model polls the scan dir
// every 500ms and reads only files the scan itself writes — it
// never invents a number. Old sessions (no events.jsonl) render
// the old checkpoint view.
// q detaches (the scan keeps running in the background, resumable
// from the session screen); Ctrl+C stops with a saved checkpoint
// record. The inspector content that needs live attribution
// (per-hunter probes, tool stdout streaming) is wired in Phase 2;
// this phase reserves its space and renders it from the existing
// model state, never blank.
package tui

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"io/fs"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"charm.land/bubbles/v2/spinner"
	"charm.land/bubbles/v2/stopwatch"
	"charm.land/bubbles/v2/textinput"
	"charm.land/bubbles/v2/viewport"
	tea "charm.land/bubbletea/v2"
	"charm.land/lipgloss/v2"

	"shikari/core"
	"shikari/core/events"
	"shikari/core/gate"
	"shikari/core/keys"
	"shikari/core/preflight"
	"shikari/modules/external"
)

// pollMsg is the 500ms tick that re-reads the scan dir
// (summary files, payload/brain artifacts).
type pollMsg time.Time

func pollCmd() tea.Cmd {
	return tea.Tick(500*time.Millisecond, func(t time.Time) tea.Msg { return pollMsg(t) })
}

// tickMsg is the 100ms debounced-render tick (brief §2): it
// re-tails events.jsonl and refreshes the NOW strip, the
// spinners, the stopwatch and the LIVE tail viewport. The render
// itself is never per-event — events land in the ring buffer and
// the screen repaints at most once per tick, which is what keeps
// a running tool visibly alive without flicker.
type tickMsg time.Time

func tickCmd() tea.Cmd {
	return tea.Tick(100*time.Millisecond, func(t time.Time) tea.Msg { return tickMsg(t) })
}

// payloadStats is the hunt's payload artifact (plan/81):
// probes actually sent, per mode. Written by cmdHunt after the
// payload passes; absent means payload mode never ran.
type payloadStats struct {
	// Mode is "on" when payload mode is enabled for this hunt,
	// "off" when it is not, "" when the file is absent (an older
	// run). It keeps the label honest mid-run: mode on with zero
	// sent so far is not "payload mode off" (plan/82 #3).
	Mode           string `json:"mode"`
	ProbesSentGET  int    `json:"probes_sent_get"`
	ProbesSentPOST int    `json:"probes_sent_post"`
	ProbesSentWS   int    `json:"probes_sent_ws"`
	Candidates     int    `json:"candidates"`
}

func (p payloadStats) total() int { return p.ProbesSentGET + p.ProbesSentPOST + p.ProbesSentWS }

// toolDone is one finished tool execution, from a tool_done
// event: binary name (argv[0]), full argv, exit code, ms.
type toolDone struct {
	name string
	argv []string
	exit int
	ms   int64
	note string
}

// strategyState is one tool's live strategy (Brain v2 Phase
// C, C4, DESIGN.md §7.2): the selected variants, the seed and
// the budget accounting from the strategy_selected event,
// plus the outcome from the strategy_outcome event ("" while
// pending). updatedAt is the event's own timestamp, never the
// wall clock, so headless golden tests stay deterministic.
type strategyState struct {
	variants      []string
	seed          string
	budgetUsed    int
	budget        int
	historySource string
	outcome       string // "" while pending
	updatedAt     time.Time
}

// toolRow is one row of the tools board, from the event stream
// when it exists, else from the checkpoint fallback. A checkpoint
// row has no argv and no exit code — its status and detail are
// the scan's own record that the tool ran.
type toolRow struct {
	name       string
	argv       []string
	exit       int // -1 when unknown (checkpoint row)
	ms         int64
	note       string
	status     string // checkpoint status: done / skipped / failed / ...
	detail     string // checkpoint detail
	running    bool
	skipped    bool
	checkpoint bool
	// strategy is the rendered strategy column for this row
	// ("S96+S97 (seed a3f9c21e, 1/3)", an outcome-only state,
	// or "baseline"). "" renders as "baseline" — a checkpoint
	// row from a session that predates the strategy system
	// ran the §4.5 fixed baseline, honestly.
	strategy string
}

// strategySuffix renders the strategy column suffix for a tool
// row: " · strategy: <column>", "baseline" when the row
// carries no live strategy.
func strategySuffix(strategy string) string {
	if strategy == "" {
		strategy = "baseline"
	}
	return " · strategy: " + strategy
}

// toolRowLine renders one tool row the way ToolRows always did:
// running tools show ● + argv, finished tools ✓/✗ + exit + ms,
// checkpoint rows their status + detail.
func toolRowLine(it toolRow) string {
	if it.checkpoint {
		mark := "●"
		switch it.status {
		case "done":
			mark = "✓"
		case "skipped":
			mark = "—"
		case "failed", "interrupted":
			mark = "✗"
		}
		if it.detail != "" {
			return fmt.Sprintf("%s %s: %s — %s", mark, it.name, it.status, it.detail) + strategySuffix(it.strategy)
		}
		return fmt.Sprintf("%s %s: %s", mark, it.name, it.status) + strategySuffix(it.strategy)
	}
	if it.running {
		return fmt.Sprintf("● %s: running %s", it.name, truncJoin(it.argv, 80)) + strategySuffix(it.strategy)
	}
	mark := "✓"
	if it.exit != 0 {
		mark = "✗"
	}
	note := ""
	if it.note != "" {
		note = " — " + it.note
	}
	return fmt.Sprintf("%s %s: exit=%d %dms%s", mark, it.name, it.exit, it.ms, note) + strategySuffix(it.strategy)
}

// liveToolRowLine is toolRowLine for the live rail: a running
// tool shows the shared MiniDot spinner frame (one shared tick,
// brief §4) instead of a static ●, and a failed tool shows its
// reason in red ("✗ <reason>") — the ✗ carries the meaning, the
// red is reinforcement. The plain "name: exit=N" substring is
// preserved so ToolRows() assertions keep matching.
func (m LiveModel) liveToolRowLine(it toolRow) string {
	if it.checkpoint {
		return toolRowLine(it)
	}
	if it.running {
		// Rail row: argv visible (wraps), strategy in inspector.
		return fmt.Sprintf("%s %s: running %s", m.animSpinner(it.name), it.name, truncJoin(it.argv, 80))
	}
	if it.exit != 0 {
		line := toolRowLine(it)
		if it.note != "" {
			return failStyle.Render(line)
		}
		return failStyle.Render(fmt.Sprintf("✗ %s: exit=%d %dms — failed (no reason recorded)", it.name, it.exit, it.ms) + strategySuffix(it.strategy))
	}
	// Finished rail row compact: name/exit/ms one line;
	// note+strategy live in the inspector (wave4-C alignment).
	return fmt.Sprintf("✓ %s: exit=%d %dms", it.name, it.exit, it.ms)
}

// focusSections are the focusable sections, in Tab order.
var focusSections = []string{"tools", "hunters", "findings", "brain", "log"}

// centerModes are what the center MAIN panel can show: the
// findings table, a hunter inspector, a tool inspector, a finding
// detail, the brain board, or the log/event stream.
const (
	modeFindings = "findings"
	modeHunter   = "hunter"
	modeTool     = "tool"
	modeFinding  = "finding"
	modeBrain    = "brain"
	modeLog      = "log"
	modeFlow     = "flow"
)

// LiveModel polls a scan dir every 500ms and shows spinner +
// per-phase progress (inventory / candidates / checkpoints).
// When doneCh is non-nil and closes, the run is finished: the
// model records the run error (nil = done) and stops spinning.
// With a nil doneCh (standalone `tui live`) it polls until q.
type LiveModel struct {
	dir  string
	sum  Summary
	spin spinner.Model
	// Phase 2 (brief §2/§4): the run elapsed timer and the phase
	// progress bar are bubbles components, not hand-rolled
	// counters; the LIVE tail is a viewport with sticky-bottom
	// follow. tplCount caches nuclei template counts per tool so
	// the templates dir is walked at most once per inspector open.
	stopwatch   stopwatch.Model
	logViewport viewport.Model
	logFollow   bool
	logContent  string // last content set on the viewport
	tplCount    map[string]int
	tplDirs     map[string]string // tool -> templates dir counted
	doneCh      <-chan error
	finished    bool
	runErr      error
	// finalPollDone: the one last full refresh after finished
	// has run. Every tick loop stops after it (see checkDone).
	finalPollDone bool
	quit          bool
	// detach is set by q (scan keeps running in the background);
	// stopped is set by Ctrl+C (stop, checkpoint saved).
	detach  bool
	stopped bool
	// detaching: q pressed, named transition frame up
	// (NEXT32 FAIL 5) until the bounded quit tick fires.
	detaching   bool
	aiLine      string
	payload     payloadStats
	brain       []string
	brainMD     string // full correlation/ai-draft markdown for the brain centre (lane B)
	logMarkdown bool   // log centre markdown view toggle (M); raw stream is default
	// plan/83 — event stream + interaction.
	// Live-hunt re-skin: verbose is the legacy bool (V2+);
	// verboseLevel is the real V0-V3 state the [v] key cycles.
	// verboseSynced detects the palette's legacy bool toggle
	// (actions.go) so the two can never disagree on screen.
	verbose         bool
	verboseLevel    VerboseLevel
	verboseLevelSet bool
	verboseSynced   bool
	// Frame-17 filter chips: which events the stream shows
	// (all/hunter/tool/errors/429), cycled by [f] / chip click.
	verboseFilter VerboseFilter
	filterSpans   map[VerboseFilter][2]int // chip x-spans in tail content coords
	events        []events.Event           // ring buffer, cap 500
	evOffset      int64                    // bytes consumed from events.jsonl
	evReq         int                      // request_sent events seen
	evPay         int                      // payload_sent events seen
	// Resilience Phase B (WAF bypass): waf_bypass events
	// seen, and how many of them got a non-blocked response.
	evWAFBypass int
	evWAFWorked int
	// Brain v2 Phase C (C4, DESIGN.md §7.2): the live
	// strategy state, one entry per tool (the latest
	// selection wins; the audit trail strategy.json holds
	// the full history). The map is a VIEW, not the source
	// of truth: on unfreeze it is rebuilt from strategy.json
	// (rebuildStrategyFromAudit). The counters are
	// event-driven — selections seen this session, and
	// outcomes seen; a validate-time outcome event for a
	// selection that already recorded a tool-time outcome
	// does NOT increment the counters again (the outcome is
	// the latest word on the same selection, not a second
	// selection).
	evStrategy      map[string]strategyState
	evStrategySel   int // strategy_selected events seen
	evStrategyConf  int // selections whose first outcome was confirmed
	evStrategyEmpty int // selections whose first outcome was empty
	// Resilience Phase A (stuck detector): liveness of
	// the scan, from the events the model tails.
	// lastActivity is the last event's time; currentStep
	// + stepStarted track the step the latest event
	// belongs to. Zero lastActivity means "no events seen
	// yet" - the strip shows nothing rather than a lying
	// zero. now is the model's own clock: the latest
	// pollMsg tick (500 ms). The STUCK check reads this,
	// never the wall clock directly, so headless golden
	// tests (which send no ticks) stay deterministic.
	lastActivity time.Time
	currentStep  string
	stepStarted  time.Time
	now          time.Time
	ev2xx        int
	ev3xx        int
	ev4xx        int
	ev5xx        int
	evTools      []toolDone          // finished tools, in order seen
	evRun        map[string][]string // running tools: name -> argv (tool_start without tool_done)
	evRunStep    map[string]string   // running tools: name -> step at tool_start (evRun has no step)
	// plan/84 - hunters board.
	hunterReg       []hunterBrain
	evHunter        map[string]events.Event // latest hunter_done per item
	evHunterStart   map[string]bool         // hunter_start without a done yet
	evHunterStartTs map[string]time.Time    // hunter_start time per item
	focus           int                     // index into focusSections
	width           int
	height          int
	secTop          map[string]int   // section -> first line index in the last render
	secRows         map[string]int   // section -> content rows after its header
	secIdx          map[string][]int // section -> model indices of its displayed rows
	secTotal        map[string]int   // section -> total rows before truncation (scrollbar thumb)
	// plan/86 — 3-column layout + drill-down.
	sidebarOpen     bool     // sidebar drawer state (width <= 84)
	viewMode        string   // center panel mode (modeFindings, modeHunter, ...)
	crumbs          []string // breadcrumb stack, e.g. hunt > H13 > EV-H13-001
	inspectorHunter string   // hunter id open in the hunter inspector
	inspectorTool   string   // tool name open in the tool inspector
	detailID        string   // finding id open in the finding detail
	hunterSel       int      // selected hunter row
	toolSel         int      // selected tool row
	findingSel      int      // selected finding row
	// plan/86 Phase 4+5 — buttons, palette, command + jump + help.
	mouseOff bool
	// Batch 4 (cred-lane): the P1 dialog stack, the P5 keymap
	// registry, and the P6 toast queue. Help is a dialog on the
	// stack now (help_dialog.go); there is no showHelp flag.
	dialogs DialogStack
	keymap  *Keymap
	toasts  ToastQueue
	// Wave7-a animation core (anim.go): pulse, per-row spinners,
	// eased counters/progress, transitions, event toasts.
	// Pointer-held so bubbletea model copies share one clock.
	anim *AnimState
	// Batch 7 (cred-lane): the paused-confirmation state (§7.7).
	// gatePaused is set by SetGatePaused and cleared only by a
	// gate decision (NEXT151: esc itself decides Deny, ctrl+c
	// DenyStop — neither dismisses undecided). While paused, the NOW
	// strip freezes with the pause mark and the tail stops
	// scrolling (applyEvent drops events while paused).
	gatePaused       bool
	gateCard         *gate.Card
	gateAllowSummary string
	// TUI crash fix + advanced dashboard (2026-11-29):
	// frozen is the USER's display pause (space) — the live
	// display stops updating (no re-reads, no re-tails) while
	// the scan keeps running and writing files; unfreezing
	// re-reads everything, so nothing is lost. It is a display
	// freeze, not a scan pause — the pipeline has no pause hook.
	// detailScroll is the finding-detail scroll offset (the
	// proof is wrapped + scrollable now, not hard-cut).
	// crashLog is <dir>/crash.log when the background scan died
	// (runScanGuarded writes it) — the dashboard shows the path.
	// scopeRate/scopeHosts are the scope.yaml rate limit and
	// in-scope host count for the dashboard strip (0 = not
	// loaded yet).
	frozen       bool
	detailScroll int
	flowSel      int // selected flow node in FLOW centre view
	crashLog     string
	scopeRate    int
	scopeHosts   int
	// Resilience Phase C (C2, DESIGN.md §2): the proxy
	// snapshot read from proxy-stats.json (refreshExtras —
	// the TUI reads the file, never the Pool), the loaded
	// scope for the scope/target detail dialogs, the gate
	// decision hook (stored so a WAITING-strip click can
	// re-open the gate card through SetGatePaused), and the
	// log-view selection (Enter on a log line opens its
	// request detail).
	proxyStats proxySnapshot
	proxyOK    bool
	// R1 (DESIGN.md §2.5): the intercept proxy status from
	// intercept_started / intercept_recorded events — the
	// listen address and the recorded-request count. Quiet
	// (zero/empty) when no intercept events have arrived.
	evInterceptAddr     string
	evInterceptRecorded int
	// R6 (DESIGN.md §2.5): the browser capture count from
	// browser_captured events. Quiet (zero) when no browse
	// run has finished.
	evBrowserCaptured int
	// R2 (DESIGN.md §2.5): the authz candidate count from
	// authz_candidate events. Quiet (zero) when no authz
	// candidate has arrived.
	evAuthzCandidates int
	// R3 (DESIGN.md §2.5): the flow deviation count from
	// flow_deviation events. Quiet (zero) when no flow
	// deviation has arrived.
	evFlowDeviations int
	// R4 (DESIGN.md §2.5): the differential status from
	// diff_candidate events — the count of two-signal-confirmed
	// candidates so far. Quiet (zero) when no diff events have
	// arrived.
	evDiffCandidates int
	// R5 (DESIGN.md §2.5): the race-won round count from
	// race_result events with verdict "race-won". Quiet
	// (zero) when no race has been won — race-lost and
	// inconclusive rounds do not increment it.
	evRaceWon int
	// R8 (DESIGN.md §2.5): the API-surface status from
	// api_finding events — the count of api findings so
	// far. Quiet (zero) when no api events have arrived.
	// Rendered by apiStatusLine (tui/api_r8.go); the
	// dashboardParts() hookup lives in tui/resphasec2.go
	// and is applied at merge (shared with R5).
	evAPIFindings int
	// R7 (DESIGN.md §2.5): the planner status from
	// hypothesis_planned events — the count of hypotheses
	// planned so far. Quiet (zero) when no plan events have
	// arrived. Rendered by planStatusLine (tui/plan_r7.go);
	// the dashboardParts() hookup lives in
	// tui/resphasec2.go. hypothesis_closed does not decrement
	// it: the count is hypotheses planned, not hypotheses
	// still open.
	evPlanHypotheses int
	scopeLoaded      *core.Scope
	gateOnDecide     func(gate.Decision)
	logSel           int
	// P9 graduated (17 Dec 2026): the exact-design shell
	// re-skin is the DEFAULT live hunt. redesignedTUI is true
	// unless config.experimental.redesigned_tui: false opts
	// out to the classic layout + inline palette. Loaded once
	// at construction, base dir first; no env-var override.
	redesignedTUI bool
	// Batch 10 (P5 follow-up): a leader keypress (ctrl+x)
	// arms a leader sequence; the next key completes it.
	leaderPending bool
	// Batch 5 (cred-lane): the credential store + validator +
	// last pre-flight report behind the Keys screen, the
	// run-header indicator and the invalid-key toasts.
	// keysStore is loaded lazily (ensureKeysStore) from the
	// run dir's config/keys.yaml when it exists, else from
	// ./config/keys.yaml — the CLI's store location
	// (keysStorePath in the root package). The dialogs share
	// this one store pointer, so a popup save is visible to
	// the Keys screen without a reload.
	keysStore       *keys.Store
	keysValidator   KeysValidator
	keysReport      *preflight.Report
	keysNotified    map[string]bool // tool|identity already toasted as invalid/expired
	keysStoreLoaded bool
	// F1 (3 Dec 2026): the base directory captured BEFORE
	// runSessionScan chdirs into the session dir — the keys
	// store's single source of truth. Empty means "derive
	// from dir" (see deriveBaseDir).
	baseDir string
	// F6 (3 Dec 2026): the session's OAST URL, loaded by
	// refreshExtras from config/oast.txt ("" = arm off).
	oastURL string
	// F9 (3 Dec 2026): the one-time no-keys toast fired.
	keysNoKeysToasted bool
	cmdMode           bool
	cmdInput          textinput.Model
	jumpMode          bool
	showPalette       bool
	paletteSel        int
	paletteInput      textinput.Model
	validating        bool
	// P0 lane A: auto validate->report on hunt finished
	// (report_auto_laneA.go state machine + status detail).
	reportAutoState  reportAutoState
	reportAutoPhase  string   // "validate" | "report" while running
	reportAutoDetail string   // named done/failed/skipped reason
	reportAutoErrs   []string // per-phase errors, joined at settle
	lastAction       string
	// installNote is the persistent install-fail footer
	// segment (NEXT24); installNoteShown dedups the toast so
	// the 500ms poll posts it once, not forever.
	installNote      string
	installNoteShown string
	// NEXT32: install-consent decision (core/yes + time) read
	// from install-consent-decision.json so the queued install
	// phase is visible from the first live frame.
	installDecision   string
	installDecisionAt time.Time
	lastCopied        string
	btnSpans          map[string][2]int // button label -> [xStart, xEnd) in the footer buttons line
	hintSpans         map[string][2]int // hint key -> span in the footer options line (redesign D2)
	hoverAction       string
	pressedAction     string
}

func NewLiveModel(dir string, doneCh <-chan error) LiveModel {
	return NewLiveModelVerbose(dir, doneCh, false)
}

// NewLiveModelVerbose is the plan/83 constructor: verbose starts
// the model in full event-stream mode (`tui --verbose`, or the v
// key at runtime). NewLiveModel keeps the old signature.
func NewLiveModelVerbose(dir string, doneCh <-chan error, verbose bool) LiveModel {
	return NewLiveModelVerboseWithBase(dir, deriveBaseDir(dir), doneCh, verbose)
}

// deriveBaseDir recovers the base directory from a session dir:
// a session dir is <base>/sessions/<id>, so the base is the
// grandparent when the parent is "sessions"; any other dir is
// its own base. The result is absolute, so a later chdir
// cannot move it (F1, 3 Dec 2026).
func deriveBaseDir(dir string) string {
	abs, err := filepath.Abs(dir)
	if err != nil {
		return dir
	}
	if filepath.Base(filepath.Dir(abs)) == "sessions" {
		return filepath.Dir(filepath.Dir(abs))
	}
	return abs
}

// NewLiveModelVerboseWithBase is NewLiveModelVerbose with an
// explicit base directory (F1): runSessionScan passes the base
// it captured before chdir, so keysStorePath can prefer the
// base store over the session-dir store.
func NewLiveModelVerboseWithBase(dir, baseDir string, doneCh <-chan error, verbose bool) LiveModel {
	// MiniDot (braille) is the brief's one shared spinner (§4):
	// the same frame drives the NOW strip and every running
	// hunter/tool row, on the one spinner tick.
	sp := spinner.New(spinner.WithSpinner(spinner.MiniDot))
	m := LiveModel{dir: dir, baseDir: baseDir, sum: LoadSummary(dir), spin: sp, stopwatch: stopwatch.New(stopwatch.WithInterval(100 * time.Millisecond)), logViewport: viewport.New(viewport.WithWidth(defaultWidth-2), viewport.WithHeight(liveTailHeight-3)), logFollow: true, tplCount: map[string]int{}, tplDirs: map[string]string{}, doneCh: doneCh, verbose: verbose, verboseSynced: verbose, verboseLevelSet: true, evRun: map[string][]string{}, evRunStep: map[string]string{}, secTop: map[string]int{}, secRows: map[string]int{}, secIdx: map[string][]int{}, secTotal: map[string]int{}, evHunter: map[string]events.Event{}, evHunterStart: map[string]bool{}, evHunterStartTs: map[string]time.Time{}, evStrategy: map[string]strategyState{}, hunterReg: loadHunterRegistry(), sidebarOpen: true, viewMode: modeFindings, crumbs: []string{"live"}}
	m.cmdInput = textinput.New()
	m.cmdInput.Placeholder = "command (:hunter H13, :tool nuclei, :help)"
	m.cmdInput.CharLimit = 120
	m.cmdInput.SetWidth(60)
	m.paletteInput = textinput.New()
	m.paletteInput.Placeholder = "type to filter commands"
	m.paletteInput.CharLimit = 80
	m.paletteInput.SetWidth(60)
	m.btnSpans = map[string][2]int{}
	m.hintSpans = map[string][2]int{}
	m.verboseFilter = VerboseFilterAll
	m.filterSpans = map[VerboseFilter][2]int{}
	// Batch 4: the dialog stack, the keymap registry (default
	// bindings mirror this file's dispatch table), and the
	// toast queue start empty.
	m.keymap = DefaultKeymap()
	m.dialogs = NewDialogStack()
	m.toasts = NewToastQueue()
	m.anim = NewAnimState(currentMotionPrefs())
	// Batch 5: the live validator defaults to the Batch 1
	// client; tests substitute a fake via the field.
	m.keysValidator = keys.DefaultClient()
	m.keysNotified = map[string]bool{}
	// Verbose starts at V1 (events/checkpoint tail) or V3
	// (raw, the legacy --verbose full stream).
	if verbose {
		m.verboseLevel = VerboseV3
	} else {
		m.verboseLevel = VerboseV1
	}
	// P9 graduated: shell re-skin ON by default, no
	// experimental.yaml needed. An explicit false in the
	// base (then session) config opts out to classic; a
	// malformed file never silently flips the layout — the
	// default stays on (the CLI reports the typo).
	m.redesignedTUI = true
	if cfg, err := LoadExperimentalConfigForLive(baseDir, dir); err == nil {
		m.redesignedTUI = cfg.RedesignedTUI
	}
	m.installDecision, m.installDecisionAt = readInstallDecision(dir)
	m.refreshExtras()
	m.readEvents()
	m.refreshLogViewport()
	return m
}

// shellLayout reports the default exact-design re-skin (vs
// the explicit classic opt-out).
func (m LiveModel) shellLayout() bool { return m.redesignedTUI }

// contentOffset is the row of a panel's first content line
// relative to the body top border: shell titles sit IN the
// border (+1), classic titles spend a content row (+2). Every
// secTop click offset derives from this — one place, no drift.
func (m LiveModel) contentOffset() int {
	if m.shellLayout() {
		return 1
	}
	return 2
}

// panelMaxContent is the visible content rows in a body panel.
func (m LiveModel) panelMaxContent(g layoutGeom) int {
	n := g.bodyH - m.contentOffset() - 1
	if n < 0 {
		n = 0
	}
	return n
}

// effectiveVerboseLevel resolves V0-V3, honouring a legacy
// bool toggle from the palette (actions.go flips m.verbose
// directly): a bool that disagrees with the synced state
// re-derives the level (on = V3 raw, off = V1 events).
func (m LiveModel) effectiveVerboseLevel() VerboseLevel {
	if !m.verboseLevelSet || m.verbose != m.verboseSynced {
		if m.verbose {
			return VerboseV3
		}
		return VerboseV1
	}
	return m.verboseLevel
}

// VerboseLevel is the live V0-V3 level (header chip / tests).
func (m LiveModel) VerboseLevel() VerboseLevel { return m.effectiveVerboseLevel() }

// cycleVerbose advances V0->V1->V2->V3->V0 (the [v] key and
// the footer chip share this — click/keyboard parity) and
// keeps the legacy bool in sync (V2+ = verbose stream).
func (m *LiveModel) cycleVerbose() {
	lvl := m.effectiveVerboseLevel().Cycle()
	m.verboseLevel = lvl
	m.verboseLevelSet = true
	m.verbose = lvl >= VerboseV2
	m.verboseSynced = m.verbose
	m.lastAction = "verbose " + lvl.String() + " (v cycles V0-V3)"
	m.refreshLogViewport()
}

// VerboseFilter is the active stream filter chip (tests/header).
func (m LiveModel) VerboseFilter() VerboseFilter {
	if m.verboseFilter == "" {
		return VerboseFilterAll
	}
	return m.verboseFilter
}

// setVerboseFilter switches the chip and refreshes the tail so
// the stream re-filters in the same frame the user clicked.
func (m *LiveModel) setVerboseFilter(f VerboseFilter) {
	m.verboseFilter = f
	m.lastAction = "filter " + string(f) + " (f cycles all/hunter/tool/errors/429)"
	m.logFollow = true
	m.refreshLogViewport()
}

func (m *LiveModel) cycleVerboseFilter() {
	m.setVerboseFilter(m.VerboseFilter().Cycle())
}

// setSecTotal records a section's pre-truncation row count
// for the shell scrollbar thumb (nil-map safe for struct-
// literal models in tests).
func (m LiveModel) setSecTotal(key string, n int) {
	if m.secTotal != nil {
		m.secTotal[key] = n
	}
}

// refreshExtras re-reads the payload + brain artifacts.
func (m *LiveModel) refreshExtras() {
	// F6 (3 Dec 2026): OAST arm for the SESSION panel.
	m.oastURL, _ = LoadOAST(m.dir)
	m.payload = payloadStats{}
	if data, err := os.ReadFile(filepath.Join(m.dir, "payload-stats.json")); err == nil {
		_ = json.Unmarshal(data, &m.payload)
	}
	m.brain = nil
	m.brainMD = ""
	// Brain / correlation lines: correlation.txt when the
	// correlation layer ran (ai correlate writes it, plan/81),
	// else the first lines of ai-draft.md, else the honest
	// placeholder — the rule engine is armed, correlation runs
	// after the hunt.
	if data, err := os.ReadFile(filepath.Join(m.dir, "correlation.txt")); err == nil {
		// Lane B: full text for the markdown brain centre;
		// the plain board lines below stay for the sidebar.
		m.brainMD = PlainLinesMarkdown(strings.Split(string(data), "\n"))
		// Plan/82 #6: when correlation.txt carries the per-rule
		// board (RenderDecisions, R1–R12 lines starting with ✓/○),
		// the brain IS the board — all 12 rules, triggered or not.
		// Otherwise the first lines, as before.
		var board []string
		for _, line := range strings.Split(string(data), "\n") {
			if strings.HasPrefix(line, "✓ ") || strings.HasPrefix(line, "○ ") {
				if len(board) < 12 {
					board = append(board, line)
				}
				continue
			}
			if strings.TrimSpace(line) != "" && len(m.brain) < 6 {
				m.brain = append(m.brain, line)
			}
		}
		if len(board) > 0 {
			m.brain = board
		}
	} else if data, err := os.ReadFile(filepath.Join(m.dir, "ai-draft.md")); err == nil {
		// ai-draft.md IS markdown: the centre renders the
		// whole document (capped), not 4 raw lines.
		m.brainMD = string(data)
		if len(m.brainMD) > 65536 {
			m.brainMD = m.brainMD[:65536]
		}
		for _, line := range strings.Split(string(data), "\n") {
			if strings.TrimSpace(line) != "" {
				m.brain = append(m.brain, line)
			}
			if len(m.brain) >= 4 {
				break
			}
		}
	}
	if len(m.brain) == 0 {
		m.brain = []string{"brain: deterministic rule engine + lexical RAG armed — correlation (R1–R12) runs after the hunt (`shikari ai correlate --dir <dir>`)"}
		m.brainMD = "## Brain\n\nDeterministic rule engine + lexical RAG **armed** — correlation (R1–R12) runs after the hunt.\n\n- run `shikari ai correlate --dir <dir>` after the hunt\n- triggered rules appear here and in the sidebar\n"
	}
	// TUI crash fix + dashboard (2026-11-29): the scope status
	// for the dashboard strip (rate limit + in-scope hosts) and
	// the scan crash log. Both are best-effort reads — a missing
	// scope.yaml or no crash.log leaves the previous values (0 /
	// "" = not loaded yet, shown honestly as "?").
	if sc, err := core.LoadScope(filepath.Join(m.dir, "config", "scope.yaml")); err == nil {
		m.scopeRate = sc.RateLimitPerSec
		m.scopeHosts = len(sc.InScope)
		m.scopeLoaded = sc
	}
	// Resilience Phase C (C2, §1.6/§2.3): the proxy
	// snapshot for the dashboard segment (S8), the session
	// sidebar line (R8) and the proxy detail dialog — read
	// from proxy-stats.json, best-effort like the scope.
	m.proxyStats, m.proxyOK = readProxyStats(m.dir)
	if _, err := os.Stat(filepath.Join(m.dir, "crash.log")); err == nil {
		m.crashLog = filepath.Join(m.dir, "crash.log")
	}
}

// readEvents tails events.jsonl incrementally: only the bytes
// after evOffset are read, and only complete lines (ending in
// \n) are consumed — a partial line at EOF waits for the next
// poll. When the file shrank (the scan Reset it between phases),
// the read restarts from 0 and the counters reset with it.
func (m *LiveModel) readEvents() {
	path := filepath.Join(m.dir, "events.jsonl")
	f, err := os.Open(path)
	if err != nil {
		return
	}
	defer f.Close()
	st, err := f.Stat()
	if err != nil {
		return
	}
	if st.Size() < m.evOffset {
		m.evOffset = 0
		m.events = nil
		m.evTools = nil
		m.evRun = map[string][]string{}
		m.evRunStep = map[string]string{}
		m.evHunter = map[string]events.Event{}
		m.evHunterStart = map[string]bool{}
		m.evHunterStartTs = map[string]time.Time{}
		m.evReq, m.evPay, m.ev2xx, m.ev3xx, m.ev4xx, m.ev5xx = 0, 0, 0, 0, 0, 0
		m.evWAFBypass, m.evWAFWorked = 0, 0
		// Brain v2 Phase C (C4): a truncated log re-reads
		// from zero, so the strategy view resets with it.
		m.evStrategy = map[string]strategyState{}
		m.evStrategySel, m.evStrategyConf, m.evStrategyEmpty = 0, 0, 0
		// R1: same reset for the intercept status line.
		m.evInterceptAddr, m.evInterceptRecorded = "", 0
		// R6: same reset for the browser capture line.
		m.evBrowserCaptured = 0
		// R4: same reset for the diff status line.
		m.evDiffCandidates = 0
		// R8: same reset for the api status line.
		m.evAPIFindings = 0
		// R7: same reset for the plan status line.
		m.evPlanHypotheses = 0
		// R2: same reset for the authz candidate count.
		m.evAuthzCandidates = 0
		// R3: same reset for the flow deviation count.
		m.evFlowDeviations = 0
		// R5: same reset for the race-won round count.
		m.evRaceWon = 0
	}
	if _, err := f.Seek(m.evOffset, io.SeekStart); err != nil {
		return
	}
	data, err := io.ReadAll(f)
	if err != nil {
		return
	}
	lastNL := bytes.LastIndexByte(data, '\n')
	if lastNL < 0 {
		return
	}
	sc := bufio.NewScanner(bytes.NewReader(data[:lastNL]))
	sc.Buffer(make([]byte, 64*1024), 1024*1024)
	for sc.Scan() {
		var ev events.Event
		if err := json.Unmarshal(sc.Bytes(), &ev); err != nil {
			continue
		}
		m.applyEvent(ev)
	}
	m.evOffset += int64(lastNL) + 1
}

func (m *LiveModel) applyEvent(ev events.Event) {
	// Batch 7 gate: while paused for confirmation, the tail
	// stops scrolling and the NOW strip freezes — the frozen
	// frame is the proof the run is paused, not dead. Events
	// arriving during the pause are dropped (the paused run
	// sends nothing; the next poll re-reads the tail).
	// The same drop applies to the user's display pause
	// (space): the frozen frame must not move under the user.
	// The resume re-read (readEvents + LoadSummary) catches
	// everything up, so nothing is lost.
	if m.gatePaused || m.frozen {
		return
	}
	if m.anim != nil {
		m.anim.MaybeToast(m, ev)
	}
	m.events = append(m.events, ev)
	if len(m.events) > 500 {
		m.events = m.events[len(m.events)-500:]
	}
	// Resilience Phase A (stuck detector): every event is
	// liveness. A step change restarts the step clock.
	// (While gate-paused or display-frozen, applyEvent
	// returns early above, so the pause itself never
	// counts as stuck - the dashboard shows WAITING
	// gate instead.)
	at := ev.Ts
	if at.IsZero() {
		at = time.Now()
	}
	if ev.Step != "" && ev.Step != m.currentStep {
		m.currentStep = ev.Step
		m.stepStarted = at
	}
	m.lastActivity = at
	switch ev.Type {
	case events.TypeRequestSent:
		m.evReq++
		switch {
		case ev.Status >= 200 && ev.Status < 300:
			m.ev2xx++
		case ev.Status >= 300 && ev.Status < 400:
			m.ev3xx++
		case ev.Status >= 400 && ev.Status < 500:
			m.ev4xx++
		case ev.Status >= 500:
			m.ev5xx++
		}
	case events.TypePayloadSent:
		m.evPay++
	case events.TypeWAFBypass:
		// Resilience Phase B: one bypass attempt. The
		// Verdict is the outcome ("worked" when the variant's
		// response stopped being blocked, "blocked" when it
		// stayed blocked, "challenge" for a JS challenge).
		m.evWAFBypass++
		if ev.Verdict == "worked" {
			m.evWAFWorked++
		}
	case events.TypeInterceptStarted:
		// R1: the proxy is listening — Item is the loopback
		// listen address.
		m.evInterceptAddr = ev.Item
	case events.TypeInterceptRecorded:
		// R1: aggregate every 25 recorded requests — Probes
		// carries the total recorded so far.
		m.evInterceptRecorded = ev.Probes
	case events.TypeReplayDone:
		// R1: one replay batch finished. The TUI shows only
		// the proxy status line in R1 — the batch detail
		// lives in the run dir, so nothing is rendered here.
	case events.TypeAuthzCandidate:
		// R2: one BOLA/BFLA candidate — the dashboard
		// counter increments; the evidence lives in the
		// run dir, so nothing else is rendered here.
		m.evAuthzCandidates++
	case events.TypeFlowDeviation:
		// R3: one flow-abuse candidate — the dashboard
		// counter increments; the evidence lives in the
		// run dir, so nothing else is rendered here.
		m.evFlowDeviations++
	case events.TypeDiffCandidate:
		// R4: one two-signal-confirmed differential
		// candidate — count it for the diff status line.
		// The detail lives in the run dir
		// (diff-candidates.md), not in the TUI.
		m.evDiffCandidates++
	case events.TypeRaceResult:
		// R5: one race round — the dashboard counter
		// increments only on a race-won verdict; the
		// evidence lives in the run dir, so nothing else
		// is rendered here.
		if ev.Verdict == "race-won" {
			m.evRaceWon++
		}
	case events.TypeAPIFinding:
		// R8: one API-surface finding — count it for
		// the api status line. The detail lives in the
		// run dir (api-candidates.md), not in the TUI.
		m.evAPIFindings++
	case events.TypeHypothesisPlanned:
		// R7: one hypothesis planned — count it for the
		// plan status line. The plan lives in the run
		// dir (plan.json), not in the TUI.
		m.evPlanHypotheses++
	case events.TypeHypothesisClosed:
		// R7: a hypothesis left open — the planned count
		// does not change (it counts hypotheses planned,
		// not hypotheses still open).
	case events.TypeBrowserCaptured:
		// R6: one headless crawl finished — Probes carries
		// the total browser rows recorded.
		m.evBrowserCaptured = ev.Probes
	case events.TypeStrategySelected:
		// Brain v2 Phase C (C4, §7.2): one engine selection.
		// The latest selection wins per tool (the map holds
		// the live state; strategy.json holds the history).
		// A new selection clears the previous outcome — the
		// tool is pending again until its outcome arrives.
		if m.evStrategy == nil {
			m.evStrategy = map[string]strategyState{}
		}
		variants, seed, budgetUsed, budget := parseStrategyDetail(ev.Detail)
		m.evStrategySel++
		m.evStrategy[ev.Item] = strategyState{
			variants: variants, seed: seed,
			budgetUsed: budgetUsed, budget: budget,
			historySource: ev.HistorySource, updatedAt: at,
		}
	case events.TypeStrategyOutcome:
		// Brain v2 Phase C (C4, §7.2): one recorded outcome.
		// The latest outcome wins in the inspector. The
		// counters count only the FIRST outcome per
		// selection: a validate-time outcome event for a
		// selection that already recorded a tool-time
		// outcome must not count as a second selection's
		// outcome. An outcome for a tool with no live
		// selection (e.g. after an events.jsonl reset)
		// creates an outcome-only entry — the audit rebuild
		// fills in its variants on unfreeze.
		if m.evStrategy == nil {
			m.evStrategy = map[string]strategyState{}
		}
		st := m.evStrategy[ev.Item]
		firstOutcome := st.outcome == ""
		st.outcome = ev.Verdict
		st.updatedAt = at
		m.evStrategy[ev.Item] = st
		if firstOutcome {
			switch ev.Verdict {
			case "confirmed":
				m.evStrategyConf++
			case "empty":
				m.evStrategyEmpty++
			}
		}
	case events.TypeToolStart:
		name := toolBase(ev.Item)
		if name != "" {
			m.evRun[name] = ev.Argv
			m.evRunStep[name] = ev.Step
		}
	case events.TypeToolDone:
		name := toolBase(ev.Item)
		exit := -1
		if ev.Exit != nil {
			exit = *ev.Exit
		}
		m.evTools = append(m.evTools, toolDone{name: name, argv: ev.Argv, exit: exit, ms: ev.Ms, note: ev.Detail})
		delete(m.evRun, name)
		delete(m.evRunStep, name)
	case events.TypeHunterStart:
		m.evHunterStart[ev.Item] = true
		m.evHunterStartTs[ev.Item] = ev.Ts
	case events.TypeHunterDone:
		m.evHunter[ev.Item] = ev
		delete(m.evHunterStart, ev.Item)
	}
}

func toolBase(item string) string {
	if item == "" {
		return ""
	}
	return filepath.Base(item)
}

// parseStrategyDetail parses a strategy_selected event's
// Detail ("S96+S97+sev-critical · seed a3f9c21e · budget 1/3")
// back into its parts (Brain v2 Phase C, C4, §7.1). A
// malformed segment is skipped, never fatal — the row falls
// back to what parsed.
func parseStrategyDetail(detail string) (variants []string, seed string, budgetUsed, budget int) {
	parts := strings.Split(detail, " · ")
	if len(parts) == 0 || parts[0] == "" {
		return nil, "", 0, 0
	}
	variants = strings.Split(parts[0], "+")
	for _, p := range parts[1:] {
		if s, ok := strings.CutPrefix(p, "seed "); ok {
			seed = s
		}
		if s, ok := strings.CutPrefix(p, "budget "); ok {
			_, _ = fmt.Sscanf(s, "%d/%d", &budgetUsed, &budget)
		}
	}
	return variants, seed, budgetUsed, budget
}

// strategyColumn renders the strategy column for one tool row
// (Brain v2 Phase C, C4, §7.3): "S96+S97 (seed a3f9c21e,
// 1/3)" with a live strategy, the bare outcome for an
// outcome-only entry (no selection event seen), else
// "baseline".
func (m LiveModel) strategyColumn(tool string) string {
	st, ok := m.evStrategy[tool]
	if !ok || len(st.variants) == 0 {
		if ok && st.outcome != "" {
			return st.outcome
		}
		return "baseline"
	}
	return fmt.Sprintf("%s (seed %s, %d/%d)", strings.Join(st.variants, "+"), st.seed, st.budgetUsed, st.budget)
}

// strategyInspectorLine renders the tool inspector's
// strategy: line (Brain v2 Phase C, C4, §7.3): variants +
// seed + budget used/total + history source + outcome (when
// present). No live strategy → the honest baseline line.
func (m LiveModel) strategyInspectorLine(tool string) string {
	st, ok := m.evStrategy[tool]
	if !ok || len(st.variants) == 0 {
		if ok && st.outcome != "" {
			return "strategy: " + st.outcome + " (no live selection recorded)"
		}
		return "strategy: baseline (no strategy selected for this tool)"
	}
	line := fmt.Sprintf("strategy: %s · seed %s · budget %d/%d",
		strings.Join(st.variants, "+"), st.seed, st.budgetUsed, st.budget)
	if st.historySource != "" {
		line += " · history " + st.historySource
	}
	if st.outcome != "" {
		line += " · outcome " + st.outcome
	}
	return line
}

// rebuildStrategyFromAudit rebuilds the live strategy map
// from <dir>/strategy.json (Brain v2 Phase C, C4, §7.2 — the
// "unfreezing re-reads everything" rule). It closes the gap
// an events.jsonl reset leaves: a fresh hunt keeps the
// discover-phase events and drops hunt/validate ones, so a
// strategy_selected event can vanish from the tail while its
// audit record survives. Merge rule: an audit record ADDS a
// tool the map does not have, and fills a validate outcome
// into an entry whose outcome is still pending — it never
// overwrites a live selection (the event stream is fresher
// than the audit trail for tools that are still running).
// The counters are NOT recomputed here: they count selections
// seen this session, and the audit trail can span hunts.
func (m *LiveModel) rebuildStrategyFromAudit() {
	if m.evStrategy == nil {
		m.evStrategy = map[string]strategyState{}
	}
	for _, r := range readStrategyAudit(m.dir) {
		if r.Tool == "" {
			continue
		}
		st, ok := m.evStrategy[r.Tool]
		if !ok {
			var updatedAt time.Time
			if r.RecordedUTC != "" {
				if ts, err := time.Parse(time.RFC3339, r.RecordedUTC); err == nil {
					updatedAt = ts
				}
			}
			outcome := r.Outcome
			if r.ValidateOutcome != "" {
				outcome = r.ValidateOutcome
			}
			m.evStrategy[r.Tool] = strategyState{
				variants: append([]string{}, r.Variants...),
				seed:     r.Seed, budgetUsed: r.BudgetUsed, budget: r.Budget,
				historySource: r.HistorySource, outcome: outcome,
				updatedAt: updatedAt,
			}
			continue
		}
		if st.outcome == "" && r.ValidateOutcome != "" {
			st.outcome = r.ValidateOutcome
			m.evStrategy[r.Tool] = st
		}
	}
}

// formatEvent renders one event as a single log line. Payload
// text is never shown — only its provenance (generator + ref).
func formatEvent(ev events.Event) string {
	ts := ev.Ts.Format("15:04:05")
	switch ev.Type {
	case events.TypePayloadSent:
		return fmt.Sprintf("%s payload_sent %s param=%s %s → %s %d %dms",
			ts, ev.Generator, ev.Param, ev.Ref, ev.URL, ev.Status, ev.Ms)
	case events.TypeRequestSent:
		return fmt.Sprintf("%s request_sent %s %s %d %dms",
			ts, ev.Method, ev.URL, ev.Status, ev.Ms)
	case events.TypeToolStart:
		return fmt.Sprintf("%s tool_start %s %s", ts, toolBase(ev.Item), strings.Join(ev.Argv, " "))
	case events.TypeToolDone:
		exit := -1
		if ev.Exit != nil {
			exit = *ev.Exit
		}
		// Honest progress (3 Dec 2026): the failure reason
		// is part of the verbose stream — the old line
		// dropped ev.Detail, so a tool_done exit=1 hid why.
		line := fmt.Sprintf("%s tool_done %s exit=%d %dms", ts, toolBase(ev.Item), exit, ev.Ms)
		if d := firstLineOf(ev.Detail, 120); d != "" {
			line += " — " + d
		}
		return line
	case events.TypeHunterStart:
		return fmt.Sprintf("%s hunter_start %s", ts, ev.Item)
	case events.TypeHunterDone:
		if ev.Ms > 0 {
			return fmt.Sprintf("%s hunter_done %s — %s (%s) %dms", ts, ev.Item, ev.Detail, ev.Verdict, ev.Ms)
		}
		return fmt.Sprintf("%s hunter_done %s — %s (%s)", ts, ev.Item, ev.Detail, ev.Verdict)
	case events.TypeValidateVerdict:
		if ev.Detail != "" {
			return fmt.Sprintf("%s validate_verdict %s %s — %s", ts, ev.Item, ev.Verdict, ev.Detail)
		}
		return fmt.Sprintf("%s validate_verdict %s %s", ts, ev.Item, ev.Verdict)
	case events.TypeStepHeartbeat:
		return fmt.Sprintf("%s step_heartbeat %s/%s probes=%d — %s", ts, ev.Step, ev.Item, ev.Probes, ev.Detail)
	case events.TypeWAFBypass:
		// Resilience Phase B: one bypass attempt. The payload
		// text is never shown — only the variant id, the
		// signal it produced, and the outcome.
		return fmt.Sprintf("%s waf_bypass %s — %s (status %d)", ts, ev.Item, ev.Detail, ev.Status)
	case events.TypeStrategySelected:
		// Brain v2 Phase C (C4): one engine selection — the
		// variants + seed + budget, never payload text.
		return fmt.Sprintf("%s strategy_selected %s — %s", ts, ev.Item, ev.Detail)
	case events.TypeStrategyOutcome:
		return fmt.Sprintf("%s strategy_outcome %s — %s", ts, ev.Item, ev.Detail)
	case events.TypeCorrelateRule:
		return fmt.Sprintf("%s correlate_rule %s — %s", ts, ev.Rule, ev.Detail)
	case events.TypePhase:
		return fmt.Sprintf("%s phase %s/%s %s — %s", ts, ev.Step, ev.Item, ev.Verdict, ev.Detail)
	default:
		return fmt.Sprintf("%s %s %s", ts, ev.Type, ev.Item)
	}
}

// EventLines renders the last n events, oldest first, at the
// current V0-V3 level: V0 summary counts only, V1 human
// one-sentence deduped stream, V2 request/payload lines,
// V3 raw machine lines (argv/hashes/seeds). Payload text
// never appears at any level (formatEvent shows generator +
// ref + URL only) and secrets are redacted by the shell
// verbose filter contract.
func (m LiveModel) EventLines(n int) []string {
	// Filter chips first (which events), V0-V3 second (how
	// they render). The window applies to the FILTERED stream
	// so a rare 429 is not pushed out by unfiltered noise.
	evs := FilterEvents(m.events, m.VerboseFilter())
	if len(evs) > n {
		evs = evs[len(evs)-n:]
	}
	if m.VerboseFilter() != VerboseFilterAll && len(evs) == 0 &&
		m.effectiveVerboseLevel() != VerboseV0 {
		return []string{"  filter " + string(m.VerboseFilter()) +
			" — no matching events yet (f cycles all/hunter/tool/errors/429)"}
	}
	switch m.effectiveVerboseLevel() {
	case VerboseV0:
		return []string{
			fmt.Sprintf("  V0 summary — phase %s · %d events (filter %s: %d) · %d reqs · %d payloads",
				m.latestStep(), len(m.events), m.VerboseFilter(), len(evs), m.evReq, m.evPay),
			fmt.Sprintf("  candidates %d · confirmed %d · rejected %d (v for V1 events)",
				m.sum.Candidates, m.sum.Confirmed, m.sum.Rejected),
		}
	case VerboseV1:
		if len(evs) == 0 {
			return []string{"  no events yet — stream appears as the scan runs (v for V2 requests)"}
		}
		return dedupeHumanLines(evs)
	case VerboseV2:
		var out []string
		for _, ev := range evs {
			if ev.Type == events.TypeRequestSent || ev.Type == events.TypePayloadSent {
				out = append(out, "  "+RedactVerboseLine(formatEvent(ev)))
			}
		}
		if len(out) == 0 {
			return []string{"  V2 requests — no request/payload events yet (v for V3 raw)"}
		}
		return out
	default: // V3 raw
		out := make([]string, 0, len(evs))
		for _, ev := range evs {
			out = append(out, "  "+RedactVerboseLine(formatEvent(ev)))
		}
		return out
	}
}

func (m LiveModel) Init() tea.Cmd {
	// Plan/82 #2: the AI probe feeds the aiLine/AIProbeMsg path —
	// without it the live screen's AI banner is dead.
	// Phase 2 adds the 100ms debounced-render tick and the
	// stopwatch start; the spinner tick is the one shared tick
	// for the NOW strip and every running row.
	return tea.Batch(m.spin.Tick, tickCmd(), pollCmd(), m.stopwatch.Start(), ProbeAICmd(), animTickCmd())
}

// checkDone is idempotent. ROOT CAUSE of the finished-screen
// busy loop (~35% of one core for hours, 23 Dec deep audit):
// the host sends ONE value on doneCh and never closes it
// (cmd_tui.go runScanGuarded), so the first tick branch to
// fire consumed it, set finished and stopped re-arming -
// but every OTHER pending loop (100ms tick, 500ms poll,
// spinner, anim) then saw an empty, open channel, read
// "not done" forever and kept re-arming at full rate, each
// tick forcing a full View render. Once finished, checkDone
// must keep answering done so every loop stops.
func (m LiveModel) checkDone() (bool, error) {
	if m.finished {
		return true, m.runErr
	}
	if m.doneCh == nil {
		return false, nil
	}
	select {
	case err, ok := <-m.doneCh:
		if !ok {
			return true, nil
		}
		return true, err
	default:
		return false, nil
	}
}

// --- plan/86 drill-down navigation ---
//
// The breadcrumb stack tracks list → inspector → finding detail,
// e.g. hunt > H13 > EV-H13-001 and tools > nuclei >
// EV-NUCLEI-001. Esc pops one level; at the findings table Esc
// does nothing. The center panel's viewMode always matches the
// last crumb.

func (m *LiveModel) navHome() {
	m.detailScroll = 0
	m.viewMode = modeFindings
	m.crumbs = []string{"live"}
	m.inspectorHunter, m.inspectorTool, m.detailID = "", "", ""
}

func (m *LiveModel) navHunter(id string) {
	m.detailScroll = 0
	m.inspectorHunter = id
	m.viewMode = modeHunter
	m.crumbs = []string{"hunt", id}
}

func (m *LiveModel) navTool(name string) {
	m.detailScroll = 0
	m.inspectorTool = name
	m.viewMode = modeTool
	m.crumbs = []string{"tools", name}
}

func (m *LiveModel) navFinding(id string) {
	prior := m.viewMode
	m.detailID = id
	m.viewMode = modeFinding
	// The detail scroll resets on every finding switch — a
	// stale offset from a longer finding would show a blank or
	// half page here.
	m.detailScroll = 0
	switch prior {
	case modeHunter, modeTool:
		// From an inspector: keep root + inspector, set the
		// finding segment. Guarded: crumbs can be shorter
		// than 2 (e.g. a fresh model), and crumbs[:2] on a
		// 1-element slice panics.
		if len(m.crumbs) >= 2 {
			m.crumbs = append(m.crumbs[:2], id)
		} else {
			m.crumbs = []string{"findings", id}
		}
	case modeFinding:
		// Switching findings while already at a detail: keep the
		// path, replace the finding segment.
		if len(m.crumbs) == 3 {
			m.crumbs[2] = id
		} else {
			m.crumbs = []string{"findings", id}
		}
	default:
		m.crumbs = []string{"findings", id}
	}
}

// goBack pops one breadcrumb level: finding detail → its
// inspector (or the table), inspector/board → the findings
// table, table → nowhere.
func (m *LiveModel) goBack() {
	switch m.viewMode {
	case modeFinding:
		if len(m.crumbs) >= 3 {
			m.crumbs = m.crumbs[:2]
			if m.crumbs[0] == "hunt" {
				m.viewMode = modeHunter
				m.syncHunterInspector()
			} else {
				m.viewMode = modeTool
				m.syncToolInspector()
			}
		} else {
			m.navHome()
		}
	case modeHunter, modeTool, modeBrain, modeLog, modeFlow:
		m.navHome()
	default:
		// Already home: esc is a named note, never silent
		// (NEXT151 dead/silent audit).
		m.lastAction = "esc: already at live home — q detach, ctrl+c stop, ? help"
	}
}

// syncHunterInspector re-syncs the open hunter inspector to the
// current hunter selection (after Esc back from a finding, or
// after ↑↓ moved the selection under it).
func (m *LiveModel) syncHunterInspector() {
	rows := m.hunterRows()
	if len(rows) == 0 {
		return
	}
	m.hunterSel = clampSel(m.hunterSel, len(rows))
	m.inspectorHunter = rows[m.hunterSel].id
	m.crumbs = []string{"hunt", m.inspectorHunter}
}

// syncToolInspector is syncHunterInspector for tools.
func (m *LiveModel) syncToolInspector() {
	items := m.toolRowItems()
	if len(items) == 0 {
		return
	}
	m.toolSel = clampSel(m.toolSel, len(items))
	m.inspectorTool = items[m.toolSel].name
	m.crumbs = []string{"tools", m.inspectorTool}
}

// clampSelections keeps every selection inside its current list
// after a poll refresh changed the row counts.
func (m *LiveModel) clampSelections() {
	m.hunterSel = clampSel(m.hunterSel, len(m.hunterRows()))
	m.toolSel = clampSel(m.toolSel, len(m.toolRowItems()))
	m.findingSel = clampSel(m.findingSel, len(dashboardItems(m.sum)))
	m.logSel = clampSel(m.logSel, len(m.logViewLines()))
}

// moveSelection moves the selection of the focused section; when
// an inspector is open the open inspector follows the selection
// (the left rail stays the navigator while the center shows the
// inspector).
func (m *LiveModel) moveSelection(d int) {
	before := [5]int{m.flowSel, m.toolSel, m.hunterSel, m.findingSel, m.logSel}
	defer func() {
		// Clamped/empty selection moves were silent
		// (NEXT19 live: down on finished/results).
		if before == [5]int{m.flowSel, m.toolSel, m.hunterSel, m.findingSel, m.logSel} {
			if d < 0 {
				m.lastAction = "already at the top row here — down moves, tab next panel, ? help"
			} else {
				m.lastAction = "already at the bottom row here — up moves, tab next panel, ? help"
			}
		}
	}()
	if m.viewMode == modeFlow {
		// Flow nodes are keyboard-reachable: up/down moves the
		// node selection, enter opens that phase (below).
		m.flowSel = clampSel(m.flowSel+d, len(phaseNames))
		return
	}
	switch focusSections[m.focus] {
	case "tools":
		m.toolSel = clampSel(m.toolSel+d, len(m.toolRowItems()))
		if m.viewMode == modeTool {
			m.syncToolInspector()
		}
	case "hunters":
		m.hunterSel = clampSel(m.hunterSel+d, len(m.hunterRows()))
		if m.viewMode == modeHunter {
			m.syncHunterInspector()
		}
	case "findings":
		m.findingSel = clampSel(m.findingSel+d, len(dashboardItems(m.sum)))
		if m.viewMode == modeFinding {
			items := dashboardItems(m.sum)
			if len(items) > 0 {
				fi, _ := items[m.findingSel].(findingItem)
				m.detailID = fi.c.ID
				if len(m.crumbs) == 3 {
					m.crumbs[2] = m.detailID
				} else if len(m.crumbs) == 2 {
					m.crumbs[1] = m.detailID
				}
			}
		}
	case "log":
		// Resilience Phase C (C2, §2.5): ↑/↓ in the log view
		// move the log selection (Enter opens its detail).
		if m.viewMode == modeLog {
			m.logSel = clampSel(m.logSel+d, len(m.logViewLines()))
		}
	}
}

// activateFocused drills into the focused section's selection:
// a tool row → tool inspector, a hunter row → hunter inspector,
// a finding row → finding detail, brain/log → their board views.
func (m *LiveModel) activateFocused() {
	if m.viewMode == modeFlow {
		m.flowSel = clampSel(m.flowSel, len(phaseNames))
		m.openPhaseDialog(m.flowSel)
		return
	}
	switch focusSections[m.focus] {
	case "tools":
		if items := m.toolRowItems(); len(items) > 0 {
			m.toolSel = clampSel(m.toolSel, len(items))
			m.navTool(items[m.toolSel].name)
		}
	case "hunters":
		if rows := m.hunterRows(); len(rows) > 0 {
			m.hunterSel = clampSel(m.hunterSel, len(rows))
			m.navHunter(rows[m.hunterSel].id)
		}
	case "findings":
		if items := dashboardItems(m.sum); len(items) > 0 {
			m.findingSel = clampSel(m.findingSel, len(items))
			fi, _ := items[m.findingSel].(findingItem)
			m.navFinding(fi.c.ID)
		}
	case "brain":
		m.viewMode = modeBrain
		m.crumbs = []string{"brain"}
	case "log":
		// Resilience Phase C (C2, §2.5): Enter in the log
		// view opens the selected line's detail (request /
		// WAF / stuck / finding); Enter from elsewhere opens
		// the log view itself.
		if m.viewMode == modeLog {
			m.openLogViewDetail()
			return
		}
		m.viewMode = modeLog
		m.crumbs = []string{"log"}
	}
}

// focusedPanel is which of the four visible panels carries the
// green bold border: while drilled in, the center owns it.
func (m LiveModel) focusedPanel() string {
	if m.viewMode != modeFindings {
		return "center"
	}
	switch focusSections[m.focus] {
	case "tools", "hunters":
		return "left"
	case "findings":
		return "center"
	case "brain":
		return "right"
	default: // log
		return "live"
	}
}

func indexOf(list []string, want string) int {
	for i, v := range list {
		if v == want {
			return i
		}
	}
	return 0
}

// --- NOW strip data (plan/86 §2, Phase 1: existing state only) ---

// hunterName renders a hunter id as "H13 Cache Hunter" when the
// registry knows it, else the raw id.
func (m LiveModel) hunterName(id string) string {
	for _, b := range m.hunterReg {
		if b.ID == id || b.Slug == id || b.Module == id {
			return b.ID + " " + b.Name
		}
	}
	return id
}

// currentHunter is the NOW strip's hunter segment: a running
// hunter first (sorted, so the strip is stable), else the latest
// hunter to finish, else "".
func (m LiveModel) currentHunter() string {
	var ids []string
	for id := range m.evHunterStart {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	if len(ids) > 0 {
		return m.hunterName(ids[0]) + " … probing"
	}
	for i := len(m.events) - 1; i >= 0; i-- {
		if m.events[i].Type == events.TypeHunterDone {
			return m.hunterName(m.events[i].Item) + " … done"
		}
	}
	return ""
}

// currentTool is the NOW strip's tool segment: a running tool
// first (sorted), else the latest finished tool, else "".
func (m LiveModel) currentTool() string {
	var names []string
	for name := range m.evRun {
		names = append(names, name)
	}
	sort.Strings(names)
	if len(names) > 0 {
		return names[0] + " … running"
	}
	if len(m.evTools) > 0 {
		td := m.evTools[len(m.evTools)-1]
		return fmt.Sprintf("%s … done %dms", td.name, td.ms)
	}
	return ""
}

// lastRequestURL is the latest URL any request/payload event
// touched, "" when the event stream has none yet.
func (m LiveModel) lastRequestURL() string {
	for i := len(m.events) - 1; i >= 0; i-- {
		ev := m.events[i]
		if (ev.Type == events.TypeRequestSent || ev.Type == events.TypePayloadSent) && ev.URL != "" {
			return ev.URL
		}
	}
	return ""
}

// elapsedStr is the run elapsed time from the bubbles
// stopwatch (brief §4): started when the program starts, stopped
// when the run finishes. "00:00" before the first tick.
func (m LiveModel) elapsedStr() string {
	return formatElapsed(m.stopwatch.Elapsed())
}

// formatElapsed renders a duration as mm:ss.
func formatElapsed(d time.Duration) string {
	total := int(d.Seconds())
	return fmt.Sprintf("%02d:%02d", total/60, total%60)
}

// --- phases / tools / hunters (existing state) ---

// phaseState renders one pipeline phase from the files seen so
// far. States are honest: done (artifact exists), running (the
// latest checkpoint names it), queued (nothing yet). Counts are
// shown instead of any percent — see honest_progress.go (3 Dec
// 2026): the old phase bar rendered a done-phases percent that
// read as work done.
func (m LiveModel) phaseState(name string, done bool, running bool) string {
	switch {
	case done:
		return "✓ " + name
	case running:
		return "● " + name + " (running)"
	default:
		return "○ " + name + " (queued)"
	}
}

func (m LiveModel) latestStep() string {
	if len(m.sum.Checkpoints) == 0 {
		return ""
	}
	return m.sum.Checkpoints[len(m.sum.Checkpoints)-1].Step
}

// stepDone reports whether any checkpoint event records step as
// done — the scan's own record that the phase ran, even when its
// counts are zero (a validate that confirmed nothing still ran).
func (m LiveModel) stepDone(step string) bool {
	for _, ev := range m.sum.Checkpoints {
		if ev.Step == step && ev.Status == "done" {
			return true
		}
	}
	return false
}

// phaseDoneFlags is the done-ness of each pipeline phase, in
// order discover, live hosts, endpoints, fingerprint, hunt,
// validate, report. One function feeds both the checklist and
// the progress bar, so the two can never disagree. A done
// checkpoint is the phase's own record it ran — counts alone
// lie: a hunt with 0 candidates, or a validate that confirmed 0
// (its findings demoted as labelled candidates), would
// otherwise read "(queued)" after finishing.
// phaseStatuses is the per-phase truth array (fixwave lane D
// P1-1): done / running / skipped / failed / unknown, derived
// ONLY from checkpoint records for that phase's own step key.
// Counts (Scanned, Endpoints, Candidates, Confirmed) and a
// reports/ dir existing are detail text, never a done tick:
// inventory alone used to tick 4 of 7 phases. A phase with no
// checkpoint record is "unknown" (no record), never "queued"
// and never done. The phase's LAST checkpoint wins, except an
// earlier done still counts when the last record is some other
// non-terminal status.
func phaseStatuses(s Summary) [7]string {
	var out [7]string
	for i, key := range phaseStepKeys {
		status := "unknown"
		anyDone := false
		for _, ev := range s.Checkpoints {
			if ev.Step != key {
				continue
			}
			switch ev.Status {
			case "done":
				anyDone = true
				status = "done"
			case "running", "skipped", "failed":
				status = ev.Status
			}
		}
		if status == "unknown" && anyDone {
			status = "done"
		}
		if status == "running" && s.RunDead {
			// NEXT24: the process died in this phase; the
			// checkpoint never closed. Interrupted, not live.
			status = "interrupted"
		}
		out[i] = status
	}
	return out
}

func phaseDoneFlags(s Summary, dir string) [7]bool {
	_ = dir // reports/ dir existence is not a done record (P1-1)
	statuses := phaseStatuses(s)
	var flags [7]bool
	for i, st := range statuses {
		flags[i] = st == "done"
	}
	return flags
}

// phaseStatusGlyph is the one glyph vocabulary for a phase
// status everywhere (rail, flow view, pipeline nodes):
// done check, running dot, skipped dash, failed cross,
// unknown question (no record - never a queued circle).
func phaseStatusGlyph(status string) string {
	switch status {
	case "done":
		return "\u2713"
	case "running":
		return "\u25cf"
	case "interrupted":
		return "\u2717"
	case "skipped":
		return "\u2014"
	case "failed":
		return "\u2717"
	default:
		return "?"
	}
}

// phaseProgress is the bubbles/progress bar input: done phases
// of 7. It returns counts ONLY — no percent. The old version
// returned pct = done*100/7, and the bar rendered "57% · 4/7
// phases" while the hunt had not started (inventory.json alone
// marks 4 of 7 phases done — see phaseDoneFlags). A phase-count
// percent is not work. Work-based progress is workProgressLines
// (honest_progress.go).
func (m LiveModel) phaseProgress() (done, total int) {
	flags := phaseDoneFlags(m.sum, m.dir)
	total = len(flags)
	for _, f := range flags {
		if f {
			done++
		}
	}
	return done, total
}

// phaseBarLine renders the phase progress bar + count so the
// whole line fits the left rail (28 cols, 26 inside). The label
// is the count only, never a percent (honest_progress.go). The bar
// width is computed from the label, never the other way round —
// a fixed-width bar overflows the rail and the count gets cut
// ("6/7 phas…"), which is exactly the truncation the brief
// forbids. When the rail is too narrow for any bar, the label
// alone is shown.
func (m LiveModel) phaseBarLine(g layoutGeom, done, total int) string {
	label := phaseBarLabel(done, total)
	if total <= 0 {
		return label
	}
	// Segmented stepper, one glyph per phase with flow arrows:
	// readable at rail width, never a garbled block bar.
	statuses := phaseStatuses(m.sum)
	var glyphs []string
	for _, st := range statuses {
		glyphs = append(glyphs, phaseStatusGlyph(st))
	}
	return strings.Join(glyphs, ">") + " " + label
}

// phaseLinesFor renders one line per scan phase, in pipeline
// order: discover → live hosts → endpoints → fingerprint → hunt →
// validate → report. Shared with the results screen.
// phaseStateLine renders one phase row from its checkpoint
// status only; counts ride as detail text after the status.
func phaseStateLine(name, status string) string {
	switch status {
	case "done":
		return phaseStatusGlyph(status) + " " + name
	case "running", "skipped", "failed", "interrupted":
		return phaseStatusGlyph(status) + " " + name + " (" + status + ")"
	default:
		return phaseStatusGlyph(status) + " " + name + " (no record)"
	}
}

func phaseLinesFor(s Summary, dir string) []string {
	_ = dir
	statuses := phaseStatuses(s)
	return []string{
		phaseStateLine("discover", statuses[0]) + fmt.Sprintf(" — %d endpoint(s)", s.Endpoints),
		phaseStateLine("live hosts", statuses[1]),
		phaseStateLine("endpoints", statuses[2]) + fmt.Sprintf(" — %d endpoint(s)", s.Endpoints),
		phaseStateLine("fingerprint", statuses[3]),
		phaseStateLine("hunt", statuses[4]) + fmt.Sprintf(" — %d candidate(s)", s.Candidates),
		phaseStateLine("validate", statuses[5]) + fmt.Sprintf(" — %d confirmed, %d rejected", s.Confirmed, s.Rejected),
		phaseStateLine("report", statuses[6]),
	}
}

// phaseLinesForWidth abbreviates counts when the rail is
// narrow so phase rows never wrap/truncate mid-word; full
// counts return at wider rails.
func phaseLinesForWidth(s Summary, dir string, innerW int) []string {
	full := phaseLinesFor(s, dir)
	if innerW >= 36 {
		return full
	}
	// Narrow rail: keep discover's endpoint count, abbreviate
	// hunt/validate counts so no phase row wraps.
	statuses := phaseStatuses(s)
	st := phaseStateLine
	discover := st("discover", statuses[0]) + fmt.Sprintf(" — %d endpoint(s)", s.Endpoints)
	if len([]rune(discover)) > innerW {
		discover = st("discover", statuses[0]) + fmt.Sprintf(" %d ep", s.Endpoints)
	}
	return []string{
		discover,
		st("live hosts", statuses[1]),
		st("endpoints", statuses[2]),
		st("fingerprint", statuses[3]),
		st("hunt", statuses[4]) + fmt.Sprintf(" %d cand", s.Candidates),
		st("validate", statuses[5]) + fmt.Sprintf(" %d/%d", s.Confirmed, s.Rejected),
		st("report", statuses[6]),
	}
}

// PhaseLines renders one line per scan phase, in pipeline order.
func (m LiveModel) PhaseLines() []string {
	return phaseLinesFor(m.sum, m.dir)
}

// checkpointToolItems builds tool rows from checkpoints alone
// (old sessions with no events.jsonl): a checkpoint is the scan's
// own record that the tool ran, and a tool with no record simply
// does not appear.
func checkpointToolItems(checkpoints []CheckpointEvent, runDead bool) []toolRow {
	seen := map[string]bool{}
	var items []toolRow
	for i := len(checkpoints) - 1; i >= 0; i-- {
		ev := checkpoints[i]
		key := ev.Step + "/" + ev.Item
		if seen[key] {
			continue
		}
		seen[key] = true
		status := ev.Status
		if status == "running" && runDead {
			status = "interrupted"
		}
		items = append(items, toolRow{name: key, exit: -1, status: status, detail: ev.Detail, skipped: ev.Status == "skipped", checkpoint: true})
	}
	return items
}

// toolRowItems is the tools board: running tools first (sorted),
// then finished newest first — ONLY tools that actually ran.
// Old sessions (no events.jsonl) fall back to the checkpoint
// rows, unchanged.
func (m LiveModel) toolRowItems() []toolRow {
	if len(m.evTools) > 0 || len(m.evRun) > 0 {
		var items []toolRow
		var names []string
		for name := range m.evRun {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			if m.sum.RunDead {
				items = append(items, toolRow{name: name, argv: m.evRun[name], exit: -1, status: "interrupted", detail: fmt.Sprintf("hunt process (pid %d) died mid-run - no tool_done record", m.sum.RunDeadPID), checkpoint: true, strategy: m.strategyColumn(name)})
			} else {
				items = append(items, toolRow{name: name, argv: m.evRun[name], running: true, strategy: m.strategyColumn(name)})
			}
		}
		for i := len(m.evTools) - 1; i >= 0; i-- {
			td := m.evTools[i]
			items = append(items, toolRow{name: td.name, argv: td.argv, exit: td.exit, ms: td.ms, note: td.note, strategy: m.strategyColumn(td.name)})
		}
		return items
	}
	return checkpointToolItems(m.sum.Checkpoints, m.sum.RunDead)
}

// ToolRows renders one line per tool that ran, newest first, max
// 8 — the same strings the old view showed.
func (m LiveModel) ToolRows() []string {
	items := m.toolRowItems()
	if len(items) > 8 {
		items = items[:8]
	}
	rows := make([]string, 0, len(items))
	for _, it := range items {
		rows = append(rows, "  "+toolRowLine(it))
	}
	return rows
}

func truncJoin(argv []string, max int) string {
	s := strings.Join(argv, " ")
	if len(s) > max {
		return s[:max] + "…"
	}
	return s
}

// CurrentURL is the latest URL the scan touched, from the newest
// candidate (redacted — URLs here carry no secrets by
// construction; core.Redact is applied by the writers). Empty
// when nothing has been probed yet.
func (m LiveModel) CurrentURL() string {
	if len(m.sum.CandidatesArr) > 0 {
		return m.sum.CandidatesArr[len(m.sum.CandidatesArr)-1].URL
	}
	if len(m.sum.Findings) > 0 {
		return m.sum.Findings[len(m.sum.Findings)-1].URL
	}
	return ""
}

// LogTail renders the last 10 checkpoint events as the scrolling
// log tail (plan/84: the compact log shows more).
func (m LiveModel) LogTail() []string {
	evs := m.sum.Checkpoints
	start := 0
	if len(evs) > 10 {
		start = len(evs) - 10
	}
	var out []string
	for _, ev := range evs[start:] {
		line := fmt.Sprintf("  %s/%s: %s", ev.Step, ev.Item, ev.Status)
		if ev.Detail != "" {
			line += " — " + ev.Detail
		}
		out = append(out, line)
	}
	return out
}

// hunterCountsLine is the hunters subsection's counts, split
// across short lines so each fits the 28-col rail: done (with
// candidates) / skipped · running / not run.
func (m LiveModel) hunterCountsLine() []string {
	rows := m.hunterRows()
	if len(rows) == 0 {
		return []string{"  no hunter registry found (hunters/brains.json) - events only"}
	}
	done, skipped, running, notrun, withCands := m.hunterStatusCounts()
	runningLabel := "running"
	if m.sum.RunDead {
		runningLabel = "interrupted (pid dead)"
	} else if m.finished {
		// NEXT22: after FINISHED nothing is running; these
		// hunters started but left no final record.
		runningLabel = "no final record"
	}
	return []string{
		// No indent on the first line: the rail is 28 cols (26
		// inside the border), and the full line is exactly 26.
		fmt.Sprintf("%d done (%d with candidates)", done, withCands),
		fmt.Sprintf("  %d skipped · %d %s", skipped, running, runningLabel),
		fmt.Sprintf("  %d not run", notrun),
	}
}

// displayedHunterRows is the window of hunter rows the left rail
// shows (centered on the selection), with the model index of
// each displayed row for click mapping.
func (m LiveModel) displayedHunterRows(max int) ([]string, []int) {
	rows := m.hunterRows()
	start := windowAround(m.hunterSel, len(rows), max)
	end := start + max
	if end > len(rows) {
		end = len(rows)
	}
	var lines []string
	var idx []int
	for i := start; i < end; i++ {
		mark := "  "
		if i == m.hunterSel {
			mark = "▸ "
		}
		lines = append(lines, mark+m.hunterRowLine(rows[i]))
		idx = append(idx, i)
	}
	return lines, idx
}

// displayedToolRows is the window of tool rows the left rail
// shows (centered on the selection), with the model index of
// each displayed row for click mapping.
func (m LiveModel) displayedToolRows(max int) ([]string, []int) {
	items := m.toolRowItems()
	start := windowAround(m.toolSel, len(items), max)
	end := start + max
	if end > len(items) {
		end = len(items)
	}
	var lines []string
	var idx []int
	for i := start; i < end; i++ {
		mark := "  "
		if i == m.toolSel {
			mark = "▸ "
		}
		lines = append(lines, mark+m.liveToolRowLine(items[i]))
		idx = append(idx, i)
	}
	return lines, idx
}

// hunterDoneEvent is the latest hunter_done event matching a
// hunter row (by id, slug or registry module), if any.
func (m LiveModel) hunterDoneEvent(row hunterRow) (events.Event, bool) {
	keys := []string{row.id, row.slug}
	for _, b := range m.hunterReg {
		if b.ID == row.id || b.Slug == row.slug {
			keys = append(keys, b.Module)
		}
	}
	for _, key := range keys {
		if key == "" {
			continue
		}
		if ev, ok := m.evHunter[key]; ok {
			return ev, true
		}
	}
	return events.Event{}, false
}

// hunterStartTime is when a running hunter started, if the event
// stream recorded it.
func (m LiveModel) hunterStartTime(row hunterRow) (time.Time, bool) {
	keys := []string{row.id, row.slug}
	for _, b := range m.hunterReg {
		if b.ID == row.id || b.Slug == row.slug {
			keys = append(keys, b.Module)
		}
	}
	for _, key := range keys {
		if key == "" {
			continue
		}
		if ts, ok := m.evHunterStartTs[key]; ok {
			return ts, true
		}
	}
	return time.Time{}, false
}

// --- per-hunter attribution (plan/86 Phase 2, §4) ---
//
// The event stream carries no hunter field on payload/request
// events, so attribution is by time window: hunters run
// sequentially, and a probe belongs to the hunter whose
// [hunter_start, hunter_done] window contains the probe's
// timestamp (a running hunter's window is open-ended). A probe
// outside every window — before the first hunter, or between
// hunters — stays hunt-wide and is never forced onto a hunter.
// When windows overlap (a re-start without a done), the most
// recently started window wins.

// hunterWindow is one hunter's run window in the event stream,
// by POSITION in the ring buffer (not by timestamp): the log is
// append-only, so file order IS emission order. Timestamps are
// not a safe window key — on Windows the wall clock has coarse
// granularity and JSON strips the monotonic part, so events
// emitted in order can share a timestamp; a time-window then
// attributes a probe to the wrong hunter (or to none),
// non-deterministically across runs (TestPerHunterAttribution
// failed on H01 once and on BC01 the next run for exactly this
// reason). Indices are deterministic. When windows overlap (a
// re-start without a done), the most recently started wins.
type hunterWindow struct {
	key      string // event Item as emitted (id, slug or module)
	startIdx int    // index into m.events of the hunter_start
	endIdx   int    // index of the hunter_done, -1 when still running
	running  bool
}

// hunterWindows rebuilds the run windows from the ring buffer
// (≤500 events, so this is cheap per render).
func (m LiveModel) hunterWindows() []hunterWindow {
	byKey := map[string]int{}
	var wins []hunterWindow
	for i, ev := range m.events {
		switch ev.Type {
		case events.TypeHunterStart:
			if j, ok := byKey[ev.Item]; ok && wins[j].running {
				// Re-start without a done: close the stale
				// window at this start and open a fresh one.
				wins[j].endIdx, wins[j].running = i, false
			}
			byKey[ev.Item] = len(wins)
			wins = append(wins, hunterWindow{key: ev.Item, startIdx: i, endIdx: -1, running: true})
		case events.TypeHunterDone:
			if j, ok := byKey[ev.Item]; ok && wins[j].running {
				wins[j].endIdx, wins[j].running = i, false
			}
		}
	}
	return wins
}

// hunterKeysFor returns every event key a hunter row can appear
// under: its id, slug and registry module.
func (m LiveModel) hunterKeysFor(row hunterRow) map[string]bool {
	keys := map[string]bool{row.id: true, row.slug: true}
	for _, b := range m.hunterReg {
		if b.ID == row.id || b.Slug == row.slug {
			keys[b.Module] = true
		}
	}
	delete(keys, "")
	return keys
}

// attributeEventIdx returns the window key the event at index i
// belongs to, "" when it falls outside every hunter window. The
// window is the run between a hunter_start and its hunter_done
// (or the end of the log while it is still running); the most
// recently started window wins on overlap.
func (m LiveModel) attributeEventIdx(i int) string {
	ev := m.events[i]
	if ev.Type != events.TypePayloadSent && ev.Type != events.TypeRequestSent {
		return ""
	}
	best := ""
	bestStart := -1
	for _, w := range m.hunterWindows() {
		if i < w.startIdx {
			continue
		}
		if !w.running && i > w.endIdx {
			continue
		}
		if best == "" || w.startIdx > bestStart {
			best, bestStart = w.key, w.startIdx
		}
	}
	return best
}

// hunterProbeStats are the live per-hunter probe counts: payloads
// sent, requests sent, and the latest URL this hunter probed.
type hunterProbeStats struct {
	payloads   int
	requests   int
	currentURL string
}

// hunterProbeStatsFor counts the payload/request events
// attributed to one hunter row's window(s).
func (m LiveModel) hunterProbeStatsFor(row hunterRow) hunterProbeStats {
	keys := m.hunterKeysFor(row)
	var st hunterProbeStats
	for i, ev := range m.events {
		key := m.attributeEventIdx(i)
		if key == "" || !keys[key] {
			continue
		}
		switch ev.Type {
		case events.TypePayloadSent:
			st.payloads++
		case events.TypeRequestSent:
			st.requests++
		}
		if ev.URL != "" {
			st.currentURL = ev.URL
		}
	}
	return st
}

// hunterProgressLine is the per-hunter progress row under the
// selected hunter (plan/86 follow-up §4): live progress —
// status, elapsed, per-hunter payloads/requests (attributed by
// time window), candidates so far. A running hunter's candidate
// count comes from the findings files so far; a done hunter's
// from its hunter_done event.
func (m LiveModel) hunterProgressLine(row hunterRow) string {
	st := m.hunterProbeStatsFor(row)
	switch row.status {
	case "running":
		elapsed := "—"
		if ts, ok := m.hunterStartTime(row); ok {
			elapsed = formatElapsed(time.Since(ts))
		}
		cands := len(m.hunterCandidates(row))
		return fmt.Sprintf("    RUNNING · %s · %d payloads · %d reqs · %d cand", elapsed, st.payloads, st.requests, cands)
	case "done":
		ms := ""
		if ev, ok := m.hunterDoneEvent(row); ok && ev.Ms > 0 {
			ms = fmt.Sprintf(" · %dms", ev.Ms)
		}
		return fmt.Sprintf("    DONE%s · %d candidate(s) · %d payloads · %d reqs", ms, row.cands, st.payloads, st.requests)
	case "skipped":
		return "    SKIPPED · " + row.detail
	default:
		return "    QUEUED · not run in this hunt"
	}
}

// hunterCandidates are the findings table rows whose module
// belongs to this hunter (module == slug/id, or prefixed by it).
func (m LiveModel) hunterCandidates(row hunterRow) []findingItem {
	var out []findingItem
	for _, it := range dashboardItems(m.sum) {
		fi, _ := it.(findingItem)
		mod := fi.c.Module
		if mod == row.slug || mod == row.id ||
			strings.HasPrefix(mod, row.slug) || strings.HasPrefix(mod, row.id) {
			out = append(out, fi)
		}
	}
	return out
}

// hunterRowByID finds a hunter row by id (for the inspector).
func (m LiveModel) hunterRowByID(id string) (hunterRow, bool) {
	for _, r := range m.hunterRows() {
		if r.id == id || r.slug == id {
			return r, true
		}
	}
	return hunterRow{}, false
}

// brainTriggered counts the R1–R12 board lines marked triggered.
func (m LiveModel) brainTriggered() int {
	n := 0
	for _, line := range m.brain {
		if strings.HasPrefix(line, "✓ ") {
			n++
		}
	}
	return n
}

func (m LiveModel) sectionHeader(key string) string {
	mark := "  "
	if focusSections[m.focus] == key {
		mark = "▸ "
	}
	switch key {
	case "tools":
		return mark + "tools running / ran:"
	case "hunters":
		return mark + "hunters (every brain):"
	case "findings":
		return mark + "findings:"
	case "brain":
		return mark + "brain:"
	case "log":
		switch lvl := m.effectiveVerboseLevel(); {
		case lvl >= VerboseV2 && len(m.events) > 0:
			return mark + "event stream " + lvl.String() + " (v cycles V0-V3):"
		case lvl == VerboseV0:
			return mark + "log summary V0 (v cycles V0-V3):"
		default:
			return mark + "log tail:"
		}
	default:
		return mark + key
	}
}

// findingRow renders one findings-table row with its §5 chips:
// [CONFIRMED] green bold, [candidate] yellow, [rejected] dim,
// severity in its chip color. The selected row is inverse, never
// color-only — and unchipped, so the inner resets cannot cancel
// the inverse.
func findingRow(fi findingItem, width int, selected bool) string {
	plain := fmt.Sprintf("[%s] [%s] %s — %s", fi.status, fi.c.Severity, fi.c.ID, fi.c.Title)
	plain = truncate(plain, width)
	if selected {
		return selectedStyle.Render(plain)
	}
	line := plain
	if strings.HasPrefix(line, "["+fi.status+"]") {
		line = statusChip(fi.status) + line[len("["+fi.status+"]"):]
	}
	sevTok := "[" + fi.c.Severity + "]"
	if idx := strings.Index(line, sevTok); idx >= 0 {
		line = line[:idx] + severityChip(fi.c.Severity) + line[idx+len(sevTok):]
	}
	return line
}

// --- plan/86 layout: header / crumbs / NOW / 3 columns / tail ---

func (m LiveModel) headerLine() string {
	target := m.sum.Target
	if target == "" {
		target = m.dir
	}
	// Priority-shed header (wave4-C): target/session/elapsed
	// survive at 80 cols; panel keys shed first.
	w := m.width
	if w <= 0 {
		w = defaultWidth
	}
	// Dedupe (re-skin): key hints live ONLY in the footer
	// band; the header carries brand/target/state/elapsed and
	// the V0-V3 chip. Target + elapsed appear here once —
	// the inspector and NOW strip no longer repeat them.
	// The pulse dot already carries LIVE; only terminal
	// states add a word here.
	state := "elapsed " + m.elapsedStr()
	if m.finished {
		state = "DONE · " + state
	} else if m.frozen {
		state = "PAUSED · " + state
	}
	return fitSegments(w, " — ", []string{
		"SHIKARI — target: " + truncateMiddle(target, 34),
		state,
		"session " + filepath.Base(m.dir),
		"[" + m.effectiveVerboseLevel().String() + "]",
	})
}

// nowLine is the NOW strip: one row, always visible (brief §2 —
// the single most important fix for "tools look dead"). Two
// segments when both are running: the current hunter AND the
// current tool, each with the shared MiniDot spinner frame up
// front, plus the exact URL being probed (middle-truncated to
// fit the row, never end-cut past the elapsed timer), payload /
// request counts, and the stopwatch elapsed. A running
// hunter/tool ALWAYS has this visible spinner row.
func (m LiveModel) nowLine(width int) string {
	if m.finished {
		if m.runErr != nil {
			return "scan finished with error: " + m.runErr.Error()
		}
		return "scan finished"
	}
	hunterSeg := m.currentHunter()
	if hunterSeg == "" {
		hunterSeg = "hunter: none yet"
		if width < 110 {
			// Narrow strip: keep the meaning, shed "yet" so
			// the AI/OAST/keys suffix survives at 80 cols.
			hunterSeg = "hunter: none"
		}
	}
	toolSeg := m.currentTool()
	if toolSeg == "" {
		toolSeg = "tool: none yet"
		if width < 110 {
			toolSeg = "tool: none"
		}
	}
	url := m.lastRequestURL()
	if url == "" {
		url = m.CurrentURL()
	}
	if url == "" {
		url = "—"
	}
	phase := m.latestStep()
	if phase == "" {
		phase = "idle"
	}
	// Batch 5 (§7.6): the compact key indicator sits next to
	// the NOW strip, coloured by the worst status. It rides in
	// the SUFFIX (after the elapsed timer), not the prefix, so
	// it is budgeted like the counts: the probed URL absorbs
	// the overflow by middle-truncating. The strip is 120 cols
	// in the test fixtures and the indicator is ~25 cols, so
	// the URL budget can go negative — when it does, the
	// hunter/tool segments shrink to their first word first
	// ("H17", "katana" — their full status lives in the left
	// rail, and the strip keeps its hunter/tool/elapsed/URL
	// assertions). Only when even that leaves no room does the
	// URL drop out, rather than pushing the elapsed timer or
	// the indicator off the strip.
	if width < 140 {
		hunterSeg = nowSegShort(hunterSeg)
		toolSeg = nowSegShort(toolSeg)
	}
	prefix := fmt.Sprintf("%s %s NOW ▸ %s · %s | ", m.animSpinner(hunterSeg+toolSeg), phase, hunterSeg, toolSeg)
	// Suffix segments shed whole (counts/keys first) so
	// AI/OAST/elapsed + a readable URL tail survive at 80.
	// Dedupe: elapsed is in the header, req/payload counts in
	// the dashboard strip — NOW keeps AI/OAST/keys state only.
	keysSeg := stripANSI(m.keysIndicatorLine())
	suffixParts := []string{m.aiCompact(), m.oastCompact(), keysSeg}
	urlLabel := "latest URL probed: "
	if width < 110 {
		urlLabel = "URL: "
	}
	reserveURL := 24
	if url == "—" {
		reserveURL = 4
	}
	suffixBudget := width - lipgloss.Width(prefix) - len(urlLabel) - reserveURL
	if suffixBudget < 20 {
		suffixBudget = 20
	}
	if lipgloss.Width(strings.Join(suffixParts, " · ")) > suffixBudget {
		// Full keys segment would shed whole (keys state
		// vanishes); compact it to the count so it survives
		// narrow strips. Full line stays in sidebar/keys.
		if i := strings.Index(keysSeg, " ok"); i > 0 {
			suffixParts[2] = keysSeg[:i]
		}
	}
	suffix := " | " + fitSegments(suffixBudget, " · ", suffixParts)
	urlW := width - lipgloss.Width(prefix) - len(urlLabel) - lipgloss.Width(suffix)
	if urlW < 10 {
		hunterSeg = nowSegShort(hunterSeg)
		toolSeg = nowSegShort(toolSeg)
		prefix = fmt.Sprintf("%s %s NOW ▸ %s · %s | ", m.animSpinner(hunterSeg+toolSeg), phase, hunterSeg, toolSeg)
		urlW = width - lipgloss.Width(prefix) - len(urlLabel) - lipgloss.Width(suffix)
	}
	if m.gatePaused {
		// Batch 7 gate: the NOW strip freezes with the pause
		// mark — the spinner is replaced, the hunter/tool
		// segments stay as they were when the run paused.
		prefix = "⏸ PAUSED NOW ▸ " + hunterSeg + " · " + toolSeg + " | "
	}
	if m.frozen && !m.gatePaused {
		// Display pause (space): same frozen mark, different
		// word — the scan keeps running, only the display froze.
		prefix = "⏸ FROZEN NOW ▸ " + hunterSeg + " · " + toolSeg + " | "
	}
	if urlW < 10 {
		return prefix + strings.TrimPrefix(suffix, " · ")
	}
	return prefix + urlLabel + truncateMiddle(url, urlW) + suffix
}

// dashboardLine is the hunting dashboard strip: one row under
// the NOW strip with the live pulse of the run — phase progress,
// live counts, request/payload totals, scope status — plus the
// run-state markers (FINISHED, FROZEN, CRASH). It is the strip
// the user asked for when a hunt starts: the whole run at a
// glance, without opening a panel. The scope segment shows "?"
// until scope.yaml loads, rather than a zero that would lie.
func (m LiveModel) dashboardLine(width int) string {
	parts := m.dashboardPartsWidth(width)
	labels := make([]string, len(parts))
	for i, p := range parts {
		labels[i] = p.label
	}
	// Shed whole segments from the right; never cut a count
	// or verdict mid-token (wave4-C truncation defect).
	return fitSegments(width, " · ", labels)
}

// livenessSegment is the Resilience Phase A stuck-detector
// strip: last activity, current step + its elapsed time.
// Empty when no event has been seen yet. A gate pause is a
// WAIT, not a stuck run - it reports the pending card
// instead of the STUCK banner; a display freeze (space)
// never counts as stuck either.
//
// Determinism: the strip never reads the wall clock. The
// last activity is an ABSOLUTE clock time from the event's
// own timestamp, and the step elapsed is lastActivity minus
// stepStarted (both event times), so a headless golden
// replaying fixed fixture timestamps renders the same frame
// on every run. The STUCK banner reads the model's own
// clock (the latest pollMsg tick): with no ticks - as in
// the golden tests - now falls back to lastActivity and
// the banner never fires.
func (m LiveModel) livenessSegment() string {
	if m.gatePaused && m.gateCard != nil {
		return "WAITING gate: " + m.gateCard.Tool + " " + m.gateCard.Operation
	}
	if m.lastActivity.IsZero() {
		return ""
	}
	now := m.now
	if now.IsZero() {
		now = m.lastActivity
	}
	since := now.Sub(m.lastActivity).Round(time.Second)
	seg := fmt.Sprintf("live %s", m.lastActivity.Format("15:04:05"))
	if m.currentStep != "" {
		seg += fmt.Sprintf(" · step %s", m.currentStep)
		if !m.stepStarted.IsZero() {
			seg += fmt.Sprintf(" %s", m.lastActivity.Sub(m.stepStarted).Round(time.Second))
		}
	}
	if !m.finished && !m.frozen && since > time.Minute {
		seg += " · STUCK? (watchdog skips the step at its deadline)"
	}
	return seg
}

// liveTopRows is the number of rendered rows above the body:
// header + crumbs/tabs + NOW + dashboard, plus the paused banner when a
// gate pause is showing. View renders exactly this many rows
// above the body, so click mapping (which reads g.bodyTop)
// stays aligned. The paused banner used to be an uncounted
// extra row (clicks were off by one while paused) — it is
// counted here now.
func (m *LiveModel) liveTopRows() int {
	// Header + crumbs/run-tabs + NOW + dashboard. The run
	// tabs ride the crumbs row (right-aligned) in the shell
	// re-skin — no separate tabs row, so bodyTop stays 4 and
	// every click row below it is unchanged.
	n := 4
	if m.gatePaused && m.gateCard != nil {
		n++
	}
	// NEXT32: install-phase panel rows above the body.
	n += len(m.installPhaseNow().lines(m.width))
	return n
}

// proofHash extracts the first sha256:<64-hex> reference from a
// proof string (every probe candidate's proof carries one by
// construction). "" when the proof carries no sha256 ref.
func proofHash(proof string) string {
	const prefix = "sha256:"
	for i := 0; i+len(prefix)+64 <= len(proof); {
		j := strings.Index(proof[i:], prefix)
		if j < 0 {
			return ""
		}
		start := i + j + len(prefix)
		hex := proof[start : start+64]
		ok := true
		for k := 0; k < 64; k++ {
			c := hex[k]
			if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
				ok = false
				break
			}
		}
		if ok {
			return prefix + strings.ToLower(hex)
		}
		i = start + 1
	}
	return ""
}

// firstWord returns the first whitespace-separated word of s
// (s itself when it is one word or empty). The NOW strip uses
// it to shrink the hunter/tool segments when the key indicator
// crowds the strip — the identifying word survives.
func firstWord(s string) string {
	if f := strings.Fields(s); len(f) > 0 {
		return f[0]
	}
	return s
}

// sidebarBrainLines are the brain subsection of the right
// sidebar: triggered R1–R12 lines first (up to 3); when no rule
// has triggered yet, the first board lines (or, for a
// non-board brain, the first lines) so the panel is never blank.
// Board lines are shown in their compact form — the verdict
// only, without the ": <source>" tail — so the verdict survives
// the 28-col sidebar instead of truncating mid-word.
func (m LiveModel) sidebarBrainLines() []string {
	compactBoard := func(line string) string {
		if strings.HasPrefix(line, "✓ ") || strings.HasPrefix(line, "○ ") {
			if i := strings.Index(line, ": "); i >= 0 {
				return line[:i]
			}
		}
		return line
	}
	hasBoard := false
	for _, line := range m.brain {
		if strings.HasPrefix(line, "✓ ") || strings.HasPrefix(line, "○ ") {
			hasBoard = true
			break
		}
	}
	if !hasBoard {
		lines := append([]string{}, m.brain...)
		if len(lines) > 3 {
			lines = lines[:3]
		}
		if len(lines) == 0 {
			return []string{"○ none triggered yet — R1–R12 armed"}
		}
		return lines
	}
	var triggered []string
	for _, line := range m.brain {
		if strings.HasPrefix(line, "✓ ") {
			triggered = append(triggered, compactBoard(line))
		}
	}
	if len(triggered) > 0 {
		if len(triggered) > 3 {
			triggered = triggered[:3]
		}
		return triggered
	}
	var lines []string
	for _, line := range m.brain {
		lines = append(lines, compactBoard(line))
		if len(lines) >= 3 {
			break
		}
	}
	return lines
}

// payload403 counts payload probes by status: how many of the
// payload_sent events came back 403, out of how many payload
// probes total.
func (m LiveModel) payload403() (blocked, total int) {
	for _, ev := range m.events {
		if ev.Type != events.TypePayloadSent {
			continue
		}
		total++
		if ev.Status == 403 {
			blocked++
		}
	}
	return blocked, total
}

// sessionContent is the right sidebar: target, counts, payloads,
// event counters, latest URL, AI status, brain triggered count,
// a WAF note when probes are being blocked, then the brain
// subsection. Lines are fitted by the panel box; the brain
// section is recorded for click mapping.
func (m LiveModel) sessionContent(g layoutGeom) []string {
	if g.collapseUnfocused && m.focusedPanel() != "right" {
		m.secTop["brain"] = g.bodyTop + m.contentOffset() - 1
		m.secRows["brain"] = 0
		m.secTop["session"] = g.bodyTop + m.contentOffset() - 1
		m.secRows["session"] = 0
		m.secIdx["session"] = nil
		return nil
	}
	s := m.sum
	// Dedupe (re-skin): target lives in the header (clickable
	// there), confirmed/rejected in the dashboard strip. The
	// inspector keeps DETAIL the strip cannot show: the
	// endpoints line with its static-asset gap
	// (honest_progress.go) and params/forms/roles.
	lines := []string{
		endpointsSidebarLine(s),
		fmt.Sprintf("params %d · forms %d · roles %d", s.Params, s.Forms, s.RolesMeasured),
	}
	// Resilience Phase C (C2, §2.3): kinds parallels lines —
	// one click kind per rendered session line (before the
	// brain header); wrapped lines repeat their row's kind.
	kinds := []int{sessionKindEndpoints, sessionKindParams}
	if m.payload.total() > 0 {
		lines = append(lines, fmt.Sprintf("payloads sent: %d", m.payload.total()))
		lines = append(lines, fmt.Sprintf("GET %d · POST %d · WS %d",
			m.payload.ProbesSentGET, m.payload.ProbesSentPOST, m.payload.ProbesSentWS))
		kinds = append(kinds, sessionKindPayloads, sessionKindPayloads)
	} else if m.payload.Mode == "on" {
		// Plan/82 #3: payload mode is ON but no probe has landed
		// yet — never call it "off" while the hunt is running.
		lines = append(lines, "payloads sent: 0")
		lines = append(lines, "mode on — none sent yet")
		kinds = append(kinds, sessionKindPayloads, sessionKindPayloads)
	} else {
		lines = append(lines, "payloads sent: 0")
		lines = append(lines, "mode off — no payloads sent")
		kinds = append(kinds, sessionKindPayloads, sessionKindPayloads)
	}
	if m.evReq > 0 || m.evPay > 0 {
		lines = append(lines, fmt.Sprintf("events: %d requests", m.evReq))
		parts := []string{fmt.Sprintf("payloads: %d", m.evPay)}
		for _, c := range []struct {
			label string
			n     int
		}{{"2xx", m.ev2xx}, {"3xx", m.ev3xx}, {"4xx", m.ev4xx}, {"5xx", m.ev5xx}} {
			if c.n > 0 {
				parts = append(parts, fmt.Sprintf("%s %d", c.label, c.n))
			}
		}
		lines = append(lines, strings.Join(parts, " · "))
		kinds = append(kinds, sessionKindEvents)
	}
	if m.aiLine == "" {
		lines = append(lines, "AI: probing…")
		kinds = append(kinds, sessionKindOther)
	} else {
		// Dedupe: AI state ONCE as inspector detail (the NOW
		// chip is the summary). The old fallback + plain-
		// language restatements said the same thing 3x in
		// this panel alone — aiLine already carries the
		// reason/fallback from the probe.
		lines = append(lines, m.aiLine)
		kinds = append(kinds, sessionKindOther)
	}
	lines = append(lines, fmt.Sprintf("Brain R1–R12: %d triggered", m.brainTriggered()))
	kinds = append(kinds, sessionKindOther)
	// Batch 5 (§7.6): the settings-sidebar entry for the Keys
	// screen — the summary line plus how to open it. The
	// sidebar is 28 cols inside, so the summary wraps (never
	// truncates) via fitLines in panelBox.
	// Honest progress (3 Dec 2026): the verbose keys line
	// — summary plus the store path actually loaded and how
	// many identities are stored there — so a disagreement
	// with `keys list` is visible instead of silent. The
	// compact summary still rides the NOW strip.
	// Resilience Phase C (C2, §1.6/§2.3 R8): the proxy line,
	// only when a pool is configured (quiet-when-zero).
	if m.proxyOK {
		lines = append(lines, proxySidebarLine(m.proxyStats))
		kinds = append(kinds, sessionKindProxy)
	}
	keysWrapped := wrapLine(m.keysVerboseLine(), g.rightW-2)
	lines = append(lines, keysWrapped...)
	for range keysWrapped {
		kinds = append(kinds, sessionKindKeys)
	}
	lines = append(lines, "Keys: k / :keys")
	kinds = append(kinds, sessionKindKeys)
	// F6 (3 Dec 2026): OAST arm state — the host when set,
	// "off" with the way to set it when not.
	// Wave4-C/A coordination: user sees OAST ON/OFF only.
	// The URL is managed (auto-restart); no URL prompt.
	if m.oastURL != "" {
		lines = append(lines, "OAST: ON (managed, auto-restart)")
	} else {
		lines = append(lines, "OAST: OFF (setup --only oast)")
	}
	lines = append(lines, m.chromeBrowseLine())
	kinds = append(kinds, sessionKindOther)
	kinds = append(kinds, sessionKindOther)
	// WAF note (brief §2, honest progress 3 Dec 2026): the
	// text lives in wafSidebarText (honest_progress.go). The
	// count headlines are kept verbatim — existing tests pin
	// them — but the bare "probes blocked" now carries the
	// qualifier it was missing: 4xx alone is not proof of a
	// WAF, and while no payload has been sent the 4xx came
	// from crawling, not from probes. No WAF verdict is ever
	// invented. The line wraps (never truncates): the count,
	// the qualifier and the next step must all stay readable.
	if txt := m.wafSidebarText(); txt != "" {
		wafWrapped := wrapLine(txt, g.rightW-2)
		lines = append(lines, wafWrapped...)
		for range wafWrapped {
			kinds = append(kinds, sessionKindWAF)
		}
	}
	brainIdx := len(lines)
	lines = append(lines, InlineMarkdownLine("**"+m.sectionHeader("brain")+"**"))
	lines = append(lines, m.sidebarBrainLines()...)
	// Lane B: row markdown for session/inspector lines
	// (endpoints/params/payloads/AI/keys/OAST/WAF/brain rows);
	// visible width preserved for the wrap/click mapping.
	for i, ln := range lines {
		if i == brainIdx || strings.Contains(ln, "\x1b") {
			continue
		}
		lines[i] = RowMarkdownLine(ln)
	}
	// Wrap-aware click mapping (wave4-C): panelBox wraps, so
	// kinds/brainIdx must count wrapped rows.
	if g.rightW > 2 {
		wrapped, starts, counts := wrapWithMap(lines, g.rightW-2)
		var newKinds []int
		for i, k := range kinds {
			if i < len(counts) {
				for j := 0; j < counts[i]; j++ {
					newKinds = append(newKinds, k)
				}
			}
		}
		kinds = newKinds
		if brainIdx < len(starts) {
			brainIdx = starts[brainIdx]
		} else {
			brainIdx = len(wrapped)
		}
		lines = wrapped
	}
	maxContent := m.panelMaxContent(g)
	m.setSecTotal("session", len(lines))
	if len(lines) > maxContent && maxContent > 0 {
		// Overflow is labelled, never a silent cut.
		lines = append(lines[:maxContent-1], "  …more below — tab to inspector")
	}
	if brainIdx > len(lines) {
		brainIdx = len(lines)
	}
	if len(kinds) > brainIdx {
		kinds = kinds[:brainIdx]
	}
	// Resilience Phase C (C2, §2.3): the session block is
	// content lines [0, brainIdx) at bodyTop+offset+i — click
	// mapping reads secTop/secRows/secIdx from here.
	m.secTop["session"] = g.bodyTop + m.contentOffset()
	m.secRows["session"] = brainIdx
	m.secIdx["session"] = kinds
	if brainIdx < len(lines) {
		m.secTop["brain"] = g.bodyTop + m.contentOffset() + brainIdx
		m.secRows["brain"] = len(lines) - brainIdx - 1
		if m.secRows["brain"] < 0 {
			m.secRows["brain"] = 0
		}
	}
	return lines
}

// leftRailContent is the left rail: the phase checklist, the
// tools subsection (windowed on the selection) and the hunters
// subsection (counts + windowed rows + the selected hunter's
// progress line). Sections are recorded for click mapping.
func (m LiveModel) leftRailContent(g layoutGeom) []string {
	if g.collapseUnfocused && m.focusedPanel() != "left" {
		m.secTop["tools"] = g.bodyTop + m.contentOffset() - 1
		m.secRows["tools"] = 0
		m.secTop["phases"] = g.bodyTop + m.contentOffset() - 1
		m.secRows["phases"] = 0
		m.secIdx["phases"] = nil
		return nil
	}
	var content []string
	headers := map[string]int{}
	content = append(content, phaseLinesForWidth(m.sum, m.dir, g.leftW-2)...)
	// Phase progress bar (brief §4): the bubbles/progress bar
	// for discover→hunt→validate→report, with the done/total
	// count only — never a percent (honest_progress.go, 3 Dec
	// 2026). Under it, the honest work block (work counts with
	// defined totals) and the next-step line. All three belong
	// to the phases block for click mapping (secIdx 7 opens
	// the phases view).
	done, total := m.phaseProgress()
	content = append(content, m.phaseBarLine(g, done, total))
	workWrapped := 0
	for _, wl := range m.workProgressLines() {
		wrapped := wrapLine(wl, g.leftW-2)
		workWrapped += len(wrapped)
		content = append(content, wrapped...)
	}
	nextWrapped := wrapLine(m.nextStepShort(), g.leftW-2)
	workWrapped += len(nextWrapped)
	content = append(content, nextWrapped...)
	// Dynamic caps (re-skin): tool/hunter rows scale with the
	// actual body height instead of the old fixed 6/4, and
	// overflow gets a labelled "…and N more" line per section
	// (the scrollbar thumb in panelBoxShell shows it too).
	maxContent := m.panelMaxContent(g)
	fixed := len(content) + 1 + 1 + len(m.hunterCountsLine()) + 1 // tools hdr + hunters hdr + counts + progress
	avail := maxContent - fixed
	if avail < 6 {
		avail = 6
	}
	toolTotal := len(m.toolRowItems())
	hunterTotal := len(m.hunterRows())
	toolsCap := avail * 55 / 100
	if toolsCap < 3 {
		toolsCap = 3
	}
	if toolsCap > 12 {
		toolsCap = 12
	}
	if doneH, _, runH, _, _ := m.hunterStatusCounts(); doneH == 0 && runH == 0 {
		// No hunter active yet (discover): finished tools are
		// the live story; give a small tool list its full rows
		// and keep hunters at counts + minimum window.
		if want := toolTotal; want > toolsCap && avail-3 > toolsCap {
			toolsCap = want
			if toolsCap > avail-3 {
				toolsCap = avail - 3
			}
		}
	}
	huntersCap := avail - toolsCap
	if huntersCap < 3 {
		huntersCap = 3
	}
	if huntersCap > 10 {
		huntersCap = 10
	}
	headers["tools"] = len(content)
	content = append(content, m.sectionHeader("tools"))
	toolLines, toolIdx := m.displayedToolRows(toolsCap)
	content = append(content, toolLines...)
	toolMoreLines := 0
	if toolTotal > len(toolLines) {
		content = append(content, fmt.Sprintf("  …and %d more tools ↑↓", toolTotal-len(toolLines)))
		toolMoreLines = 1
	}
	// Selected-tool meaning: the plain-language exit
	// explanation for a failed tool (exitMeaning), under its
	// row — the rail's bare "exit=1" explains nothing. The
	// lines are annotations, not rows: toolMeaningLines is
	// subtracted from the tools block's row count below so
	// click mapping stays exact.
	toolMeaningLines := 0
	if items := m.toolRowItems(); len(items) > 0 {
		sel := clampSel(m.toolSel, len(items))
		if it := items[sel]; !it.running && !it.checkpoint && it.exit != 0 {
			wrapped := wrapLine("  ↳ "+exitMeaning(it), g.leftW-2)
			toolMeaningLines = len(wrapped)
			content = append(content, wrapped...)
		}
	}
	headers["hunters"] = len(content)
	content = append(content, m.sectionHeader("hunters"))
	content = append(content, m.hunterCountsLine()...)
	hunterLines, hunterIdx := m.displayedHunterRows(huntersCap)
	content = append(content, hunterLines...)
	if hunterTotal > len(hunterLines) {
		content = append(content, fmt.Sprintf("  …and %d more hunters ↑↓", hunterTotal-len(hunterLines)))
	}
	if rows := m.hunterRows(); len(rows) > 0 {
		sel := clampSel(m.hunterSel, len(rows))
		content = append(content, m.hunterProgressLine(rows[sel]))
	}
	// Lane B: row markdown emphasis for phase/tool/hunter
	// rows and section headers. Visible width is preserved,
	// so wrap counts and click mapping below are unchanged.
	// The phase bar (content[7]) and already-styled lines
	// (failed-tool red) stay as they are.
	for i, ln := range content {
		if i == len(m.PhaseLines()) || strings.Contains(ln, "\x1b") {
			continue
		}
		if i == headers["tools"] || i == headers["hunters"] {
			content[i] = InlineMarkdownLine("**" + ln + "**")
			continue
		}
		content[i] = RowMarkdownLine(ln)
	}
	// Wrap-aware click mapping (wave4-C).
	{
		wrapped, starts, counts := wrapWithMap(content, g.leftW-2)
		expand := func(idx []int, firstLine int) []int {
			var out []int
			for i, v := range idx {
				n := 1
				if firstLine+i < len(counts) {
					n = counts[firstLine+i]
				}
				for j := 0; j < n; j++ {
					out = append(out, v)
				}
			}
			return out
		}
		if pos, ok := headers["tools"]; ok && pos < len(starts) {
			toolIdx = expand(toolIdx, pos+1)
		}
		if pos, ok := headers["hunters"]; ok && pos < len(starts) {
			// hunter rows follow header + counts lines
			hunterIdx = expand(hunterIdx, pos+1+len(m.hunterCountsLine()))
		}
		for k, pos := range headers {
			if pos < len(starts) {
				headers[k] = starts[pos]
			}
		}
		workWrapped = 0
		if pos, ok := headers["tools"]; ok {
			workWrapped = pos - (len(m.PhaseLines()) + 1)
			if workWrapped < 0 {
				workWrapped = 0
			}
		}
		content = wrapped
	}
	m.setSecTotal("left", len(content))
	if len(content) > maxContent && maxContent > 0 {
		content = append(content[:maxContent-1], "  …more below — ↑↓ / tab to scroll")
	}
	base := g.bodyTop + m.contentOffset()
	// Resilience Phase C (C2, §2.3 P1–P8): the phases block
	// is content[0..8+workWrapped) — the 7 PhaseLines rows
	// plus the progress bar plus the work/next lines — at
	// base+i. secIdx holds the phase index per row (7 = the
	// bar and the work/next lines → phases view). Truncation
	// cuts the block with the content: a cut row is not
	// rendered and not clickable.
	phaseRows := len(m.PhaseLines()) + 1 + workWrapped
	if phaseRows > len(content) {
		phaseRows = len(content)
	}
	if phaseRows < 0 {
		phaseRows = 0
	}
	m.secTop["phases"] = base
	m.secRows["phases"] = phaseRows
	phaseIdx := make([]int, phaseRows)
	for i := range phaseIdx {
		if i < len(m.PhaseLines()) {
			phaseIdx[i] = i
		} else {
			// Bar + work/next lines: the phases view.
			phaseIdx[i] = len(m.PhaseLines())
		}
	}
	m.secIdx["phases"] = phaseIdx
	if pos, ok := headers["tools"]; ok && pos < len(content) {
		m.secTop["tools"] = base + pos
		rows := len(content) - pos - 1 - toolMeaningLines - toolMoreLines
		if next, ok := headers["hunters"]; ok && next < len(content) {
			rows = next - pos - 1 - toolMeaningLines - toolMoreLines
		}
		if rows < 0 {
			rows = 0
		}
		m.secRows["tools"] = rows
		if rows > len(toolIdx) {
			rows = len(toolIdx)
		}
		m.secIdx["tools"] = toolIdx[:rows]
	}
	if pos, ok := headers["hunters"]; ok && pos < len(content) {
		m.secTop["hunters"] = base + pos
		rows := len(content) - pos - 1
		if rows < 0 {
			rows = 0
		}
		m.secRows["hunters"] = rows
		m.secIdx["hunters"] = hunterIdx
	}
	return content
}

// centerContent renders the center MAIN panel for the current
// view mode. It returns the panel title, whether the panel is
// focused, and the content lines (after the title).
func (m LiveModel) centerContent(g layoutGeom) (string, bool, []string) {
	focused := m.focusedPanel() == "center"
	maxContent := m.panelMaxContent(g)
	// Phase 4+5 overlays: the command palette and jump mode
	// replace the center content while they are open. Help is
	// no longer a center overlay — it is a dialog on the
	// Batch-4 stack (help_dialog.go), rendered over the base
	// view in View().
	if m.showPalette {
		return m.paletteCenter(g, maxContent)
	}
	if m.jumpMode {
		var lines []string
		lines = append(lines, InlineMarkdownLine("**jump** — press a letter to jump to a section:"))
		for _, jt := range jumpTargets() {
			lines = append(lines, "  "+InlineMarkdownLine("`"+jt.key+"` — "+jt.section))
		}
		lines = append(lines, "esc — cancel")
		if len(lines) > maxContent {
			lines = lines[:maxContent]
		}
		return "jump", focused, lines
	}
	if g.collapseUnfocused && !focused {
		m.secTop["findings"] = g.bodyTop + m.contentOffset() - 1
		m.secRows["findings"] = 0
		// NEXT21 80x24: the collapsed MAIN findings panel
		// was a completely empty box - finished outcome
		// and next step invisible until tab. Collapsed
		// means summary, never blank.
		lines := []string{
			fmt.Sprintf("confirmed %d · candidates %d · rejected %d · endpoints %d",
				m.sum.Confirmed, m.sum.CandidatesUnconfirmed, m.sum.Rejected, m.sum.Endpoints),
		}
		if m.finished && m.runErr != nil {
			lines = append(lines, "HUNT FINISHED WITH ERROR - see strip above; q = results, R = report")
		} else if m.finished {
			lines = append(lines, "HUNT FINISHED - q = results dashboard, R = report bundle")
		} else {
			lines = append(lines, "hunt running - findings land here")
		}
		lines = append(lines, "tab to focus this panel for the full findings list")
		return m.sectionHeader("findings"), focused, lines
	}
	switch m.viewMode {
	case modeHunter:
		return m.hunterCenter(g, maxContent)
	case modeTool:
		return m.toolCenter(g, maxContent)
	case modeFinding:
		return m.findingCenter(g, maxContent)
	case modeBrain:
		// Brain centre is markdown (lane B): ai-draft.md /
		// correlation.txt rendered through the one component
		// instead of raw plain lines, scrollable like every
		// other centre detail. The sidebar keeps the compact
		// plain board rows (click-mapped, 28 cols).
		md := m.brainMD
		if md == "" {
			md = PlainLinesMarkdown(m.brain)
		}
		lines := MarkdownComponentLines(md, g.centerW-2, SpaceHeadingIndent-1)
		m.setSecTotal("center", len(lines))
		lines, _ = ScrollWindowLines(lines, maxContent, m.detailScroll)
		return m.sectionHeader("brain"), focused, lines
	case modeLog:
		var lines []string
		if lvl := m.effectiveVerboseLevel(); lvl == VerboseV0 || m.VerboseFilter() != VerboseFilterAll || (lvl >= VerboseV2 && len(m.events) > 0) {
			lines = m.EventLines(30)
		} else {
			lines = m.LogTail()
		}
		if m.logMarkdown {
			// Markdown form of the same lines (M toggles
			// back to raw; raw is the evidence default).
			md := LogLinesMarkdown(lines, m.effectiveVerboseLevel().String())
			out := MarkdownComponentLines(md, g.centerW-2, SpaceHeadingIndent-1)
			m.setSecTotal("center", len(out))
			out, _ = ScrollWindowLines(out, maxContent, m.detailScroll)
			return m.sectionHeader("log"), focused, out
		}
		if len(lines) > maxContent {
			lines = lines[len(lines)-maxContent:]
		}
		return m.sectionHeader("log"), focused, lines
	case modeFlow:
		return m.flowCenter(g, maxContent)
	default:
		return m.findingsCenter(g, maxContent)
	}
}

// paletteCenter renders the ctrl+p command palette: the
// filter input on top, then the matching commands with the
// selection marker. Enter runs the selected command.
func (m LiveModel) paletteCenter(g layoutGeom, maxContent int) (string, bool, []string) {
	focused := m.focusedPanel() == "center"
	cmds := m.filteredPalette()
	var lines []string
	lines = append(lines, "command palette — type to filter, enter to run, esc to close")
	lines = append(lines, "> "+m.paletteInput.View())
	if len(cmds) == 0 {
		lines = append(lines, "  no command matches the filter — backspace clears it, esc closes")
	}
	if m.lastAction != "" {
		lines = append(lines, "  — "+m.lastAction)
	}
	for i, c := range cmds {
		marker := "  "
		if i == clampSel(m.paletteSel, len(cmds)) {
			marker = "▸ "
		}
		lines = append(lines, marker+InlineMarkdownLine("**"+c.name+"** — "+mdEscape(c.desc)))
	}
	if len(lines) > maxContent && maxContent > 0 {
		lines = append(lines[:maxContent-1], fmt.Sprintf("  …and %d more — type to filter", len(lines)-maxContent+1))
	}
	return "command palette", focused, lines
}

// filteredPalette is the palette list after the typed filter
// (case-insensitive, matched against name + description).
func (m LiveModel) filteredPalette() []paletteCmd {
	q := strings.ToLower(strings.TrimSpace(m.paletteInput.Value()))
	if q == "" {
		return paletteCommands()
	}
	var out []paletteCmd
	for _, c := range paletteCommands() {
		if strings.Contains(strings.ToLower(c.name+" "+c.desc), q) {
			out = append(out, c)
		}
	}
	return out
}

// findingsCenter is the MAIN findings table: confirmed first,
// then candidates, then rejected — each labelled, never mixed —
// with severity chips, windowed on the selection.
func (m LiveModel) findingsCenter(g layoutGeom, maxContent int) (string, bool, []string) {
	title := m.sectionHeader("findings")
	if m.shellLayout() {
		title = "MAIN · Findings"
	}
	focused := m.focusedPanel() == "center"
	// Hunt-finished summary (2026-11-29): when the run is done
	// the findings table leads with the outcome — counts, crash
	// log path when the scan died, and the next step — instead of
	// leaving the user to guess from the NOW strip. The summary
	// takes its rows off maxContent, and secTop points at the
	// first FINDINGS row (not the panel top) so click mapping
	// stays aligned.
	var head []string
	if m.finished {
		outcome := "scan finished"
		if m.runErr != nil {
			// NEXT21: truncate(...,100) cut the error's
			// next-step mid-word ("then r…") in the findings
			// panel. The markdown head wraps, so carry the
			// full error (capped only against panel flood).
			outcome = "scan finished with error: " + truncate(m.runErr.Error(), 480)
		}
		head = []string{
			"HUNT FINISHED — " + outcome,
			fmt.Sprintf("  endpoints %d · candidates %d unconfirmed · confirmed %d · rejected %d",
				m.sum.Endpoints, m.sum.CandidatesUnconfirmed, m.sum.Confirmed, m.sum.Rejected),
		}
		// NEXT27-FE: unreachable truth on the finished head —
		// a DNS-fail hunt must never read as clean.
		if line := m.sum.NotProbedLine(); line != "" {
			head = append(head, "  ⚠ "+line)
		}
		if m.crashLog != "" {
			head = append(head, "  scan crashed — crash log: "+m.crashLog)
		}
		// P0 lane A: report bundle status is always on the
		// finished head — generating / ready / FAILED + retry
		// key — never a silent missing bundle.
		head = append(head, "  "+m.reportAutoStatusLine())
		head = append(head, "  q for the results dashboard · R report bundle · :export to save export.json")
		// Lane B: the finished head is markdown (heading +
		// counts list); finding rows below stay plain
		// clickable rows, secTop recomputed from the
		// rendered head length so clicks stay aligned.
		head = MarkdownComponentLines(PlainLinesMarkdown(head), g.centerW-2, SpaceHeadingIndent-1)
	}
	m.secTop["findings"] = g.bodyTop + m.contentOffset() - 1 + len(head)
	items := dashboardItems(m.sum)
	if len(items) == 0 {
		m.secRows["findings"] = 0
		m.secIdx["findings"] = nil
		if m.finished {
			lines := append(head, MarkdownComponentLines(
				"> no findings or candidates yet", g.centerW-2, SpaceHeadingIndent-1)...)
			m.setSecTotal("center", len(lines))
			return title, focused, lines
		}
		// Phase-aware empty state (re-skin): the largest pane
		// shows what the current phase is doing with real
		// counts, instead of one line in a tall empty box.
		// Lane B: rendered as markdown, same wording.
		lines := MarkdownComponentLines(PlainLinesMarkdown(m.phaseEmptyLines(g)),
			g.centerW-2, SpaceHeadingIndent-1)
		m.setSecTotal("center", len(lines))
		return title, focused, lines
	}
	maxRows := maxContent - len(head)
	if maxRows < 0 {
		maxRows = 0
	}
	more := 0
	if len(items) > maxRows {
		more = len(items) - maxRows
		if maxRows > 0 {
			maxRows--
			more = len(items) - maxRows
		}
	}
	start := windowAround(m.findingSel, len(items), maxRows)
	end := start + maxRows
	if end > len(items) {
		end = len(items)
	}
	var lines []string
	var idx []int
	innerW := g.centerW - 2
	for i := start; i < end; i++ {
		fi, _ := items[i].(findingItem)
		lines = append(lines, findingRow(fi, innerW, i == m.findingSel))
		idx = append(idx, i)
	}
	if more > 0 {
		lines = append(lines, fmt.Sprintf("  …and %d more — enter/click to open", more))
	}
	m.secRows["findings"] = len(idx)
	m.secIdx["findings"] = idx
	return title, focused, append(head, lines...)
}

// phaseEmptyLines is the phase-aware center empty state:
// recon/crawl/hunt/validate wording from the live phase, real
// surface + traffic counts, who is running now, and the next
// step. Honest zeros only — every number is a live counter.
func (m LiveModel) phaseEmptyLines(g layoutGeom) []string {
	phase := m.latestStep()
	headline := "Hunt live — hunters probing"
	switch phase {
	case "discover", "":
		headline = "Recon live — collecting surface"
	case "live", "endpoints", "fingerprint":
		headline = "Crawl live — mapping endpoints"
	case "hunt":
		headline = "Hunt live — hunters probing"
	case "validate":
		headline = "Validate live — confirming candidates"
	case "report":
		headline = "Report live — assembling results"
	default:
		headline = phase + " live — working"
	}
	lines := []string{
		"● " + headline,
		"  no findings or candidates yet",
		fmt.Sprintf("  endpoints: %d · candidates: %d · confirmed: %d · rejected: %d",
			m.sum.Endpoints, m.sum.Candidates, m.sum.Confirmed, m.sum.Rejected),
		fmt.Sprintf("  params %d · forms %d · roles %d · reqs %d · payloads %d",
			m.sum.Params, m.sum.Forms, m.sum.RolesMeasured, m.evReq, m.evPay),
	}
	// NEXT27-FE: mid-run unreachable warning (threshold in
	// TargetNotAnsweringLine) — know at exchange 20, not 142.
	if line := m.sum.TargetNotAnsweringLine(); line != "" {
		lines = append(lines, "  ⚠ "+line)
	}
	if h, t := m.currentHunter(), m.currentTool(); h != "" || t != "" {
		lines = append(lines, "  now: "+strings.TrimSpace(h+" · "+t))
	}
	if u := m.lastRequestURL(); u != "" {
		lines = append(lines, "  latest URL: "+truncateMiddle(u, g.centerW-16))
	}
	lines = append(lines,
		"  "+m.nextStepShort(),
		"  [space] Pause · [v] verbose "+m.effectiveVerboseLevel().String()+" · footer: Export / Stop hunt",
	)
	return lines
}

// brainFor finds a hunter's registry entry by id or slug.
func (m LiveModel) brainFor(id string) (hunterBrain, bool) {
	for _, b := range m.hunterReg {
		if b.ID == id || b.Slug == id {
			return b, true
		}
	}
	return hunterBrain{}, false
}

// hunterEventLines are the hunter_start/hunter_done lines for
// one hunter, newest last (max 4).
func (m LiveModel) hunterEventLines(id string) []string {
	keys := map[string]bool{id: true}
	if b, ok := m.brainFor(id); ok {
		keys[b.Slug] = true
		keys[b.Module] = true
	}
	var lines []string
	for _, ev := range m.events {
		if (ev.Type == events.TypeHunterStart || ev.Type == events.TypeHunterDone) && keys[ev.Item] {
			lines = append(lines, "  "+formatEvent(ev))
		}
	}
	if len(lines) > 4 {
		lines = lines[len(lines)-4:]
	}
	return lines
}

// validateLines renders the validate verdicts recorded for the
// given candidate ids.
func (m LiveModel) validateLines(ids []string) []string {
	var lines []string
	for _, id := range ids {
		for _, ev := range m.events {
			if ev.Type == events.TypeValidateVerdict && ev.Item == id {
				line := fmt.Sprintf("  %s: %s", id, ev.Verdict)
				if ev.Detail != "" {
					line += " — " + ev.Detail
				}
				lines = append(lines, line)
			}
		}
	}
	return lines
}

// hunterCenter is the hunter inspector (plan/86 follow-up §1):
// the hunter's brain (detector, ceiling, steps, skip reason),
// its live probes, its candidates/findings, payloads sent vs
// total, elapsed, validate status. Ceiling/steps are not recorded
// in the registry, and per-hunter probes are not attributed by
// the event stream yet — both say so instead of inventing
// numbers; Phase 2 wires them.
//
// Lane B: the narrative head/tail render through the one
// markdown component (headings, bold fields, lists); the
// candidate rows between them stay plain clickable finding
// rows, with secTop recomputed from the rendered head length
// and the scroll offset. The whole centre scrolls
// (pgup/pgdn/wheel) instead of truncating below the fold.
func (m LiveModel) hunterCenter(g layoutGeom, maxContent int) (string, bool, []string) {
	row, ok := m.hunterRowByID(m.inspectorHunter)
	title := "▸ hunter: " + m.inspectorHunter
	if !ok {
		return title, true, MarkdownComponentLines(
			"> hunter not in the registry for this run", g.centerW-2, SpaceHeadingIndent-1)
	}
	title = fmt.Sprintf("▸ hunter: %s — %s", row.id, row.name)
	var d mdDoc
	statusLine := fmt.Sprintf("%s · %d candidate(s)", row.status, row.cands)
	if ev, ok := m.hunterDoneEvent(row); ok && ev.Ms > 0 {
		statusLine += fmt.Sprintf(" · %dms", ev.Ms)
	} else if row.status == "running" {
		if ts, ok := m.hunterStartTime(row); ok {
			statusLine += " · " + formatElapsed(time.Since(ts)) + " elapsed"
		}
	}
	d.field("status", statusLine)
	if b, ok := m.brainFor(row.id); ok {
		d.field("brain", fmt.Sprintf("%s · module %s · %s", b.Slug, b.Module, b.Name))
		// Brain detail is exactly what hunters/brains.json
		// records for this hunter — ceiling, CWE, mode,
		// summary, steps, payload generator, detector
		// (validation method/control) and skip reasons. A
		// field the registry does not record stays an honest
		// "not recorded in registry", never invented.
		if b.Ceiling != "" {
			ceiling := b.Ceiling
			if b.CWE != "" {
				ceiling += " · " + b.CWE
			}
			if b.Mode != "" {
				ceiling += " · mode " + b.Mode
			}
			d.field("ceiling", ceiling)
		} else {
			d.field("ceiling", "not recorded in registry")
		}
		if b.Summary != "" {
			d.field("summary", b.Summary)
		}
		if len(b.Steps) > 0 {
			shown := b.Steps
			more := ""
			if len(shown) > 3 {
				shown, more = shown[:3], fmt.Sprintf("…+%d more step(s) in registry", len(b.Steps)-3)
			}
			d.h2(fmt.Sprintf("steps (%d):", len(b.Steps)))
			for i, step := range shown {
				d.b.WriteString(fmt.Sprintf("%d. %s\n", i+1, mdEscape(mdOneLine(step))))
			}
			if more != "" {
				d.item(more)
			}
		} else {
			d.field("steps", "not recorded in registry")
		}
		if b.Validation.Method != "" {
			d.field("detector", b.Validation.Method)
			if b.Validation.Control != "" {
				d.field("control", b.Validation.Control)
			}
		} else {
			d.field("detector", "not recorded in registry")
		}
		gen := "none"
		if b.Payloads.Generator != nil && *b.Payloads.Generator != "" {
			gen = *b.Payloads.Generator
		}
		d.field("payloads", fmt.Sprintf("generator %s · detector wired: %v", gen, b.Payloads.DetectorWired))
		if b.Payloads.Mutation != "" {
			d.field("mutation", b.Payloads.Mutation)
		}
		if len(b.Skips) > 0 {
			d.h2("skips")
			for _, sk := range b.Skips {
				d.field(sk.Code, sk.Reason)
			}
		}
	} else {
		d.field("brain", row.id+" (unregistered — no registry entry)")
		d.field("ceiling", "not recorded in registry")
		d.field("steps", "not recorded in registry")
		d.field("detector", "not recorded in registry")
	}
	d.field("detail", row.detail)
	// Live probes: attributed to this hunter by its run window
	// in the event stream (payload/request events between its
	// hunter_start and hunter_done), with its current URL.
	st := m.hunterProbeStatsFor(row)
	d.h2("live probes")
	for _, ln := range m.hunterEventLines(row.id) {
		d.item(strings.TrimSpace(ln))
	}
	d.field("probes for this hunter", fmt.Sprintf("%d payloads · %d requests", st.payloads, st.requests))
	if st.currentURL != "" {
		d.fieldMD("current URL", mdCodeSpan(st.currentURL))
	} else if row.status == "running" {
		d.field("current URL", "none probed yet")
	}
	d.field("payloads", fmt.Sprintf("%d sent of %d hunt-wide", st.payloads, m.evPay))
	d.h2("candidates")
	cands := m.hunterCandidates(row)
	var candRows []string
	var candIdx []int
	items := dashboardItems(m.sum)
	for _, fi := range cands {
		for gi, it := range items {
			if fj, _ := it.(findingItem); fj.c.ID == fi.c.ID {
				candIdx = append(candIdx, gi)
				break
			}
		}
		candRows = append(candRows, findingRow(fi, g.centerW-2, false))
	}
	if len(candRows) == 0 {
		d.item("none yet")
	}
	lines := MarkdownComponentLines(d.String(), g.centerW-2, SpaceHeadingIndent-1)
	candStart := len(lines)
	lines = append(lines, candRows...)
	var tail mdDoc
	tail.h2("validate")
	ids := make([]string, 0, len(cands))
	for _, fi := range cands {
		ids = append(ids, fi.c.ID)
	}
	if vlines := m.validateLines(ids); len(vlines) > 0 {
		for _, ln := range vlines {
			tail.item(strings.TrimSpace(ln))
		}
	} else {
		tail.item("not validated yet")
	}
	lines = append(lines, MarkdownComponentLines(tail.String(), g.centerW-2, SpaceHeadingIndent-1)...)
	m.setSecTotal("center", len(lines))
	window, offset := ScrollWindowLines(lines, maxContent, m.detailScroll)
	// Click mapping for the candidate rows that survive the
	// scroll window (the hint row is never a candidate row).
	m.secRows["findingRows"] = 0
	m.secIdx["findingRows"] = nil
	hintRow := -1
	if len(lines) > maxContent && offset < len(lines)-maxContent && maxContent > 1 {
		hintRow = maxContent - 1
	}
	for i := range candRows {
		pos := candStart + i - offset
		if pos < 0 || pos >= len(window) || pos == hintRow {
			continue
		}
		if m.secRows["findingRows"] == 0 {
			m.secTop["findingRows"] = g.bodyTop + m.contentOffset() + pos
			m.secIdx["findingRows"] = []int{candIdx[i]}
		} else {
			m.secIdx["findingRows"] = append(m.secIdx["findingRows"], candIdx[i])
		}
		m.secRows["findingRows"]++
	}
	return title, true, window
}

// toolCheckpointLines are the checkpoint lines mentioning a tool
// (max 3) — the only per-tool output the scan records today.
func (m LiveModel) toolCheckpointLines(it toolRow) []string {
	var lines []string
	base := toolBase(it.name)
	for _, ev := range m.sum.Checkpoints {
		key := ev.Step + "/" + ev.Item
		if key == it.name || ev.Item == it.name || ev.Item == base {
			line := fmt.Sprintf("  %s/%s: %s", ev.Step, ev.Item, ev.Status)
			if ev.Detail != "" {
				line += " — " + ev.Detail
			}
			lines = append(lines, line)
		}
		if len(lines) >= 3 {
			break
		}
	}
	return lines
}

// toolRawPath is where a tool's streamed stdout/stderr lives:
// discovery tools stream to <scan>/discovery/raw/<tool>.out,
// katana (run with the scan dir) to <scan>/raw/<tool>.out. ""
// when neither exists yet.
func toolRawPath(dir, name string) string {
	base := toolBase(name)
	if base == "" {
		return ""
	}
	for _, p := range []string{
		filepath.Join(dir, "discovery", "raw", base+".out"),
		filepath.Join(dir, "raw", base+".out"),
	} {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return ""
}

// toolOutputTail reads the last n non-empty lines of a tool's
// streamed output file (nil when the tool has not streamed
// anything yet — an old session, or a tool whose runner never
// wrote a raw file).
func (m LiveModel) toolOutputTail(name string, n int) []string {
	p := toolRawPath(m.dir, name)
	if p == "" {
		return nil
	}
	data, err := os.ReadFile(p)
	if err != nil {
		return nil
	}
	var lines []string
	for _, ln := range strings.Split(string(data), "\n") {
		if strings.TrimSpace(ln) != "" {
			lines = append(lines, "  "+ln)
		}
	}
	if len(lines) > n {
		lines = lines[len(lines)-n:]
	}
	return lines
}

// countTemplates counts the .yaml/.yml files under dir
// (recursively — nuclei templates nest by category).
func countTemplates(dir string) int {
	n := 0
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			return nil
		}
		if !d.IsDir() && (strings.HasSuffix(p, ".yaml") || strings.HasSuffix(p, ".yml")) {
			n++
		}
		return nil
	})
	return n
}

// toolTemplatesLine wires templates/rules loaded (plan/86 Phase
// 2): nuclei's count comes from the resolver
// (external.ResolveTemplatesDir — the same dir nuclei itself
// runs with), cached per model so the dir is walked at most
// once; dalfox and the discovery tools have no template/rule
// set, which the line says instead of inventing a number.
func (m LiveModel) toolTemplatesLine(name string) string {
	base := toolBase(name)
	if m.tplCount == nil {
		m.tplCount = map[string]int{}
	}
	if m.tplDirs == nil {
		m.tplDirs = map[string]string{}
	}
	switch base {
	case "nuclei":
		if n, ok := m.tplCount[base]; ok {
			return fmt.Sprintf("templates/rules loaded: %d templates (%s)", n, m.tplDirs[base])
		}
		dir := external.ResolveTemplatesDir()
		if dir == "" {
			return "templates/rules loaded: nuclei templates dir not found (set $SHIKARI_TEMPLATES_DIR or ship tools/nuclei-templates)"
		}
		n := countTemplates(dir)
		m.tplCount[base] = n
		m.tplDirs[base] = dir
		return fmt.Sprintf("templates/rules loaded: %d templates (%s)", n, dir)
	case "dalfox":
		return "templates/rules loaded: n/a for dalfox — payload-driven XSS prober, no template/rule set"
	default:
		return fmt.Sprintf("templates/rules loaded: n/a for %s — not a template-driven tool", base)
	}
}

// toolFindings maps findings to a tool by their module: nuclei
// findings carry module tools_nuclei, dalfox tools_dalfox, and
// nuclei findings also name their template in the Proof
// ("template: <id>"). Discovery tools (katana, nmap…) feed the
// inventory, not findings, so they map to none — which the
// inspector says, rather than claiming a mapping.
func (m LiveModel) toolFindings(name string) []findingItem {
	base := toolBase(name)
	var out []findingItem
	for _, it := range dashboardItems(m.sum) {
		fi, _ := it.(findingItem)
		mod := fi.c.Module
		if mod == base || mod == "tools_"+base || strings.HasPrefix(mod, base+"_") {
			out = append(out, fi)
			continue
		}
		if base == "nuclei" && strings.Contains(fi.c.Proof, "template: ") {
			out = append(out, fi)
		}
	}
	return out
}

// toolCenter is the tool inspector (plan/86 follow-up §2): exact
// command (argv), live stdout/stderr tail (streamed while the
// tool runs — discovery/runTool writes it line-buffered to
// discovery/raw/<tool>.out), exit code, duration, templates/
// rules loaded, findings mapped to it, skip reason.
//
// Lane B: markdown through the one component — bold fields,
// command and live output as fenced raw blocks (verbatim,
// never reflowed), scrollable instead of truncated.
func (m LiveModel) toolCenter(g layoutGeom, maxContent int) (string, bool, []string) {
	items := m.toolRowItems()
	sel := clampSel(m.toolSel, len(items))
	title := "▸ tool: " + m.inspectorTool
	if len(items) == 0 {
		return title, true, MarkdownComponentLines(
			"> no tool has run yet", g.centerW-2, SpaceHeadingIndent-1)
	}
	it := items[sel]
	var d mdDoc
	if it.checkpoint {
		d.field("status", fmt.Sprintf("%s (checkpoint record)", it.status))
	} else if it.running {
		d.field("status", "RUNNING")
	} else {
		d.field("status", fmt.Sprintf("DONE · exit=%d · %dms", it.exit, it.ms))
	}
	// Honest progress (3 Dec 2026): the plain-language
	// meaning of a non-zero exit — what happened, whether it
	// matters, what to do. A bare exit=1 in the rail explains
	// nothing; the inspector is where the meaning lives.
	if (!it.checkpoint && !it.running && it.exit != 0) || (it.checkpoint && it.status == "failed") {
		d.field("meaning", exitMeaning(it))
	}
	d.h2("command:")
	if len(it.argv) > 0 {
		d.code(strings.Join(it.argv, " "))
	} else if it.checkpoint {
		d.para(it.name + " (checkpoint record — argv not recorded)")
	} else {
		d.para("—")
	}
	// Brain v2 Phase C (C4, §7.3): the strategy line slots
	// in after command and before live output — the
	// inspector is the drill-down for a tool's strategy.
	if key, val, ok := splitField(m.strategyInspectorLine(it.name)); ok {
		d.field(key, val)
	} else {
		d.para(m.strategyInspectorLine(it.name))
	}
	d.h2("live output (stdout/stderr tail):")
	if tail := m.toolOutputTail(it.name, 6); len(tail) > 0 {
		raw := make([]string, len(tail))
		for i, ln := range tail {
			raw[i] = strings.TrimPrefix(ln, "  ")
		}
		d.code(strings.Join(raw, "\n"))
	} else if p := toolRawPath(m.dir, it.name); p != "" {
		d.para("(streaming to " + p + " — no output yet)")
	} else {
		d.para("no output captured for this run yet (streams to discovery/raw/<tool>.out while it runs)")
	}
	if cps := m.toolCheckpointLines(it); len(cps) > 0 {
		d.h2("checkpoints")
		for _, ln := range cps {
			d.item(strings.TrimSpace(ln))
		}
	}
	if key, val, ok := splitField(m.toolTemplatesLine(it.name)); ok {
		d.field(key, val)
	} else {
		d.para(m.toolTemplatesLine(it.name))
	}
	if mapped := m.toolFindings(it.name); len(mapped) > 0 {
		ids := make([]string, 0, len(mapped))
		for _, fi := range mapped {
			ids = append(ids, fi.c.ID)
		}
		shown := ids
		if len(shown) > 3 {
			shown = shown[:3]
		}
		d.field("findings mapped", fmt.Sprintf("%s (%d)", strings.Join(shown, ", "), len(mapped)))
	} else {
		d.field("findings mapped", "none recorded for this run")
	}
	if it.note != "" {
		d.field("note", it.note)
	}
	if it.skipped {
		d.field("skip reason", it.detail)
	} else if it.detail != "" {
		d.field("detail", it.detail)
	}
	lines := MarkdownComponentLines(d.String(), g.centerW-2, SpaceHeadingIndent-1)
	m.setSecTotal("center", len(lines))
	window, _ := ScrollWindowLines(lines, maxContent, m.detailScroll)
	return title, true, window
}

// findingCenter is the finding detail (third drill-down level):
// the same detail the old findings window showed — status,
// module, severity, confidence, owasp, cwe, URL, proof, evidence
// notes.
func (m LiveModel) findingCenter(g layoutGeom, maxContent int) (string, bool, []string) {
	items := dashboardItems(m.sum)
	sel := clampSel(m.findingSel, len(items))
	title := "▸ finding: " + m.detailID
	if len(items) == 0 {
		return title, true, MarkdownComponentLines(
			"> no findings or candidates yet", g.centerW-2, SpaceHeadingIndent-1)
	}
	fi, _ := items[sel].(findingItem)
	c := fi.c
	// Live centre finding detail renders through the one
	// markdown component (lane D): same Glamour renderer,
	// stylesheet and width rule as the inspector. This centre
	// used to be a plain renderer with lines starting at the
	// border (chipka) - headings/bold/code/lists in evidence
	// notes showed raw, so markdown read as missing on the
	// screen watched during a hunt. Indent 3 inside the box
	// lands text at pane x=SpaceHeadingIndent; the component
	// keeps the scale right gutter. Hostile proof/notes stay
	// sanitized inside RenderMarkdown; candidate status stays
	// status-first in FindingMarkdown, never merged.
	innerW := g.centerW - 2
	if innerW < 1 {
		innerW = 1
	}
	md := FindingMarkdownCtx(c.ID, c.Title, fi.status, c.Severity,
		c.Module, c.Confidence, c.OWASP, c.CWE, c.URL, c.Proof,
		EvidenceNotes(m.dir, c.ID), FindingContext{
			Param: c.Param, Context: c.Context, Signals: c.Signals,
			Control: c.Control, Rung: c.Rung,
		})
	lines := MarkdownComponentLines(md, innerW, SpaceHeadingIndent-1)
	m.setSecTotal("center", len(lines))
	// Shared scroll window (lane B): clamped offset, hint row
	// replaces the last row — same behaviour every centre
	// detail now has.
	window, _ := ScrollWindowLines(lines, maxContent, m.detailScroll)
	return title, true, window
}

// logTailLines are the LIVE tail's content lines: the event
// stream in verbose mode, the checkpoint tail in compact mode.
// Payload text never appears — formatEvent shows only the
// generator + ref + URL. Never blank: with nothing yet the tail
// says so.
func (m LiveModel) logTailLines() []string {
	var lines []string
	if lvl := m.effectiveVerboseLevel(); lvl == VerboseV0 || m.VerboseFilter() != VerboseFilterAll || (lvl >= VerboseV2 && len(m.events) > 0) {
		lines = m.EventLines(50)
	} else {
		lines = m.LogTail()
	}
	if len(lines) == 0 {
		return []string{"  no log lines yet — events appear here as the scan runs"}
	}
	return lines
}

// refreshLogViewport re-sets the tail viewport's content after
// new events land. When following (the default), it jumps back
// to the bottom (sticky-bottom, brief §2); when the user
// scrolled up, the offset is kept so new lines do not yank the
// view away. Content is only re-set when it actually changed,
// so a quiet tick never resets the scroll position.
func (m *LiveModel) refreshLogViewport() {
	lines := m.logTailLines()
	joined := strings.Join(lines, "\n")
	if joined == m.logContent {
		return
	}
	m.logContent = joined
	off := m.logViewport.YOffset()
	m.logViewport.SetContentLines(lines)
	if m.logFollow {
		m.logViewport.GotoBottom()
	} else {
		m.logViewport.SetYOffset(off)
	}
}

// liveTailContent is the bottom LIVE tail: the viewport's
// visible rows (3 fit the strip; the whole stream lives in the
// log center view). `G` jumps back to live, scrolling up
// releases follow.
func (m LiveModel) liveTailContent(g layoutGeom) (string, []string) {
	title := m.sectionHeader("log")
	if m.shellLayout() {
		title = "LIVE · " + strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(title), "▸"))
	}
	vp := m.logViewport
	vp.SetWidth(g.width - 2)
	// One tail row is the filter chip row (frame 17); the
	// stream viewport gets the rest. Chip spans are recorded
	// in content coordinates for clickAt (border = x-1).
	vp.SetHeight(tailHeightFor(g.height) - m.contentOffset() - 2)
	chips, spans := verboseFilterChips(m.VerboseFilter())
	if m.filterSpans != nil {
		for k := range m.filterSpans {
			delete(m.filterSpans, k)
		}
		for k, v := range spans {
			m.filterSpans[k] = v
		}
	}
	lines := append([]string{chips},
		strings.Split(strings.TrimRight(vp.View(), "\n"), "\n")...)
	// secTop is the tail title row (border in shell, title
	// line in classic); log lines start one row below it.
	m.secTop["log"] = g.bodyTop + g.bodyH + m.contentOffset() - 1
	m.secRows["log"] = len(lines)
	if m.logContent != "" {
		m.setSecTotal("log", strings.Count(m.logContent, "\n")+1)
	}
	return title, lines
}

// footerLine is the bottom options line: generated from the
// focused panel's real keybindings, never a static footer.
func (m LiveModel) footerLine() string {
	// Batch 4: while a dialog is open the footer says how to
	// close it — the dialog's own footer carries the rest.
	if !m.dialogs.IsEmpty() {
		return "[esc] close dialog"
	}
	// Command mode replaces the options line with the input, so
	// the typed command is always visible while it is open.
	if m.cmdMode {
		return ":" + m.cmdInput.View()
	}
	var parts []string
	if m.viewMode != modeFindings {
		parts = append(parts, "[esc] back")
	}
	if m.mouseOff {
		parts = append(parts, "[mouse: off]")
	}
	switch focusSections[m.focus] {
	case "tools":
		parts = append(parts, "[enter] open tool", "[↑↓] select tool")
	case "hunters":
		parts = append(parts, "[enter] open hunter", "[↑↓] select hunter")
	case "findings":
		parts = append(parts, "[enter] open finding", "[↑↓] select finding")
	case "brain":
		parts = append(parts, "[enter] open brain")
	case "log":
		parts = append(parts, "[enter] open log", "[g/G] top/live")
	}
	pause := "[space] Pause"
	if m.frozen {
		pause = "[space] Resume"
	}
	parts = append(parts, pause, "[?] Help", "[q] Detach", "[k] keys", "[tab] next panel", "[1-4] jump", "[s] sidebar", "[v] verbose "+m.effectiveVerboseLevel().String(), "[f] filter "+string(m.VerboseFilter()))
	w := m.width
	if w <= 0 {
		w = defaultWidth
	}
	return fitSegments(w, " · ", parts)
}

// footerBandLine is the ONE shell footer band (re-skin):
// context action, Pause, Export, Help, Detach, Stop hunt —
// then panel/verbose/keys hints and context buttons
// (Validate/Reject/Copy proof only when actionable, never
// three disabled reasons during a hunt). Every segment
// registers its span (hintSpans / btnSpans) and dispatches
// the exact key/action it names: click/keyboard parity.
// Segments shed whole from the right at narrow widths.
// footerNoteText renders the feedback note inside its footer
// budget. A report-bundle FAILED note used to truncate to
// "— report bundle: FAILED…" at 80 cols: the reason and the
// retry key both shed (NEXT22 named, NEXT23 fix). Compact it
// front-loaded — "— report FAILED: <reason…> · R retry" — with
// the retry suffix reserved before the reason truncates. The
// full reason stays in the finished head + report-auto log.
func footerNoteText(lastAction string, noteW int) string {
	// NEXT24: install-fail note front-loads tool + wajah and
	// reserves the retry suffix (the R-retry suffix below is
	// the report bundle's, wrong for an install failure).
	if strings.HasPrefix(lastAction, "install FAILED — ") {
		// Detail starts "FAIL <tool>: <wajah> · next: ...".
		// Footer keeps tool + wajah front; the exact retry
		// command rides the toast/checkpoint, so the suffix
		// shrinks before the tool name sheds (NEXT24 live:
		// 100 cols split budget rendered "install FAILED:
		// FAI…" -- naam hi gayab).
		detail := strings.TrimPrefix(lastAction, "install FAILED — FAIL ")
		prefix := "— install FAILED "
		suffix := " · retry: tools install --yes"
		if noteW < 64 {
			suffix = " · retry --yes"
		}
		if noteW < 44 {
			suffix = ""
		}
		room := noteW - len([]rune(prefix)) - len([]rune(suffix))
		if room < 4 {
			room = 4
		}
		return prefix + truncateWords(detail, room) + suffix
	}
	if i := strings.Index(lastAction, "FAILED — "); i >= 0 {
		detail := lastAction[i+len("FAILED — "):]
		detail = strings.TrimSuffix(detail, " · press R or [Report] to retry")
		prefix, suffix := "— FAILED: ", " · R retry"
		room := noteW - len([]rune(prefix)) - len([]rune(suffix))
		if room < 4 {
			room = 4
		}
		return prefix + truncateWords(detail, room) + suffix
	}
	return truncateWords("— "+lastAction, noteW)
}

func (m LiveModel) footerBandLine() string {
	for k := range m.hintSpans {
		delete(m.hintSpans, k)
	}
	for k := range m.btnSpans {
		delete(m.btnSpans, k)
	}
	if m.cmdMode {
		return ":" + m.cmdInput.View()
	}
	type seg struct {
		label string
		key   string // hint key, "" for buttons/plain
		btn   string // button label, "" otherwise
	}
	if !m.dialogs.IsEmpty() {
		if m.hintSpans != nil {
			m.hintSpans["esc"] = [2]int{0, len("[esc] close dialog")}
		}
		return "[esc] close dialog"
	}
	enter := "[enter] open"
	switch focusSections[m.focus] {
	case "tools":
		enter = "[enter] open tool"
	case "hunters":
		enter = "[enter] open hunter"
	case "findings":
		enter = "[enter] open finding"
	case "brain":
		enter = "[enter] open brain"
	case "log":
		enter = "[enter] open log"
	}
	pause := "[space] Pause"
	if m.frozen {
		pause = "[space] Resume"
	}
	segs := []seg{}
	// The feedback note goes FIRST, truncated to fit: it used
	// to sit after ~95 cols of hints and the right-shed
	// dropped it whole at 140 cols, so dead-key / mouse /
	// refresh feedback was set but never seen (NEXT19 live
	// on the finished screen: z, m, r, ctrl+k all silent).
	// NEXT22: the note budget reserves the essential
	// [?] Help + [q] Detach (plus enter/space) — at 80 cols
	// note(30)+enter+space+Export filled the band and Help/q
	// shed whole on the finished screen.
	w0 := m.width
	if w0 <= 0 {
		w0 = defaultWidth
	}
	// A FAILED note at narrow width sheds the enter hint
	// (Help/q stay, R retry is in the note) so the reason
	// gets real room instead of "FAILED…" (NEXT23).
	failedNote := strings.Contains(m.lastAction, "FAILED — ") || m.installNote != ""
	shedEnter := failedNote && w0 < 110
	if m.installNote != "" || m.lastAction != "" {
		essential := len("[?] Help") + len("[q] Detach") + 3*3
		if !shedEnter {
			essential += lipgloss.Width(enter)
		}
		if w0 >= 110 {
			essential += lipgloss.Width(pause) + 3
		}
		noteW := w0 - essential - 3
		if noteW < 16 {
			noteW = 16
		}
		if noteW > 96 {
			noteW = 96
		}
		// NEXT24: install-fail segment FIRST and persistent --
		// other feedback (validate/report FAILED, key notes)
		// shares the remaining budget, never overwrites it.
		if m.installNote != "" && m.lastAction != "" {
			installW := noteW * 65 / 100
			segs = append(segs, seg{footerNoteText(m.installNote, installW), "", ""})
			segs = append(segs, seg{footerNoteText(m.lastAction, noteW-installW-3), "", ""})
		} else if m.installNote != "" {
			segs = append(segs, seg{footerNoteText(m.installNote, noteW), "", ""})
		} else {
			segs = append(segs, seg{footerNoteText(m.lastAction, noteW), "", ""})
		}
	}
	if m.viewMode != modeFindings && w0 >= 110 {
		segs = append(segs, seg{"[esc] back", "esc", ""})
	}
	if !shedEnter {
		segs = append(segs, seg{enter, "enter", ""})
	}
	if w0 >= 110 || m.lastAction == "" {
		segs = append(segs, seg{pause, "space", ""})
	}
	segs = append(segs,
		seg{"[?] Help", "?", ""},
		seg{"[q] Detach", "q", ""},
		seg{"[Export]", "", "Export"},
		seg{"[Stop hunt]", "", "Stop hunt"},
	)
	segs = append(segs,
		seg{"[tab] next panel", "tab", ""},
		seg{"[v] verbose " + m.effectiveVerboseLevel().String(), "v", ""},
		seg{"[f] filter " + string(m.VerboseFilter()), "f", ""},
		seg{"[k] keys", "k", ""},
		seg{"[1-4] jump", "1", ""},
		seg{"[ctrl+k] palette", "ctrl+k", ""},
	)
	// Context buttons only when they can act (finished hunt /
	// selected finding); disabled reasons stay in the palette.
	for _, b := range m.footerButtons() {
		if b.action == "export" || b.action == "stop" {
			continue // already in the band
		}
		if b.enabled {
			segs = append(segs, seg{"[" + b.label + "]", "", b.label})
		}
	}
	w := m.width
	if w <= 0 {
		w = defaultWidth
	}
	pal := activePalette()
	var kept []string
	x := 0
	for _, sg := range segs {
		sw := lipgloss.Width(sg.label)
		if x+sw > w && len(kept) > 0 {
			break
		}
		if sg.key != "" && m.hintSpans != nil {
			m.hintSpans[sg.key] = [2]int{x, x + sw}
		}
		if sg.btn != "" && m.btnSpans != nil {
			m.btnSpans[sg.btn] = [2]int{x, x + sw}
		}
		action := "hint:" + sg.key
		if sg.btn != "" {
			action = "btn:" + sg.btn
		}
		switch {
		case sg.key == "" && sg.btn == "":
			kept = append(kept, pal.style(pal.Muted, false).Render(sg.label))
		case m.pressedAction == action:
			kept = append(kept, pal.style(pal.Focus, true).Reverse(true).Render(sg.label))
		case m.hoverAction == action:
			kept = append(kept, pal.style(pal.Focus, true).Underline(true).Render(sg.label))
		default:
			kept = append(kept, pal.style(pal.Muted, false).Render(sg.label))
		}
		x += sw + 3
	}
	return strings.Join(kept, pal.style(pal.Muted, false).Render(" · "))
}

// clickFooterBand dispatches a footer-band click: buttons
// first, then hint keys through the same Update path as the
// keyboard (space goes through dispatchKeymap directly).
func (m *LiveModel) clickFooterBand(x int) tea.Cmd {
	if cmd := m.clickFooterButton(x); cmd != nil {
		return cmd
	}
	// A disabled/absent button span must not swallow a hint.
	for key, span := range m.hintSpans {
		if x >= span[0] && x < span[1] {
			m.pressedAction = "hint:" + key
			if key == "space" {
				cmd, _ := m.dispatchKeymap("space")
				return cmd
			}
			return m.clickFooterHint(x)
		}
	}
	// Button with no cmd (e.g. Export writes a file, returns
	// nil cmd): clickFooterButton already ran it if enabled.
	return nil
}

// View renders the live hunt: header, crumbs/run-tabs, NOW
// strip, dashboard, body (NAV rail | main | INSPECTOR), LIVE
// tail, one footer band. Classic opt-out keeps the old
// two-line footer and in-panel titles.
func (m LiveModel) View() tea.View {
	if m.detaching {
		v := tea.NewView(m.detachFrame())
		v.AltScreen = true
		return v
	}
	for k := range m.secTop {
		delete(m.secTop, k)
	}
	for k := range m.secRows {
		delete(m.secRows, k)
	}
	for k := range m.secIdx {
		delete(m.secIdx, k)
	}
	for k := range m.secTotal {
		delete(m.secTotal, k)
	}
	g := m.liveGeom()
	if g.tooSmall {
		v := tea.NewView(tooSmallView(m.width, m.height))
		v.AltScreen = true
		v.MouseMode = tea.MouseModeCellMotion
		v.ReportFocus = true
		return v
	}
	header := truncate(m.animPulse()+" "+m.headerLine(), g.width)
	// Shell re-skin: run tabs ride the crumbs row, right-
	// aligned — one row, bodyTop unchanged. Classic opt-out
	// keeps the plain crumbs row.
	crumbs := crumbsRow(m.crumbs, g.width)
	if m.shellLayout() {
		tabs := RenderRunTabs(m.runTabs(), g.width)
		avail := g.width - lipgloss.Width(tabs) - SpaceFieldGap
		if avail < 10 {
			avail = 10
		}
		crumbs = padVisible(crumbsRow(m.crumbs, avail), avail) +
			strings.Repeat(" ", SpaceFieldGap) + tabs
	}
	// Batch 5: the NOW strip carries the styled key indicator,
	// so it is cut with the ANSI-aware truncateVisible, not the
	// rune-based truncate — truncate would count the indicator's
	// escape sequences as cells and cut the elapsed timer off.
	now := truncateVisible(m.nowLine(g.width), g.width)
	rows := []string{header, crumbs}
	// Batch 7 gate: the paused banner docks ABOVE the NOW
	// strip. It is not dismissible by esc; only a gate
	// decision clears it.
	if m.gatePaused && m.gateCard != nil {
		rows = append(rows, RenderPausedBanner(g.width, *m.gateCard, m.gateAllowSummary))
	}
	rows = append(rows, now, m.dashboardLine(g.width))
	// NEXT32 human FAIL 3: persistent install-phase panel
	// (queued/downloading/done/failed, named tools, elapsed)
	// above the body — never buried in the log tail.
	rows = append(rows, m.installPhaseNow().lines(g.width)...)
	if m.shellLayout() && LayoutModeFor(g.width) == LayoutSinglePanel {
		// Narrow breakpoint: one shell panel takes over.
		title, focused, lines := m.singlePanelContent(g)
		rows = append(rows, panelBoxShell(title, focused, g.width, g.bodyH, lines, len(lines)))
	} else if m.shellLayout() {
		// Exact-design shell panes: titles in the top border,
		// shell tokens, scrollbar thumb on overflow.
		leftLines := m.leftRailContent(g)
		leftBox := panelBoxShell("NAV · PHASES/TOOLS", m.focusedPanel() == "left", g.leftW, g.bodyH, leftLines, m.secTotal["left"])
		cTitle, cFocused, cLines := m.centerContent(g)
		centerTotal := len(cLines)
		if m.viewMode != modeFindings && m.secTotal["center"] > centerTotal {
			// Detail centres window their markdown; the
			// scrollbar thumb must reflect the full doc.
			centerTotal = m.secTotal["center"]
		}
		if m.viewMode == modeFindings {
			if items := dashboardItems(m.sum); len(items) > m.secRows["findings"] {
				centerTotal = len(cLines) + len(items) - m.secRows["findings"]
			}
		}
		centerBox := panelBoxShell(cTitle, cFocused, g.centerW, g.bodyH, cLines, centerTotal)
		parts := []string{leftBox, centerBox}
		if g.rightW > 0 {
			rightLines := m.sessionContent(g)
			parts = append(parts, panelBoxShell("INSPECTOR · SESSION", m.focusedPanel() == "right", g.rightW, g.bodyH, rightLines, m.secTotal["session"]))
		}
		rows = append(rows, lipgloss.JoinHorizontal(lipgloss.Top, parts...))
	} else {
		// Classic opt-out (explicit redesigned_tui: false).
		leftBox := panelBox("1 PHASES/TOOLS", m.focusedPanel() == "left", g.leftW, g.bodyH, m.leftRailContent(g))
		cTitle, cFocused, cLines := m.centerContent(g)
		centerBox := panelBox(cTitle, cFocused, g.centerW, g.bodyH, cLines)
		parts := []string{leftBox, centerBox}
		if g.rightW > 0 {
			parts = append(parts, panelBox("3 STATUS/SESSION", m.focusedPanel() == "right", g.rightW, g.bodyH, m.sessionContent(g)))
		}
		rows = append(rows, lipgloss.JoinHorizontal(lipgloss.Top, parts...))
	}
	tailTitle, tailLines := m.liveTailContent(g)
	if m.shellLayout() {
		tailBox := panelBoxShell(tailTitle, m.focusedPanel() == "live", g.width, tailHeightFor(g.height), tailLines, m.secTotal["log"])
		footer := truncateVisible(m.footerBandLine(), g.width)
		rows = append(rows, tailBox, footer)
	} else {
		tailBox := panelBox(tailTitle, m.focusedPanel() == "live", g.width, tailHeightFor(g.height), tailLines)
		footer := truncateVisible(m.footerLineStyled(), g.width)
		btns := dimStyle.Render(truncate(m.footerButtonsLine(), g.width))
		rows = append(rows, tailBox, footer, btns)
	}
	content := lipgloss.JoinVertical(lipgloss.Left, rows...)
	// Batch 4: dialogs overlay the base view (dimmed backdrop),
	// toasts overlay bottom-right. Either queue empty is a no-op.
	content = m.dialogs.Render(content, g.width, g.height)
	content = m.toasts.OverlayAboveFooter(content, g.width, g.height)
	v := tea.NewView(content)
	v.AltScreen = true
	// Plan/83 §11: the mouse is clickable — bubbletea v2 carries
	// the mouse mode on the View, not on the program. `m` turns
	// it off (mouseOff) so the terminal's native selection and
	// copy-paste come back.
	if !m.mouseOff {
		v.MouseMode = tea.MouseModeCellMotion
		v.ReportFocus = true
	}
	v.ProgramStatus = m.programStatus()
	return v
}

// animPulse is the header live indicator (wave7-a): pulsing
// while running, static under reduced motion / when finished.
func (m LiveModel) animPulse() string {
	if m.anim == nil {
		return PulseDot(0, true, !m.finished)
	}
	return PulseDot(m.anim.Frame, m.anim.Prefs.Reduced, !m.finished)
}

// animSpinner is the per-hunter/tool spinner frame (wave7-a):
// phase-offset by name so running rows do not pulse in lockstep.
func (m LiveModel) animSpinner(id string) string {
	if m.anim == nil {
		return m.spin.View()
	}
	return SpinnerFrameFor(id, m.anim.Frame, m.anim.Prefs.Reduced)
}

// programStatus reports the run state over OSC 7501: working
// while the scan runs, done when it finishes, error on failure.
func (m LiveModel) programStatus() *tea.ProgramStatus {
	switch {
	case m.finished && m.runErr != nil:
		return &tea.ProgramStatus{State: tea.ProgramStateError}
	case m.finished:
		return &tea.ProgramStatus{State: tea.ProgramStateDone}
	default:
		return &tea.ProgramStatus{State: tea.ProgramStateWorking}
	}
}

// clickAt maps a mouse click (x, y in rendered lines) to a
// section: a click on a section header focuses it; a click on a
// list row drills into it; any other click inside a section
// just focuses it.
func (m *LiveModel) clickAt(x, y int) tea.Cmd {
	g := m.liveGeom()
	if g.tooSmall {
		return nil
	}
	// Header target click (re-skin dedupe): the target lives
	// in the header once, and clicking it opens target detail
	// — the inspector row it replaced stays reachable. The
	// brand/pulse area (x<10) is a no-op.
	if y == 0 {
		target := m.sum.Target
		if target == "" {
			target = m.dir
		}
		if x >= 10 && x < 22+len([]rune(truncateMiddle(target, 34))) {
			m.clickSessionRow(sessionKindTarget)
		}
		return nil
	}
	// Run-tabs on the crumbs row (right-aligned): click
	// focuses findings, same as the old tabs strip.
	if m.shellLayout() && y == 1 && x >= g.width-10 {
		m.focus = indexOf(focusSections, "findings")
		return nil
	}
	// Batch 5 (§7.6): clicking the NOW strip — where the key
	// indicator sits (row bodyTop-2) — opens the Keys screen.
	// (The strip is the second row above the body: header,
	// crumbs, [tabs], [banner], NOW, dashboard — so the
	// dashboard is bodyTop-1, the NOW strip bodyTop-2. An
	// older comment read bodyTop-1 as the NOW strip; the
	// rendered frame proves it is the dashboard — C2 fixes
	// the row and gives the dashboard its own dispatch.)
	if y == g.bodyTop-2 {
		m.openKeysScreen()
		return nil
	}
	// Resilience Phase C (C2, §2.3 S1–S9): the dashboard
	// strip (row bodyTop-1) dispatches by segment span.
	if y == g.bodyTop-1 {
		return m.clickDashboard(x, g.width)
	}
	// Footer: ONE band in the shell re-skin (hints + buttons
	// share the row, spans are disjoint); classic opt-out
	// keeps hint line above buttons line.
	footY := g.bodyTop + g.bodyH + tailHeightFor(g.height)
	if m.shellLayout() {
		if y == footY {
			return m.clickFooterBand(x)
		}
	} else {
		if y == footY {
			return m.clickFooterHint(x)
		}
		if y == footY+1 {
			return m.clickFooterButton(x)
		}
	}
	// Live tail region.
	tailTop := g.bodyTop + g.bodyH
	if y >= tailTop && y < tailTop+tailHeightFor(g.height) {
		// Filter chip row = first tail content row (shell:
		// title in border, content at tailTop+1; classic:
		// title row inside, content at tailTop+2). A chip
		// click sets that filter; it never opens log detail.
		chipY := tailTop + m.contentOffset()
		if y == chipY {
			for f, span := range m.filterSpans {
				if x-1 >= span[0] && x-1 < span[1] {
					m.focus = indexOf(focusSections, "log")
					m.setVerboseFilter(f)
					return nil
				}
			}
		}
		if top, ok := m.secTop["log"]; ok && y >= top {
			m.focus = indexOf(focusSections, "log")
			if y > top {
				// Resilience Phase C (C2, §2.3 L1…Ln): a
				// click on a mappable log line opens that
				// line's detail; an unmappable line keeps
				// today's behaviour (focus + log view).
				if m.openLogLineDetail(y, top) {
					return nil
				}
				m.activateFocused()
			}
		}
		return nil
	}
	if y < g.bodyTop || y >= tailTop {
		return nil
	}
	if m.shellLayout() && LayoutModeFor(g.width) == LayoutSinglePanel {
		switch m.focusedPanel() {
		case "left":
			m.clickLeftRail(y)
		case "right":
			m.clickRight(y)
		default:
			m.clickCenter(y)
		}
		return nil
	}
	switch {
	case x < g.leftW:
		m.clickLeftRail(y)
	case x < g.leftW+g.centerW:
		m.clickCenter(y)
	default:
		if g.rightW > 0 {
			m.clickRight(y)
		}
	}
	return nil
}

func (m *LiveModel) clickLeftRail(y int) {
	// Resilience Phase C (C2, §2.3 P1–P8): the phases block
	// above the tools header — a phase row opens that phase's
	// detail dialog, the progress bar opens the phases view.
	if top, ok := m.secTop["phases"]; ok && y >= top && y < top+m.secRows["phases"] {
		m.focus = indexOf(focusSections, "tools")
		idx := y - top
		if idx >= 0 && idx < len(m.secIdx["phases"]) {
			phase := m.secIdx["phases"][idx]
			if phase >= 0 && phase < len(phaseNames) {
				m.openPhaseDialog(phase)
			} else {
				m.openPhasesDialog()
			}
		}
		return
	}
	// Phases area (above the tools header): just focus tools.
	if top, ok := m.secTop["tools"]; ok && y < top {
		m.focus = indexOf(focusSections, "tools")
		return
	}
	if top, ok := m.secTop["tools"]; ok && y >= top && y <= top+m.secRows["tools"] {
		m.focus = indexOf(focusSections, "tools")
		if y == top {
			return // header click focuses
		}
		idx := y - top - 1
		if idx >= 0 && idx < len(m.secIdx["tools"]) {
			m.toolSel = m.secIdx["tools"][idx]
			m.activateFocused()
		}
		return
	}
	if top, ok := m.secTop["hunters"]; ok && y >= top && y <= top+m.secRows["hunters"] {
		m.focus = indexOf(focusSections, "hunters")
		if y == top {
			return // header click focuses
		}
		// Rows after the header are the counts lines, then the
		// hunter rows, then the progress line.
		pos := y - top - 1 - len(m.hunterCountsLine())
		if pos >= 0 && pos < len(m.secIdx["hunters"]) {
			m.hunterSel = m.secIdx["hunters"][pos]
			m.activateFocused()
		}
		return
	}
}

func (m *LiveModel) clickCenter(y int) {
	// Candidate rows inside the hunter inspector drill into the
	// finding detail.
	if m.viewMode == modeHunter {
		if top, ok := m.secTop["findingRows"]; ok && y >= top && y < top+m.secRows["findingRows"] {
			m.focus = indexOf(focusSections, "findings")
			idx := y - top
			if idx >= 0 && idx < len(m.secIdx["findingRows"]) {
				items := dashboardItems(m.sum)
				gi := m.secIdx["findingRows"][idx]
				if gi >= 0 && gi < len(items) {
					m.findingSel = gi
					fi, _ := items[gi].(findingItem)
					m.navFinding(fi.c.ID)
				}
			}
		}
		return
	}
	if m.viewMode == modeFlow {
		// Flow-node rows are clickable: secIdx maps each drawn
		// (wrapped) row to its phase, -1 for non-node rows.
		top, ok := m.secTop["flow"]
		if !ok {
			return
		}
		idx := y - top
		if idx < 0 || idx >= len(m.secIdx["flow"]) {
			return
		}
		if phase := m.secIdx["flow"][idx]; phase >= 0 && phase < len(phaseNames) {
			m.flowSel = phase
			m.openPhaseDialog(phase)
		}
		return
	}
	if m.viewMode != modeFindings {
		return
	}
	top, ok := m.secTop["findings"]
	if !ok {
		return
	}
	if y < top || y > top+m.secRows["findings"] {
		return
	}
	m.focus = indexOf(focusSections, "findings")
	if y == top {
		return // header click focuses
	}
	idx := y - top - 1
	if idx >= 0 && idx < len(m.secIdx["findings"]) {
		m.findingSel = m.secIdx["findings"][idx]
		m.activateFocused()
	}
}

// clickFooterButton runs the footer button whose span
// contains x (the buttons line). Disabled buttons never act.
// It returns the cmd the button produced, if any.
func (m *LiveModel) clickFooterButton(x int) tea.Cmd {
	for _, b := range m.footerButtons() {
		span, ok := m.btnSpans[b.label]
		if !ok || !b.enabled {
			continue
		}
		if x >= span[0] && x < span[1] {
			return m.runButton(b.action)
		}
	}
	return nil
}

// runButton runs a footer button action through the shared
// command registry (the same code `:` and the palette run).
func (m *LiveModel) runButton(action string) tea.Cmd {
	return m.runCommand(action, nil)
}

func (m *LiveModel) clickRight(y int) {
	// Resilience Phase C (C2, §2.3 R1–R9): the session block
	// above the brain header — a session row opens its dialog.
	if top, ok := m.secTop["session"]; ok && y >= top && y < top+m.secRows["session"] {
		idx := y - top
		if idx >= 0 && idx < len(m.secIdx["session"]) {
			m.clickSessionRow(m.secIdx["session"][idx])
			return
		}
	}
	top, ok := m.secTop["brain"]
	if !ok {
		return
	}
	if y < top || y > top+m.secRows["brain"] {
		return
	}
	m.focus = indexOf(focusSections, "brain")
	if y > top {
		m.activateFocused()
	}
}

// pushDialog opens a dialog on the Batch-4 stack, saving the
// current panel focus for restoreDialogFocus on close.
func (m *LiveModel) pushDialog(d Dialog) {
	m.dialogs.Push(d, m.focus)
}

// --- Batch 5 (cred-lane): Keys screen / popup / indicator ---

// keysStorePath is the credential store the TUI reads (F1,
// 3 Dec 2026): the BASE store first (<baseDir>/config/keys.yaml
// — the one real store, captured before the chdir), then the
// session dir's own store (keys added in an earlier TUI session
// dir), then the CLI's ./config/keys.yaml fallback. The popup
// saves through this same store pointer, so a save is visible to
// the Keys screen without a reload — and, after F1, to the CLI
// and to later sessions too.
func (m *LiveModel) keysStorePath() string {
	if m.baseDir != "" {
		if p := keys.DefaultPath(m.baseDir); p != "" {
			if _, err := os.Stat(p); err == nil {
				return p
			}
		}
	}
	if p := keys.DefaultPath(m.dir); p != "" {
		if _, err := os.Stat(p); err == nil {
			return p
		}
	}
	return keys.DefaultPath(".")
}

// ensureKeysStore loads the store once (a missing file loads
// as an empty store, never an error) and the last pre-flight
// report when one exists next to the run outputs.
func (m *LiveModel) ensureKeysStore() {
	if m.keysStoreLoaded {
		return
	}
	m.keysStoreLoaded = true
	st := keys.NewStore(m.keysStorePath())
	_ = st.Load()
	m.keysStore = st
	if m.keysValidator == nil {
		m.keysValidator = keys.DefaultClient()
	}
	if m.keysReport == nil {
		m.loadPreflightReport()
	}
}

// loadPreflightReport tries the run dir, then the base dir
// (F1), then the working directory, in order. The first report
// found wins; a missing file at every level is not an error.
func (m *LiveModel) loadPreflightReport() {
	for _, d := range []string{m.dir, m.baseDir, "."} {
		if d == "" {
			continue
		}
		if rep, err := LoadPreflightReport(d); err == nil {
			m.keysReport = rep
			return
		}
	}
}

// keysRows returns the current Keys-screen rows (store +
// pre-flight report, no network).
func (m *LiveModel) keysRows() []KeyRow {
	m.ensureKeysStore()
	return BuildKeyRows(m.keysStore, m.keysReport, time.Now())
}

// keysSummaryLine is the plain run-header indicator text.
func (m *LiveModel) keysSummaryLine() string {
	return KeysSummary(m.keysRows())
}

// keysIndicatorLine is the coloured run-header indicator.
func (m *LiveModel) keysIndicatorLine() string {
	return KeysIndicator(m.keysRows())
}

// openKeysScreen opens the Keys screen (dialog on the stack).
func (m *LiveModel) openKeysScreen() {
	m.ensureKeysStore()
	m.pushDialog(NewKeysScreen(m.keysStore, m.keysValidator, m.keysReport, m.keymap))
}

// openKeysScreenFor opens the Keys screen with a specific
// identity selected — the landing spot for an invalid-key
// toast's "Open keys" action and for the pre-flight prompt's
// "Add key" button (both land on the row whose popup adds
// the key; there is no standalone pre-flight prompt dialog
// in this tree — Batch 2's pre-flight hook is CLI-only).
func (m *LiveModel) openKeysScreenFor(id string) {
	m.ensureKeysStore()
	screen := NewKeysScreen(m.keysStore, m.keysValidator, m.keysReport, m.keymap)
	screen.SelectIdentity(id)
	m.pushDialog(screen)
}

// openKeysPopup pushes the credentials popup for an identity
// on top of the Keys screen (the screen stays underneath with
// its selection intact, so focus returns to the opening row
// when the popup closes).
func (m *LiveModel) openKeysPopup(id string) {
	m.openKeysPopupRotate(id, false)
}

// openKeysPopupRotate pushes the credentials popup for an identity;
// rotate reopens it in rotate mode (F3): the old value is kept as
// previous_value until the new one has one successful use.
func (m *LiveModel) openKeysPopupRotate(id string, rotate bool) {
	ident, ok := keys.Lookup(id)
	if !ok {
		m.lastAction = "unknown credential identity " + id
		return
	}
	m.ensureKeysStore()
	popup := NewCredentialPopup(ident, m.keysStore, m.keysValidator, m.keymap)
	if rotate {
		popup.SetRotate(true)
	}
	m.pushDialog(popup)
}

// postInvalidKeyToast posts the §7.6 warning toast for a tool
// that degraded or skipped on credentials, with an "Open keys"
// action — not a log line. It is called at most once per
// (tool, identity) per LiveModel.
func (m *LiveModel) postInvalidKeyToast(tool, identity, status, detail string) tea.Cmd {
	key := tool + "|" + identity
	if m.keysNotified == nil {
		m.keysNotified = map[string]bool{}
	}
	if m.keysNotified[key] {
		return nil
	}
	m.keysNotified[key] = true
	name := identity
	if ident, ok := keys.Lookup(identity); ok {
		name = ident.Name
	}
	msg := tool + " skipped — " + name + " key is " + status
	if detail != "" {
		msg += " (" + detail + ")"
	}
	m.toasts.PushWarning(msg, "Open keys", "open-keys:"+identity)
	return m.toasts.TickCmd()
}

// maybePostInvalidKeyToasts reads the last pre-flight report
// (once, lazily) and posts one invalid-key toast per
// invalid/expired row. Called on the 500ms poll so a report
// written after the TUI started is still picked up.
func (m *LiveModel) maybePostInvalidKeyToasts() tea.Cmd {
	m.ensureKeysStore()
	// Load the report here too, not only in ensureKeysStore:
	// the store may already be loaded (e.g. the Keys screen
	// was opened first) while the report arrived later.
	if m.keysReport == nil {
		m.loadPreflightReport()
	}
	// F9 (3 Dec 2026): missing keys never toasted — only
	// invalid/expired did — so a 0/15 store degraded the
	// hunt silently. Post one warning toast naming the
	// resolved store. It runs before the report-nil guard:
	// the degradation is real even when no pre-flight
	// report exists yet.
	// Per-tool invalid/expired rows (below) take precedence
	// over the generic no-keys toast: the operator needs the
	// tool name, not a generic warning. When the report names
	// a bad key, the per-tool toast is the only toast; the
	// generic one fires only when the report is absent or has
	// no invalid rows.
	hasInvalid := false
	if m.keysReport != nil {
		for _, row := range m.keysReport.Rows {
			if row.Status == keys.StatusInvalid || row.Status == keys.StatusExpired {
				hasInvalid = true
				break
			}
		}
	}
	if !hasInvalid && !m.keysNoKeysToasted {
		rows := m.keysRows()
		ok := 0
		for _, r := range rows {
			if r.Status == keys.StatusOK {
				ok++
			}
		}
		if ok == 0 {
			m.keysNoKeysToasted = true
			// NEXT21: the absolute store path made this toast
			// 4 lines spliced over the log tail + footer. The
			// inspector already names the store; the toast
			// only needs the consequence + the key.
			m.toasts.PushWarning("No API keys found — tools run degraded. Press k to add keys.", "Open keys", "open-keys")
			return m.toasts.TickCmd()
		}
	}
	if m.keysReport == nil {
		return nil
	}
	var cmds []tea.Cmd
	for _, row := range m.keysReport.Rows {
		if row.Status != keys.StatusInvalid && row.Status != keys.StatusExpired {
			continue
		}
		if cmd := m.postInvalidKeyToast(row.Tool, row.Identity, string(row.Status), row.Detail); cmd != nil {
			cmds = append(cmds, cmd)
		}
	}
	if len(cmds) == 0 {
		return nil
	}
	return tea.Batch(cmds...)
}

// restoreDialogFocus restores the focus a dialog saved at Push,
// when the stack reports that dialog closed. A nil closed
// dialog (or a non-int saved value) is a no-op.
func (m *LiveModel) restoreDialogFocus(closed Dialog, saved any) {
	if closed == nil {
		return
	}
	if focus, ok := saved.(int); ok {
		m.focus = focus
	}
	m.lastAction = "closed " + closed.Title()
}

// RedesignedTUI reports whether the graduated shell re-skin
// is on for this model (default true; explicit opt-out only).
func (m *LiveModel) RedesignedTUI() bool { return m.redesignedTUI }

// SetRedesignedTUI sets the shell re-skin (tests; production
// defaults on, config false opts out).
func (m *LiveModel) SetRedesignedTUI(on bool) { m.redesignedTUI = on }

// openPalette opens the command palette: the dialog palette
// (P3, on the dialog stack, rows as real Buttons) in the
// default shell layout; the classic inline palette
// (paletteCenter) only on explicit opt-out.
func (m *LiveModel) openPalette() tea.Cmd {
	if m.redesignedTUI {
		m.pushDialog(NewPaletteDialog(m.paletteEntries(), m.keymap))
		return nil
	}
	m.showPalette = true
	m.paletteSel = 0
	m.paletteInput.SetValue("")
	return m.paletteInput.Focus()
}

// activatePaletteIfDecided runs the palette command the dialog
// that just closed picked, if it was a palette dialog with a
// pick. Called on the model Update returns, from every branch
// where a dialog can close — the same value-receiver
// discipline as clearGateIfDecided (Batch 7).
func (m *LiveModel) activatePaletteIfDecided(closed Dialog) tea.Cmd {
	pd, ok := closed.(*PaletteDialog)
	if !ok {
		return nil
	}
	name, ok := pd.Activated()
	if !ok {
		return nil
	}
	return m.runCommand(name, nil)
}

// dispatchLeaderCommand runs a command resolved from a leader
// sequence (ctrl+x then the key), through the same keymap
// dispatch as a direct keypress.
func (m *LiveModel) dispatchLeaderCommand(id CommandID) tea.Cmd {
	switch id {
	case CmdKeysShow:
		m.openKeysScreen()
		return nil
	case CmdPaletteShow:
		return m.openPalette()
	case CmdHelpShow:
		m.pushDialog(NewHelpDialog(m.keymap))
		return nil
	}
	return nil
}

// dispatchKeymap dispatches one base-view keypress through the
// P5 keymap registry (Batch 10 unification, B4 follow-up):
// the registry — not literal key strings — decides what a key
// does, so disabling a binding ("none") actually disables the
// action. It returns (cmd, true) when the key is a registered
// command, (nil, false) otherwise (the caller then tries the
// unregistered keys: panel jumps 1–4). A nil keymap reads as
// the default registry.
// centreScrollable reports whether the centre pane is a
// scrollable detail (lane B): finding/hunter/tool/brain/flow
// markdown, or the log centre in markdown view. Raw log
// keeps its selection/tail scrolling.
func (m LiveModel) centreScrollable() bool {
	switch m.viewMode {
	case modeFinding, modeHunter, modeTool, modeBrain, modeFlow:
		return true
	case modeLog:
		return m.logMarkdown
	}
	return false
}

func (m *LiveModel) dispatchKeymap(key string) (tea.Cmd, bool) {
	km := m.keymap
	if km == nil {
		km = DefaultKeymap()
	}
	matches := func(id CommandID) bool { return km.Matches(id, key) }
	switch {
	case matches(CmdAppQuit):
		// P1 finished-before-unwind (26 Dec 2026 human run):
		// q on the FINISHED screen is "results dashboard",
		// never detach. Detach re-executes the whole pipeline
		// as a background child (cmd_tui.go runWithLive), so a
		// finished hunt quit with q silently re-ran
		// hunt+validate+report (exchanges 82 -> 142) and the
		// FINAL bundle shown at finish went stale. Detach is
		// only for a scan still running. NEXT32 FAIL 5:
		// beginDetach puts the named transition frame up
		// first (no stale log spray), then quits bounded.
		return m.beginDetach(), true
	case matches(CmdAppStop):
		m.quit = true
		// Same guard: Ctrl+C after finish must not take the
		// stop path (cancel + bounded unwind wait on an
		// already-consumed doneCh = false "did not unwind"
		// + a bogus stop.json over a completed run).
		if !m.finished {
			m.stopped = true
		}
		return tea.Quit, true
	case matches(CmdHelpShow):
		m.pushDialog(NewHelpDialog(m.keymap))
		return nil, true
	case matches(CmdPaletteShow):
		return m.openPalette(), true
	case matches(CmdCommandMode):
		m.cmdMode = true
		m.cmdInput.SetValue("")
		return m.cmdInput.Focus(), true
	case matches(CmdJumpMode):
		m.jumpMode = true
		return nil, true
	case matches(CmdKeysShow):
		m.openKeysScreen()
		return nil, true
	case matches(CmdMouseToggle):
		m.mouseOff = !m.mouseOff
		if m.mouseOff {
			m.lastAction = "mouse off — native selection/copy-paste restored (m to re-enable)"
		} else {
			m.lastAction = "mouse on — clicks work in the TUI (m to disable)"
		}
		return nil, true
	case matches(CmdVerboseToggle):
		// V0-V3 cycle in live (was a bool toggle): V1 events
		// -> V2 requests -> V3 raw -> V0 summary -> V1.
		m.cycleVerbose()
		return nil, true
	case matches(CmdMarkdownToggle):
		// Lane B: log centre raw <-> markdown. Raw stays the
		// default evidence form; toggling resets the scroll
		// so the two forms never share a stale offset.
		m.logMarkdown = !m.logMarkdown
		m.detailScroll = 0
		if m.logMarkdown {
			m.lastAction = "log markdown view — M for raw stream"
		} else {
			m.lastAction = "log raw stream — M for markdown view"
		}
		return nil, true
	case matches(CmdVerboseFilter):
		// Frame-17 chips: all -> hunter -> tool -> errors
		// -> 429 -> all. Same path as a chip click.
		m.cycleVerboseFilter()
		return nil, true
	case matches(CmdRefresh):
		m.lastAction = "refreshed from disk — summary/events re-read, hunt untouched"
		m.sum = LoadSummary(m.dir)
		m.refreshExtras()
		m.readEvents()
		m.rebuildStrategyFromAudit()
		m.refreshLogViewport()
		m.clampSelections()
		return nil, true
	case matches(CmdReportGenerate):
		// P0 lane A retry/generate key: same path as the
		// [Report] button and :reportgen.
		return m.runCommand("reportgen", nil), true
	case matches(CmdLivePause):
		// Display pause (space): freeze the live display —
		// the scan keeps running and writing files; the
		// ticks keep checking done but stop re-reading.
		// Resuming forces a fresh read so the screen catches
		// up in one frame. Not a scan pause (the pipeline
		// has no pause hook).
		m.frozen = !m.frozen
		if m.frozen {
			m.lastAction = "display paused — the scan keeps running (space to resume)"
		} else {
			m.lastAction = "display resumed"
			m.sum = LoadSummary(m.dir)
			m.refreshExtras()
			m.readEvents()
			// Brain v2 Phase C (C4, §7.2): unfreezing
			// re-reads everything — the strategy map is
			// rebuilt from the audit trail, so selections
			// whose events a reset dropped are not lost.
			m.rebuildStrategyFromAudit()
			m.refreshLogViewport()
			m.clampSelections()
		}
		return nil, true
	case matches(CmdSidebarToggle):
		// Sidebar drawer toggle; in wide mode the sidebar
		// is always visible, so the key is a no-op there.
		if g := m.liveGeom(); g.sidebarDrawer {
			m.sidebarOpen = !m.sidebarOpen
			if m.sidebarOpen {
				m.lastAction = "sidebar drawer open (s to close)"
			} else {
				m.lastAction = "sidebar drawer closed (s to open)"
			}
		} else {
			m.lastAction = "sidebar always visible at this width — s toggles it only on narrow terminals"
		}
		return nil, true
	case matches(CmdLogTop):
		m.logViewport.GotoTop()
		m.logFollow = false
		// NEXT151 dead/silent fix: clamped g/G named note.
		m.lastAction = "g: log top (follow off — G back to live)"
		return nil, true
	case matches(CmdLogLive):
		m.logViewport.GotoBottom()
		m.logFollow = true
		m.lastAction = "G: log live (following tail)"
		return nil, true
	case matches(CmdPanelNext):
		m.focus = (m.focus + 1) % len(focusSections)
		return nil, true
	case matches(CmdPanelPrev):
		m.focus = (m.focus + len(focusSections) - 1) % len(focusSections)
		return nil, true
	case matches(CmdSelectionUp):
		m.moveSelection(-1)
		return nil, true
	case matches(CmdSelectionDown):
		m.moveSelection(1)
		return nil, true
	case matches(CmdSelectionOpen):
		m.activateFocused()
		return nil, true
	case matches(CmdSelectionBack):
		m.goBack()
		return nil, true
	}
	return nil, false
}

// SetGatePaused pauses the live screen for one gate card: the
// banner docks above the NOW strip, the NOW strip freezes with
// the pause mark, the tail stops scrolling, and the gate card
// dialog opens on the dialog stack. onDecide receives the
// decision (after ClearGatePaused runs); the dialog calls it
// exactly once, when the user decides.
func (m *LiveModel) SetGatePaused(card gate.Card, allowSummary string, onDecide func(gate.Decision)) {
	m.gatePaused = true
	m.gateCard = &card
	m.gateAllowSummary = allowSummary
	// Resilience Phase C (C2, §2.3 S6): keep the hook so a
	// WAITING-strip click can re-open this card through the
	// same path when the dialog is not visible.
	m.gateOnDecide = onDecide
	// The dialog's onDecide forwards the decision to the
	// external hook only. The pause itself is cleared by the
	// model when it observes the closed dialog
	// (clearGateIfDecided) — never by this closure, which
	// would mutate the pre-Update model and be lost (Bubble
	// Tea Update works on a copy).
	d := NewGateCardDialog(card, allowSummary, onDecide)
	m.pushDialog(d)
}

// clearGateIfDecided clears the paused state when the dialog
// that just closed is a gate card dialog with a decision, and
// posts a toast naming the decision. Called on the model Update
// returns, from every branch where a dialog can close (keys,
// clicks) — the only place the pause may be cleared. A gate
// dialog never closes undecided (NEXT151: esc = Deny decision).
func (m *LiveModel) clearGateIfDecided(closed Dialog) {
	if !m.gatePaused {
		return
	}
	gd, ok := closed.(*GateCardDialog)
	if !ok {
		return
	}
	d, decided := gd.Decision()
	if !decided {
		return
	}
	m.ClearGatePaused(d)
}

// ClearGatePaused clears the paused state after a gate decision
// and posts a toast naming the decision. It is called from
// clearGateIfDecided (esc reaches it as a Deny decision).
func (m *LiveModel) ClearGatePaused(decision gate.Decision) {
	m.gatePaused = false
	m.gateCard = nil
	m.gateAllowSummary = ""
	switch decision {
	case gate.DecisionAllowOnce:
		m.toasts.PushSuccess("gate: allowed once")
	case gate.DecisionAllowAlways:
		m.toasts.PushSuccess("gate: allowed always for this run")
	case gate.DecisionDeny:
		m.toasts.PushWarning("gate: denied — operation skipped", "", "")
	case gate.DecisionDenyStop:
		m.toasts.PushWarning("gate: denied — run stopping", "", "")
	}
}

// IsGatePaused reports whether the live screen is paused for a
// gate decision.
func (m *LiveModel) IsGatePaused() bool { return m.gatePaused }

func (m LiveModel) Update(msg tea.Msg) (tea.Model, tea.Cmd) {
	switch msg := msg.(type) {
	case tea.WindowSizeMsg:
		prevW := m.width
		m.width, m.height = msg.Width, msg.Height
		// Batch 4: the dialog stack lays dialogs out in this size.
		m.dialogs.SetSize(msg.Width, msg.Height)
		// Only a narrow/wide threshold crossing resets the
		// drawer; a height-only resize must not undo the
		// user's sidebar toggle.
		if prevW == 0 || (prevW <= narrowWidth) != (msg.Width <= narrowWidth) {
			m.sidebarOpen = msg.Width > narrowWidth
		}
		if msg.Width > 2 {
			m.logViewport.SetWidth(msg.Width - 2)
		}
		m.logViewport.SetHeight(liveTailHeight - 3)
		return m, nil
	case GatePromptMsg:
		// Resilience Phase A (A1): the scan goroutine
		// asks the live screen to open a gate card dialog.
		// The dialog's onDecide delivers the decision on
		// the reply channel (buffered, never blocks the
		// UI). SetGatePaused pushes the dialog on the
		// stack; the pause clears when the dialog closes
		// decided (clearGateIfDecided).
		m.SetGatePaused(msg.Card, msg.AllowSummary, func(d gate.Decision) {
			if msg.Reply != nil {
				select {
				case msg.Reply <- d:
				default:
				}
			}
		})
		return m, nil
	case AIProbeMsg:
		m.aiLine = msg.Line
		return m, nil
	case tea.MouseClickMsg:
		// Batch 4: with a dialog open the stack owns the click
		// (inside → the dialog; outside → the click-outside
		// press/release guard). The base view never sees it.
		if !m.dialogs.IsEmpty() {
			closed, saved, cmd := m.dialogs.HandleClick(msg.X, msg.Y)
			m.restoreDialogFocus(closed, saved)
			m.clearGateIfDecided(closed)
			if pc := m.activatePaletteIfDecided(closed); pc != nil {
				cmd = tea.Batch(cmd, pc)
			}
			return m, cmd
		}
		// Batch 5: a toast click dismisses the toast; an
		// action click runs it — "open-keys:<identity>" opens
		// the Keys screen on that row. Toast clicks are
		// consumed here, before the base view sees them.
		if msg.Button == tea.MouseLeft {
			if action, consumed := m.toasts.HandleClick(msg.X, msg.Y); consumed {
				if strings.HasPrefix(action, "open-keys:") {
					m.openKeysScreenFor(strings.TrimPrefix(action, "open-keys:"))
				} else if action == "open-keys" {
					m.openKeysScreen()
				}
				return m, m.toasts.TickCmd()
			}
			return m, m.clickAt(msg.X, msg.Y)
		}
		return m, nil
	case OpenKeysPopupMsg:
		// Batch 5: the Keys screen asks for a popup for its
		// selected row; the popup is pushed on top of it.
		m.openKeysPopupRotate(msg.Identity, msg.Rotate)
		return m, nil
	case openPhaseDetailMsg:
		// Resilience Phase C (C2, §2.5): the phases dialog's
		// Enter key opens that phase's detail on top of it.
		m.openPhaseDialog(msg.idx)
		return m, nil
	case KeysSavedMsg:
		// Batch 5: a popup saved a key. Refresh the Keys
		// screen underneath (its row flips to the ok pill)
		// and post the success toast with the validation
		// detail (plan/quota/expiry).
		if top := m.dialogs.Top(); top != nil {
			if screen, ok := top.(*KeysScreen); ok {
				screen.Refresh()
				screen.SelectIdentity(msg.Identity)
			}
		}
		name := msg.Identity
		if ident, ok := keys.Lookup(msg.Identity); ok {
			name = ident.Name
		}
		detail := msg.Detail
		if msg.Status == keys.StatusUnknown {
			m.toasts.PushWarning(name+" key saved — not live-validated: "+detail, "", "")
		} else {
			m.toasts.PushSuccess(name + " key saved — " + detail)
		}
		return m, m.toasts.TickCmd()
	case KeysTestDoneMsg, KeysValidationDoneMsg:
		// Batch 5: async validation results are routed to the
		// top dialog (Keys screen `t`, popup Test & save).
		// Unknown message types otherwise fall through to the
		// spinner default below and would be lost.
		if !m.dialogs.IsEmpty() {
			closed, saved, cmd := m.dialogs.Update(msg)
			m.restoreDialogFocus(closed, saved)
			return m, cmd
		}
		return m, nil
	case tea.MouseReleaseMsg:
		m.pressedAction = ""
		// Batch 4: the release half of click-outside-to-close
		// (a drag between press and release disarms the close
		// — the selection guard, dialog.go).
		if !m.dialogs.IsEmpty() {
			closed, saved, cmd := m.dialogs.HandleRelease(msg.X, msg.Y)
			m.restoreDialogFocus(closed, saved)
			return m, cmd
		}
		return m, nil
	case tea.MouseMotionMsg:
		// Batch 4: motion feeds toast pause-on-hover and dialog
		// button hover states (and the selection guard's drag
		// detection). It never moves the base selection.
		m.toasts.HandleMotion(msg.X, msg.Y)
		m.hoverAction = m.footerHintAt(msg.X)
		if m.hoverAction == "" {
			for label, span := range m.btnSpans {
				if msg.X >= span[0] && msg.X < span[1] {
					m.hoverAction = "btn:" + label
					break
				}
			}
		}
		if !m.dialogs.IsEmpty() {
			return m, m.dialogs.HandleMotion(msg.X, msg.Y, msg.Button)
		}
		return m, nil
	case DialogCloseMsg:
		// Batch 4: a dialog that closed itself asynchronously.
		closed, saved, cmd := m.dialogs.Update(msg)
		m.restoreDialogFocus(closed, saved)
		m.clearGateIfDecided(closed)
		if pc := m.activatePaletteIfDecided(closed); pc != nil {
			cmd = tea.Batch(cmd, pc)
		}
		return m, cmd
	case toastExpireMsg:
		// Batch 4: drop due toasts, re-arm while any remain.
		m.toasts.Tick()
		return m, m.toasts.TickCmd()
	case tea.PasteMsg:
		// Paste belongs to the open dialog (keys popup,
		// manual panel) or the command/palette input;
		// before this it fell to the spinner default and
		// an API-key paste in the live screen was lost.
		if !m.dialogs.IsEmpty() {
			closed, saved, cmd := m.dialogs.Update(msg)
			m.restoreDialogFocus(closed, saved)
			m.clearGateIfDecided(closed)
			return m, cmd
		}
		if m.cmdMode {
			var c tea.Cmd
			m.cmdInput, c = m.cmdInput.Update(msg)
			return m, c
		}
		if m.showPalette {
			var c tea.Cmd
			m.paletteInput, c = m.paletteInput.Update(msg)
			m.paletteSel = 0
			return m, c
		}
		return m, nil
	case tea.MouseWheelMsg:
		// A dialog owns the wheel while open: before this
		// the wheel moved the selection/detail BEHIND the
		// dialog and the dialog itself never scrolled.
		if !m.dialogs.IsEmpty() {
			closed, saved, cmd := m.dialogs.Update(msg)
			m.restoreDialogFocus(closed, saved)
			m.clearGateIfDecided(closed)
			return m, cmd
		}
		// In the finding detail the wheel scrolls the proof
		// text itself (it used to move the selection behind
		// the detail — the detail never scrolled). Over the
		// LIVE tail the wheel scrolls the tail viewport (up
		// releases follow; down to the bottom re-engages it);
		// elsewhere it moves the selection.
		// Lane B: every centre detail scrolls with the wheel
		// (finding/hunter/tool/brain/flow/log-markdown), not
		// just the finding proof. Finding keeps its anywhere
		// behaviour; the others scroll when the wheel is over
		// the centre pane, so rail wheel still moves the
		// rail selection.
		detailMode := m.viewMode == modeFinding || m.viewMode == modeHunter ||
			m.viewMode == modeTool || m.viewMode == modeBrain || m.viewMode == modeFlow ||
			(m.viewMode == modeLog && m.logMarkdown)
		if detailMode {
			g := m.liveGeom()
			overCentre := m.viewMode == modeFinding ||
				(msg.X >= g.leftW && msg.X < g.leftW+g.centerW)
			if overCentre {
				if msg.Button == tea.MouseWheelUp {
					m.detailScroll -= 3
				} else if msg.Button == tea.MouseWheelDown {
					m.detailScroll += 3
				}
				if m.detailScroll < 0 {
					m.detailScroll = 0
				}
				// The upper clamp lives in the centre
				// renderer (it knows the wrapped line
				// count) — clamped there on render.
				return m, nil
			}
		}
		if g := m.liveGeom(); !g.tooSmall {
			tailTop := g.bodyTop + g.bodyH
			if msg.Y >= tailTop && msg.Y < tailTop+tailHeightFor(m.height) {
				if msg.Button == tea.MouseWheelUp {
					m.logViewport.ScrollUp(1)
					m.logFollow = false
				} else if msg.Button == tea.MouseWheelDown {
					m.logViewport.ScrollDown(1)
					if m.logViewport.AtBottom() {
						m.logFollow = true
					}
				}
				return m, nil
			}
		}
		// Wheel over a pane scrolls THAT pane's selection
		// (left rail tools/hunters, center findings, right
		// brain) instead of whichever section had focus —
		// truncated rail rows are reachable by mouse.
		if g := m.liveGeom(); !g.tooSmall && msg.Y >= g.bodyTop && msg.Y < g.bodyTop+g.bodyH {
			switch {
			case msg.X < g.leftW:
				if top, ok := m.secTop["hunters"]; ok && msg.Y >= top {
					m.focus = indexOf(focusSections, "hunters")
				} else {
					m.focus = indexOf(focusSections, "tools")
				}
			case msg.X < g.leftW+g.centerW:
				m.focus = indexOf(focusSections, "findings")
			case g.rightW > 0:
				m.focus = indexOf(focusSections, "brain")
			}
		}
		if msg.Button == tea.MouseWheelUp {
			m.moveSelection(-1)
		} else if msg.Button == tea.MouseWheelDown {
			m.moveSelection(1)
		}
		return m, nil
	case tea.KeyPressMsg:
		// Batch 4: while a dialog is open the stack owns keys —
		// esc/ctrl+c close the top dialog (the modal keymap
		// layer), every other key goes to the top dialog, and
		// nothing leaks through to the base view.
		if !m.dialogs.IsEmpty() {
			closed, saved, cmd := m.dialogs.Update(msg)
			m.restoreDialogFocus(closed, saved)
			m.clearGateIfDecided(closed)
			if pc := m.activatePaletteIfDecided(closed); pc != nil {
				cmd = tea.Batch(cmd, pc)
			}
			if m.finished && dialogNeedsSpinner(m.dialogs.Top()) {
				// The finished screen stops the spinner
				// loop while the dialog is idle; a key
				// that starts loading (keys test, manual
				// run) re-arms it, and the tick handler
				// stops it again once loading settles.
				cmd = tea.Batch(cmd, m.spin.Tick)
			}
			return m, cmd
		}
		// Phase 4+5 modes intercept keys before the normal
		// switch: command/palette/jump own their input until
		// they close.
		if m.cmdMode {
			switch msg.String() {
			case "esc", "ctrl+c":
				m.cmdMode = false
				m.cmdInput.Blur()
				m.cmdInput.SetValue("")
				return m, nil
			case "enter":
				input := strings.TrimSpace(m.cmdInput.Value())
				m.cmdMode = false
				m.cmdInput.Blur()
				m.cmdInput.SetValue("")
				if input == "" {
					m.lastAction = "empty command — try :manual :scope :export :help"
					return m, nil
				}
				fields := strings.Fields(input)
				name := strings.TrimPrefix(fields[0], ":")
				return m, m.runCommand(name, fields[1:])
			}
			var c tea.Cmd
			m.cmdInput, c = m.cmdInput.Update(msg)
			return m, c
		}
		if m.showPalette {
			switch msg.String() {
			case "esc", "ctrl+c":
				m.showPalette = false
				m.paletteInput.Blur()
				return m, nil
			case "enter":
				cmds := m.filteredPalette()
				if len(cmds) > 0 {
					sel := clampSel(m.paletteSel, len(cmds))
					c := cmds[sel]
					m.showPalette = false
					m.paletteInput.Blur()
					m.paletteInput.SetValue("")
					return m, m.runCommand(c.name, nil)
				}
				m.lastAction = "palette: no command matches the filter — backspace clears it, esc closes"
				return m, nil
			case "up":
				if m.paletteSel <= 0 {
					m.paletteSel = 0
					m.lastAction = "palette: already at the first command — type to filter, enter runs"
				} else {
					m.paletteSel--
				}
				return m, nil
			case "down":
				cmds := m.filteredPalette()
				if len(cmds) == 0 {
					m.paletteSel = 0
					m.lastAction = "palette: no command matches the filter — backspace clears it, esc closes"
					return m, nil
				}
				if m.paletteSel >= len(cmds)-1 {
					m.paletteSel = len(cmds) - 1
					m.lastAction = "palette: already at the last command — enter runs it, esc closes"
				} else {
					m.paletteSel++
				}
				return m, nil
			}
			var c tea.Cmd
			m.paletteInput, c = m.paletteInput.Update(msg)
			m.paletteSel = 0
			return m, c
		}
		if m.jumpMode {
			if msg.String() == "esc" {
				m.jumpMode = false
				return m, nil
			}
			for _, jt := range jumpTargets() {
				if msg.String() == jt.key {
					m.focus = indexOf(focusSections, jt.section)
					m.jumpMode = false
					return m, nil
				}
			}
			// Any other key cancels jump mode (no lingering mode).
			m.jumpMode = false
			m.lastAction = "jump cancelled — j then a section letter jumps, esc cancels"
			return m, nil
		}
		// Batch 10 (P3/P5): leader sequences + keymap
		// dispatch. A leader keypress (ctrl+x) arms the
		// sequence; the next key completes it (leader + k =
		// Keys, leader + p = palette, leader + h = help).
		// Otherwise the P5 registry decides what the key
		// does — live.go no longer dispatches on literal
		// key strings (B4 follow-up). Only the panel jumps
		// 1–4 have no registry command and keep a literal
		// case below.
		key := msg.String()
		if m.leaderPending {
			m.leaderPending = false
			if km := m.keymap; km != nil {
				if id, ok := km.ResolveLeaderSequence(key); ok {
					return m, m.dispatchLeaderCommand(id)
				}
			}
			m.lastAction = "unknown leader sequence ctrl+x " + key
			return m, nil
		}
		if m.keymap != nil && m.keymap.IsLeader(key) {
			m.leaderPending = true
			m.lastAction = "ctrl+x … leader: k keys, p palette, h help"
			return m, nil
		}
		if cmd, handled := m.dispatchKeymap(key); handled {
			return m, cmd
		}
		switch key {
		case "1":
			m.focus = indexOf(focusSections, "log")
			return m, nil
		case "2":
			m.focus = indexOf(focusSections, "hunters")
			return m, nil
		case "3":
			m.focus = indexOf(focusSections, "findings")
			return m, nil
		case "4":
			m.focus = indexOf(focusSections, "brain")
			return m, nil
		case "pgup":
			if !m.centreScrollable() {
				m.lastAction = "pgup: centre is not a scrollable detail here — enter opens a row, g/G scrolls the log"
			}
			if m.centreScrollable() {
				m.detailScroll -= 10
				if m.detailScroll < 0 {
					m.detailScroll = 0
				}
			}
			return m, nil
		case "pgdn", "pgdown":
			// ultraviolet stringifies KeyPgDown as "pgdown"
			// (KeyPgUp is "pgup") — match both spellings so
			// the key works regardless of the library version.
			if m.centreScrollable() {
				m.detailScroll += 10
			} else {
				m.lastAction = "pgdn: centre is not a scrollable detail here — enter opens a row, g/G scrolls the log"
			}
			return m, nil
		case "home":
			if m.centreScrollable() {
				m.detailScroll = 0
			} else {
				m.lastAction = "home: centre is not a scrollable detail here — g goes to the log top"
			}
			return m, nil
		case "end":
			if !m.centreScrollable() {
				m.lastAction = "end: centre is not a scrollable detail here — G follows the live log"
			}
			if m.centreScrollable() {
				// Jump to the bottom: the upper clamp lives
				// in the centre renderer, so a huge offset
				// is safe.
				m.detailScroll = 1 << 30
			}
			return m, nil
		}
		// Dead input is never silent on the live screen either.
		m.lastAction = "key " + key + ": no action here — ? help, ctrl+p palette, : commands, q detach/back"
		return m, nil
	case spinner.TickMsg:
		var cmd tea.Cmd
		m.spin, cmd = m.spin.Update(msg)
		// Batch 4: a loading button inside an open dialog
		// animates on the same spinner tick.
		if !m.dialogs.IsEmpty() {
			closed, saved, dlgCmd := m.dialogs.Update(msg)
			m.restoreDialogFocus(closed, saved)
			cmd = tea.Batch(cmd, dlgCmd)
		}
		if done, err := m.checkDone(); done {
			wasFinished := m.finished
			autoCmd := m.onHuntFinished(err) // sets finished, starts report auto-generate once
			if !m.dialogs.IsEmpty() && dialogNeedsSpinner(m.dialogs.Top()) {
				// A dialog opened after the hunt (keys test,
				// gate) still animates its loading button —
				// but only while something is actually
				// loading. An idle dialog (help/manual)
				// used to keep the spinner + a full View
				// render alive forever on the finished
				// screen (audit 24 Dec 2026).
				return m, tea.Batch(cmd, autoCmd)
			}
			if wasFinished {
				return m, nil // spinner loop stops
			}
			return m, tea.Batch(m.stopwatch.Stop(), autoCmd)
		}
		return m, cmd
	case stopwatch.TickMsg:
		if m.finished {
			return m, nil // elapsed frozen, loop stops
		}
		var cmd tea.Cmd
		m.stopwatch, cmd = m.stopwatch.Update(msg)
		return m, cmd
	case animTickMsg:
		// Wave7-a 20fps animation clock: springs, pulse, spinners,
		// transitions. Arms event toasts on first tick (history
		// replay in the constructor never toasts). Stops when
		// finished+settled or reduced-motion.
		if m.anim == nil {
			m.anim = NewAnimState(currentMotionPrefs())
		}
		m.anim.armed = true
		m.anim.NoteViewMode(m.viewMode)
		start := time.Now()
		m.anim.Advance(0.05, m.anim.Snapshot(&m))
		m.anim.Budget.Record(time.Since(start))
		var reportCmd tea.Cmd
		if done, err := m.checkDone(); done {
			reportCmd = m.onHuntFinished(err)
		}
		var cmds []tea.Cmd
		if reportCmd != nil {
			cmds = append(cmds, reportCmd)
		}
		if m.anim.NeedsTick(m.finished) {
			cmds = append(cmds, animTickCmdAfter(m.anim.TickInterval()))
		}
		if tc := m.anim.FlushToastCmd(&m); tc != nil {
			cmds = append(cmds, tc)
		}
		if len(cmds) == 0 {
			return m, nil
		}
		return m, tea.Batch(cmds...)
	case tickMsg:
		// 100ms debounced-render tick: re-tail the event
		// stream and refresh the tail viewport. Summary files
		// stay on the 500ms poll — they change slower.
		// Display pause (space): the re-reads are skipped so
		// the screen freezes, but checkDone still runs (a
		// finished scan is noticed even while frozen) and the
		// tick re-arms so the loop never stalls.
		if m.finished {
			return m, nil // 100ms loop stops; poll does the final refresh
		}
		if !m.frozen {
			m.readEvents()
			m.refreshLogViewport()
		}
		if done, err := m.checkDone(); done {
			return m, tea.Batch(m.stopwatch.Stop(), m.onHuntFinished(err))
		}
		return m, tickCmd()
	case pollMsg:
		if m.finished && m.finalPollDone {
			return m, nil // 500ms loop stops after the final refresh
		}
		// Resilience Phase A (stuck detector): the poll
		// tick is the model's own clock - livenessSegment
		// reads m.now, never the wall clock directly.
		m.now = time.Time(msg)
		// Display pause (space): same freeze as the tick —
		// no re-reads, no toasts, but checkDone still runs
		// and the poll re-arms.
		if !m.frozen {
			m.sum = LoadSummary(m.dir)
			m.refreshExtras()
			m.readEvents()
			m.refreshLogViewport()
			m.clampSelections()
			// NEXT24: install subset Yes failure must land
			// on screen (footer note + toast), not only in
			// the journal/log tail where it scrolls away.
			m.maybeSurfaceInstallFail()
			if m.installDecision == "" {
				m.installDecision, m.installDecisionAt = readInstallDecision(m.dir)
			}
		}
		// Batch 5 (§7.6): a pre-flight report written after
		// the TUI started still posts its invalid-key toasts.
		var toastCmd tea.Cmd
		if !m.frozen {
			toastCmd = m.maybePostInvalidKeyToasts()
		}
		if done, err := m.checkDone(); done {
			// This poll already did the full refresh above
			// (unless frozen), so it is the final one even
			// when another loop consumed doneCh first.
			wasFinished := m.finished
			autoCmd := m.onHuntFinished(err) // sets finished, report auto-generate once
			m.finalPollDone = true
			if wasFinished {
				return m, toastCmd
			}
			return m, tea.Batch(m.stopwatch.Stop(), toastCmd, autoCmd)
		}
		return m, tea.Batch(pollCmd(), toastCmd, m.anim.FlushToastCmd(&m))
	case validateDoneMsg:
		// Phase 4+5: the TUI-spawned `validate` finished.
		// Refresh everything from disk (findings.json,
		// rejected.json, candidates.json) and report.
		m.validating = false
		m.sum = LoadSummary(m.dir)
		m.refreshExtras()
		m.readEvents()
		m.refreshLogViewport()
		m.clampSelections()
		if msg.err != nil {
			m.lastAction = "validate failed — see validate-tui.log"
			m.toasts.PushError("validate failed — see validate-tui.log", "", "")
			return m, m.toasts.TickCmd()
		}
		m.lastAction = "validate done — findings + rejected updated"
		m.toasts.PushSuccess("validate done — findings + rejected updated")
		// P0 lane A: a manual validate makes the report stale;
		// regenerate it (report-only, findings are fresh) so
		// the bundle never lags the verdicts.
		if m.canGenerateReport() && !reportArtifactsFresh(m.dir) {
			if cmd := m.startReportAuto(false); cmd != nil {
				// Keep the validate confirmation visible;
				// startReportAuto overwrote lastAction.
				m.lastAction = "validate done — report bundle generating (async)"
				return m, tea.Batch(cmd, m.toasts.TickCmd())
			}
		}
		return m, m.toasts.TickCmd()
	case reportAutoPhaseMsg:
		// P0 lane A: auto validate->report phase settled;
		// validate always continues to report, report settles
		// done/failed with named reasons (report_auto_laneA.go).
		return m, m.handleReportAutoPhase(msg)
	}
	var cmd tea.Cmd
	m.spin, cmd = m.spin.Update(msg)
	var swCmd tea.Cmd
	m.stopwatch, swCmd = m.stopwatch.Update(msg)
	if cmd == nil {
		return m, swCmd
	}
	if swCmd == nil {
		return m, cmd
	}
	return m, tea.Batch(cmd, swCmd)
}

func (m LiveModel) Finished() bool { return m.finished }
func (m LiveModel) RunErr() error  { return m.runErr }

// Detach/Stopped are boundary invariants, not raw flags: once
// the pipeline has unwound (finished), neither may read true,
// whatever order keys arrived in — runWithLive trusts these to
// decide whether to spawn a detached re-run / write a stop
// record (P1 finished-before-unwind, 26 Dec 2026).
func (m LiveModel) Detach() bool  { return m.detach && !m.finished }
func (m LiveModel) Stopped() bool { return m.stopped && !m.finished }

// aiCompact is the NOW-strip AI state: ON/OFF + activity,
// never a bare dot. Full line lives in the status sidebar.
func (m LiveModel) aiCompact() string {
	switch {
	case m.aiLine == "":
		return "AI ?"
	case strings.Contains(m.aiLine, "AI: OFF"):
		return "AI OFF (rule engine)"
	case strings.Contains(m.aiLine, "AI: ON"):
		return "AI ON"
	default:
		return "AI " + firstWord(strings.TrimPrefix(m.aiLine, "AI: "))
	}
}

// oastCompact is OAST ON/OFF only (managed URL, no prompt).
func (m LiveModel) oastCompact() string {
	if m.oastURL != "" {
		return "OAST ON"
	}
	return "OAST OFF"
}

// chromeBrowseLine is the Chrome/browse status for the
// sidebar: captured rows when a browse run produced them,
// else the honest not-run state with the next step.
func (m LiveModel) chromeBrowseLine() string {
	if m.evBrowserCaptured > 0 {
		return fmt.Sprintf("Chrome/browse: %d captured", m.evBrowserCaptured)
	}
	return "Chrome: not run (:browse)"
}

// pipelineFlowLine is the dashboard pipeline stepper with
// short phase names + flow arrows + live state glyphs.
func (m LiveModel) pipelineFlowLine() string {
	return m.pipelineFlowLineWidth(m.width)
}

func (m LiveModel) pipelineFlowLineWidth(width int) string {
	statuses := phaseStatuses(m.sum)
	names := []string{"disc", "live", "eps", "finger", "hunt", "valid", "report"}
	parts := make([]string, len(names))
	done := 0
	for i, n := range names {
		glyph := phaseStatusGlyph(statuses[i])
		if statuses[i] == "done" {
			done++
		}
		if width >= 100 {
			parts[i] = glyph + n
		} else {
			parts[i] = glyph
		}
	}
	return strings.Join(parts, ">") + fmt.Sprintf(" phase %d/7", done)
}

// nextStepShort is the rail form of nextStepLine: next phase
// + why in one short line; full plan at :flow.
func (m LiveModel) nextStepShort() string {
	if idx := m.nextPhaseIdx(); idx >= 0 {
		return "next: " + phaseNames[idx] + " (:flow)"
	}
	return "all phases done · :flow recap"
}

// nowSegShort shrinks a NOW-strip segment to its first word,
// except the none-yet placeholders, whose first word alone
// ("no") read as gibberish in "idle NOW > no . no" (NEXT20-TUI).
func nowSegShort(seg string) string {
	if seg == "hunter: none yet" || seg == "tool: none yet" || seg == "hunter: none" || seg == "tool: none" {
		return seg
	}
	return firstWord(seg)
}
