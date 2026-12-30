package tui

// Multi-target tabs (frame 34, backend-gaps design section 5).
// One tab per target; scope/sessions/budget/capture/findings are
// per-target (core.TargetCtx), the per-host rate limiter and
// OAST inbox are global and labelled shared. Counts render one
// line per target and are NEVER summed into a merged headline:
// a cross-target total would be a false claim about every
// target in it. Rows come from real state only -- open
// TargetCtx tabs, or stored hunt sessions on disk; no rows =
// BLOCKED, never an invented empty hunt.

import (
	"fmt"
	"sync"

	"shikari/core"
)

// TargetTabRow is one target tab's display state. Counts are
// distinct (deduped by id) for THIS target only.
type TargetTabRow struct {
	TabID      string
	Target     string
	State      string // idle|running|paused|done|blocked|closed|stored
	Candidates int
	Confirmed  int
	Exchanges  int
	BudgetUsed int64
	BudgetCap  int64 // 0 = no per-target cap (limiter still shared)
	Sessions   int   // bound roles, never values
	ScopeHash  string
}

// MultiTargetInput is the tabs screen input.
type MultiTargetInput struct {
	Rows   []TargetTabRow
	Active int    // index into Rows
	Source string // "open tabs" | "stored sessions" | "" = none loaded
}

// TargetRowsFromManager projects open TargetCtx tabs. Order is
// tab-open order; counts stay per target.
func TargetRowsFromManager(m *core.TargetManager) MultiTargetInput {
	if m == nil {
		return MultiTargetInput{}
	}
	in := MultiTargetInput{Source: "open tabs"}
	for i, t := range m.Tabs() {
		c := t.Counts()
		in.Rows = append(in.Rows, TargetTabRow{
			TabID: t.ID, Target: t.Target, State: c.State,
			Candidates: c.Candidates, Confirmed: c.Confirmed,
			Exchanges: c.Exchanges, BudgetUsed: c.BudgetUsed,
			BudgetCap: c.BudgetCap, Sessions: c.Sessions,
			ScopeHash: t.Scope.Hash,
		})
		if m.Active() == t.ID {
			in.Active = i
		}
	}
	return in
}

// TargetRowsFromSessions projects stored hunt sessions as tabs:
// one tab per stored session dir, counts from that dir only.
// Two sessions of the same host stay two tabs -- their counts
// are not merged either.
func TargetRowsFromSessions(entries []SessionEntry) MultiTargetInput {
	in := MultiTargetInput{Source: "stored sessions"}
	for _, e := range entries {
		state := e.Status
		if state == "" {
			state = "stored"
		}
		in.Rows = append(in.Rows, TargetTabRow{
			TabID: e.ID, Target: e.Target, State: state,
			Candidates: e.Candidates, Confirmed: e.Confirmed,
		})
	}
	return in
}

// targetTabLabel is the honest word for one tab row (NEXT168
// TUI audit): before this every row rendered [OK] whatever its
// state — a blocked tab showed green, the exact false-green
// the lane-2 screens avoid by binding label to state. Blocked
// is BLOCKED; paused/closed/stored and any unknown state are
// DEGRADED (not running, not proven); a budget spent past its
// cap is DEGRADED even while running. Only idle/running/done
// inside budget earn OK. The reason is named, never implied.
func targetTabLabel(r TargetTabRow) (HonestLabel, string) {
	switch r.State {
	case "blocked":
		return LabelBlocked, "tab blocked - its hunt is not running"
	case "paused":
		return LabelDegraded, "tab paused - not running until resumed"
	case "closed":
		return LabelDegraded, "tab closed - frozen to its run dir, resumable, not running"
	case "stored":
		return LabelDegraded, "stored session only - no live tab behind these counts"
	case "idle", "running", "done":
		if r.BudgetCap > 0 && r.BudgetUsed > r.BudgetCap {
			return LabelDegraded, "budget spent past its per-target cap"
		}
		return LabelOK, ""
	default:
		return LabelDegraded, "unknown tab state - not proven running"
	}
}

// targetTabLabelFor binds the row label to the source too
// (NEXT212): the shell's production source is stored
// sessions only, so a stored done/running row has no live
// tab behind it — [OK] there claimed a driven tab the
// partial frame 26 does not have (engine hunts stay
// sequential). Stored rows cap at DEGRADED with the reason
// named; a blocked row stays BLOCKED. Open tabs keep the
// NEXT168 state binding unchanged.
func targetTabLabelFor(source string, r TargetTabRow) (HonestLabel, string) {
	lbl, why := targetTabLabel(r)
	if source != "stored sessions" || lbl == LabelBlocked {
		return lbl, why
	}
	if why == "" {
		return LabelDegraded, "stored session only - no live tab behind these counts, frame 26 partial"
	}
	return LabelDegraded, why + "; stored session only - no live tab behind these counts"
}

// labelRank orders honest labels worst-last for the header
// worst-of fold: BLOCKED > DEGRADED > OK.
func labelRank(l HonestLabel) int {
	switch l {
	case LabelBlocked:
		return 2
	case LabelDegraded:
		return 1
	default:
		return 0
	}
}

// MultiTargetState renders the tabs screen. sel is the active
// tab index (clamped); tab labels are target hosts.
func MultiTargetState(in MultiTargetInput, sel int) ShellState {
	st := lane2Base("targets", "multi-target tabs", nil)
	if len(in.Rows) == 0 {
		st.Rows = []string{
			fmt.Sprintf("[%s] no target tabs loaded - start or resume a hunt; isolation state unknown, not empty", LabelBlocked),
			"per-target: scope, sessions, budget, capture, findings - never shared, counts never merged",
			"global (shared): per-host rate limiter, OAST inbox routed by token",
			// NEXT151: PARTIAL seema khaali haalat me bhi screen par sach.
			"honest limit: engine hunts stay sequential until the event emitter is per-target (frame 26 partial)",
		}
		st.InspectorMD = "# Multi-target tabs\n\nNo target is loaded, so nothing " +
			"here claims a hunt ran. Open a target to get its own tab with its " +
			"own scope snapshot, sessions, budget, capture store and counts. " +
			"Frame 26 stays **partial**: engine hunts stay sequential until " +
			"the event emitter is per-target."
		return st
	}
	if sel < 0 {
		sel = 0
	}
	if sel >= len(in.Rows) {
		sel = len(in.Rows) - 1
	}
	for _, r := range in.Rows {
		label := r.Target
		if label == "" {
			label = r.TabID
		}
		st.Tabs = append(st.Tabs, label)
	}
	st.ActiveTab = sel
	active := in.Rows[sel]
	st.Target = active.Target
	src := in.Source
	if src == "" {
		src = "loaded tabs"
	}
	// NEXT168: header label is the worst row label, never a
	// blanket OK — a blocked tab must not render green.
	headerLabel := LabelOK
	for _, r := range in.Rows {
		if lbl, _ := targetTabLabelFor(src, r); labelRank(lbl) > labelRank(headerLabel) {
			headerLabel = lbl
		}
	}
	st.Rows = append(st.Rows, fmt.Sprintf(
		"[%s] %d target tab(s) from %s - counts below are per-target distinct, never merged",
		headerLabel, len(in.Rows), src))
	for i, r := range in.Rows {
		marker := " "
		if i == sel {
			marker = ">"
		}
		budget := "budget uncapped (shared limiter still applies)"
		if r.BudgetCap > 0 {
			budget = fmt.Sprintf("budget %d/%d requests", r.BudgetUsed, r.BudgetCap)
		}
		lbl, why := targetTabLabelFor(src, r)
		row := fmt.Sprintf(
			"%s [%s] %s (%s) candidates %d distinct, confirmed %d distinct, exchanges %d, sessions bound %d, %s",
			marker, lbl, r.Target, r.State, r.Candidates, r.Confirmed,
			r.Exchanges, r.Sessions, budget)
		if why != "" {
			row += " - " + why
		}
		st.Rows = append(st.Rows, row)
	}
	// NEXT212: parallel/closing rows bind to the source.
	// Stored rows have no live tab or driver behind them, so
	// the open-tab capability text was a plain false claim
	// on the production screen; both sources name the
	// sequential partial limit as DEGRADED.
	parallelRow := "[DEGRADED] parallel driver: one goroutine per tab bound to its TargetCtx, but engine hunts stay sequential until the event emitter is per-target (frame 26 partial); one tab failing never cancels another"
	closingRow := "[DEGRADED] closing a tab freezes it to its run dir (resumable); nothing is deleted - sequential engine limit above still applies"
	if src == "stored sessions" {
		parallelRow = "[DEGRADED] parallel driver is not driving these stored rows - no live tab behind them; engine hunts stay sequential until the event emitter is per-target (frame 26 partial)"
		closingRow = "[DEGRADED] closing a tab is not wired for stored rows - nothing to close here; stored counts stay on disk, nothing is deleted"
	}
	st.Rows = append(st.Rows,
		parallelRow,
		"[DEGRADED] honest limit: hunt engine event emitter is still process-global, so engine hunts stay sequential until it is per-target",
		"isolation: scope snapshot + sessions + budget + capture + findings are per-target; a session from another target is refused",
		"shared (global): per-host rate limiter (strictest scope wins), OAST inbox (callback routed only to the minting target)",
		closingRow)
	if active.ScopeHash != "" {
		st.Rows = append(st.Rows, fmt.Sprintf(
			"active tab %s scope snapshot sha256 %.12s - scope edits need a new snapshot, they never leak into a running tab",
			active.TabID, active.ScopeHash))
	}
	st.Rows, st.SelectedRow = lane2Window(st.Rows, sel+1, 28)
	st.Buttons = []FooterAction{
		{Key: "tab", Label: "next target", Action: "targets.tab", Enabled: true},
		{Key: "ctrl+k", Label: "palette", Action: "palette", Enabled: true},
	}
	st.InspectorMD = "# Multi-target tabs\n\nEach tab is one target with its own " +
		"scope snapshot, bound sessions, request budget, capture store and " +
		"findings. Counts are distinct per target and are never summed across " +
		"targets. Only the per-host rate limiter and the OAST inbox are global; " +
		"OAST callbacks route by token to the target that minted it. " +
		"Frame 26 stays **partial**: engine hunts stay sequential until " +
		"the event emitter is per-target, and stored-session rows have " +
		"no live tab behind them (DEGRADED, never OK)."
	return st
}

// --- Parallel tab driver (frame 26, honest boundary) ---
//
// RunParallelTabs drives one hunt function per open tab in
// parallel goroutines, each bound to that tab's own
// core.TargetCtx (scope snapshot, sessions, budget, capture,
// findings). One tab failing or blocking never cancels,
// pauses or contaminates another; errors return per tab id,
// never merged. This is the tab-driving loop the screen
// renders state from.
//
// Honest boundary: the hunt ENGINE is not yet wired through
// it — core/events still has a process-global current emitter
// and step, so running two engine hunts in one process today
// could cross-attribute events between targets. Engine hunts
// therefore stay sequential until the emitter is per-target;
// frame 26 stays partial for exactly that reason, and this
// driver refuses nothing silently: unknown tab, missing hunt
// func and already-running tab are per-tab errors + BLOCKED
// state, never a fake run.

// TabHuntFunc is one tab's hunt, bound to its TargetCtx. It
// must use ctx.Client()/ctx.BindSession etc. — reaching for
// another tab's state is exactly what isolation forbids.
type TabHuntFunc func(ctx *core.TargetCtx) error

// RunParallelTabs runs hunts[tabID] for every open tab of mgr
// concurrently and waits for all of them. The result maps
// tab id -> its own error (nil = done). Tabs with no hunt
// func, hunt funcs for unknown tabs, and already-running
// tabs get an error entry and are not run.
func RunParallelTabs(mgr *core.TargetManager, hunts map[string]TabHuntFunc) map[string]error {
	out := map[string]error{}
	if mgr == nil {
		out[""] = fmt.Errorf("multi-target: no target manager loaded")
		return out
	}
	tabs := mgr.Tabs()
	known := map[string]bool{}
	type job struct {
		ctx *core.TargetCtx
		fn  TabHuntFunc
	}
	var jobs []job
	for _, t := range tabs {
		known[t.ID] = true
		fn, ok := hunts[t.ID]
		if !ok || fn == nil {
			t.SetState(core.TargetBlocked, "no hunt function bound to this tab")
			out[t.ID] = fmt.Errorf("target %s: no hunt function bound to this tab", t.ID)
			continue
		}
		if st, _ := t.State(); st == core.TargetRunning {
			out[t.ID] = fmt.Errorf("target %s: already running, second run refused", t.ID)
			continue
		}
		jobs = append(jobs, job{t, fn})
	}
	for id := range hunts {
		if !known[id] {
			out[id] = fmt.Errorf("target %s: no such open tab, hunt not run", id)
		}
	}
	var wg sync.WaitGroup
	var mu sync.Mutex
	for _, j := range jobs {
		wg.Add(1)
		go func(j job) {
			defer wg.Done()
			j.ctx.SetState(core.TargetRunning, "")
			err := j.fn(j.ctx)
			if err != nil {
				j.ctx.SetState(core.TargetBlocked, err.Error())
			} else {
				j.ctx.SetState(core.TargetDone, "")
			}
			mu.Lock()
			out[j.ctx.ID] = err
			mu.Unlock()
		}(j)
	}
	wg.Wait()
	return out
}
