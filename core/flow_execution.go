package core

// Per-tool flow EXECUTION routing (lane B, 19 Dec 2026).
//
// Phase 2 (flow_routing_hunt.go) made selection explain itself:
// every seeded flow got a decision in flow-decisions.jsonl and
// selected flows stamped the tool's real journal row. Selection
// did not change what executed. This file is the execution half:
// the hunt installs its decisions here as a plan, and the tool
// choke points consult the plan before launching a subprocess.
//
// Safety shape, deliberately asymmetric:
//   - No plan installed (SHIKARI_ROUTING unset, the default) is a
//     strict pass-through: every verdict allows, byte-for-byte
//     the old hunt. Rollback is unsetting the flag; the hunt also
//     clears any stale plan when it runs with the flag off, and
//     StopCapture clears it so a plan never leaks into the next
//     command in the same process.
//   - A tool with no seeded flows passes through: seed
//     definitions are not coverage, and routing must never
//     block a tool it knows nothing about.
//   - A tool with at least one SELECTED flow may execute; the
//     selected flow stamps its journal row (Phase 2 queue).
//   - A tool whose flows are ALL hard-gated -- manual-only,
//     approve:<class> without that class granted, blocked on a
//     missing own session, or blocked on a missing key -- is
//     DENIED at the choke point: the subprocess never launches
//     and the caller journals the named skip. Manual tools
//     (mimikatz, bloodhound, burpsuite, beef-xss, ...) therefore
//     cannot auto-execute under routing, and a payload tool
//     (dalfox, arjun, sqlmap, ...) cannot run on a caller that
//     forgot its approval check.
//   - A tool skipped only for absent signals/tech/params is
//     allowed as signal-pending: hunt-start selection cannot see
//     mid-hunt facts (naabu open ports, a candidate, a staged
//     file), so denying it would punish exactly the chained
//     execution routing exists to enable. The pending reason is
//     named in the verdict, never hidden.
//
// Execution routing never adds a tool, never reorders modules,
// and never grants an approval: it only withholds launches the
// selection already refused on a hard gate.

import (
	"fmt"
	"strings"
	"sync"
)

// FlowExecutionEntry is one flow decision as the execution gate
// needs it. The hunt (root package) converts tools.FlowDecision
// rows into entries; core stays free of the tools import.
type FlowExecutionEntry struct {
	Tool     string
	FlowID   string
	Gate     string // auto | approve:<class> | manual
	Selected bool
	Reason   string // decision_reason from selection
	// ApproveGranted is true when Gate is approve:<class> and
	// that exact class was granted for this hunt. Selection
	// checks signals before the approve gate, so Reason alone
	// cannot distinguish "signal absent, approval granted" from
	// "signal absent, approval missing" -- the gate needs both.
	ApproveGranted bool
}

// hardGated reports whether this flow can never become eligible
// during the hunt without an input selection already checked:
// a manual task card, an ungranted approval class, a missing
// own session, or a missing key. Signal/tech/param absence is
// NOT hard: mid-hunt facts can cure it.
func (e FlowExecutionEntry) hardGated() bool {
	switch {
	case e.Gate == "manual":
		return true
	case strings.HasPrefix(e.Gate, "approve:") && !e.ApproveGranted:
		return true
	case e.Reason == "blocked:no-session":
		return true
	case strings.HasPrefix(e.Reason, "blocked:key-missing:"):
		return true
	}
	return false
}

type flowExecutionState struct {
	mu      sync.Mutex
	byTool  map[string][]FlowExecutionEntry
	enforce bool
}

var flowExec flowExecutionState

// SetFlowExecutionPlan installs the hunt's flow decisions as the
// execution plan in ENFORCE mode (hard-gated launches withheld),
// replacing any previous plan. An empty plan clears. Lane E
// observe-default hunts use SetFlowExecutionPlanMode instead.
func SetFlowExecutionPlan(entries []FlowExecutionEntry) {
	setFlowExecutionPlan(entries, true)
}

// SetFlowExecutionPlanMode installs the plan with an explicit
// enforce flag. Observe (enforce=false, the Lane E default)
// decides and journals everything but withholds nothing: a
// hard-gated verdict allows with an observe-would-deny reason,
// so the deny set is measured on real hunts before enforcement
// can become the default without a launch regression.
func SetFlowExecutionPlanMode(entries []FlowExecutionEntry, enforce bool) {
	setFlowExecutionPlan(entries, enforce)
}

func setFlowExecutionPlan(entries []FlowExecutionEntry, enforce bool) {
	flowExec.mu.Lock()
	defer flowExec.mu.Unlock()
	flowExec.enforce = enforce
	if len(entries) == 0 {
		flowExec.byTool = nil
		return
	}
	byTool := map[string][]FlowExecutionEntry{}
	for _, e := range entries {
		key := strings.ToLower(strings.TrimSpace(e.Tool))
		if key == "" || strings.TrimSpace(e.FlowID) == "" {
			continue
		}
		byTool[key] = append(byTool[key], e)
	}
	flowExec.byTool = byTool
}

// ClearFlowExecutionPlan removes the plan: every verdict allows
// again. The flag-off hunt path and StopCapture both call it so
// a plan can never outlive the hunt that installed it.
func ClearFlowExecutionPlan() {
	flowExec.mu.Lock()
	defer flowExec.mu.Unlock()
	flowExec.byTool = nil
	flowExec.enforce = false
}

// FlowExecutionEnforce reports whether the installed plan may
// withhold launches (enforce) or only observe.
func FlowExecutionEnforce() bool {
	flowExec.mu.Lock()
	defer flowExec.mu.Unlock()
	return flowExec.enforce && len(flowExec.byTool) > 0
}

// FlowExecutionPlanInstalled reports whether a plan is active
// (tests and the hunt summary line).
func FlowExecutionPlanInstalled() bool {
	flowExec.mu.Lock()
	defer flowExec.mu.Unlock()
	return len(flowExec.byTool) > 0
}

// FlowExecutionVerdict decides whether tool may launch a
// subprocess under the installed plan. seeded=false means the
// plan knows nothing about the tool (no plan, or tool outside
// the seed) and the launch passes through unchanged.
// reason always names the basis: selected flow ids, the pending
// signal, or every hard gate that refused.
func FlowExecutionVerdict(tool string) (allow bool, seeded bool, reason string) {
	key := strings.ToLower(strings.TrimSpace(tool))
	flowExec.mu.Lock()
	entries := append([]FlowExecutionEntry(nil), flowExec.byTool[key]...)
	enforce := flowExec.enforce
	flowExec.mu.Unlock()
	if key == "" || len(entries) == 0 {
		return true, false, "flow-routing: no seeded flows for " + key + " (pass-through)"
	}
	var selected []string
	var pending []string
	var hard []string
	for _, e := range entries {
		switch {
		case e.Selected:
			selected = append(selected, e.FlowID)
		case e.hardGated():
			hard = append(hard, e.FlowID+" ("+e.Reason+")")
		default:
			pending = append(pending, e.FlowID+" ("+e.Reason+")")
		}
	}
	switch {
	case len(selected) > 0:
		return true, true, "flow-routing: selected " + strings.Join(selected, ",")
	case len(pending) > 0:
		return true, true, "flow-routing: signal-pending " + strings.Join(pending, "; ")
	default:
		if !enforce {
			// Lane E observe default: measure, never withhold.
			// The reason carries the full would-deny basis so
			// the journal/ledger shows exactly which launches
			// enforce mode would have stopped.
			return true, true, "flow-routing observe-would-deny: " + key +
				" every seeded flow hard-gated: " +
				strings.Join(hard, "; ") +
				" (observe default; SHIKARI_ROUTING=flows to enforce, =off to disable)"
		}
		return false, true, "flow-routing gate: " + key +
			" not launched, every seeded flow hard-gated: " +
			strings.Join(hard, "; ") +
			" (SHIKARI_ROUTING=flows; =off to roll back)"
	}
}

// FlowExecutionGate is the choke-point check: nil when the tool
// may launch, a named error when routing withholds the launch.
// Callers journal the error as their skip reason and do not exec.
func FlowExecutionGate(tool string) error {
	allow, _, reason := FlowExecutionVerdict(tool)
	if allow {
		return nil
	}
	return fmt.Errorf("%s", reason)
}

// flowToolFromArgv resolves the seeded tool an argv launches.
// argv[0] is normally the tool binary; WSL/interpreter wrappers
// (wsl -d <distro> <tool> ..., python3 <tool>.py) hide it, so
// for a wrapper argv[0] the first later token that names a
// seeded tool wins. A token only matches a tool the plan knows,
// so target URLs and wordlist paths cannot mint a verdict.
func flowToolFromArgv(argv []string) string {
	if len(argv) == 0 {
		return ""
	}
	first := ToolNameFromArgv0(argv[0])
	switch first {
	case "wsl", "bash", "sh", "python", "python3", "perl", "ruby", "node":
		flowExec.mu.Lock()
		defer flowExec.mu.Unlock()
		if len(flowExec.byTool) == 0 {
			return first
		}
		for _, tok := range argv[1:] {
			name := ToolNameFromArgv0(tok)
			name = strings.TrimSuffix(name, ".py")
			name = strings.TrimSuffix(name, ".pl")
			name = strings.TrimSuffix(name, ".rb")
			name = strings.TrimSuffix(name, ".js")
			if _, ok := flowExec.byTool[name]; ok {
				return name
			}
		}
		return first
	default:
		return first
	}
}

// FlowExecutionGateArgv is FlowExecutionGate for choke points
// that hold an argv instead of a tool name (AcquireArgvLease).
func FlowExecutionGateArgv(argv []string) error {
	return FlowExecutionGate(flowToolFromArgv(argv))
}

// FlowExecutionCounts splits the plan's distinct seeded tools
// by execution verdict, for the hunt summary line and tests:
// allow-selected / allow-signal-pending / deny-hard-gated. In
// observe mode the third bucket is would-deny (allowed, named),
// never silently merged into allow-selected.
// Distinct tools, never flow rows summed as tools.
func FlowExecutionCounts() (allowSelected, allowPending, denyHard int) {
	flowExec.mu.Lock()
	tools := make([]string, 0, len(flowExec.byTool))
	for tool := range flowExec.byTool {
		tools = append(tools, tool)
	}
	flowExec.mu.Unlock()
	for _, tool := range tools {
		allow, seeded, reason := FlowExecutionVerdict(tool)
		if !seeded {
			continue
		}
		switch {
		case !allow || strings.Contains(reason, "observe-would-deny"):
			denyHard++
		case strings.Contains(reason, "signal-pending"):
			allowPending++
		default:
			allowSelected++
		}
	}
	return allowSelected, allowPending, denyHard
}

// ---- Flow run hook (integration lane, 19 Dec 2026) ----
//
// Selection + execution gate decide WHETHER a tool may launch.
// The hook is how the root package (which owns the flow
// registry, argv builder and parser; core must stay free of the
// tools import) attaches the selected flow to the two choke
// points every launch already passes:
//
//   - phase "lease": AcquireArgvLease, before budget work. The
//     hook builds/validates the selected flow's argv contract
//     against the runner's actual argv and may DENY the launch
//     (returned error) on a dangerous/manual/unapproved shape.
//   - phase "journal": journalToolRun, after exec, with the
//     real stdout. The hook parses the output under the claimed
//     flow and returns flow_id + decision_reason to stamp on
//     the journal row. It never confirms a finding: parse
//     records are candidates for validate, not verdicts.
//
// No hook registered (or hook returns empty) is a strict
// pass-through: flag OFF hunts journal and lease exactly as
// before. The root hook itself no-ops unless a flow-routing
// context is installed for the active capture dir, so a stale
// registration can never stamp another run.

const (
	FlowRunPhaseLease   = "lease"
	FlowRunPhaseJournal = "journal"
)

// FlowRunHook is the root-registered flow execution callback.
// err is honoured only in the lease phase (deny launch); in the
// journal phase it is ignored so journaling never fails a hunt.
type FlowRunHook func(phase, tool string, argv []string, stdin string, stdout []byte, errStr string) (flowID, decisionReason string, err error)

var flowRunHookState struct {
	mu   sync.Mutex
	hook FlowRunHook
}

// SetFlowRunHook registers the flow execution hook (root init).
// Passing nil clears it.
func SetFlowRunHook(h FlowRunHook) {
	flowRunHookState.mu.Lock()
	defer flowRunHookState.mu.Unlock()
	flowRunHookState.hook = h
}

// InvokeFlowRunHook calls the registered hook, if any. No hook
// returns empty values and nil error (pass-through).
func InvokeFlowRunHook(phase, tool string, argv []string, stdin string, stdout []byte, errStr string) (string, string, error) {
	flowRunHookState.mu.Lock()
	h := flowRunHookState.hook
	flowRunHookState.mu.Unlock()
	if h == nil {
		return "", "", nil
	}
	return h(phase, tool, argv, stdin, stdout, errStr)
}
