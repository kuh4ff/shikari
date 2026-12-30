package main

// Per-tool flow routing, Phase 2 selection wiring (lane B,
// 18 Dec 2026; Lane E 19 Dec: observe is the DEFAULT).
// SHIKARI_ROUTING unset = observe (selection, ledger, stamps,
// parse all run; execution gate withholds nothing, would-deny
// named), =flows = enforce (hard-gated withheld), =off =
// strict no-op rollback.
//
// With the flag ON, cmdHunt calls maybeJournalFlowRouting once,
// after the inventory is validated, sessions are live-checked and
// the payload approval is known, before the module loop:
//   - signals are derived only from facts already in hand
//     (inventory rows, live own sessions); anything not known at
//     hunt start (open ports, OAST readiness, candidates, staged
//     files, tech fingerprint) stays absent, so flows needing it
//     skip with that named reason instead of pretending.
//   - approvals come from explicit --approve tokens only, and
//     "payloads" additionally requires --payloads (the same pair
//     that arms payload probing). No approval class is ever
//     inferred from another: payloads does not grant exploit,
//     bruteforce, portscan or verify-secret.
//   - every seeded flow gets exactly one decision, written to
//     the level-2 ledger <runDir>/flow-decisions.jsonl
//     (flow_id + decision_reason + selected + score). The ledger
//     is never summed into the level-1 374 registry accounting.
//   - non-selected flows live only in that level-2 ledger. A
//     flow-level skip is not a tool-level skip (another flow of
//     the same tool may still run), so it must not mint a
//     toolruns row or inflate level-1 registry accounting.
//   - selected flows are NOT journalled as fake runs. Their
//     stamp is queued in core; when the tool actually executes
//     in this hunt, its real journal row inherits flow_id +
//     decision_reason (one stamp consumed per execution row, in
//     score order). A selected flow whose tool never executes
//     leaves no execution row -- the ledger is its record, and
//     registry accounting still tells the truth about coverage.
//
// Selection never adds, removes or reorders hunt modules and
// never bypasses an approve gate. Execution routing (lane B,
// 19 Dec 2026, core/flow_execution.go) builds on it: the same
// decisions are installed as an execution plan, and the tool
// choke points withhold a launch only when every seeded flow
// of that tool is hard-gated (manual-only, ungranted approve
// class, no own session, missing key). Selected and
// signal-pending tools execute exactly as before; unseeded
// tools pass through. Rollback at any point is
// unsetting SHIKARI_ROUTING (the flag-off path also clears
// any stale plan, and StopCapture clears it at hunt end).

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/discovery"
	"shikari/tools"
)

// flowDecisionRecord is one level-2 ledger line.
type flowDecisionRecord struct {
	TS             string  `json:"ts"`
	Tool           string  `json:"tool"`
	FlowID         string  `json:"flow_id"`
	Phase          string  `json:"phase"`
	Gate           string  `json:"gate"`
	Selected       bool    `json:"selected"`
	Score          float64 `json:"score,omitempty"`
	DecisionReason string  `json:"decision_reason"`
}

// flowRoutingSignals derives selection signals from the hunt
// inventory and the live own-session count. Only observed facts
// become signals; confidences reflect how directly the inventory
// proves them (a discover-time row is not a live probe).
func flowRoutingSignals(inv discovery.Inventory, liveSessions int) tools.FlowSignals {
	signals := tools.FlowSignals{}
	// Lane D: an attested inventory target is the scope root fact
	// 122 seeded flows require; without it they could never select.
	if strings.TrimSpace(inv.Target) != "" {
		signals["scope.root"] = 0.9
	}
	nonStatic, _, _ := inv.EndpointCounts()
	spaChunks := map[string]bool{}
	if len(inv.Endpoints) > 0 {
		signals["host.candidate"] = 0.7
		signals["host.resolved"] = 0.7
		// NEXT32 ledger parity: the multiflow recon
		// producer mints url.corpus from inventory
		// endpoints (count>=1 per host); the ledger
		// never did, so corpus-transform flows
		// (gf/qsreplace/unfurl/unew/gau.f3) stayed
		// signal-absent:url.corpus in the ledger on
		// exactly the corpus they consume. Empty
		// inventory mints nothing.
		signals["url.corpus"] = 0.85
	}
	if nonStatic > 0 {
		signals["host.live"] = 0.8
		signals["endpoint.selected"] = 0.8
	}
	for _, ep := range inv.Endpoints {
		kind := ep.Kind
		if kind == "" {
			kind = discovery.EndpointKind(ep.Path, ep.Protocol)
		}
		if kind == "api" || ep.Protocol == "graphql" {
			signals["surface.api"] = 0.9
		}
		// NEXT27 ledger parity: surface.spa/graphql/ws were
		// never minted here, so SPA flows stayed
		// signal-absent in the ledger on exactly the
		// SPA+API profile they exist for.
		if spaChunkPath(ep.Path) {
			spaChunks[strings.ToLower(ep.Path)] = true
		}
		if ep.Protocol == "graphql" || strings.Contains(strings.ToLower(ep.Path), "graphql") {
			signals["endpoint.graphql"] = 0.9
		}
		if ep.Protocol == "websocket" || wsPath(ep.Path) {
			signals["surface.websocket"] = 0.9
		}
		for _, seg := range strings.Split(strings.ToLower(ep.Path), "/") {
			if seg == "upload" || seg == "uploads" {
				signals["surface.upload"] = 0.9
			}
			if seg == "share" {
				signals["surface.share-link"] = 0.9
			}
		}
		// surface.tls only from an observed https endpoint
		// URL; an http inventory never selects TLS flows.
		if strings.HasPrefix(strings.ToLower(strings.TrimSpace(ep.URL)), "https://") {
			signals["surface.tls"] = 0.9
		}
		if kind == "static" && strings.HasSuffix(strings.ToLower(ep.Path), ".js") {
			signals["js.bundle"] = 0.9
		}
		if len(ep.Forms) > 0 {
			// A form is a stored-surface hint, not proof of
			// storage; low confidence, and blind flows still
			// need oast.ready, which is never asserted here.
			signals["endpoint.stored-surface"] = 0.5
		}
		for _, p := range append(append([]string{}, ep.Params...), ep.JSONFields...) {
			signals["endpoint.param:any"] = 0.9
			lp := strings.ToLower(strings.TrimSpace(p))
			if lp == "id" || lp == "uid" || lp == "uuid" ||
				strings.HasSuffix(lp, "_id") || strings.HasSuffix(lp, "-id") {
				signals["endpoint.param:id"] = 0.8
			}
		}
	}
	if len(spaChunks) >= 2 {
		signals["surface.spa"] = 0.9
	}
	if liveSessions > 0 {
		signals["session.own"] = 1.0
	}
	return signals
}

// flowRoutingApprovals parses explicit --approve tokens (comma
// lists, repeatable). "payloads" is granted only together with
// --payloads, mirroring payloadArmed in cmdHunt. Every other
// class needs its own exact token.
func flowRoutingApprovals(args []string) map[string]bool {
	approvals := map[string]bool{}
	if autoApproveOn(args) {
		// Per-run --auto-approve grants every flow gate
		// class (approve:payloads/replay/exploit/...), so
		// no flow is withheld as approve-blocked. Manual
		// flows stay manual; scope/rate guards unchanged.
		for _, class := range autoApproveGateClasses {
			approvals[class] = true
		}
		return approvals
	}
	payloadFlag := hasFlag(args, "--payloads")
	for i, a := range args {
		var v string
		switch {
		case a == "--approve" && i+1 < len(args):
			v = args[i+1]
		case strings.HasPrefix(a, "--approve="):
			v = strings.TrimPrefix(a, "--approve=")
		default:
			continue
		}
		for _, tok := range strings.Split(v, ",") {
			tok = strings.ToLower(strings.TrimSpace(tok))
			if tok == "" {
				continue
			}
			if tok == "payloads" && !payloadFlag {
				continue
			}
			approvals[tok] = true
		}
	}
	return approvals
}

// flowDecisionStatus maps a non-selected decision to its journal
// status. Manual flows are not-applicable (never auto), blocked
// reasons stay blocked, everything else is a named skip.
func flowDecisionStatus(d tools.FlowDecision) string {
	switch {
	case d.Flow.Gate == tools.FlowGateManual:
		return core.ToolStatusNotApplicable
	case strings.HasPrefix(d.Reason, "blocked:"):
		return core.ToolStatusBlocked
	default:
		return core.ToolStatusSkipped
	}
}

// maybeJournalFlowRouting is the cmdHunt hook. Mode off
// returns nil, writes nothing, and clears any stale
// execution plan. Flag ON computes the deterministic
// selection, appends the level-2 ledger, queues stamps for
// selected flows, installs the decisions as the execution
// plan the tool choke points consult, and prints one summary
// line. It never fails the hunt: ledger problems are named on
// stdout and the hunt proceeds with its existing gates plus
// the execution gate (which only withholds hard-gated
// launches, never grants anything).
func maybeJournalFlowRouting(runDir string, inv discovery.Inventory, args []string, liveSessions int) []tools.FlowDecision {
	if !tools.RoutingEnabled() {
		core.ClearFlowExecutionPlan()
		clearFlowExecContext()
		return nil
	}
	reg := tools.SeedFlowRegistry()
	// NEXT34: key presence ledger me bhi (bridge parity);
	// bina iske key-gated flow key hone par bhi hamesha
	// blocked:key-missing rehte the.
	signals := tools.MergeFlowSignals(
		flowRoutingSignals(inv, liveSessions),
		flowRoutingKeySignals(),
	)
	approvals := flowRoutingApprovals(args)
	decisions := tools.SelectFlows(reg, signals, tools.SelectOptions{
		Approvals: approvals,
	})

	// Level-2 ledger: one line per flow decision, append-only so
	// a resumed hunt keeps the earlier selection beside the new.
	if err := appendFlowDecisionLedger(runDir, decisions); err != nil {
		fmt.Println("hunt: flow-routing ledger unavailable:", core.Redact(err.Error()))
	}

	selected, skipped, blocked, manual := 0, 0, 0, 0
	stamps := map[string][]core.FlowStamp{}
	for _, d := range decisions {
		if d.Selected {
			selected++
			stamps[d.Tool] = append(stamps[d.Tool], core.FlowStamp{
				FlowID: d.Flow.ID, DecisionReason: d.Reason,
			})
			continue
		}
		switch flowDecisionStatus(d) {
		case core.ToolStatusBlocked:
			blocked++
		case core.ToolStatusNotApplicable:
			manual++
		default:
			skipped++
		}
	}
	// Decisions arrive score-ordered; queue each tool's stamps in
	// that order so the first execution row carries the
	// highest-scored selected flow for that tool.
	// Execution plan: the same decisions, converted for core.
	// ApproveGranted is carried explicitly because selection
	// checks signals before the approve gate, so the reason
	// alone cannot tell granted-but-signal-absent (pending,
	// may execute) from ungranted (hard gate, withheld).
	plan := make([]core.FlowExecutionEntry, 0, len(decisions))
	for _, d := range decisions {
		entry := core.FlowExecutionEntry{
			Tool: d.Tool, FlowID: d.Flow.ID, Gate: d.Flow.Gate,
			Selected: d.Selected, Reason: d.Reason,
		}
		if strings.HasPrefix(d.Flow.Gate, "approve:") {
			entry.ApproveGranted = approvals[strings.TrimPrefix(d.Flow.Gate, "approve:")]
		}
		plan = append(plan, entry)
	}
	core.SetFlowExecutionPlanMode(plan, tools.RoutingEnforce())
	// Execution wiring (integration lane): selected flows are
	// claimed at the lease choke point, argv-built/validated,
	// parsed at journal time and tracked as ran for reselect
	// dedup. See flow_routing_exec.go.
	installFlowExecContext(runDir, inv, approvals, decisions)
	toolNames := make([]string, 0, len(stamps))
	for tool := range stamps {
		toolNames = append(toolNames, tool)
	}
	sort.Strings(toolNames)
	for _, tool := range toolNames {
		core.QueueFlowStamps(tool, stamps[tool])
	}
	execSel, execPending, execDeny := core.FlowExecutionCounts()
	denyLabel := "deny-hard-gated"
	if !tools.RoutingEnforce() {
		denyLabel = "observe-would-deny (allowed, named)"
	}
	fmt.Printf("hunt: flow routing ON (mode=%s): %d flow(s) decided, %d selected, %d skipped, %d blocked, %d manual/not-applicable; execution gate over seeded tools: %d allow-selected, %d allow-signal-pending, %d %s (unseeded tools pass through); ledger flow-decisions.jsonl\n",
		tools.RoutingMode(), len(decisions), selected, skipped, blocked, manual, execSel, execPending, execDeny, denyLabel)
	return decisions
}

func appendFlowDecisionLedger(runDir string, decisions []tools.FlowDecision) error {
	if runDir == "" {
		runDir = "."
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(runDir, "flow-decisions.jsonl"),
		os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	ts := time.Now().Format(time.RFC3339)
	enc := json.NewEncoder(f)
	for _, d := range decisions {
		rec := flowDecisionRecord{
			TS: ts, Tool: d.Tool, FlowID: d.Flow.ID,
			Phase: d.Flow.Phase, Gate: d.Flow.Gate,
			Selected: d.Selected, Score: d.Score,
			DecisionReason: d.Reason,
		}
		if err := enc.Encode(rec); err != nil {
			return err
		}
	}
	return nil
}
