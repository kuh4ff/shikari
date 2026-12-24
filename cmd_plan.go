package main

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"

	"shikari/core"
	"shikari/core/ai"
	"shikari/core/detect"
	"shikari/core/events"
	"shikari/core/flow"
	"shikari/core/intercept"
	"shikari/core/planner"
	"shikari/core/store"
)

// cmdPlan is `shikari plan` (R7, DESIGN.md §9): the
// self-thinking hunt planner over an R1 proxy run dir. It
// generates the ranked hypothesis list from the recorded
// inventory (endpoints, params, param classes, auth model)
// and, optionally, learned flows — and prints it. It sends
// NOTHING and needs no --approve.
//
// Flags:
//
//	--run-dir <dir>    R1 proxy run dir (requests.jsonl; REQUIRED)
//	--out <dir>        output dir for plan.json + summary (default: the run dir)
//	--flows <file>     learned flows JSON (optional; enables business-logic hypotheses)
//	--store <file>     strategy-history store (optional; enables cross-hunt memory)
//	--target-type <t>  target type for the memory lookup (e.g. e-commerce; default "")
//	--dry-run          print the ranked list; write nothing
//
// Without --store, memory is disabled and the fixed payoff
// order runs (negative control (a)). The store is opened
// here and closed EXPLICITLY before return — never via
// defer (store.Close is not idempotent).
func cmdPlan(args []string) error {
	f, err := parsePlanFlags(args)
	if err != nil {
		return err
	}
	if f.runDir == "" {
		return fmt.Errorf("plan: --run-dir is required (an R1 proxy run dir — run `shikari proxy` first)")
	}
	outDir := f.outDir
	if outDir == "" {
		outDir = f.runDir
	}

	recs, bad, err := detect.LoadRecordedRequests(f.runDir)
	if err != nil {
		return err
	}
	if bad > 0 {
		fmt.Printf("plan: %d corrupt requests.jsonl line(s) skipped\n", bad)
	}
	reqs := make([]*intercept.RecordedRequest, 0, len(recs))
	for i := range recs {
		reqs = append(reqs, &recs[i])
	}

	var flows []flow.Flow
	if f.flowsPath != "" {
		flows, err = flow.LoadFlowsJSON(f.flowsPath)
		if err != nil {
			return fmt.Errorf("plan: --flows: %w", err)
		}
	}

	hyps := planner.Generate(reqs, flows)

	// Cross-hunt memory (opt-in via --store). The previous
	// hunt's ledger in the run dir feeds the deferral
	// decision; the store feeds the confirmed-strategy
	// boost. Both are advisory: memory reorders, never
	// deletes.
	memoryNote := "memory disabled — fixed payoff order"
	if f.storePath != "" {
		st, err := store.Open(f.storePath)
		if err != nil {
			return fmt.Errorf("plan: --store: %w", err)
		}
		ledger, lerr := planner.ReadLedger(filepath.Join(f.runDir, "ledger.jsonl"))
		if lerr != nil {
			_ = st.Close()
			return fmt.Errorf("plan: ledger: %w", lerr)
		}
		mem := planner.Memory{Enabled: true, History: st, TargetType: f.targetType}
		hyps = mem.Prioritise(hyps, ledger)
		memoryNote = fmt.Sprintf("memory on (store %s, target type %q, 30-day window)", f.storePath, f.targetType)
		// Explicit close before any write/return — the
		// store handle must not outlive this command.
		if cerr := st.Close(); cerr != nil {
			return fmt.Errorf("plan: --store close: %w", cerr)
		}
	}

	plan := planner.NewPlan("", f.targetType, hyps, memoryNote)

	// Wave4-B queue consumer: if ai --plan / ai correlate routed
	// suggestions into ai-queue.json in this run dir, surface them
	// next to the hypotheses. Advisory only - plan sends nothing
	// and queue items execute nothing; they are next-move
	// proposals for the operator / hunt module selection.
	if queue, qerr := ai.LoadQueue(f.runDir); qerr == nil {
		fmt.Printf("plan: ai-queue.json: %d advisory item(s), %d rejected (source %s)\n",
			len(queue.Items), len(queue.Rejected), queue.Source)
		for _, it := range queue.Items {
			fmt.Printf("  queue: %s %s (%s, advisory)\n", it.Hunter, it.URL, it.Source)
		}
	}

	if f.dryRun {
		printPlan(plan)
		fmt.Printf("plan: dry-run — %d hypotheses; wrote nothing, sent nothing\n", len(hyps))
		return nil
	}

	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("plan: out dir: %w", err)
	}
	// Event log in the output dir (same pattern as diff/api):
	// the hypothesis_planned events land in events.jsonl,
	// and the TUI tails them for its plan status line.
	if evLog, evErr := events.Open(outDir); evErr != nil {
		fmt.Println("plan: event log unavailable:", core.Redact(evErr.Error()))
	} else {
		events.SetCurrent(evLog)
		events.SetStep("plan")
		for _, h := range hyps {
			events.Emit(events.HypothesisPlanned(h.ID, h.Endpoint, h.Class, h.Engine))
		}
		_ = evLog.Close()
		events.SetCurrent(nil)
	}

	if err := planner.WritePlan(filepath.Join(outDir, "plan.json"), plan); err != nil {
		return err
	}
	stats := planner.Summarise(hyps, nil)
	if err := planner.WriteSummary(outDir, stats); err != nil {
		return err
	}
	printPlan(plan)
	fmt.Printf("plan: %d hypotheses (%d open, %d deferred by memory) — see %s\n",
		stats.Generated, stats.Open, stats.Deferred, filepath.Join(outDir, "plan.json"))
	return nil
}

// printPlan prints the ranked hypothesis list: rank, id,
// class, engine, endpoint, param, claim, falsification,
// status. No bodies, no payload text, no session values —
// the plan names endpoints and params only.
func printPlan(p *planner.Plan) {
	fmt.Printf("plan: %s\n", p.MemoryNote)
	for i, h := range p.Hypotheses {
		param := h.Param
		if param == "" {
			param = "-"
		}
		fmt.Printf("%3d. [%s] %s (%s, engine %s, payoff %d) param=%s\n     claim: %s\n     falsify: %s\n     status: %s",
			i+1, h.ID, h.Class, h.Endpoint, h.Engine, h.PayoffRank, param, h.Claim, h.Falsification, h.Status)
		if h.CloseReason != "" {
			fmt.Printf(" (%s)", h.CloseReason)
		}
		fmt.Println()
	}
}

// planFlags is the parsed `shikari plan` flag set.
type planFlags struct {
	runDir     string
	outDir     string
	flowsPath  string
	storePath  string
	targetType string
	dryRun     bool
}

func parsePlanFlags(args []string) (planFlags, error) {
	var f planFlags
	f.runDir = flagVal(args, "--run-dir", "")
	f.outDir = flagVal(args, "--out", "")
	f.flowsPath = flagVal(args, "--flows", "")
	f.storePath = flagVal(args, "--store", "")
	f.targetType = flagVal(args, "--target-type", "")
	f.dryRun = hasFlag(args, "--dry-run")
	// Reject unknown --flags early: a typo'd flag must not
	// silently change the plan (mirrors the api flag guard).
	for _, a := range args {
		if !strings.HasPrefix(a, "--") {
			continue
		}
		name := a
		if i := strings.Index(a, "="); i >= 0 {
			name = a[:i]
		}
		switch name {
		case "--run-dir", "--out", "--flows", "--store", "--target-type", "--dry-run":
		default:
			return f, fmt.Errorf("plan: unknown flag %q", a)
		}
	}
	return f, nil
}
