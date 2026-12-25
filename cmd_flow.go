// `shikari flow` — the info-flow pipeline as a command (plan/64).
//
//	shikari flow --targets <file.txt|.json|.md> --safe [--out <dir>]
//	shikari flow --target <host> --safe [--out <dir>]
//
// Runs the 10-step orchestration DAG per target (subdomains ->
// live-hosts -> ports -> crawl -> endpoints -> fingerprint ->
// targettype -> hunters -> validate -> report) and writes the per-target
// info-flow artifacts under --out/<slug>/ (subdomains.txt,
// live-hosts.txt, ports.json, urls.txt, endpoints.txt,
// fingerprint.json, headers.json, js-inventory.json,
// inventory.json, targettype-plan.json, findings.json, flow.json,
// state.json).
// One target failing never aborts the others; the exit code is
// non-zero when any target's run is not OK, and the summary names
// every target's outcome.
package main

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"shikari/core"
	"shikari/core/ai"
	"shikari/core/authz"
	"shikari/core/events"
	"shikari/core/flow"
	"shikari/core/orchestrate"
	"shikari/core/selfsolve"
	"shikari/core/store"
	"shikari/core/strategy"
	"shikari/core/targets"
	"shikari/tools"
)

const flowUsage = `Usage: shikari flow --targets <file> --safe [--out <dir>]
       shikari flow --target <host> --safe [--out <dir>]
       shikari flow --run-dir <dir> --learn [--approve] [--think-time-ms <n>]
       shikari flow --run-dir <dir> --flows <file> [--approve]
       shikari flow --run-dir <dir> --mark-refresh <req-id...>

Info-flow pipeline (plan/64): the orchestration DAG per target,
with every step's structured artifacts on disk under
--out/<slug>/ so the next tool — or the AI correlation layer —
reads the previous tool's output instead of re-running it.
  --targets <file>  targets file (.txt/.json/.md, same as auto)
  --target <host>   a single target (host or host:port)
  --out <dir>       artifact root (default "flow-out")
  --safe            required; refuses to run without it

Stateful flow engine (R3, DESIGN.md section 5): learns the normal
flow from recorded proxy traffic and flags deviations from it
(step-skip, out-of-order, replay, lifecycle, value). R3 mode
engages when ANY of --flows, --learn, or --mark-refresh is
present; DAG mode otherwise, UNCHANGED, still requiring --safe.
--safe is NOT required in R3 mode (R3's gate is --approve).
  --run-dir <dir>     the R1 proxy run dir (requests.jsonl,
                      responses.jsonl, sessions/)
  --learn             learn flows from traffic (default when no
                      --flows file is given)
  --flows <file>      operator-declared flows (steps as request-ID
                      lists) + payment_allow_list; declared flows
                      take precedence over learned ones
  --mark-refresh <id...>  mark request IDs as the refresh macro
                      (a recorded login sequence); writes
                      refresh-macro.json in the run dir, no tests run
  --account-a <name> / --account-b <name> / --account-c <name>
                      account labels (default: the first two
                      session files in <run-dir>/sessions/, sorted;
                      account-c is the third peer / fresh arm)
  --session-a <path> / --session-b <path> / --session-c <path>
                      explicit session files
  --approve           required per run for ALL deviation tests
                      (step-skip / out-of-order / replay /
                      lifecycle / value); learning + GET-step
                      replays need none. The refresh macro is
                      covered by the same --approve.
  --think-time-ms <n> fixed pause between sends (default 1500,
                      R2-owned; 0 permitted, negative rejected)
  Payment flows are learn-only by default: deviation-tested only
  when named in the --flows file's payment_allow_list.
  Outputs (run dir): flows.json, replay/flow-<run-id>.json,
  flow-candidates.md, summary.json / summary.md.
  Three different files named flow(s).json — do not confuse them:
  flows.json is the R3 run-dir output (this command); flow.json is
  the DAG artifact under --out/<slug>/; config/flows.json holds
  the H05 declared state machines.
`

// flowFlagPresent mirrors r2FlagPresent (cmd_sessions.go):
// a flag is present bare or as --flag=value.
func flowFlagPresent(args []string, name string) bool {
	if hasFlag(args, name) {
		return true
	}
	return flagVal(args, name, "") != ""
}

// isR3FlowMode reports whether the flow invocation is an R3
// engine invocation (PQ-4): R3 mode engages when ANY of
// --flows, --learn, or --mark-refresh is present; DAG mode
// otherwise, UNCHANGED, still requiring --safe.
func isR3FlowMode(args []string) bool {
	for _, name := range []string{"--flows", "--learn", "--mark-refresh"} {
		if flowFlagPresent(args, name) {
			return true
		}
	}
	return false
}

// r3Flags is the parsed R3 invocation (PQ-4/PQ-5).
type r3Flags struct {
	runDir    string
	flowsFile string
	learn     bool
	markMode  bool
	markIDs   []string
	accountA  string
	accountB  string
	accountC  string
	sessionA  string
	sessionB  string
	sessionC  string
	approved  bool
	thinkTime int
}

// parseR3Flags parses the R3 flags. --run-dir is REQUIRED
// for R3 mode; --think-time-ms defaults to 1500 (R2-owned)
// and --mark-refresh takes one or more request IDs (values
// until the next --flag, comma-separated values allowed).
func parseR3Flags(args []string) (r3Flags, error) {
	var f r3Flags
	f.runDir = flagVal(args, "--run-dir", "")
	if f.runDir == "" {
		return f, fmt.Errorf("flow R3 mode: --run-dir is required (the R1 proxy run dir holding requests.jsonl/responses.jsonl/sessions/)")
	}
	f.flowsFile = flagVal(args, "--flows", "")
	if flowFlagPresent(args, "--flows") && f.flowsFile == "" {
		return f, fmt.Errorf("flow R3 mode: --flows needs a file (operator-declared flows + payment_allow_list)")
	}
	f.learn = hasFlag(args, "--learn")
	f.accountA = flagVal(args, "--account-a", "")
	f.accountB = flagVal(args, "--account-b", "")
	f.accountC = flagVal(args, "--account-c", "")
	f.sessionA = flagVal(args, "--session-a", "")
	f.sessionB = flagVal(args, "--session-b", "")
	f.sessionC = flagVal(args, "--session-c", "")
	f.approved = bareApprove(args, "flow-write") // --approve or per-run --auto-approve
	thinkRaw := flagVal(args, "--think-time-ms", "1500")
	think, err := strconv.Atoi(thinkRaw)
	if err != nil {
		return f, fmt.Errorf("flow R3 mode: --think-time-ms %q is not a number", thinkRaw)
	}
	if think < 0 {
		return f, fmt.Errorf("flow R3 mode: --think-time-ms %d is negative (0 permitted, negative rejected)", think)
	}
	f.thinkTime = think
	if flowFlagPresent(args, "--mark-refresh") {
		f.markMode = true
		// Collect the IDs after --mark-refresh until the
		// next --flag (or the end of args). A
		// --mark-refresh=id form is also accepted.
		// flagVal returns args[i+1] for the BARE form, so
		// the bare form must use ONLY the positional scan
		// below — calling flagVal first would double-count
		// the first value. The = form takes its value from
		// flagVal, plus any positional extras after it.
		eqForm := false
		for _, a := range args {
			if strings.HasPrefix(a, "--mark-refresh=") {
				eqForm = true
				break
			}
		}
		if eqForm {
			if v := flagVal(args, "--mark-refresh", ""); v != "" {
				f.markIDs = append(f.markIDs, strings.Split(v, ",")...)
			}
		}
		for i, a := range args {
			if (a == "--mark-refresh" || strings.HasPrefix(a, "--mark-refresh=")) && i+1 < len(args) {
				for _, v := range args[i+1:] {
					if strings.HasPrefix(v, "--") {
						break
					}
					f.markIDs = append(f.markIDs, strings.Split(v, ",")...)
				}
				break
			}
		}
		if len(f.markIDs) == 0 {
			return f, fmt.Errorf("flow R3 mode: --mark-refresh needs at least one request ID")
		}
	}
	return f, nil
}

// cmdFlowR3 runs the R3 stateful flow engine (DESIGN.md
// section 5) over a recorded run dir.
func cmdFlowR3(args []string) error {
	f, err := parseR3Flags(args)
	if err != nil {
		return err
	}
	runID := filepath.Base(filepath.Clean(f.runDir))
	if f.markMode {
		// Mark mode (PQ-5): validate the IDs against
		// this run's requests.jsonl and write
		// refresh-macro.json. No tests run, no sends.
		if err := flow.MarkRefreshMacro(f.runDir, f.markIDs, runID); err != nil {
			return err
		}
		fmt.Printf("flow: marked %d request(s) as the refresh macro in %s/refresh-macro.json (run %s)\n", len(f.markIDs), f.runDir, runID)
		return nil
	}
	s, err := loadScope(args)
	if err != nil {
		return err
	}
	c := core.NewClient(s)
	eng := &flow.Engine{
		Client:        c,
		RunDir:        f.runDir,
		RunID:         runID,
		Approved:      f.approved,
		ThinkTimeMs:   f.thinkTime,
		AccountA:      f.accountA,
		AccountB:      f.accountB,
		AccountC:      f.accountC,
		FlowsFilePath: f.flowsFile,
		Emit:          events.Emit,
	}
	if f.sessionA != "" {
		sf, err := authz.LoadSessionFile(f.sessionA)
		if err != nil {
			return fmt.Errorf("flow R3 mode: --session-a: %w", err)
		}
		eng.SessionA = sf
	}
	if f.sessionB != "" {
		sf, err := authz.LoadSessionFile(f.sessionB)
		if err != nil {
			return fmt.Errorf("flow R3 mode: --session-b: %w", err)
		}
		eng.SessionB = sf
	}
	if f.sessionC != "" {
		sf, err := authz.LoadSessionFile(f.sessionC)
		if err != nil {
			return fmt.Errorf("flow R3 mode: --session-c: %w", err)
		}
		eng.SessionC = sf
	}
	sum, err := eng.Run()
	if err != nil {
		return err
	}
	fmt.Printf("flow: %d flow(s) (%d learned, %d declared); %d deviation test(s) run (cap %d, %d skipped by cap, %d refused needs --approve); %d distinct candidate(s); payment learn-only: %d -> %s/flows.json, %s/replay/flow-%s.json, %s/flow-candidates.md\n",
		sum.FlowsTotal, sum.FlowsLearned, sum.FlowsDeclared,
		sum.DeviationTestsRun, sum.DeviationTestsCap, sum.TestsSkippedByCap, sum.Refused,
		sum.DistinctCandidates, sum.PaymentLearnOnly, f.runDir, f.runDir, sum.RunID, f.runDir)
	return nil
}

func cmdFlow(args []string) error {
	if hasFlag(args, "--help") || hasFlag(args, "-h") {
		fmt.Print(flowUsage)
		return nil
	}
	// R3 mode (PQ-4): any of --flows / --learn /
	// --mark-refresh engages the stateful flow engine.
	// DAG mode otherwise, UNCHANGED, still requiring
	// --safe. An R3 invocation never enters the DAG path.
	if isR3FlowMode(args) {
		return cmdFlowR3(args)
	}
	if !hasFlag(args, "--safe") {
		return fmt.Errorf("shikari flow requires --safe\n\n%s", flowUsage)
	}
	outRoot := flagVal(args, "--out", "flow-out")
	var entries []targets.Entry
	if single := flagVal(args, "--target", ""); single != "" {
		res := targets.ParseText([]byte(single + "\n"))
		if len(res.Errors) > 0 {
			return fmt.Errorf("flow: bad --target %q: %s", single, res.Errors[0].Message)
		}
		entries = res.Entries
	} else if file := flagVal(args, "--targets", ""); file != "" {
		res, err := targets.ParseFile(file)
		if err != nil {
			return fmt.Errorf("flow: %w", err)
		}
		for _, e := range res.Errors {
			fmt.Printf("flow: skipping line %d: %s\n", e.Line, e.Message)
		}
		entries = res.Entries
	} else {
		return fmt.Errorf("flow: need --targets <file> or --target <host>\n\n%s", flowUsage)
	}
	if len(entries) == 0 {
		return fmt.Errorf("flow: no targets")
	}
	// Fast auto-repair (plan/71): re-extract cached apt tools
	// before the run; anything needing a network download is
	// deferred with a reason, never stalling a flow run.
	if rep, err := tools.FastRepair(); err == nil && rep != nil && (rep.Missing > 0 || rep.Bootstrapped) {
		fmt.Println(tools.RepairLine(rep))
	}
	var cfgs []orchestrate.TargetConfig
	// Self-solving engine (plan/69): history lives in the shared
	// store at <out>/shikari.db, so a failed step's recommended
	// strategy is recorded and the next run on a similar target
	// starts with the previously-working fix. Best-effort — a
	// store failure runs flow without history, never fails it.
	var solver *selfsolve.Engine
	var stratEng *strategy.Engine
	if st := openRunStore(outRoot); st != nil {
		defer st.Close()
		solver = &selfsolve.Engine{History: st}
		// Brain v2 Phase B: one strategy engine for the flow
		// run, history in the shared store (the DAG's ffuf
		// fallback gets engine-selected strategies; the plan
		// is nil at DAG build time — the DAG builds it — so
		// the ffuf selection uses target type "unknown").
		// Best-effort: a build failure runs flow without an
		// engine, never fails it.
		if eng, _, err := buildStrategyEngineWithHistory(args, st, outRoot); err == nil {
			stratEng = eng
		}
	}
	// Scope wiring: without Scope the DAG is apex-only and every
	// enumerated subdomain is dropped at ingest. Load scope.yaml
	// (--scope honoured) and pass it only when it actually allows
	// the entry host; otherwise warn loudly instead of silently
	// narrowing the hunt surface.
	flowScope, scopeErr := loadScope(args)
	if scopeErr != nil {
		fmt.Printf("flow: WARNING no scope loaded (%v) — DAG runs apex-only, enumerated subdomains will be dropped\n", scopeErr)
	}
	for _, e := range entries {
		baseURL := "https://" + e.Host
		if e.IsTwin() {
			baseURL = fmt.Sprintf("http://127.0.0.1:%d", e.TwinPort())
		}
		cfg := orchestrate.Config{Target: e.Host, BaseURL: baseURL, Safe: true, Solver: solver,
			Strategy: stratEng, RunDir: orchestrate.TargetDir(outRoot, e.Host, e.Port), RunID: strategy.NewRunID()}
		if flowScope != nil && flowScope.HostAllowed(e.Host) {
			cfg.Scope = flowScope
			cfg.Client = huntClient(flowScope)
		} else if flowScope != nil && !e.IsTwin() {
			fmt.Printf("flow: WARNING scope does not allow %s — DAG runs apex-only for this target\n", e.Host)
		}
		cfgs = append(cfgs, orchestrate.TargetConfig{Config: cfg, Port: e.Port})
	}
	results := orchestrate.RunTargets(context.Background(), cfgs, outRoot)
	// Plan/73: flow used to open the store only to build the
	// self-solve engine and record nothing — <out>/shikari.db
	// existed but held 0 rows, so `db status --dir <out>` could
	// not see the run at all. Record one run row per target
	// (best-effort, like every other surface: a store error
	// never fails a flow run that already wrote its artifacts).
	if st := openRunStore(outRoot); st != nil {
		defer st.Close()
		for _, r := range results {
			run := store.Run{Kind: "flow", Target: r.Target, Source: "flow"}
			if r.Err != nil {
				run.Status = "failed"
				run.Note = r.Err.Error()
			} else if r.Result != nil {
				if r.Result.OK {
					run.Status = "done"
				} else {
					run.Status = "failed"
					run.Note = r.Result.Err
				}
				if stt := r.Result.State; stt != nil {
					run.Endpoints = len(stt.Endpoints)
					run.Candidates = stt.Candidates
					run.Confirmed = stt.Confirmed
				}
			} else {
				run.Status = "failed"
			}
			recordStoreRun(st, run)
		}
	}
	okCount := 0
	for _, r := range results {
		if r.Err != nil {
			fmt.Printf("flow [%s]: ERROR %s (dir %s)\n", r.Target, r.Err, r.Dir)
			continue
		}
		res := r.Result
		steps := []string{}
		for _, s := range res.Steps {
			steps = append(steps, fmt.Sprintf("%s=%s(%d)", s.ID, s.Status, s.Count))
		}
		fmt.Printf("flow [%s]: ok=%v dir=%s\n  %s\n", r.Target, res.OK, r.Dir, strings.Join(steps, " "))
		// Plan/68: the classification the strategy step produced
		// is part of the run summary, not buried in an artifact.
		if res.State != nil && res.State.TargetTypePlan != nil {
			p := res.State.TargetTypePlan
			fmt.Printf("  targettype: %s (%s) — %s\n", p.Class, p.Confidence, p.Reason)
		}
		if res.OK {
			okCount++
		} else {
			fmt.Printf("  blocked: %s\n", res.Err)
		}
	}
	fmt.Printf("flow: %d/%d target(s) OK, artifacts under %s/\n", okCount, len(results), outRoot)
	if okCount != len(results) {
		return fmt.Errorf("flow: %d of %d target(s) did not complete OK", len(results)-okCount, len(results))
	}
	return nil
}

// cmdAICorrelate runs the correlation layer over one per-target
// info-flow dir: `shikari ai correlate --dir <target-dir>`.
// Without a key it prints the deterministic rule-engine decisions;
// with SHIKARI_AI_API_KEY set it also prints labelled model
// suggestions (advisory only). A gateway failure prints the rule
// decisions plus the one-line gateway note — never a faked model
// answer.
func cmdAICorrelate(args []string) error {
	dir := flagVal(args, "--dir", "")
	if dir == "" {
		return fmt.Errorf("usage: shikari ai correlate --dir <target-dir>")
	}
	decisions, st, err := ai.CorrelateDir(dir)
	if err != nil {
		return err
	}
	// Plan/83: every rule decision is one correlate_rule event
	// (rule id + title + reason) in the live stream, so the twin
	// proof's `ai correlate --dir .` step leaves its rule hits in
	// events.jsonl alongside the hunt/validate events.
	if evLog, evErr := events.Open(dir); evErr == nil {
		events.SetCurrent(evLog)
		events.SetStep("correlate")
		for _, d := range decisions {
			events.Emit(events.Rule("correlate", d.RuleID, d.Title+" — "+d.Reason))
		}
		events.Emit(events.Phase("correlate", "", "done", fmt.Sprintf("%d rule decision(s)", len(decisions))))
		_ = evLog.Close()
		events.SetCurrent(nil)
	}
	prov, present, err := ai.NewProviderFromEnv()
	// Plan/81: the live TUI shows brain/correlation lines from
	// correlation.txt, so render once and write it (best-effort:
	// a write failure never fails correlate). Every branch below
	// renders the same text it prints.
	render := func(model []ai.Decision, note string) string {
		return ai.RenderDecisions(st.Target, decisions, model, note)
	}
	writeCorrelation := func(text string) {
		_ = os.WriteFile(filepath.Join(dir, "correlation.txt"), []byte(text), 0o644)
	}
	// Wave4-B routing: correlate decisions (rule + model) compile
	// into ai-queue.json, the same strategy-queue artifact
	// `ai --plan` writes, so next-moves are consumed downstream
	// instead of dying in correlation.txt prose. Advisory only;
	// a write failure is printed, never hidden.
	writeQueue := func(model []ai.Decision) {
		queue := ai.CompileDecisions(append(append([]ai.Decision{}, decisions...), model...))
		if err := ai.WriteQueue(dir, queue); err != nil {
			fmt.Printf("ai correlate: ai-queue.json write failed: %v\n", err)
			return
		}
		fmt.Printf("ai correlate: queue %d accepted, %d rejected -> %s (advisory)\n",
			len(queue.Items), len(queue.Rejected), filepath.Join(dir, ai.QueueFileName))
	}
	if err != nil {
		text := render(nil, "provider config error: "+err.Error()+" — rule engine only")
		writeCorrelation(text)
		fmt.Print(text)
		writeQueue(nil)
		return nil
	}
	if !present {
		text := render(nil, "no API key (SHIKARI_AI_API_KEY unset) — deterministic rule engine only")
		writeCorrelation(text)
		fmt.Print(text)
		writeQueue(nil)
		return nil
	}
	_, model, err := ai.CorrelateWithProvider(st, prov)
	if err != nil {
		text := render(nil,
			fmt.Sprintf("model call failed (%s) — deterministic rule engine only, exactly 1 attempt, never retried", err.Error()))
		writeCorrelation(text)
		fmt.Print(text)
		writeQueue(nil)
		return nil
	}
	text := render(model, "model used: "+prov.Name())
	writeCorrelation(text)
	fmt.Print(text)
	writeQueue(model)
	return nil
}
