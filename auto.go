// SHIKARI auto mode (plan/36): `shikari auto --targets <file> --safe`
// runs the whole pipeline for every target in the list, in order,
// with no manual step between phases: init scope -> discover --deep
// -> matrix -> hunt --safe -> validate -> report -> ai --plan.
//
// The targets list IS the scope: a host not in the list is never
// probed. Destructive tests are always OFF in auto mode (the
// --destructive flag is refused). Each target gets its own output
// directory <out>/<slug>/; a run summary (auto-summary.json +
// auto-summary.md) is written at the top. Checkpoints reuse
// core/checkpoint: `shikari auto --resume` skips finished targets
// and continues from the next unfinished one.
package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/checkpoint"
	"shikari/core/fileacl"
	"shikari/core/orchestrate"
	"shikari/core/payloads"
	"shikari/core/selfheal"
	"shikari/core/selfsolve"
	"shikari/core/store"
	"shikari/core/strategy"
	"shikari/core/targets"
	"shikari/core/targettype"
	"shikari/discovery"
	"shikari/tools"
	"shikari/twin"
)

// autoResult is one target's row in the run summary.
type autoResult struct {
	Target string `json:"target"`
	Slug   string `json:"slug"`
	Status string `json:"status"` // done | failed | skipped
	Reason string `json:"reason,omitempty"`
	// SelfHeal records the self-heal outcome for a failed target
	// (plan/63 §4.6): "<mode>: <action> — <detail>" plus the exact
	// user step when one exists. Empty when no failure mode matched.
	SelfHeal string `json:"self_heal,omitempty"`
	// SelfSolve records the self-solving outcome for a failed
	// target (plan/69 §5): "<mode>: <action> — <detail>" for a NEW
	// failure selfheal did not recognise, plus the recommended
	// strategy. Empty when no new mode matched either.
	SelfSolve string `json:"self_solve,omitempty"`
	// Endpoints is the headline count: app routes + API routes.
	// Static assets are excluded (plan/50) and reported in
	// EndpointsTotal/StaticAssets.
	Endpoints       int    `json:"endpoints"`
	EndpointsTotal  int    `json:"endpoints_total,omitempty"`
	StaticAssets    int    `json:"static_assets,omitempty"`
	EndpointsTested int    `json:"endpoints_tested,omitempty"`
	ParamsFound     int    `json:"params_found,omitempty"`
	FormsFound      int    `json:"forms_found,omitempty"`
	RolesMeasured   int    `json:"roles_measured,omitempty"`
	ToolsRun        int    `json:"tools_run,omitempty"`
	ToolsMissing    int    `json:"tools_missing,omitempty"`
	Candidates      int    `json:"candidates"`
	Confirmed       int    `json:"confirmed"`
	Rejected        int    `json:"rejected"`
	DurationMS      int64  `json:"duration_ms"`
	AI              string `json:"ai"` // model | rule-engine | skipped: ...
	// TargetType is the plan/68 classification for the target
	// ("unknown" when the evidence was too thin to classify).
	TargetType string   `json:"target_type,omitempty"`
	Modules    []string `json:"modules,omitempty"`
	Started    string   `json:"started"`
	Finished   string   `json:"finished"`
}

// autoSummary is the whole auto run, written to auto-summary.json.
type autoSummary struct {
	Started     string       `json:"started"`
	Finished    string       `json:"finished"`
	TargetsFile string       `json:"targets_file"`
	OutDir      string       `json:"out_dir"`
	Targets     []autoResult `json:"targets"`
}

func (s *autoSummary) counts() (done, failed, skipped, endpoints, cands, confirmed int) {
	for _, t := range s.Targets {
		switch t.Status {
		case "done":
			done++
		case "failed":
			failed++
		case "skipped":
			skipped++
		}
		endpoints += t.Endpoints
		cands += t.Candidates
		confirmed += t.Confirmed
	}
	return
}

// autoSummaryMarkdown renders the human-readable summary.
func autoSummaryMarkdown(s *autoSummary) string {
	done, failed, skipped, endpoints, cands, confirmed := s.counts()
	var b strings.Builder
	b.WriteString("# SHIKARI auto summary\n\n")
	fmt.Fprintf(&b, "Started: %s\n\nFinished: %s\n\nTargets file: %s\n\nOut dir: %s\n\n",
		s.Started, s.Finished, s.TargetsFile, s.OutDir)
	b.WriteString("| target | type | status | endpoints | candidates | confirmed | rejected | ai | duration |\n")
	b.WriteString("|---|---|---|---|---|---|---|---|---|\n")
	for _, t := range s.Targets {
		fmt.Fprintf(&b, "| %s | %s | %s | %d | %d | %d | %d | %s | %d ms |\n",
			t.Target, t.TargetType, t.Status, t.Endpoints, t.Candidates, t.Confirmed, t.Rejected, t.AI, t.DurationMS)
		if t.Reason != "" {
			fmt.Fprintf(&b, "|  | reason: %s | | | | | | | |\n", t.Reason)
		}
	}
	fmt.Fprintf(&b, "\nTotals: %d target(s), %d done, %d failed, %d skipped; %d endpoints, %d candidates, %d confirmed findings.\n",
		len(s.Targets), done, failed, skipped, endpoints, cands, confirmed)
	totalRows, staticTotal := 0, 0
	for _, t := range s.Targets {
		totalRows += t.EndpointsTotal
		staticTotal += t.StaticAssets
	}
	if staticTotal > 0 {
		fmt.Fprintf(&b, "Endpoints exclude static assets (bundle chunks, images, fonts): %d inventory rows incl. %d static assets.\n", totalRows, staticTotal)
	}
	b.WriteString("\nScope rule: the targets list is the scope — no host outside the list was probed. Destructive tests OFF. AI output is advisory only.\n")
	return b.String()
}

// cmdAuto runs `shikari auto`.
func cmdAuto(args []string) error {
	targetsFile := flagVal(args, "--targets", "")
	if targetsFile == "" {
		return fmt.Errorf("usage: shikari auto --targets <file.txt|.json|.md> --safe [--out <dir>] [--modules <list>] [--payloads --approve payloads] [--resume] [--no-ai]")
	}
	if !hasFlag(args, "--safe") {
		return fmt.Errorf("auto mode refuses to run without --safe")
	}
	if hasFlag(args, "--destructive") {
		return fmt.Errorf("auto mode refuses --destructive: destructive tests are always OFF in auto mode")
	}
	if err := checkAutoApproveFlags(args); err != nil {
		return err
	}
	out := flagVal(args, "--out", "auto-out")
	modulesFlag := flagVal(args, "--modules", "")
	resume := hasFlag(args, "--resume")
	noAI := hasFlag(args, "--no-ai")
	payloadMode := (hasFlag(args, "--payloads") || autoApproveOn(args)) && approveHas(args, "payloads")
	if hasFlag(args, "--payloads") && !payloadMode {
		return fmt.Errorf("auto mode: --payloads needs --approve payloads (no payloads sent)")
	}
	modules := targets.DefaultModules
	if allRunRequested(args) { // Lane C ALLRUN
		modules = allRunModules()
		modulesFlag = ""
	}
	applyAllToolsMode(args)
	if modulesFlag != "" {
		modules = strings.Split(modulesFlag, ",")
		for i := range modules {
			modules[i] = strings.TrimSpace(modules[i])
		}
	}
	if bad := targets.ValidateModules(modules); bad != "" {
		return fmt.Errorf("unknown module %q (known: %s)", bad, strings.Join(targets.KnownModules, ","))
	}

	parsed, err := targets.ParseFile(targetsFile)
	if err != nil {
		return err
	}
	for _, pe := range parsed.Errors {
		fmt.Printf("auto: targets file line %d skipped: %s\n", pe.Line, pe.Message)
	}
	// Self-heal (plan/63 §4.1, #6): the first bad line gets its
	// diagnosis + the exact fix step, once per run.
	if len(parsed.Errors) > 0 {
		healStartupErr(fmt.Errorf("targets file line %d skipped: %s", parsed.Errors[0].Line, parsed.Errors[0].Message))
	}
	if parsed.Duplicates > 0 {
		fmt.Printf("auto: %d duplicate target(s) skipped (first kept)\n", parsed.Duplicates)
	}
	if len(parsed.Entries) == 0 {
		return fmt.Errorf("no valid targets in %s (%d line(s) skipped)", targetsFile, len(parsed.Errors))
	}
	fmt.Printf("auto mode: scope = the targets list (%d target(s)); only listed targets will be probed; destructive OFF; rate 5/sec\n",
		len(parsed.Entries))
	printAutoApproveBanner("auto", "targets-list", args)
	// Loud tool preflight (plan/50): from a fresh directory the
	// recon tools are NOT on PATH — say at the start which tools
	// this run will actually have, instead of burying a 0 in
	// coverage.json at the end.
	fmt.Println(discovery.PreflightLine(discovery.ToolPreflight()))
	// Bundled-dir preflight: the bundled dir is first on the
	// resolution path, so a tool installed there counts even
	// from a fresh directory with no PATH setup.
	bundledDir, resolved, total, repair := tools.Preflight(discovery.DiscoveryTools)
	fmt.Printf("tools: bundled dir %s, resolved %d/%d\n", bundledDir, resolved, total)
	if repair != nil && (repair.Missing > 0 || repair.Bootstrapped) {
		fmt.Println(tools.RepairLine(repair))
	}

	// Hunt/validate/report inside each target write their store
	// rows with source "auto" (huntSource).
	huntSource = "auto"

	startCwd, err := os.Getwd()
	if err != nil {
		return err
	}
	outAbs, err := filepath.Abs(out)
	if err != nil {
		return err
	}
	if err := os.MkdirAll(outAbs, 0o755); err != nil {
		return err
	}
	// Top-level store at <out>/shikari.db (core/store, plan/45):
	// one store for the whole run; per-target JSONs are imported
	// into it after each target (recordAutoStore). Best-effort —
	// a store error never fails an auto run.
	autoSt := openRunStore(outAbs)
	if autoSt != nil {
		defer autoSt.Close()
	}
	// Brain v2 Phase B: one strategy engine for the auto run,
	// history in the shared store (the DAG's ffuf fallback gets
	// engine-selected strategies). Best-effort — a build
	// failure runs auto without an engine, never fails it.
	var stratEng *strategy.Engine
	if eng, _, err := buildStrategyEngineWithHistory(args, autoSt, outAbs); err == nil {
		stratEng = eng
	}
	// Payload vendor root is relative to the working directory
	// (plan/32 note: a scratch dir without third_party/ proves
	// nothing about payloads). Fail fast when it cannot be found
	// instead of running a "payload" run that sends nothing.
	vendorRoot := ""
	if payloadMode {
		vendorRoot, err = resolveVendorRoot(startCwd)
		if err != nil {
			return err
		}
	} else if vr, err := resolveVendorRoot(startCwd); err == nil {
		// Default mode (plan/47): best-effort only. With the tree
		// linked into each per-target dir, the payload-set
		// provisions succeed and the hunt runs without the seven
		// loud "environment not fully set up" lines; without it
		// (a scratch dir outside the repo) the provisions fail
		// loudly but non-fatally, exactly as before, and the
		// hunters still run on their built-in probes.
		vendorRoot = vr
	}

	// Auto checkpoints live in <out>/checkpoints.jsonl (step "auto",
	// item = target slug). A fresh run resets the log so stale done
	// marks from an older list never skip a target; --resume keeps it.
	ckpt, err := checkpoint.Open(outAbs)
	if err != nil {
		return err
	}
	var prior map[string]autoResult
	if resume {
		if len(ckpt.Events()) == 0 {
			fmt.Println("auto resume: no auto checkpoints found — running all targets")
		} else {
			fmt.Printf("auto resume: %d checkpoint event(s), %d target(s) done — skipping those\n",
				len(ckpt.Events()), ckpt.DoneCount())
		}
		prior = loadPriorSummary(outAbs)
	} else if err := ckpt.Reset(); err != nil {
		return err
	}

	summary := &autoSummary{
		Started:     time.Now().UTC().Format(time.RFC3339),
		TargetsFile: targetsFile,
		OutDir:      outAbs,
	}
	for _, e := range parsed.Entries {
		slug := e.Slug()
		if resume && ckpt.IsDone("auto", slug) {
			if prev, ok := prior[slug]; ok {
				prev.Status = "done"
				prev.Reason = "already done (resume — not re-run)"
				summary.Targets = append(summary.Targets, prev)
				fmt.Printf("auto [%s] skipped: already done (resume)\n", slug)
				continue
			}
			summary.Targets = append(summary.Targets, autoResult{
				Target: e.Addr(), Slug: slug, Status: "skipped",
				Reason: "already done (resume — not re-run, no prior summary row)",
			})
			fmt.Printf("auto [%s] skipped: already done (resume)\n", slug)
			continue
		}
		res := runAutoTarget(e, outAbs, modules, payloadMode, autoApproveOn(args), vendorRoot, noAI, autoSt, stratEng, installConsentForwardArgs(args))
		if res.Status == "done" {
			if err := ckpt.Done("auto", slug,
				fmt.Sprintf("%d endpoints, %d candidates, %d confirmed", res.Endpoints, res.Candidates, res.Confirmed)); err != nil {
				fmt.Printf("auto [%s] warning: checkpoint write failed: %s\n", slug, core.Redact(err.Error()))
			}
		} else {
			_ = ckpt.Skipped("auto", slug, res.Reason)
		}
		// Shared store (core/store, plan/45): one run row per
		// target in the top-level store, plus an import of the
		// target's JSON exports so the top-level store holds
		// everything. Resume-skipped targets never reach here —
		// their rows already exist from the earlier run.
		recordAutoStore(autoSt, outAbs, res)
		summary.Targets = append(summary.Targets, res)
	}
	summary.Finished = time.Now().UTC().Format(time.RFC3339)
	if err := writeJSON(filepath.Join(outAbs, "auto-summary.json"), summary); err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outAbs, "auto-summary.md"),
		[]byte(autoSummaryMarkdown(summary)), 0o644); err != nil {
		return err
	}
	done, failed, skipped, _, _, confirmed := summary.counts()
	fmt.Printf("auto done: %d target(s), %d done, %d failed, %d skipped, %d confirmed finding(s) -> %s\n",
		len(summary.Targets), done, failed, skipped, confirmed, outAbs)
	return nil
}

// recordAutoStore records one auto target's run row in the
// top-level store and imports the target's JSON exports into it,
// so <out>/shikari.db holds every target (core/store, plan/45).
// No-op when the store could not be opened. Import is idempotent
// (upserts), so a re-run never duplicates rows.
func recordAutoStore(st *store.Store, outAbs string, res autoResult) {
	if st == nil {
		return
	}
	recordStoreRun(st, store.Run{Kind: "auto", Target: autoStoreTarget(res.Target), Started: res.Started,
		Finished: res.Finished, Status: res.Status, Endpoints: res.Endpoints,
		Candidates: res.Candidates, Confirmed: res.Confirmed, Rejected: res.Rejected,
		Note: "ai: " + res.AI + "; reason: " + res.Reason, Source: "auto"})
	if _, err := st.Import(filepath.Join(outAbs, res.Slug), "auto"); err != nil {
		fmt.Fprintf(os.Stderr, "store warning: auto import for %s failed: %s\n", res.Slug, core.Redact(err.Error()))
	}
}

// autoStoreTarget is the store identity for an auto target: the
// inventory host, not host:port. The first version recorded
// res.Target ("127.0.0.1:12777") while Import records the inventory
// target ("127.0.0.1"), so one twin showed up as two targets in
// `db status`. Strip a single trailing :<digits> port; anything
// else passes through unchanged.
func autoStoreTarget(target string) string {
	if i := strings.LastIndex(target, ":"); i > 0 {
		port := target[i+1:]
		if len(port) > 0 {
			ok := true
			for _, ch := range port {
				if ch < '0' || ch > '9' {
					ok = false
				}
			}
			if ok {
				return target[:i]
			}
		}
	}
	return target
}

// loadPriorSummary reads the previous run's summary for --resume
// carry-forward. A missing or broken file is not fatal — targets
// are simply re-run.
func loadPriorSummary(outAbs string) map[string]autoResult {
	data, err := os.ReadFile(filepath.Join(outAbs, "auto-summary.json"))
	if err != nil {
		return nil
	}
	var s autoSummary
	if err := json.Unmarshal(data, &s); err != nil {
		return nil
	}
	m := map[string]autoResult{}
	for _, t := range s.Targets {
		m[t.Slug] = t
	}
	return m
}

// resolveVendorRoot finds the vendored payload tree for --payloads:
// next to the binary first (the installed layout), then the working
// directory (running from the repo root), then the build-time source
// tree this file was compiled from (runtime.Caller — the laptop exe
// is built from D:\tools\shikari-src while scans run from other
// dirs). Each base is also walked UP: the tool is often run from a
// subdirectory of the repo (twin-run/, a per-target dir), and the
// tree lives at the repo root. Neither found is an error.
//
// It returns the TREE itself (the dir the loader reads —
// payloads.DefaultVendorRoot), NOT its parent: hunt's provisioner
// passes the return straight to the loader, and the parent made
// every provision load 0 lines with no error (plan/47). Callers
// that need the parent (auto's third_party symlink) take
// filepath.Dir of the return.
//
// The vendored path literal lives ONLY in the loader
// (core/payloads, plan/24) — H55 flags any other file naming it.
// So this function builds the path from the loader's exported
// constant instead of writing the literal here.
//
// Plan/81 fix: the probe calls in cmdHunt/cmdValidate used the raw
// relative DefaultVendorRoot instead of this resolver, so vendor
// payloads silently loaded 0 lines whenever the scan ran from a
// non-repo dir (laptop twin run). Every caller must go through
// resolvedVendorRoot below, never the raw constant.
func resolveVendorRoot(startCwd string) (string, error) {
	// First-run fetched subset (npm installs carry no payload
	// tree; see core/payloads/fetch.go) wins when complete.
	if payloads.CachedAvailable() {
		return payloads.CacheRoot(), nil
	}
	cands := []string{}
	if exe, err := os.Executable(); err == nil {
		cands = append(cands, filepath.Dir(exe))
	}
	cands = append(cands, startCwd)
	if _, file, _, ok := runtime.Caller(0); ok {
		cands = append(cands, filepath.Dir(file))
	}
	for _, base := range cands {
		// Walk up from base to the filesystem root.
		for dir := base; ; dir = filepath.Dir(dir) {
			if st, err := os.Stat(filepath.Join(dir, payloads.DefaultVendorRoot)); err == nil && st.IsDir() {
				abs, err := filepath.Abs(filepath.Join(dir, payloads.DefaultVendorRoot))
				if err != nil {
					return "", err
				}
				return abs, nil
			}
			parent := filepath.Dir(dir)
			if parent == dir {
				break
			}
		}
	}
	return "", fmt.Errorf("payload vendor root not found next to the binary, in the working directory, in the build-time source tree, or in any parent — run from the repo root or copy the vendored payload tree next to shikari")
}

// resolvedVendorRoot returns the vendored payload tree location, or
// the relative DefaultVendorRoot when it cannot be resolved (callers
// then report "payload vendor dir missing" exactly as before).
// Every payload caller must use this, never the raw constant —
// the raw constant is CWD-relative and loads 0 vendor lines from
// any non-repo scan dir (plan/81 laptop twin run).
func resolvedVendorRoot() string {
	if r, err := resolveVendorRoot("."); err == nil {
		return r
	}
	return payloads.DefaultVendorRoot
}

// writeAutoScope writes config/scope.yaml for one auto target. The
// target is the HOSTNAME only: the Scope Guard compares
// u.Hostname(), so a port in `target:` would block every request.
// Out-of-scope comes from the list entry only — auto invents none.
func writeAutoScope(e targets.Entry) error {
	var b strings.Builder
	b.WriteString("# SHIKARI scope.yaml — written by `shikari auto`.\n")
	b.WriteString("# Scope = this target only (the targets list is the scope).\n")
	b.WriteString("# Accounts are NAMES ONLY. Never put a password, token or secret here.\n")
	fmt.Fprintf(&b, "target: %s\nin_scope:\n  - %s\n", e.Host, e.Host)
	if len(e.OutOfScope) > 0 {
		b.WriteString("out_of_scope:\n")
		for _, o := range e.OutOfScope {
			fmt.Fprintf(&b, "  - %s\n", strings.TrimSpace(o))
		}
	} else {
		b.WriteString("out_of_scope: []\n")
	}
	b.WriteString("rate_limit: 5\naccounts:\n  - test-a\n  - test-b\n  - test-admin\ndestructive_tests: false\nallowed:\n  - GET\n  - HEAD\nblocked_paths:\n  - /api/payment/complete\n  - /api/user/delete\n")
	if err := os.MkdirAll("config", 0o755); err != nil {
		return err
	}
	// Owner-only: scope.yaml decides what may be tested; another
	// local account must not be able to widen it (wave-2 Worker S).
	return fileacl.WriteFileOwnerOnly("config/scope.yaml", []byte(b.String()))
}

// autoPhase prints one watchable progress line per phase and runs it.
// twinDiscoverArtifacts builds the discover artifacts for a twin
// target from its pre-seeded inventory: graph.json,
// graph-centrality.json and coverage.json (same builders cmdDiscover
// uses), plus the per-target store's target/endpoint rows. The twin
// has no live discovery to run and no external tools, so the tool
// list is empty and the coverage is purely inventory-derived.
// Runs in the target dir (the caller chdir'd there).
func twinDiscoverArtifacts() error {
	inv, err := discovery.LoadInventory(".")
	if err != nil {
		return err
	}
	graph := discovery.BuildGraph(inv)
	if err := discovery.WriteJSON(".", "graph.json", graph); err != nil {
		return err
	}
	centrality := struct {
		Centrality []discovery.NodeScore `json:"centrality"`
		AttackPath [][]string            `json:"attack_paths"`
	}{
		Centrality: discovery.DegreeCentrality(graph),
		AttackPath: discovery.ShortestPaths(graph),
	}
	if err := discovery.WriteJSON(".", "graph-centrality.json", centrality); err != nil {
		return err
	}
	cov := discovery.ComputeCoverage(inv, nil)
	if err := discovery.WriteJSON(".", "coverage.json", cov); err != nil {
		return err
	}
	if st := openRunStore("."); st != nil {
		defer st.Close()
		_ = st.RecordTarget(inv.Target, currentStoreSource())
		_ = st.RecordEndpoints(inv.Target, inv.Endpoints, currentStoreSource())
		recordStoreRun(st, store.Run{Kind: "discover", Target: inv.Target, Status: "done",
			Endpoints: len(inv.Endpoints), Source: currentStoreSource()})
	}
	nonStatic, total, static := inv.EndpointCounts()
	fmt.Printf("discover done: %d endpoints (%d inventory rows incl. %d static assets) (twin pre-seeded), graph.json (%d nodes, %d edges), coverage: %s\n",
		nonStatic, total, static, len(graph.Nodes), len(graph.Edges), cov.Summary())
	return nil
}

func autoPhase(slug, phase string, fn func() error) error {
	fmt.Printf("auto [%s] phase=%s ...\n", slug, phase)
	if err := fn(); err != nil {
		fmt.Printf("auto [%s] phase=%s result=failed: %s\n", slug, phase, core.Redact(err.Error()))
		return err
	}
	fmt.Printf("auto [%s] phase=%s result=ok\n", slug, phase)
	return nil
}

// runAutoTarget runs the full pipeline for one target in its own
// directory <out>/<slug>/. A failed phase marks the target failed
// and the run continues with the next target.
//
// res is a NAMED return: the deferred Finished/DurationMS write
// must land in the value the caller receives. (First version used
// an unnamed return and the defer ran after the copy — the summary
// showed duration_ms 0 and an empty finished timestamp.)
// autoContinueAfterPhase decides whether the auto pipeline
// continues past a failed phase (deepwave backend audit:
// auto.go kept the abort pattern lane A fixed in the TUI
// pipeline -- hunt error skipped validate+report, validate
// error skipped report, discover error skipped everything
// even with a partial inventory on disk; report is the main
// artifact, so a phase error must never silently eat it).
// discover continues only with an inventory to hunt;
// hunt continues only with candidates to validate;
// validate always continues to report. No artifact = the
// old fail-fast (an empty report would be a jhootha empty).
func autoContinueAfterPhase(phase string, err error, artifactPresent bool) bool {
	if err == nil {
		return true
	}
	switch phase {
	case "discover", "hunt":
		return artifactPresent
	case "validate":
		return true
	}
	return false
}

func runAutoTarget(e targets.Entry, outAbs string, modules []string, payloadMode bool, autoApprove bool, vendorRoot string, noAI bool, runStore *store.Store, stratEng *strategy.Engine, installArgs []string) (res autoResult) {
	slug := e.Slug()
	res = autoResult{
		Target:  e.Addr(),
		Slug:    slug,
		Status:  "failed",
		Modules: modules,
		Started: time.Now().UTC().Format(time.RFC3339),
		AI:      "not run",
	}
	defer func() {
		res.Finished = time.Now().UTC().Format(time.RFC3339)
		res.DurationMS = time.Since(mustParseTime(res.Started)).Milliseconds()
	}()
	dir := filepath.Join(outAbs, slug)
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		res.Reason = "mkdir: " + core.Redact(err.Error())
		return res
	}
	oldWd, err := os.Getwd()
	if err != nil {
		res.Reason = "getwd: " + core.Redact(err.Error())
		return res
	}
	if err := os.Chdir(dir); err != nil {
		res.Reason = "chdir: " + core.Redact(err.Error())
		return res
	}
	defer func() { _ = os.Chdir(oldWd) }()
	// Gap-fix (hunt --run): auto's run dir is this per-target
	// dir (the chdir above). Every phase below therefore passes
	// --run "." explicitly, and the DAG config's RunDir is "."
	// for the same reason — the wiring is explicit, not a
	// silent CWD default. Config stays CWD-relative (it lives
	// in this same dir, config/scope.yaml etc.).

	twinMode := e.IsTwin()
	var stopTwin func()
	fail := func(reason string) autoResult {
		if stopTwin != nil {
			stopTwin()
		}
		res.Reason = reason
		// Self-heal (plan/63 §4.6): wrap the phase error with the
		// healer and record the outcome next to Reason in the
		// summary. A NeedsUser outcome keeps the target failed
		// with its reason; the run continues with the next target.
		if out, ok := (&selfheal.Engine{}).HealText(core.Redact(reason), selfheal.HealContext{}); ok {
			res.SelfHeal = string(out.Mode) + ": " + string(out.Action) + " — " + out.Detail
			if out.UserStep != "" {
				res.SelfHeal += " | fix: " + out.UserStep
			}
			fmt.Printf("auto [%s] selfheal [%s]: %s\n", slug, out.Mode, out.Detail)
		} else if out, ok := (&selfsolve.Engine{History: runStore}).SolveText(core.Redact(reason), e.Addr(), ""); ok {
			// Self-solve (plan/69 §5): a NEW failure selfheal did
			// not recognise. Advise-only here (no live attempt
			// runner in the failure path): the recommended
			// strategy is recorded in run history so the next
			// run on a similar target tries it first.
			res.SelfSolve = string(out.Mode) + ": " + string(out.Action) + " — " + out.Detail
			if out.Strategy != "" {
				res.SelfSolve += " | strategy: " + out.Strategy
			}
			if out.UserStep != "" {
				res.SelfSolve += " | fix: " + out.UserStep
			}
			fmt.Printf("auto [%s] selfsolve [%s]: %s\n", slug, out.Mode, out.Detail)
		}
		res.Endpoints, res.Candidates, res.Confirmed, res.Rejected = readCounts()
		res.EndpointsTotal, res.StaticAssets, res.EndpointsTested, res.ParamsFound, res.FormsFound, res.RolesMeasured, res.ToolsRun, res.ToolsMissing = readCoverage()
		return res
	}

	// Phase 1 — init scope. An existing scope.yaml is reused (a
	// user's hand edits — e.g. an added host — must survive a
	// re-run); a missing one is generated from the list entry.
	if err := autoPhase(slug, "init", func() error {
		if twinMode {
			return twin.Setup(".", e.TwinPort())
		}
		if _, err := os.Stat("config/scope.yaml"); err == nil {
			fmt.Println("auto: config/scope.yaml exists — reusing it")
			return nil
		}
		return writeAutoScope(e)
	}); err != nil {
		return fail("init: " + core.Redact(err.Error()))
	}
	// Payloads resolve against the working directory (plan/32
	// note), so the target dir needs the vendor tree. A symlink
	// keeps one copy; an existing third_party (real dir or link)
	// is left alone. resolveVendorRoot returns the tree itself, so
	// the link target is its parent (plan/47). Linked in payload
	// mode (required) and in default mode (best-effort — makes
	// the payload-set provisions succeed instead of failing loudly
	// but non-fatally on every run).
	if vendorRoot != "" {
		if _, err := os.Lstat("third_party"); err != nil {
			if err := os.Symlink(filepath.Dir(vendorRoot), "third_party"); err != nil {
				return fail("payload vendor link: " + core.Redact(err.Error()))
			}
		}
	}
	// The twin serves the pipeline itself: start it now, stop it
	// when this target is done. Localhost only, seeded data only.
	if twinMode {
		srv := twin.New(e.TwinPort())
		_, stop, err := srv.Start()
		if err != nil {
			return fail("twin serve: " + core.Redact(err.Error()))
		}
		stopTwin = stop
		defer stop()
	}

	var phaseErrs []string
	notePhaseErr := func(phase string, err error) {
		phaseErrs = append(phaseErrs, phase+": "+core.Redact(err.Error()))
		fmt.Printf("auto [%s] %s failed (%s) — pipeline continues on the artifacts present, error kept\n", slug, phase, core.Redact(err.Error()))
	}

	// Phase 2 — discover. The twin pre-seeds its inventory, so
	// there is no live discovery to run — but the artifacts
	// discover normally writes (graph.json, graph-centrality.json,
	// coverage.json) and the store's endpoint rows still have to
	// exist: the dashboard reads coverage/graph from files and the
	// per-target store is the source of truth for candidates and
	// findings (plan/47 — before this fix a twin run had no
	// coverage.json/graph.json at all and endpoints=0 in its
	// store, while the top-level auto store had 24).
	if twinMode {
		if err := autoPhase(slug, "discover", func() error { return twinDiscoverArtifacts() }); err != nil {
			if _, serr := os.Stat("inventory.json"); !autoContinueAfterPhase("discover", err, serr == nil) {
				return fail("discover: " + core.Redact(err.Error()))
			}
			notePhaseErr("discover", err)
		}
	} else if err := autoPhase(slug, "discover", func() error {
		// Orchestrated discovery pre-pass (plan/62, option (b)):
		// the DAG runs the recon tools in order with its
		// fallback/retry/never-silent guarantees; the adapters
		// stay unwired here so hunt/validate/report still run as
		// phases 4–6 below. A pre-pass failure never fails the
		// target — cmdDiscover --deep is the artifact writer.
		var dagEndpoints []string
		if res, derr := runOrchestratedDiscover(e, modules, payloadMode, autoApprove, false, stratEng, installArgs); derr != nil {
			fmt.Printf("auto [%s] orchestrated discover pre-pass failed (continuing with cmdDiscover): %s\n", slug, core.Redact(derr.Error()))
		} else {
			fmt.Printf("auto [%s] orchestrated discover cross-check: DAG found %d endpoint URL(s)\n", slug, len(res.State.Endpoints))
			dagEndpoints = res.State.Endpoints
		}
		if err := cmdDiscover(autoApproveArgsBool(autoApprove, "--deep")); err != nil {
			return err
		}
		// Root-cause lane B: DAG-only tool output (gau/waybackurls
		// archive URLs, katana/ffuf/gobuster finds) was discarded
		// after the count print above — tools ran, hunt never saw
		// them. Merge scope-guarded into the inventory cmdDiscover
		// wrote, so the hunt surface includes them.
		if len(dagEndpoints) > 0 {
			if sc, serr := loadScope(nil); serr == nil {
				if inv, ierr := discovery.LoadInventory("."); ierr == nil {
					before := len(inv.Endpoints)
					f := discovery.MergeURLs(&inv, sc, "GET", dagEndpoints, "orchestrate-dag")
					if len(inv.Endpoints) > before {
						if werr := discovery.WriteInventory(".", inv); werr == nil {
							fmt.Printf("auto [%s] DAG merge: %d endpoint(s) routed into inventory (%d new row(s))\n", slug, f.Routed, len(inv.Endpoints)-before)
						}
					}
				}
			}
		}
		return nil
	}); err != nil {
		if _, serr := os.Stat("inventory.json"); !autoContinueAfterPhase("discover", err, serr == nil) {
			return fail("discover: " + core.Redact(err.Error()))
		}
		notePhaseErr("discover", err)
	}

	// Phase 3a — targettype (plan/68): classify the discovered
	// structure and write the strategy plan (targettype-plan.json)
	// into the target dir, BEFORE hunt. Advisory only: the plan
	// reorders the hunt modules below (same set, different order)
	// and never enables payloads — payloadMode still owns that
	// gate. A classification problem never fails the target: with
	// no inventory on disk the plan is "unknown" with the reason,
	// and the run continues on the generic order.
	var plan *targettype.Plan
	_ = autoPhase(slug, "targettype", func() error {
		in, err := targettype.LoadDir(".")
		if err != nil {
			plan = targettype.BuildPlan(targettype.Input{Target: e.Host})
			plan.Reason = "classification input unavailable (" + core.Redact(err.Error()) + ") — " + plan.Reason
		} else {
			plan = targettype.BuildPlan(*in)
		}
		res.TargetType = plan.Class
		if werr := targettype.WritePlan(".", plan); werr != nil {
			fmt.Printf("auto [%s] targettype: plan write failed (continuing): %s\n", slug, core.Redact(werr.Error()))
		} else {
			fmt.Printf("auto [%s] targettype: %s (%s) — %s\n", slug, plan.Class, plan.Confidence, plan.Reason)
		}
		return nil
	})

	// Phase 3 — matrix. Best effort: a matrix failure must not
	// kill the target (hunt does not depend on it).
	_ = autoPhase(slug, "matrix", func() error { return cmdMatrix([]string{"--run", "."}) })

	// Phase 4 — hunt. Modules come from the list entry when it
	// names them, else the --modules flag / default set. The
	// targettype plan reorders them (advisory): same module set,
	// plan order first — never added, never removed.
	mods := modules
	if len(e.Modules) > 0 {
		mods = e.Modules
		res.Modules = mods
	}
	if plan != nil {
		if reordered := targettype.ReorderModules(mods, plan); strings.Join(reordered, ",") != strings.Join(mods, ",") {
			fmt.Printf("auto [%s] targettype: hunt order %v -> %v (advisory reorder for %s, same module set)\n",
				slug, mods, reordered, plan.Class)
			mods = reordered
			res.Modules = mods
		}
	}
	huntArgs := []string{"--modules", strings.Join(mods, ","), "--safe", "--run", "."}
	if payloadMode {
		huntArgs = append(huntArgs, "--payloads", "--approve", "payloads")
	}
	if autoApprove {
		huntArgs = append(huntArgs, "--auto-approve")
	}
	huntArgs = append(huntArgs, installArgs...)
	if err := autoPhase(slug, "hunt", func() error { return cmdHunt(huntArgs) }); err != nil {
		if _, serr := os.Stat("candidates.json"); !autoContinueAfterPhase("hunt", err, serr == nil) {
			return fail("hunt: " + core.Redact(err.Error()))
		}
		notePhaseErr("hunt", err)
	}

	// Phase 5 — validate.
	if err := autoPhase(slug, "validate", func() error { return cmdValidate(autoApproveArgsBool(autoApprove, "--run", ".")) }); err != nil {
		notePhaseErr("validate", err) // report still runs
	}

	// Phase 6 — report.
	if err := autoPhase(slug, "report", func() error {
		return cmdReport([]string{"--run", ".", "--format", "md,html,sarif"})
	}); err != nil {
		notePhaseErr("report", err)
	}

	// Phase 7 — AI. Advisory only, never severity, never requests.
	// The ai.yaml gate is respected: a missing file gets one
	// written enabled:true for this run; an existing disabled file
	// means the user turned AI off, and auto obeys.
	// The ai column says "model" ONLY when a model call actually
	// succeeded (plan/45): runAIPlan reports the real modelUsed,
	// so a failed model call (gateway 403, bad key) falls back to
	// the rule engine and is labelled "rule-engine" — never "model"
	// just because a key was set.
	if noAI {
		res.AI = "skipped: --no-ai"
	} else {
		modelUsed := false
		aiErr := autoPhase(slug, "ai", func() error {
			if _, err := os.Stat("config/ai.yaml"); err != nil {
				aiYaml := "# SHIKARI ai.yaml — written by `shikari auto` (AI enabled for this run).\n" +
					"# The API key is NEVER written here — it comes from the environment only:\n" +
					"#   SHIKARI_AI_API_KEY=<redacted>\n" +
					"# Without the key, --plan falls back to the deterministic rule engine.\n" +
					"enabled: true\nprovider: xingchi\nmodel: \"gpt-6.1-sol\"\ntoken_budget_per_hunt: 0\n"
				if err := fileacl.WriteFileOwnerOnly("config/ai.yaml", []byte(aiYaml)); err != nil {
					return err
				}
			} else if data, err := os.ReadFile("config/ai.yaml"); err == nil &&
				!strings.Contains(string(data), "enabled: true") {
				return fmt.Errorf("ai disabled in config/ai.yaml")
			}
			used, _, err := runAIPlan()
			modelUsed = used
			return err
		})
		if aiErr != nil {
			mode := "rule-engine"
			if modelUsed {
				mode = "model"
			}
			res.AI = mode + ": failed: " + core.Redact(aiErr.Error())
			fmt.Printf("auto [%s] ai failed (advisory only — target still done): %s\n", slug, core.Redact(aiErr.Error()))
		} else if modelUsed {
			res.AI = "model"
		} else {
			res.AI = "rule-engine"
		}
	}

	res.Endpoints, res.Candidates, res.Confirmed, res.Rejected = readCounts()
	res.EndpointsTotal, res.StaticAssets, res.EndpointsTested, res.ParamsFound, res.FormsFound, res.RolesMeasured, res.ToolsRun, res.ToolsMissing = readCoverage()
	if len(phaseErrs) > 0 {
		// Every later phase ran on the artifacts present;
		// the target is still failed, with every phase
		// error named -- nothing swallowed.
		return fail(strings.Join(phaseErrs, "; "))
	}
	res.Status = "done"
	return res
}

// runOrchestratedDiscover runs the plan/62 DAG for one auto target
// and, when the adapters are wired, bridges its in-memory state to
// the on-disk artifacts (inventory.json, graph.json,
// graph-centrality.json, coverage.json, store rows — option (a) in
// plan/62 §6.2).
//
// Two modes (wiring decision, plan/60):
//   - wireAdapters=false (production auto): discovery-only. The DAG
//     runs subdomains → live-hosts → ports → crawl → endpoints →
//     fingerprint with its fallback/retry/never-silent guarantees
//     and the hunters/validate/report steps skip as unwired. The
//     caller still runs cmdDiscover --deep afterwards as the
//     artifact writer (option (b)): measured 2026-11-23 the DAG
//     finds 16 URLs on kuashal.tech vs cmdDiscover --deep's 22
//     headline endpoints — it misses the POST/WS surface and
//     carries no params/forms — so its inventory is a cross-check,
//     not the source of truth.
//   - wireAdapters=true (wired + tested, NOT switched on in
//     production auto): the hunt/validate/report adapters run
//     cmdHunt / cmdValidate / cmdReport, and this function bridges
//     the DAG state to all artifacts. The adapter test
//     (auto_test.go) proves the path; the production switch waits
//     on the plan/62 reproduction gate (DAG discovery must
//     reproduce cmdDiscover's numbers first).
func runOrchestratedDiscover(e targets.Entry, mods []string, payloadMode bool, autoApprove bool, wireAdapters bool, stratEng *strategy.Engine, installArgs []string) (*orchestrate.RunResult, error) {
	s, err := loadScope(nil) // scope.yaml in the target dir
	if err != nil {
		return nil, err
	}
	baseURL := "https://" + e.Host
	if e.IsTwin() {
		baseURL = fmt.Sprintf("http://127.0.0.1:%d", e.TwinPort())
	}
	cfg := orchestrate.Config{
		Target:  e.Host,
		BaseURL: baseURL,
		Scope:   s,
		Client:  huntClient(s),
		Safe:    true,
		// Brain v2 Phase B: the DAG's ffuf fallback gets
		// engine-selected strategies (the plan is nil at DAG
		// build time — the DAG builds it — so the ffuf
		// selection uses target type "unknown"). RunDir is
		// "." (the caller chdir'd into the per-target dir,
		// so strategy.json lands there — gap-fix: the CLI
		// phases pass --run "." for the same reason).
		Strategy: stratEng, RunDir: ".", RunID: strategy.NewRunID(),
	}
	if wireAdapters {
		cfg.HunterRunner = func(ctx context.Context, st *orchestrate.State) (*orchestrate.StepOutput, error) {
			// Bridge first: cmdHunt reads inventory.json.
			if err := writeOrchestratedInventory(s, st); err != nil {
				return nil, err
			}
			huntArgs := []string{"--modules", strings.Join(mods, ","), "--safe", "--run", "."}
			if payloadMode {
				huntArgs = append(huntArgs, "--payloads", "--approve", "payloads")
			}
			if autoApprove {
				huntArgs = append(huntArgs, "--auto-approve")
			}
			huntArgs = append(huntArgs, installArgs...)
			if err := cmdHunt(huntArgs); err != nil {
				return nil, err
			}
			n := countJSONArray("candidates.json")
			return &orchestrate.StepOutput{Count: n, Candidates: n, EmptyOK: true, Note: "hunters ran"}, nil // 0 candidates is a clean result: validate+report still run
		}
		cfg.ValidateRunner = func(ctx context.Context, st *orchestrate.State) (*orchestrate.StepOutput, error) {
			if err := cmdValidate(autoApproveArgsBool(autoApprove, "--run", ".")); err != nil {
				return nil, err
			}
			n := countJSONArray("findings.json")
			return &orchestrate.StepOutput{Count: n, Confirmed: n, EmptyOK: true, Note: "validate ran"}, nil // 0 confirmed still owes the report
		}
		cfg.ReportRunner = func(ctx context.Context, st *orchestrate.State) (*orchestrate.StepOutput, error) {
			if err := cmdReport([]string{"--run", ".", "--format", "md,html,sarif"}); err != nil {
				return nil, err
			}
			return &orchestrate.StepOutput{Count: 1, EmptyOK: true, Note: "report written"}, nil
		}
	}
	d, err := orchestrate.DefaultDAG(cfg)
	if err != nil {
		return nil, err
	}
	res := d.Run(context.Background(), orchestrate.NewState(e.Host, baseURL))
	for _, line := range res.Log {
		fmt.Println("dag: " + line)
	}
	if !wireAdapters {
		return res, nil
	}
	// Bridge the DAG state to the artifacts (option (a)). A
	// required step failing is a discover failure; advisory
	// empties (ports, fingerprint) are not — res.OK already
	// encodes exactly that.
	if err := bridgeOrchestratedState(s, res); err != nil {
		return res, err
	}
	if !res.OK {
		return res, fmt.Errorf("orchestrated discover: %s", res.Err)
	}
	return res, nil
}

// writeOrchestratedInventory builds a discovery.Inventory from the
// DAG's endpoint URL strings and writes inventory.json. Rows are
// GET with Kind/Protocol from discovery's own classifiers;
// params/forms are absent — the DAG's crawl produces URLs only,
// never injectable points (plan/60: one reason the DAG inventory
// is a cross-check, not the source of truth, until the
// reproduction gate passes).
func writeOrchestratedInventory(s *core.Scope, st *orchestrate.State) error {
	inv := discovery.Inventory{Target: s.Target}
	for _, raw := range st.Endpoints {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			continue
		}
		proto := discovery.DetectProtocol(u.Path, "")
		inv.Endpoints = append(inv.Endpoints, discovery.Endpoint{
			Subdomain: u.Hostname(), Method: "GET", Path: u.Path,
			URL: raw, Source: "orchestrate",
			Protocol: proto, Kind: discovery.EndpointKind(u.Path, proto),
		})
	}
	return discovery.WriteInventory(".", inv)
}

// bridgeOrchestratedState writes graph.json,
// graph-centrality.json, coverage.json and the store rows from the
// inventory the hunter adapter bridged (option (a), plan/62 §6.2).
// Coverage tools are nil here — the DAG's tool runs are recorded
// in its step log, not as discovery ToolStatus rows.
func bridgeOrchestratedState(s *core.Scope, res *orchestrate.RunResult) error {
	inv, err := discovery.LoadInventory(".")
	if err != nil {
		return err
	}
	graph := discovery.BuildGraph(inv)
	if err := discovery.WriteJSON(".", "graph.json", graph); err != nil {
		return err
	}
	centrality := struct {
		Centrality []discovery.NodeScore `json:"centrality"`
		AttackPath [][]string            `json:"attack_paths"`
	}{
		Centrality: discovery.DegreeCentrality(graph),
		AttackPath: discovery.ShortestPaths(graph),
	}
	if err := discovery.WriteJSON(".", "graph-centrality.json", centrality); err != nil {
		return err
	}
	cov := discovery.ComputeCoverage(inv, nil)
	if err := discovery.WriteJSON(".", "coverage.json", cov); err != nil {
		return err
	}
	if st := openRunStore("."); st != nil {
		defer st.Close()
		_ = st.RecordTarget(inv.Target, currentStoreSource())
		_ = st.RecordEndpoints(inv.Target, inv.Endpoints, currentStoreSource())
		recordStoreRun(st, store.Run{Kind: "discover", Target: inv.Target, Status: "done",
			Endpoints: len(inv.Endpoints), Source: currentStoreSource()})
	}
	return nil
}

// readCoverage reads the per-target coverage.json written by
// discover (and refreshed by report). Missing file → all zeros.
func readCoverage() (total, static, tested, params, forms, roles, toolsRun, toolsMissing int) {
	data, err := os.ReadFile("coverage.json")
	if err != nil {
		return 0, 0, 0, 0, 0, 0, 0, 0
	}
	var cov discovery.Coverage
	if err := json.Unmarshal(data, &cov); err != nil {
		return 0, 0, 0, 0, 0, 0, 0, 0
	}
	return cov.EndpointsTotal, cov.StaticAssets, cov.EndpointsTested,
		cov.ParamsFound, cov.FormsFound, cov.RolesMeasured, cov.ToolsRun, cov.ToolsMissing
}

// readCounts reads the per-target output files in the current
// directory. Missing or unparsable files count as 0 — a failed
// phase must not hide the numbers that do exist.
// Endpoints is the headline count: routes + API, static assets
// excluded (plan/50).
func readCounts() (endpoints, candidates, confirmed, rejected int) {
	if inv, err := discovery.LoadInventory("."); err == nil {
		endpoints, _, _ = inv.EndpointCounts()
	}
	candidates = countJSONArray("candidates.json")
	// FP lane 2026-12-17: candidate != confirmed in the headline
	// count too. A stale findings.json can hold labelled
	// "(candidate)" rows (plan/81); serve/report/TUI already split
	// them out via core.SplitConfirmed - auto must not merge them
	// back into the confirmed total.
	confirmed = countConfirmedFindings("findings.json")
	rejected = countJSONArray("rejected.json")
	return
}

// countConfirmedFindings counts distinct confirmed rows only:
// labelled candidates leaked into findings.json are demoted, never
// counted as confirmed (candidate vs confirmed, plan/81).
func countConfirmedFindings(path string) int {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	var rows []core.Candidate
	if err := json.Unmarshal(data, &rows); err != nil {
		return 0
	}
	confirmed, _ := core.SplitConfirmed(rows)
	return len(confirmed)
}

func countJSONArray(path string) int {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0
	}
	var arr []json.RawMessage
	if err := json.Unmarshal(data, &arr); err != nil {
		return 0
	}
	return len(arr)
}

func mustParseTime(s string) time.Time {
	t, _ := time.Parse(time.RFC3339, s)
	return t
}
