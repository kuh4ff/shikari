package main

// Multiflow wiring (audit Steps 1-3, batch-1 Lane C):
// SHIKARI_MULTIFLOW off|observe|on, default observe.
//
//   - off: strict no-op. No file IO, no ledger, legacy hunt
//     byte-for-byte.
//   - observe (default): payload signals from hunt facts
//     (pilot producers + recon + scan producers) seed the
//     core/multiflow worklist over AllVariants (pilot +
//     recon + scan) at the same three hunt checkpoints flow
//     routing uses (hunt-start, post-modules, pre-external).
//     Every job gets a terminal record in
//     <runDir>/multiflow-jobs.jsonl (observed / blocked /
//     deferred / deduped / superseded). Legacy execution is
//     NOT changed: nothing launches from the worklist.
//   - on (opt-in only): variants actually execute. nmap/naabu
//     pilot jobs keep the RunPortVariant path; recon/scan
//     jobs build argv via BuildReconArgv/BuildScanArgv and
//     run through discovery.RunToolVariant -- same per-host
//     lease choke point, toolwatch inside, scope fail-closed.
//     Parsed output (hosts/endpoints/candidates that actually
//     parse, in-scope only) merges into the asset store and
//     returns as payload signals triggering the next
//     variants; unparseable non-empty output is a named
//     degraded failure, never a fabricated signal.
//
// Approvals: each gate class is granted only by its own
// explicit --approve token (portscan / payloads /
// bruteforce / exploit); no class grants another. payloads
// additionally requires --payloads (flowRoutingApprovals
// already enforces that pair).
//
// Integration (multiflow-all): job-driven variants are the
// dynamic bridge table (hand-tuned AllVariants + one bridge
// variant per seeded flow, live census denominator, no
// hardcoded count). Manual seeded flows mint terminal
// task-card records, never execute. Bridge jobs dispatch to
// the generic executor; its named gaps (no-builder,
// lease-uncovered, missing-input, platform, flags-
// unverified, approve-required) are blocked records, never
// fake runs. On-mode legacy runners ALSO still run alongside
// the worklist -- replacement is Step 6, not this batch.
// Sessions/Luna stay named-blocked elsewhere
// (session:own-account/test-account have no grant yet);
// key:* presence producer gaps lane me wire hai
// (multiflow_keys_gaps.go), passive/findomain named baki.

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/multiflow"
	"shikari/discovery"
	"shikari/tools"
)

// multiflowSeededFlows is the seeded-flow denominator,
// computed live from the registry (combine census 22 Dec:
// 443 distinct FlowIDs / 152 tools post delete-catalog;
// the registry
// comment's 594/253 was stale). A hardcoded denominator
// rots the day a sibling lane seeds more flows, so this
// is a var, not a const. Job-driven variants include
// pilot ids that are not seeded ids, so legacy remaining
// subtracts only seeded ids actually covered.
var multiflowSeededFlows = tools.CensusSeededFlows().Flows

// multiflowSeededCovered counts distinct variant FlowIDs
// that exist in the seeded registry.
func multiflowSeededCovered(variants []multiflow.Variant) int {
	seeded := map[string]bool{}
	for _, set := range tools.SeedFlowRegistry().Sets {
		for _, f := range set.Flows {
			seeded[f.ID] = true
		}
	}
	seen := map[string]bool{}
	n := 0
	for _, v := range variants {
		if seeded[v.FlowID] && !seen[v.FlowID] {
			seen[v.FlowID] = true
			n++
		}
	}
	return n
}

// multiflowBudgetFor scales the worklist cost budget with
// the job-driven table size, bounded. Pilot-only (12
// variants) kept the original 200 units (full-tcp/full-ports
// = 100, so a couple of wide variants fit and the rest defer
// by name). Batch-1 adds recon/scan variants whose typical
// job costs 1-10 units, so each added distinct variant adds
// 10 units of headroom -- enough for its cheap jobs across
// hosts, not enough for every wide variant to eat the hunt.
// Hard cap 800: beyond that, jobs defer by name
// (budget:cost > remaining) instead of running unbounded.
func multiflowBudgetFor(jobDriven int) int {
	if jobDriven <= 12 {
		return 200
	}
	budget := 200 + 10*(jobDriven-12)
	if budget > 800 {
		budget = 800
	}
	return budget
}

// multiflowLegacyRemaining is the seeded flows NOT yet
// job-driven (seeded covered subtract hota hai, variant
// count nahi), for the console/ledger hisaab.
func multiflowLegacyRemaining(seededCovered int) int {
	if seededCovered >= multiflowSeededFlows {
		return 0
	}
	return multiflowSeededFlows - seededCovered
}

// multiflowMergeSignals collapses duplicate facts from the
// three producers before seeding: host.live ek per host
// (attrs union, pilot fingerprint barkarar taaki dedup
// stable rahe), endpoint.reflecting ek per target+value,
// baaki exact kind+target+fingerprint dedup. Bina iske
// enriched host.live dusre fingerprint par wahi job dobara
// mint karta tha (integration test ne pakda).
func multiflowMergeSignals(in []multiflow.Signal) []multiflow.Signal {
	var out []multiflow.Signal
	pos := map[string]int{}
	for _, sig := range in {
		key := sig.Kind + "\x00" + sig.Target + "\x00" + sig.Fingerprint
		switch sig.Kind {
		case "host.live":
			key = "host.live\x00" + sig.Target
		case "endpoint.reflecting":
			if v := sig.Attrs["value"]; v != "" {
				key = "endpoint.reflecting\x00" + sig.Target + "\x00" + v
			}
		}
		if i, ok := pos[key]; ok {
			if out[i].Attrs == nil {
				out[i].Attrs = map[string]string{}
			}
			for k, v := range sig.Attrs {
				if _, has := out[i].Attrs[k]; !has {
					out[i].Attrs[k] = v
				}
			}
			continue
		}
		pos[key] = len(out)
		out = append(out, sig)
	}
	return out
}

// multiflowApproveClasses are the gate classes the worklist
// honours: every approve:<class> in the seeded registry.
// Combine census (22 Dec 2026, post delete-catalog, live
// CensusSeededFlows): 12 distinct classes / 131 flows
// (payloads 77, bruteforce 8, exploit 20, portscan 6,
// replay 6, offline-crack 5, dns 4, cloud-write 1,
// mail-send 1, network-enum 1, secret-validation 1,
// verify-secret 1). The multiflow lane's 13th class
// (extract) and the auto-approve lane's extra offline /
// credential classes belonged to deleted tools and are
// gone from the registry, so they are not listed. Each
// class maps to exactly one --approve token of the same
// name (payloads also needs its --payloads pair); there
// is no cross-grant and no "all" -- --auto-approve grants
// each class by name through flowRoutingApprovals.
// Saveable-consent vs per-run-only is classified in
// multiflow.ParseGate; this list only names grantable
// classes, it grants nothing by itself.
var multiflowApproveClasses = []string{
	"portscan", "payloads", "bruteforce", "exploit",
	"dns", "replay", "network-enum", "offline-crack",
	"mail-send", "cloud-write",
	"secret-validation", "verify-secret",
}

// multiflowApprovedGates converts explicit --approve tokens
// into worklist gate grants ("approve:<class>"). payloads
// is granted only with --payloads + --approve payloads
// together, because flowRoutingApprovals drops a bare
// payloads token. Approving one class never grants another.
func multiflowApprovedGates(args []string, liveSessions int) map[string]bool {
	approvals := flowRoutingApprovals(args)
	approved := map[string]bool{}
	for _, class := range multiflowApproveClasses {
		if approvals[class] {
			approved["approve:"+class] = true
		}
	}
	// session:own is not an --approve class: it is granted
	// only when live own sessions exist, so auth variants
	// block by name in a session-less hunt.
	if liveSessions > 0 {
		approved["session:own"] = true
	}
	return approved
}

func multiflowMode() string {
	switch strings.ToLower(strings.TrimSpace(os.Getenv("SHIKARI_MULTIFLOW"))) {
	case "", "observe":
		return "observe"
	case "on":
		return "on"
	case "off":
		return "off"
	default:
		// Fail-safe: an unrecognised value never enables
		// execution. Named on stdout by the caller.
		return "invalid"
	}
}

// One worklist per hunt process, keyed by runDir: dedup and
// supersede state must survive across checkpoints so the
// same input never re-runs and a changed input always does.
var (
	multiflowWL         *multiflow.Worklist
	multiflowWLDir      string
	multiflowWLMode     string
	multiflowWLGrantKey string // approvals+scope fingerprint at creation

	multiflowArgv          = map[string][]string{} // jobID -> executed argv (on mode)
	multiflowJobDriven     int                     // distinct AllVariants FlowIDs at worklist creation
	multiflowCovered       int                     // seeded FlowIDs covered by the variant table
	multiflowDupes         []string                // duplicate FlowIDs across tables, named
	multiflowBudgetTotal   int                     // Lane 4: full pool for this table
	multiflowBudgetGranted int                     // cumulative granted via checkpoint allowance
	multiflowBridgeCensus  tools.BridgeCensus      // integration: bridge table census at creation
)

type multiflowJobRecord struct {
	TS                   string   `json:"ts"`
	Checkpoint           string   `json:"checkpoint"`
	Mode                 string   `json:"mode"`
	JobID                string   `json:"job_id"`
	FlowID               string   `json:"flow_id"`
	Tool                 string   `json:"tool"`
	Target               string   `json:"target"`
	Trigger              string   `json:"trigger"`
	ParentJobID          string   `json:"parent_job_id,omitempty"`
	Fingerprint          string   `json:"input_fingerprint"`
	State                string   `json:"state"`
	Reason               string   `json:"reason,omitempty"`
	SignalsEmitted       int      `json:"signals_emitted"`
	Argv                 []string `json:"argv,omitempty"`
	JobDrivenVariants    int      `json:"job_driven_variants"`
	LegacyFlowsRemaining int      `json:"legacy_flows_remaining"`
}

// maybeMultiflow is the hunt checkpoint hook. It never fails
// the hunt: ledger/store problems are named on stdout.
// sessions is the live-checked own-session set (chain lane
// 2): auth-flow header values stamp from it at execution,
// never from signals, never into the ledger. liveSessions
// stays the count the gate/accounting layers read.
func maybeMultiflow(runDir, checkpoint string, s *core.Scope, inv discovery.Inventory, args []string, liveSessions int, oastReady bool, sessions []core.Session) {
	mode := multiflowMode()
	if mode == "off" {
		return
	}
	if mode == "invalid" {
		fmt.Printf("hunt: multiflow SHIKARI_MULTIFLOW=%q not recognised (off|observe|on) -- multiflow OFF this hunt, legacy unchanged\n",
			os.Getenv("SHIKARI_MULTIFLOW"))
		return
	}
	// Backend audit: the worklist freezes its Approved set at
	// creation (and the AI lane can grant more into it). Reusing
	// it for a later hunt in the same dir/mode with FEWER
	// approvals (auto-approve ON -> OFF, exploit token dropped,
	// sessions gone) would run gated tuned variants on a stale
	// grant -- the runner recheck below is the second wall, this
	// fingerprint is the root fix: any approval/scope change
	// rebuilds the worklist (dedup reset, named on stdout).
	grantKey := multiflowGrantKey(args, liveSessions, s)
	if multiflowWL != nil && multiflowWLDir == runDir && multiflowWLMode == mode && multiflowWLGrantKey != grantKey {
		fmt.Println("hunt: multiflow approvals/scope changed since worklist creation -- rebuilding worklist (stale grants dropped, dedup reset)")
		multiflowWL = nil
	}
	if multiflowWL == nil || multiflowWLDir != runDir || multiflowWLMode != mode {
		variants, census := multiflowDynamicTable()
		multiflowBridgeCensus = census
		distinct, dupes := multiflow.DistinctFlowIDs(variants)
		multiflowJobDriven = distinct
		multiflowCovered = multiflowSeededCovered(variants)
		multiflowDupes = dupes
		if len(dupes) > 0 {
			fmt.Printf("hunt: multiflow WARNING duplicate variant FlowID(s) across pilot/recon/scan tables: %s -- distinct count %d used, last table wins per dupe\n",
				strings.Join(dupes, ", "), distinct)
		}
		// Lane 4 budget: bounded total + fairness caps +
		// checkpoint allowance (40% now, topped up per
		// checkpoint below) so 449 variants cannot eat the
		// hunt and checkpoint 1 cannot spend the reserve.
		multiflowBudgetTotal = multiflow.BudgetForTable(variants)
		multiflowBudgetGranted = multiflow.CheckpointAllowance(multiflowBudgetTotal, 0, 3)
		opts := multiflow.Options{
			Budget:   multiflowBudgetGranted,
			Policy:   multiflow.DefaultPolicy(multiflowBudgetTotal),
			Approved: multiflowApprovedGates(args, liveSessions),
			Observe:  mode == "observe",
		}
		if mode == "observe" {
			// Dry-run classify bridge jobs so gap flows
			// record blocked by name, not observed.
			opts.ObserveClassify = multiflowClassifyJob(runDir, s, args)
		}
		multiflowWL = multiflow.New(variants, opts)
		aiorchVariants = variants // lane B: AI catalog = scheduled table
		multiflowWLDir = runDir
		multiflowWLMode = mode
		multiflowWLGrantKey = grantKey
		multiflowArgv = map[string][]string{}
	}
	store, _, _ := discovery.LoadAssetStore(runDir)
	facts := multiflowFacts{
		Inv: inv, Store: store, OASTReady: oastReady, LiveSessions: liveSessions,
	}
	sigs := multiflowSignals(facts)
	sigs = append(sigs, multiflowReconSignals(facts)...)
	sigs = append(sigs, multiflowScanSignals(facts)...)
	// Lane3 producers: fact-provable kinds the census found
	// unproduced, scope-CIDR attestation, and validated
	// staged-manifest artefacts. Staged problems are named,
	// never silently dropped.
	sigs = append(sigs, multiflowLane3Signals(facts)...)
	sigs = append(sigs, multiflowWhatWebSignals(runDir, s)...)
	sigs = append(sigs, multiflowWhoisSignals(runDir, s)...)
	sigs = append(sigs, multiflowLane3ScopeSignals(s)...)
	// Gaps lane: key presence producer (value kabhi nahi).
	sigs = append(sigs, multiflowKeySignals(s, facts)...)
	staged, stagedProblems := multiflowStagedSignals(runDir)
	sigs = append(sigs, staged...)
	for _, p := range stagedProblems {
		fmt.Println("hunt: multiflow staged-manifest:", p)
	}
	sigs = multiflowMergeSignals(sigs)
	if idx, ok := multiflowCheckpointIdx[checkpoint]; ok {
		if want := multiflow.CheckpointAllowance(multiflowBudgetTotal, idx, 3); want > multiflowBudgetGranted {
			multiflowWL.AddBudget(want - multiflowBudgetGranted)
			multiflowBudgetGranted = want
		}
	}
	// Hunt-next7 checkpoint wall-clock budget: cost units
	// are time-blind -- corpus supply made x8/wfuzz/nmap
	// actually run and hunt-start multiflow ate the whole
	// 420s hunt deadline (modules + external tail skipped,
	// registry ran 109 -> 19 in lab). Multiflow gets at
	// most 40% of an explicit hunt timeout across its
	// three checkpoints (hunt-start half of that), or a
	// 240s default total; the rest stays for hunters and
	// the external tail. Queued jobs drain deferred by
	// name, never silently dropped.
	if mode == "on" {
		total := 240 * time.Second
		if ht, err := parseHuntTimeout(args); err == nil && ht > 0 {
			total = ht * 2 / 5
		}
		share := total / 4
		if checkpoint == "hunt-start" {
			share = total / 2
		}
		multiflowWL.SetDeadline(time.Now().Add(share))
	}
	before := len(multiflowWL.Records())
	var runner multiflow.Runner
	if mode == "on" {
		runner = multiflowJobRunner(runDir, s, args, sessions)
	} else {
		runner = func(multiflow.Job) multiflow.Result { return multiflow.Result{} }
	}
	// Lane B: AI plan loop when AI is on, deterministic
	// seed+Run otherwise (aiorch_wire_laneB.go).
	runMultiflowWorklist(runDir, checkpoint, mode, s, sigs, args, runner)
	recs := multiflowWL.Records()[before:]
	if err := appendMultiflowLedger(runDir, checkpoint, mode, recs); err != nil {
		fmt.Println("hunt: multiflow ledger unavailable:", core.Redact(err.Error()))
	}
	emitMultiflowAccounting(runDir, checkpoint, mode, sigs, args, liveSessions, oastReady)
	counts := map[multiflow.State]int{}
	for _, r := range recs {
		counts[r.State]++
	}
	kinds := multiflowSignalKinds(sigs)
	kindNames := make([]string, 0, len(kinds))
	for k := range kinds {
		kindNames = append(kindNames, k)
	}
	sort.Strings(kindNames)
	fmt.Printf("hunt: multiflow %s (%s): %d signal(s) [%s], %d job record(s): %d ran, %d observed, %d blocked, %d deferred, %d deduped, %d superseded, %d failed, %d task-card; job-driven %d distinct variants (bridge %d, manual-card %d), seeded covered %d/%d, legacy %d not job-driven (legacy runners still run alongside; replacement Step6 pending); ledger multiflow-jobs.jsonl; %s\n",
		mode, checkpoint, len(sigs), strings.Join(kindNames, ", "), len(recs),
		counts[multiflow.StateRan], counts[multiflow.StateObserved],
		counts[multiflow.StateBlocked], counts[multiflow.StateDeferred],
		counts[multiflow.StateDeduped], counts[multiflow.StateSuperseded],
		counts[multiflow.StateFailed], counts[multiflow.StateTaskCard],
		multiflowJobDriven, multiflowBridgeCensus.Bridge, multiflowBridgeCensus.Manual,
		multiflowCovered, multiflowSeededFlows,
		multiflowLegacyRemaining(multiflowCovered),
		strings.Join(append(append(append([]string{}, multiflowProducerMissing...),
			multiflowReconProducerMissing...), multiflowScanProducerMissing...), ", "))
}

func appendMultiflowLedger(runDir, checkpoint, mode string, recs []multiflow.Record) error {
	if len(recs) == 0 {
		return nil
	}
	if runDir == "" {
		runDir = "."
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return err
	}
	f, err := os.OpenFile(filepath.Join(runDir, "multiflow-jobs.jsonl"),
		os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	defer f.Close()
	ts := time.Now().Format(time.RFC3339)
	enc := json.NewEncoder(f)
	for _, r := range recs {
		rec := multiflowJobRecord{
			TS: ts, Checkpoint: checkpoint, Mode: mode,
			JobID: r.Job.ID(), FlowID: r.Job.FlowID, Tool: r.Job.Tool,
			Target: r.Job.Target, Trigger: r.Job.TriggerKind,
			ParentJobID: r.Job.ParentJobID, Fingerprint: r.Job.InputFingerprint,
			State: string(r.State), Reason: r.Reason,
			SignalsEmitted:       r.SignalsEmitted,
			Argv:                 multiflowArgv[r.Job.ID()],
			JobDrivenVariants:    multiflowJobDriven,
			LegacyFlowsRemaining: multiflowLegacyRemaining(multiflowCovered),
		}
		if err := enc.Encode(rec); err != nil {
			return err
		}
	}
	return nil
}

// multiflowVariantCategory names which table a flow belongs
// to ("pilot" / "recon" / "scan"), or "" when no table owns
// it. Dispatch is by table ownership, not tool name, so a
// recon variant of a tool that also has pilot variants (or
// vice versa) still builds argv with its own builder.
func multiflowVariantCategory(flowID string, pilot, recon, scan []multiflow.Variant) string {
	for _, v := range pilot {
		if v.FlowID == flowID {
			return "pilot"
		}
	}
	for _, v := range recon {
		if v.FlowID == flowID {
			return "recon"
		}
	}
	for _, v := range scan {
		if v.FlowID == flowID {
			return "scan"
		}
	}
	return ""
}

// multiflowJobTimeout bounds one generic variant run by its
// budget cost: wide/expensive variants get the long window,
// cheap ones the standard. Toolwatch inside runToolCmd still
// governs stall/hard-cap within the window.
func multiflowJobTimeout(cost int) int {
	switch {
	case cost >= 50:
		return 900
	case cost >= 10:
		return 600
	default:
		return 300
	}
}

// multiflowGrantKey fingerprints everything the worklist
// freezes at creation: granted approve classes (incl.
// session:own) and the scope identity. Same hunt checkpoints
// share it (dedup survives); a later hunt with different
// approvals or scope does not.
func multiflowGrantKey(args []string, liveSessions int, s *core.Scope) string {
	approved := multiflowApprovedGates(args, liveSessions)
	var gates []string
	for g := range approved {
		gates = append(gates, g)
	}
	sort.Strings(gates)
	scopeKey := ""
	if s != nil {
		in := append([]string{}, s.InScope...)
		out := append([]string{}, s.OutOfScope...)
		sort.Strings(in)
		sort.Strings(out)
		scopeKey = s.Target + "|" + strings.Join(in, ",") + "|" + strings.Join(out, ",")
	}
	return strings.Join(gates, ",") + "\x00" + scopeKey
}

// multiflowRunnerGateBlock is the runner-side gate recheck:
// the worklist grant is never trusted alone at execution time.
// A tuned/bridge job whose gate class is not granted by THIS
// run's explicit --approve tokens (payloads needs its pair,
// via flowRoutingApprovals) ends blocked by name and launches
// nothing -- even if a stale/AI-granted worklist queued it.
// Manual never runs; session:own is governed by the worklist
// grant + grant-key rebuild (live sessions are not in args).
func multiflowRunnerGateBlock(job multiflow.Job, args []string) string {
	gate := ""
	var extra []string
	manual := false
	for _, table := range [][]multiflow.Variant{
		multiflow.PilotVariants(), multiflow.ReconVariants(), multiflow.ScanVariants(),
	} {
		for _, v := range table {
			if v.FlowID == job.FlowID {
				gate, manual, extra = v.Gate, v.ManualReason != "", v.ExtraGates
			}
		}
	}
	if gate == "" && !manual {
		if _, _, flow, ok := tools.LookupSeededFlow(tools.SeedFlowRegistry(), job.FlowID); ok {
			gate = flow.Gate
			manual = flow.Gate == tools.FlowGateManual
		}
	}
	if manual {
		return "manual:task-card-only:" + job.FlowID
	}
	// Pipeline lane (25 Dec 2026): secretz.f1 seed gate is
	// auto but its contract is credential-channel manual only
	// (Travis CI org fetcher, API key in Vault, never
	// auto-hunt -- tools/contracts_wave9.go). The lab audit
	// caught it egressing to the Travis API on a loopback
	// target. Runner-side guard until the seed gate itself
	// is corrected (manual census churn is a separate lane):
	// no approval class unlocks it in the worklist.
	if job.Tool == "secretz" {
		return "manual:credential-channel-only:secretz (Travis org + Vault key; never auto-hunt)"
	}
	approvals := flowRoutingApprovals(args)
	if exploitClassTool(job.Tool) && (gate == "" || gate == "auto" || gate == "approve:payloads") && !approvals["exploit"] {
		return "approve-required:exploit-class tool " + job.Tool + " needs exact --approve exploit; payloads does not cover it"
	}
	for _, g := range append([]string{gate}, extra...) {
		if strings.HasPrefix(g, "approve:") {
			class := strings.TrimPrefix(g, "approve:")
			if !approvals[class] {
				return "approve-required:" + g + " not granted this run (exact class only)"
			}
		}
	}
	return ""
}

// multiflowJobRunner executes one job (on mode only),
// dispatching by variant-table ownership: pilot jobs keep
// the port-variant path, recon/scan jobs go through their
// own argv builders, bridge jobs (every other seeded flow)
// go through the generic seeded-flow executor. An unseeded
// unowned flow is a named blocked record, never a guess.
func multiflowJobRunner(runDir string, s *core.Scope, args []string, sessions []core.Session) multiflow.Runner {
	rate := discovery.SubprocessRate(s)
	pilot := multiflow.PilotVariants()
	recon := multiflow.ReconVariants()
	scan := multiflow.ScanVariants()
	return func(job multiflow.Job) multiflow.Result {
		if block := multiflowRunnerGateBlock(job, args); block != "" {
			return multiflow.Result{BlockedReason: block}
		}
		switch multiflowVariantCategory(job.FlowID, pilot, recon, scan) {
		case "pilot":
			return multiflowRunPilotJob(runDir, s, job, rate)
		case "recon", "scan":
			return multiflowRunGenericJob(runDir, s, multiflowVariantCategory(job.FlowID, pilot, recon, scan), job, rate, sessions)
		default:
			// Bridge job: generic executor dispatch
			// (multiflow_bridge_wire.go). An id that is
			// not seeded at all still ends named
			// no-variant-runner there.
			return multiflowRunBridgeJob(runDir, s, job, rate, args)
		}
	}
}

// multiflowRunGenericJob runs one recon/scan job: builder
// argv (a build gap is a named blocked record), generic
// executor (scope fail-closed, lease + toolwatch inside),
// then output parse. Only actually-parsed in-scope
// hosts/endpoints/candidates become signals and asset-store
// rows; unparseable non-empty output ends the job failed
// with a named degraded reason -- no fabricated signal.
func multiflowRunGenericJob(runDir string, s *core.Scope, category string, job multiflow.Job, rate int, sessions []core.Session) multiflow.Result {
	// Chain lane: execution attrs no signal producer can
	// prove are stamped here, at execution, from run state --
	// arjun output_file (a runDir path) and the own OAST
	// collaborator (scope/env, only when actually configured).
	// Chain lane 2: wordlist/template paths stamp from the
	// consent-provisioned pinned cache or user env
	// (multiflow_provision_lane.go); a miss is a named
	// provision-missing argv-gap, never a guessed path.
	if job.Attrs == nil {
		job.Attrs = map[string]string{}
	}
	if block := multiflowProvisionStampIn(runDir, s, &job); block != "" {
		return multiflow.Result{BlockedReason: block}
	}
	if block := multiflowImportGuard(job, s); block != "" {
		return multiflow.Result{BlockedReason: block}
	}
	if multiflowAuthFlows[job.FlowID] && job.Attrs["header"] == "" {
		// Own-session header value: live-checked session set
		// only, host-filtered, argv-only (ledger redacted).
		if hdr := multiflowSessionHeaderValue(job, sessions, s); hdr != "" {
			job.Attrs["header"] = hdr
		}
	}
	if job.Attrs["output_file"] == "" && runDir != "" {
		job.Attrs["output_file"] = filepath.Join(runDir,
			"multiflow-"+job.FlowID+"-"+job.ID()+".json")
	}
	if s != nil && (job.Attrs["oast_url"] == "" || job.Attrs["oast_server"] == "") {
		if oastURL, src := core.ResolveOASTURL(s.OASTURL); src != "unset" {
			if job.Attrs["oast_url"] == "" {
				job.Attrs["oast_url"] = oastURL
			}
			if job.Attrs["oast_server"] == "" {
				if u, uerr := url.Parse(oastURL); uerr == nil && u.Host != "" {
					job.Attrs["oast_server"] = u.Host
				}
			}
		}
	}
	// NEXT115: nuclei shard flows price a ledger shard list
	// file instead of the whole template directory (the
	// NEXT113 hunt-2 timeout). Planner failure blocks by
	// name; whole-dir fallback never returns.
	nucleiShard, shardBlock := multiflowPlanNucleiShard(runDir, &job, rate)
	if shardBlock != "" {
		return multiflow.Result{BlockedReason: shardBlock}
	}
	// NEXT129: operator resolver (scope dns_resolvers / env)
	// stamps dnsx jobs so queries go to the configured
	// resolver (twin lab DNS), never silently to system DNS.
	if job.Tool == "dnsx" && job.Attrs["dns_resolver"] == "" {
		if cfg := core.DNSConfigFromScope(s); len(cfg.Servers) > 0 {
			if job.Attrs == nil {
				job.Attrs = map[string]string{}
			}
			job.Attrs["dns_resolver"] = cfg.Servers[0]
		}
	}
	var argv []string
	var err error
	if category == "recon" {
		argv, err = multiflow.BuildReconArgv(job.FlowID, job.Target, job.Attrs, rate)
	} else {
		argv, err = multiflow.BuildScanArgv(job.FlowID, job.Target, job.Attrs, rate)
	}
	if err != nil {
		return multiflow.Result{BlockedReason: "argv-gap:" + err.Error()}
	}
	if len(argv) == 0 || argv[0] != job.Tool {
		return multiflow.Result{BlockedReason: "argv-gap:argv/tool mismatch for " + job.FlowID}
	}
	for i, a := range argv {
		if a == multiflow.SessionHeaderPlaceholder {
			// Recon auth placeholder: substitute the live
			// own-session header stamped above; without one
			// the literal placeholder never launches.
			if job.Attrs["header"] == "" {
				return multiflow.Result{BlockedReason: "signal-producer-missing:session-header-value:" + job.FlowID + " (no live own session sends material to this host)"}
			}
			argv[i] = job.Attrs["header"]
		} else if strings.Contains(a, "{{") {
			return multiflow.Result{BlockedReason: "signal-producer-missing:session-header-value:" + job.FlowID}
		}
	}
	multiflowArgv[job.ID()] = multiflowRedactArgv(argv)
	stdin := job.Attrs["stdin"]
	if stdin == "" {
		// Chain lane: dnsx resolve/cname/record argv carries
		// no host -- the host is the stdin list, and no
		// producer ever stamped attrs stdin, so these three
		// jobs ran with empty input and the whole
		// subfinder -> dnsx -> httpx chain starved.
		switch job.FlowID {
		case "dnsx.resolve-gate", "dnsx.cname-takeover-map", "dnsx.f4-record-sweep":
			stdin = job.Target + "\n"
		}
	}
	out, st := discovery.RunToolVariant(s, runDir, job.Target, job.Tool, argv,
		stdin, multiflowWordlistTimeout(job, rate, multiflowJobTimeout(job.Cost)))
	if !st.Found {
		return multiflow.Result{BlockedReason: "tool-missing:" + job.Tool}
	}
	if !st.Ran {
		// Shard never dispatched: no ledger commit, the next
		// run replans the same shard.
		return multiflow.Result{BlockedReason: "not-launched:" + st.Note}
	}
	nucleiDegraded := ""
	if nucleiShard != nil {
		// NEXT115: merge the -o partial file into the parse
		// input, commit the real outcome (clean exit only
		// marks coverage done; timeout halves the next
		// shard), and journal the parsed-count proof row
		// with dispatched/runnable coverage.
		var parsedCount int
		out, parsedCount = multiflowNucleiMergePartial(out, nucleiShard.outFile, st.ExitCode == 0)
		outcome := multiflowNucleiCommitOutcome(st, parsedCount)
		coverage, cerr := nucleiShard.plan.Commit(outcome)
		if cerr != nil {
			coverage += " (ledger commit failed: " + cerr.Error() + ")"
		}
		multiflowNucleiJournalAmendment(argv, st, out, parsedCount, coverage)
		fmt.Printf("hunt: multiflow %s nuclei shard %s parsed=%d %s\n",
			job.FlowID, outcome, parsedCount, coverage)
		if outcome != "clean" {
			nucleiDegraded = fmt.Sprintf("nuclei shard %s parsed=%d %s", outcome, parsedCount, coverage)
		}
	}
	parsed, perr := multiflowParseToolOutput(job, out, s)
	if perr != nil {
		return multiflow.Result{Err: perr}
	}
	var knownIPs map[string]bool
	if store, _, lerr := discovery.LoadAssetStore(runDir); lerr == nil && store != nil {
		knownIPs = lane3KnownIPs(store)
		for _, h := range parsed.Hosts {
			store.AddHost(h)
		}
		for _, ep := range parsed.Endpoints {
			store.AddEndpoint(ep)
		}
		for _, cd := range parsed.Candidates {
			store.AddCandidate(cd)
		}
		if werr := store.Write(runDir); werr != nil {
			fmt.Println("hunt: multiflow asset store write failed:", core.Redact(werr.Error()))
		}
	}
	// Lane3 parse: kinds the generic parser does not mint
	// (dangling/dedicated/secret/sqli/tech/ip/graphql/schema/
	// bucket), each only on the record shape that proves it.
	parsed.Signals = append(parsed.Signals,
		multiflowParseLane3Output(job, out, s, knownIPs)...)
	return multiflow.Result{Signals: parsed.Signals, Degraded: nucleiDegraded}
}

// multiflowRedactArgv ledger ke liye header values chhupata
// hai; asal argv execution me waisa hi jata hai.
func multiflowRedactArgv(argv []string) []string {
	out := append([]string{}, argv...)
	for i, a := range out {
		if (a == "-H" || a == "--headers" || a == "-header") && i+1 < len(out) {
			out[i+1] = "<redacted-header>"
		}
	}
	return out
}

// multiflowRunPilotJob executes one nmap/naabu pilot job
// (on mode only). Argv comes from the variant builders; a
// build gap is a blocked record with the named reason, a
// missing binary is blocked (retryable after install), scope
// is fail-closed in RunPortVariant. Results merge into the
// asset store and return as payload signals for the next
// variants.
func multiflowRunPilotJob(runDir string, s *core.Scope, job multiflow.Job, rate int) multiflow.Result {
	var argv []string
	var err error
	timeout := 300
	switch job.Tool {
	case "nmap":
		ports := job.Attrs["ports"]
		if ports == "" && job.Attrs["port"] != "" {
			ports = job.Attrs["port"]
		}
		argv, err = multiflow.BuildNmapArgv(job.FlowID, job.Target, ports, job.Attrs["service"], rate)
		if job.FlowID == "nmap.top1000-sweep" || job.FlowID == "nmap.full-tcp" {
			timeout = 900
		}
	case "naabu":
		argv, err = multiflow.BuildNaabuArgv(job.FlowID, job.Target, rate)
		if job.FlowID == "naabu.full-ports" {
			timeout = 900
		}
	default:
		return multiflow.Result{BlockedReason: "signal-producer-missing:no-pilot-runner:" + job.Tool}
	}
	if err != nil {
		return multiflow.Result{BlockedReason: "argv-gap:" + err.Error()}
	}
	multiflowArgv[job.ID()] = argv
	rows, st := discovery.RunPortVariant(s, runDir, job.Target, job.Tool, argv, timeout)
	if !st.Found {
		return multiflow.Result{BlockedReason: "tool-missing:" + job.Tool}
	}
	if !st.Ran {
		return multiflow.Result{BlockedReason: "not-launched:" + st.Note}
	}
	// Merge into the asset store so later phases and the
	// next checkpoint see the same facts.
	if store, _, lerr := discovery.LoadAssetStore(runDir); lerr == nil && store != nil {
		for _, pr := range rows {
			store.AddService(discovery.ServiceAsset{
				Host: pr.Host, Port: pr.Port, Proto: "tcp",
				Service: pr.Service, Product: pr.Product,
				Version: pr.Version, CPE: pr.CPE,
				Sources: []string{job.Tool}, InScope: true,
			})
		}
		if werr := store.Write(runDir); werr != nil {
			fmt.Println("hunt: multiflow asset store write failed:", core.Redact(werr.Error()))
		}
	}
	return multiflow.Result{Signals: multiflowResultSignals(job, rows)}
}

// multiflowResultSignals turns one variant run's rows into
// the payload signals that trigger the next variants: the
// aggregate open set (exact-port input, same fingerprint
// shape as the producer) and per-service identification.
func multiflowResultSignals(job multiflow.Job, rows []discovery.PortResult) []multiflow.Signal {
	var sigs []multiflow.Signal
	var ports []int
	for _, pr := range rows {
		ports = append(ports, pr.Port)
		if svc := strings.ToLower(strings.TrimSpace(pr.Service)); svc != "" {
			attrs := map[string]string{
				"service": svc, "port": strconv.Itoa(pr.Port),
				"proto": "tcp", "product": pr.Product, "version": pr.Version,
			}
			if pr.Product != "" && pr.Version == "" {
				attrs["os"] = "ambiguous"
			}
			sigs = append(sigs, multiflow.Signal{
				Kind: "service.identified", Target: job.Target,
				Fingerprint: multiflow.Fingerprint(job.Target, "tcp", strconv.Itoa(pr.Port), svc, pr.Version),
				Attrs:       attrs,
			})
		}
	}
	if len(ports) > 0 {
		sort.Ints(ports)
		parts := make([]string, len(ports))
		for i, p := range ports {
			parts[i] = strconv.Itoa(p)
		}
		csv := strings.Join(parts, ",")
		sigs = append(sigs, multiflow.Signal{
			Kind: "port.open", Target: job.Target,
			Fingerprint: multiflow.Fingerprint(job.Target, csv),
			Attrs:       map[string]string{"scope": "host", "ports": csv, "proto": "tcp"},
		})
		// Chain lane: httpx.f2 Match reads web=nonstandard
		// and port.login-service consumers read the login
		// fact -- both were seed-checkpoint-only, so a naabu
		// result could not chain in the same run.
		var nonStd []int
		seenPort := map[int]bool{}
		for _, p := range ports {
			if !discovery.WebPortSet[p] && !seenPort[p] {
				seenPort[p] = true
				nonStd = append(nonStd, p)
			}
		}
		if len(nonStd) > 0 {
			nparts := make([]string, len(nonStd))
			for i, p := range nonStd {
				nparts[i] = strconv.Itoa(p)
			}
			ncsv := strings.Join(nparts, ",")
			sigs = append(sigs, multiflow.Signal{
				Kind: "port.open", Target: job.Target,
				Fingerprint: multiflow.Fingerprint(job.Target, "nonstandard", ncsv),
				Attrs: map[string]string{"scope": "host", "web": "nonstandard",
					"ports": ncsv, "proto": "tcp"},
			})
		}
		for _, pr := range rows {
			svc := strings.ToLower(strings.TrimSpace(pr.Service))
			if multiflowLoginServices[svc] {
				sigs = append(sigs, multiflow.Signal{
					Kind: "port.login-service", Target: job.Target,
					Fingerprint: multiflow.Fingerprint(job.Target, "login", svc, strconv.Itoa(pr.Port)),
					Attrs: map[string]string{"service": svc,
						"port": strconv.Itoa(pr.Port), "host": job.Target},
				})
			}
		}
	}
	return sigs
}
