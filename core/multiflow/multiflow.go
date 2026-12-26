// Package multiflow is the pilot worklist engine for variant
// jobs: one tool, many variants, each variant run when a prior
// result (a Signal) triggers it, and each run's produced
// signals triggering further variants until quiescence, budget
// or deadline. See shikari-msf-multiflow-20261222/
// multiflow-audit.md for the root-cause audit this answers:
// today selection exists but no scheduler-executor, dedup is
// per-flow/per-tool instead of per-(flow,target,input), and
// selected-but-never-ran variants leave no terminal record.
//
// This package is deliberately standalone (stdlib only) and NOT
// wired into the hunt by multiflow_wire.go (main package):
// SHIKARI_MULTIFLOW=observe records jobs without executing,
// =on executes the nmap/naabu pilot variants. It is the
// small, testable core the
// audit's Step 2/3 build on: Job identity, dedup, trigger /
// produces matching, budget + deadline, and a terminal record
// for every job ever created. Wiring (argv builders, lease,
// journal rows, legacy-runner replacement) is later work and
// must not be claimed from this pilot.
package multiflow

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"sort"
	"strings"
	"time"
)

// Signal is one fact a prior result established: a kind, the
// target it is about, and a fingerprint of the input that
// produced it. Attrs carries the small payload trigger
// predicates match on (service name, naabu outcome, ...).
// A signal with an empty Fingerprint gets one derived from
// kind+target+attrs at enqueue time.
type Signal struct {
	Kind        string
	Target      string
	Fingerprint string
	Attrs       map[string]string
	SourceJob   string // Job.ID that emitted it; "" for seeds
}

// Variant is one way a tool can run, as data. TriggerKinds +
// Match decide when a Signal creates a job; Produces declares
// the signal kinds a run may emit; Supersedes names variants
// that become pointless once this one has run on a target.
// Gate is "" for auto, else an approval class such as
// "approve:portscan" that must be present in Options.Approved
// (or granted via Worklist.Approve) before the job may run.
type Variant struct {
	FlowID string
	Tool   string
	Gate   string
	// ExtraGates are additional approval classes that must ALL
	// be granted besides Gate (e.g. a flow that is both
	// approve:payloads and session:own). One gate never grants
	// another; the first missing one names the blocked record.
	ExtraGates []string
	// RequireKinds are AND-preconditions: signal kinds that
	// must all have been seen for the job's target before the
	// job may queue (registry Signals semantics). TriggerKinds
	// alone is OR (any trigger mints a job); without this, a
	// two-signal flow would run on half its preconditions.
	// A job minted while a required kind is absent ends
	// blocked signal-absent:<kind> (retryable: the dedup key
	// is released, so the later signal re-mints it).
	RequireKinds []string
	// ManualReason non-empty marks a manual task-card variant:
	// it never executes, in any mode. Its job ends in exactly
	// one terminal StateTaskCard record naming the reason --
	// accounted, never silently skipped, never fake-ran, and
	// no approval class can unlock it.
	ManualReason string
	TriggerKinds []string
	Match        func(Signal) bool // nil = any signal of a trigger kind
	Produces     []string
	Supersedes   []string
	MaxJobs      int // 0 = uncapped (budget/deadline still apply)
	Cost         int // budget units; <=0 counts as 1
	Priority     int // higher runs first; FIFO within a priority
	ArgvShape    string
	TriggerNote  string
}

// Job is the execution unit: one variant, one target, one
// input fingerprint. The same variant on the same target runs
// again exactly when the input changed (new fingerprint) and
// never for the same input twice.
type Job struct {
	FlowID           string
	Tool             string
	Target           string
	InputFingerprint string
	ParentJobID      string // job whose result triggered this one
	TriggerKind      string
	Attrs            map[string]string // trigger signal payload (ports csv, service, ...)
	Cost             int
	Priority         int
}

// Key is the dedup key: flow + target + input fingerprint.
func (j Job) Key() string {
	return j.FlowID + "\x00" + j.Target + "\x00" + j.InputFingerprint
}

// ID is a short stable hash of Key, for journal/provenance use.
func (j Job) ID() string {
	sum := sha256.Sum256([]byte(j.Key()))
	return hex.EncodeToString(sum[:8])
}

// State is a job's terminal state. Every job the worklist
// creates ends in exactly one Record with one of these states;
// no job dies silently in a queue.
type State string

const (
	StateRan        State = "ran"
	StateBlocked    State = "blocked"    // gate/approval missing; retryable after Approve
	StateDeferred   State = "deferred"   // budget/deadline/cap; retryable on a later run
	StateDeduped    State = "deduped"    // same flow+target+fingerprint already handled
	StateSuperseded State = "superseded" // a wider variant already ran on this target
	StateFailed     State = "failed"     // ran and errored; retry is a new variant/fingerprint
	StateObserved   State = "observed"   // observe mode: job accounted, legacy executed instead
	StateTaskCard   State = "task-card"  // manual flow: terminal task-card record, never executes
)

// Record is the terminal accounting row for one job.
type Record struct {
	Job            Job
	State          State
	Reason         string
	SignalsEmitted int
	// Emitted is the actual signals a ran job produced
	// (lane B AI orchestrator reads them for its next
	// decision; nil for every non-ran state). Additive:
	// existing consumers ignore it.
	Emitted []Signal
}

// Result is what a Runner returns for one job. BlockedReason
// (e.g. a per-run gate the worklist does not know about) ends
// the job blocked and its signals are ignored; Err ends it
// failed. Otherwise the job ran and Signals feed the worklist.
type Result struct {
	Signals       []Signal
	BlockedReason string
	Err           error
	// Degraded, when non-empty on a ran job, names why the
	// run was partial (timeout with partial output, degraded
	// parse). Signals still feed the worklist; a port-producer
	// job additionally mints run.degraded (derived_pipeline.go)
	// so nmap.verify-recheck can retry once. Empty = clean.
	Degraded string
}

// Runner executes one job. The pilot does not run tools
// itself; the caller supplies execution (argv, lease, parse).
type Runner func(Job) Result

// Options bounds a Worklist. Budget is in Variant.Cost units
// (0 = unlimited). Deadline is compared against Now (default
// time.Now) before each job. Approved holds granted gate
// classes, e.g. {"approve:portscan": true}. MaxIterations is
// a hard loop cap against fingerprint-churning producers
// (0 = 10000); hitting it defers the remaining queue by name.
type Options struct {
	Budget        int
	Deadline      time.Time
	Now           func() time.Time
	Approved      map[string]bool
	MaxIterations int
	// Policy, when non-nil, adds fairness caps (per-tool /
	// per-target spent, per-flow jobs, wide-job count) and
	// optional aging on top of the total Budget pool.
	// Nil keeps the exact legacy single-pool behaviour.
	Policy *BudgetPolicy
	// Observe records every job that would run as
	// StateObserved (reason observe:legacy-executes) without
	// calling the runner: the hisaab is proven before any
	// variant actually executes. Gate/budget checks still
	// apply first, so blocked/deferred stay honest.
	Observe bool
	// ObserveClassify, when set in Observe mode, classifies
	// each would-run job without launching (dry-run argv
	// plan): a BlockedReason ends the job blocked by that
	// name instead of observed. Without it, observe would
	// claim gap jobs (no-builder, lease-uncovered) as
	// would-run -- a false hisaab at bridge scale.
	ObserveClassify Runner
	// PriorityBoost reorders queued jobs per FlowID (lane B
	// AI orchestrator plan loop). Ordering only: gate,
	// policy, budget, manual and dedup checks are untouched,
	// and an empty map is byte-for-byte the legacy ordering.
	PriorityBoost map[string]int
}

type queued struct {
	job        Job
	variant    Variant
	seq        int
	enqueuedAt int // iterClock at enqueue, for policy aging
}

// Worklist is the trigger/produces loop state. Not safe for
// concurrent use; one hunt phase owns one worklist.
type Worklist struct {
	variants []Variant
	byFlow   map[string]Variant
	approved map[string]bool
	budget   int // remaining; <0 = unlimited
	deadline time.Time
	observe  bool
	classify Runner
	now      func() time.Time
	maxIter  int
	queue    []queued
	seq      int
	seen     map[string]bool            // dedup keys handled or queued
	flowJobs map[string]int             // jobs created per flow (MaxJobs)
	ranOn    map[string]map[string]bool // target -> flows that ran
	records  []Record
	// Lane 1: seenKinds is target -> signal kinds ever seeded
	// or produced for that target; RequireKinds checks it.
	seenKinds map[string]map[string]bool
	// Lane 4: transitive supersede closure + budget policy
	// counters (spent = ran or observed, so observe hisaab
	// matches on-mode) + aging iteration clock.
	supersedeClosure map[string]map[string]bool
	policy           *BudgetPolicy
	spentTotal       int
	spentByTool      map[string]int
	spentByTarget    map[string]int
	flowRan          map[string]int
	wideRan          int
	iterClock        int
	// Lane B: AI priority boosts + Step iteration counter.
	boost   map[string]int
	runIter int
	// Pipeline lane: last aggregate port.open set per target,
	// for derived port.changed (derived_pipeline.go).
	portSets map[string]string
}

// New builds a worklist over the given variant table.
func New(variants []Variant, opts Options) *Worklist {
	w := &Worklist{
		variants:         variants,
		byFlow:           make(map[string]Variant, len(variants)),
		approved:         make(map[string]bool, len(opts.Approved)),
		budget:           opts.Budget,
		deadline:         opts.Deadline,
		observe:          opts.Observe,
		classify:         opts.ObserveClassify,
		now:              opts.Now,
		maxIter:          opts.MaxIterations,
		seen:             make(map[string]bool),
		flowJobs:         make(map[string]int),
		ranOn:            make(map[string]map[string]bool),
		supersedeClosure: SupersedeClosure(variants),
		policy:           opts.Policy,
		spentByTool:      make(map[string]int),
		spentByTarget:    make(map[string]int),
		flowRan:          make(map[string]int),
		seenKinds:        make(map[string]map[string]bool),
		boost:            make(map[string]int, len(opts.PriorityBoost)),
	}
	for flow, b := range opts.PriorityBoost {
		w.boost[flow] = clampBoost(b)
	}
	if opts.Budget <= 0 {
		w.budget = -1
	}
	if w.now == nil {
		w.now = time.Now
	}
	if w.maxIter <= 0 {
		w.maxIter = 10000
	}
	for _, v := range variants {
		w.byFlow[v.FlowID] = v
	}
	for g, ok := range opts.Approved {
		if ok {
			w.approved[g] = true
		}
	}
	return w
}

// Approve grants a gate class, e.g. after a user prompt.
// Blocked jobs are not silently revived: re-Seed the signal
// (their dedup key was released when they blocked) and Run
// again, so the journal shows blocked-then-ran honestly.
func (w *Worklist) Approve(gate string) { w.approved[gate] = true }

// Approved reports whether a gate class is granted. Read-only:
// the AI orchestrator checks grants through here and can never
// mint one except via the explicit auto-approve path in its
// own options (user flag), audited there.
func (w *Worklist) Approved(gate string) bool { return w.approved[gate] }

// clampBoost bounds an AI priority boost so one decision can
// reorder the queue but never starve it forever (aging and
// budget still apply on top).
func clampBoost(b int) int {
	if b > 1000 {
		return 1000
	}
	if b < -1000 {
		return -1000
	}
	return b
}

// SetPriorityBoost sets the ordering boost for one flow.
// Ordering only -- it grants no gate and skips no check.
func (w *Worklist) SetPriorityBoost(flowID string, boost int) {
	w.boost[flowID] = clampBoost(boost)
}

// ClearPriorityBoosts drops every boost (new AI round starts
// from the deterministic ordering, then applies its plan).
func (w *Worklist) ClearPriorityBoosts() { w.boost = make(map[string]int) }

// QueueLen is the number of jobs still queued.
func (w *Worklist) QueueLen() int { return len(w.queue) }

// QueuedFlowIDs lists distinct queued FlowIDs in the order
// they would pop (effective priority, then FIFO).
func (w *Worklist) QueuedFlowIDs() []string {
	qs := append([]queued(nil), w.queue...)
	sort.SliceStable(qs, func(i, j int) bool {
		return w.orderingPriority(qs[i]) > w.orderingPriority(qs[j])
	})
	seen := map[string]bool{}
	var out []string
	for _, q := range qs {
		if !seen[q.job.FlowID] {
			seen[q.job.FlowID] = true
			out = append(out, q.job.FlowID)
		}
	}
	return out
}

// DeferRemaining terminally defers every queued job by name
// (AI-done / AI-budget stop): accounted, retryable on a later
// Seed, never silently dropped. Returns the new records.
func (w *Worklist) DeferRemaining(reason string) []Record {
	start := len(w.records)
	w.drainDeferred(reason)
	w.runIter = 0 // batch boundary, same rule as iteration-cap
	return w.records[start:]
}

// AddBudget tops the pool up (checkpoint allowance: grant
// 40% at hunt-start, then the rest per checkpoint, so an
// early checkpoint cannot spend the validate reserve).
// Unlimited-budget worklists ignore it. Deferred jobs are
// not silently revived: re-Seed, same as Approve.
func (w *Worklist) AddBudget(n int) {
	if w.budget >= 0 && n > 0 {
		w.budget += n
	}
}

// SetDeadline sets the wall-clock bound for the next Run
// (hunt-next7 checkpoint time budget). Jobs still queued
// at the deadline drain deferred by name; a job already
// running finishes under its own toolwatch timeout.
func (w *Worklist) SetDeadline(t time.Time) { w.deadline = t }

// Spent returns cost units spent on ran/observed jobs.
func (w *Worklist) Spent() int { return w.spentTotal }

// Remaining returns the pool left, or -1 when unlimited.
func (w *Worklist) Remaining() int { return w.budget }

// Seed feeds external signals (discovery facts, hunt-start
// inventory) into the worklist, creating jobs for every
// matching variant. Call before Run; may be called again
// between Runs.
func (w *Worklist) Seed(signals ...Signal) {
	// Two passes: register every kind first, so a multi-signal
	// (RequireKinds) flow whose facts arrive in one checkpoint
	// batch is not blocked by seed order within the batch.
	for _, s := range signals {
		w.noteKind(s)
	}
	for _, s := range signals {
		w.enqueueFrom(s, "")
		if d := w.derivePortChanged(s); d != nil {
			w.noteKind(*d)
			w.enqueueFrom(*d, "")
		}
	}
}

// globalSignalKind reports whether a kind is a hunt-global
// fact rather than a per-target fact: OAST readiness, own
// session existence and API-key presence do not belong to
// the host/URL they were seeded on. RequireKinds checks for
// these kinds must not compare target strings -- a bxss job
// triggered on https://api.example.test/comment was forever
// blocked signal-absent:oast.ready because oast.ready was
// seeded on the root host (chain lane audit, 25 Dec 2026).
func globalSignalKind(kind string) bool {
	return kind == "oast.ready" || kind == "session.own" ||
		strings.HasPrefix(kind, "key:")
}

// noteKind records one signal kind as seen for its target.
// Global kinds are also recorded under the empty target so
// missingRequireKind can find them for any job target.
func (w *Worklist) noteKind(s Signal) {
	if w.seenKinds[s.Target] == nil {
		w.seenKinds[s.Target] = make(map[string]bool)
	}
	w.seenKinds[s.Target][s.Kind] = true
	if globalSignalKind(s.Kind) {
		if w.seenKinds[""] == nil {
			w.seenKinds[""] = make(map[string]bool)
		}
		w.seenKinds[""][s.Kind] = true
	}
}

// Records returns every terminal record so far, in order.
func (w *Worklist) Records() []Record {
	out := make([]Record, len(w.records))
	copy(out, w.records)
	return out
}

// Summary counts terminal records by state: the distinct,
// deduped accounting a report should quote.
func (w *Worklist) Summary() map[State]int {
	out := make(map[State]int)
	for _, r := range w.records {
		out[r.State]++
	}
	return out
}

// Run drains the queue: highest priority first, gate check,
// budget check, run, then the run's signals create new jobs,
// until the queue is empty (quiescence), the deadline passes,
// or the iteration cap hits. Whatever is left queued at a
// stop is deferred by name, never dropped. Returns the
// records created by this Run call.
func (w *Worklist) Run(run Runner) []Record {
	start := len(w.records)
	w.runIter = 0
	for len(w.queue) > 0 {
		w.stepOne(run)
	}
	return w.records[start:]
}

// Step runs exactly one queued job through the same gate ->
// policy -> budget -> runner chokepoint Run uses, returning
// every record that job minted (its own terminal record plus
// dedup/supersede/signal-absent records from its signals).
// Lane B AI plan loop: signal -> AI decision -> Step -> result
// -> AI next decision. Empty queue returns nil. Iteration cap
// and deadline drain the rest deferred by name, exactly as
// Run does, so no job is ever dropped silently.
func (w *Worklist) Step(run Runner) []Record {
	if len(w.queue) == 0 {
		return nil
	}
	start := len(w.records)
	w.stepOne(run)
	return w.records[start:]
}

func (w *Worklist) stepOne(run Runner) {
	w.iterClock++
	if w.runIter >= w.maxIter {
		w.drainDeferred("iteration-cap")
		// Batch boundary (backend next7): Run resets its
		// counter per call; Step had no reset, so one cap
		// hit killed the worklist for every later Seed.
		// Resetting here keeps the cap per batch, exactly
		// like Run, and the caller still controls batches.
		w.runIter = 0
		return
	}
	w.runIter++
	if !w.deadline.IsZero() && !w.now().Before(w.deadline) {
		w.drainDeferred("deadline")
		return
	}
	q := w.pop()
	job, v := q.job, q.variant
	if v.ManualReason != "" {
		// Lane 1: terminal task card in every mode
		// (observe too: legacy does not execute a
		// manual flow either), before gate/policy/
		// budget so a card never spends pool.
		// Non-retryable: one record per
		// flow+target+input, re-seeding dedups.
		w.finish(job, StateTaskCard, "manual-task-card:"+v.ManualReason, 0, false)
		return
	}
	if v.Gate != "" && !w.approved[v.Gate] {
		w.finish(job, StateBlocked, "approve-required:"+v.Gate, 0, true)
		return
	}
	missingGate := ""
	for _, g := range v.ExtraGates {
		if g != "" && !w.approved[g] {
			missingGate = g
			break
		}
	}
	if missingGate != "" {
		w.finish(job, StateBlocked, "approve-required:"+missingGate, 0, true)
		return
	}
	// Policy before pool: when a fairness cap is the
	// binding constraint its name is the reason, even if
	// the pool is also low (top-up alone would not
	// revive a wide/tool-capped job).
	if reason := w.policy.refusal(job, w.spentByTool, w.spentByTarget, w.flowRan, w.wideRan); reason != "" {
		w.finish(job, StateDeferred, reason, 0, true)
		return
	}
	if w.budget >= 0 && job.Cost > w.budget {
		w.finish(job, StateDeferred,
			fmt.Sprintf("budget:cost %d > remaining %d", job.Cost, w.budget), 0, true)
		return
	}
	if w.budget >= 0 {
		w.budget -= job.Cost
	}
	w.spentTotal += job.Cost
	w.spentByTool[job.Tool] += job.Cost
	w.spentByTarget[job.Target] += job.Cost
	w.flowRan[job.FlowID]++
	if w.policy.isWide(job.Cost) {
		w.wideRan++
	}
	if w.observe {
		if w.classify != nil {
			if cres := w.classify(job); cres.BlockedReason != "" {
				// Dry-run plan says this job could
				// never launch (named gap): blocked,
				// not observed, and its cost is
				// refunded -- nothing ran.
				w.refund(job)
				w.finish(job, StateBlocked, cres.BlockedReason, 0, true)
				return
			}
		}
		// Accounted, not executed: legacy runners keep
		// their exact behaviour. ranOn/supersede still
		// apply so the would-run hisaab matches on-mode
		// dedup; no signals are fabricated.
		w.finish(job, StateObserved, "observe:legacy-executes", 0, false)
		if w.ranOn[job.Target] == nil {
			w.ranOn[job.Target] = make(map[string]bool)
		}
		w.ranOn[job.Target][job.FlowID] = true
		w.supersedeQueued(job, v)
		return
	}
	res := run(job)
	switch {
	case res.BlockedReason != "":
		// Runner-blocked launched nothing (named gap:
		// no-builder / lease-uncovered / tool-missing):
		// refund pool + fairness counters so gap jobs
		// cannot starve runnable variants. Dedup key
		// still releases (retryable) as before.
		w.refund(job)
		w.finish(job, StateBlocked, res.BlockedReason, 0, true)
	case res.Err != nil:
		w.finish(job, StateFailed, "error: "+res.Err.Error(), 0, false)
		if d := deriveRunDegraded(job, v, res.Err.Error()); d != nil {
			w.noteKind(*d)
			w.enqueueFrom(*d, job.ID())
		}
	default:
		w.finish(job, StateRan, "", len(res.Signals), false)
		ranIdx := len(w.records) - 1
		if w.ranOn[job.Target] == nil {
			w.ranOn[job.Target] = make(map[string]bool)
		}
		w.ranOn[job.Target][job.FlowID] = true
		w.supersedeQueued(job, v)
		for _, s := range res.Signals {
			if s.SourceJob == "" {
				s.SourceJob = job.ID()
			}
			w.noteKind(s)
		}
		w.records[ranIdx].Emitted = append([]Signal(nil), res.Signals...)
		for _, s := range res.Signals {
			w.enqueueFrom(s, job.ID())
			if d := w.derivePortChanged(s); d != nil {
				w.noteKind(*d)
				w.enqueueFrom(*d, job.ID())
			}
		}
		if res.Degraded != "" {
			if d := deriveRunDegraded(job, v, res.Degraded); d != nil {
				w.noteKind(*d)
				w.enqueueFrom(*d, job.ID())
			}
		}
	}
}

// refund returns one admitted job's cost to the pool and
// fairness counters. Only for jobs that launched nothing.
func (w *Worklist) refund(job Job) {
	if w.budget >= 0 {
		w.budget += job.Cost
	}
	w.spentTotal -= job.Cost
	w.spentByTool[job.Tool] -= job.Cost
	w.spentByTarget[job.Target] -= job.Cost
	w.flowRan[job.FlowID]--
	if w.policy.isWide(job.Cost) {
		w.wideRan--
	}
}

func (w *Worklist) enqueueFrom(s Signal, parentJobID string) {
	for _, v := range w.variants {
		if !contains(v.TriggerKinds, s.Kind) {
			continue
		}
		if v.Match != nil && !v.Match(s) {
			continue
		}
		cost := v.Cost
		if cost <= 0 {
			cost = 1
		}
		job := Job{
			FlowID:           v.FlowID,
			Tool:             v.Tool,
			Target:           s.Target,
			InputFingerprint: signalFingerprint(s),
			ParentJobID:      parentJobID,
			TriggerKind:      s.Kind,
			Attrs:            copyAttrs(s.Attrs),
			Cost:             cost,
			Priority:         v.Priority,
		}
		key := job.Key()
		if w.seen[key] {
			w.records = append(w.records, Record{Job: job, State: StateDeduped,
				Reason: "same-input-fingerprint"})
			continue
		}
		w.seen[key] = true
		if missing := w.missingRequireKind(v, s.Target); missing != "" {
			// AND-precondition not yet met for this target:
			// named blocked record, dedup key released so the
			// job re-mints when the missing signal arrives.
			delete(w.seen, key)
			w.records = append(w.records, Record{Job: job, State: StateBlocked,
				Reason: "signal-absent:" + missing})
			continue
		}
		if by, ok := w.supersededBy(job); ok {
			w.records = append(w.records, Record{Job: job, State: StateSuperseded,
				Reason: "superseded-by:" + by})
			continue
		}
		if v.MaxJobs > 0 && w.flowJobs[v.FlowID] >= v.MaxJobs {
			// Release dedup key: slots free when queued jobs
			// finish retryable; checkpoint re-seed must re-mint.
			delete(w.seen, key)
			w.records = append(w.records, Record{Job: job, State: StateDeferred,
				Reason: fmt.Sprintf("max-jobs:%d", v.MaxJobs)})
			continue
		}
		w.flowJobs[v.FlowID]++
		w.seq++
		w.queue = append(w.queue, queued{job: job, variant: v, seq: w.seq, enqueuedAt: w.iterClock})
	}
}

// missingRequireKind returns the first RequireKinds entry not
// yet seen for the target, or "" when all are present.
// Hunt-global kinds (oast.ready / session.own / key:*) count
// from any target they were seeded on.
func (w *Worklist) missingRequireKind(v Variant, target string) string {
	for _, kind := range v.RequireKinds {
		if w.seenKinds[target][kind] {
			continue
		}
		if globalSignalKind(kind) && w.seenKinds[""][kind] {
			continue
		}
		return kind
	}
	return ""
}

// supersededBy reports whether a variant that supersedes this
// job's flow already ran on the same target.
func (w *Worklist) supersededBy(job Job) (string, bool) {
	for flow := range w.ranOn[job.Target] {
		if w.supersedeClosure[flow][job.FlowID] {
			return flow, true
		}
	}
	return "", false
}

// supersedeQueued terminally supersedes still-queued jobs on
// the target that the just-ran variant makes pointless.
func (w *Worklist) supersedeQueued(ran Job, v Variant) {
	if len(w.supersedeClosure[ran.FlowID]) == 0 {
		return
	}
	keep := w.queue[:0]
	for _, q := range w.queue {
		if q.job.Target == ran.Target && w.supersedeClosure[ran.FlowID][q.job.FlowID] {
			// Never ran: release the MaxJobs slot (backend
			// next7). Keeping it let one superseded job
			// permanently cap the flow for later distinct
			// inputs, unlike every other never-ran state.
			if w.flowJobs[q.job.FlowID] > 0 {
				w.flowJobs[q.job.FlowID]--
			}
			w.records = append(w.records, Record{Job: q.job, State: StateSuperseded,
				Reason: "superseded-by:" + ran.FlowID})
			continue
		}
		keep = append(keep, q)
	}
	w.queue = keep
}

func (w *Worklist) effectivePriority(q queued) int {
	p := q.job.Priority + w.boost[q.job.FlowID]
	if w.policy != nil && w.policy.Aging {
		// +1 per 25 iterations waited, capped +15: a queued
		// low-priority job eventually outranks fresh medium
		// triggers instead of starving across checkpoints.
		bonus := (w.iterClock - q.enqueuedAt) / 25
		if bonus > 15 {
			bonus = 15
		}
		if bonus > 0 {
			p += bonus
		}
	}
	return p
}

// orderingPriority is effectivePriority plus the NEXT8
// distinct-tool-first repeat penalty (policy opt-in; nil
// policy keeps exact legacy ordering).
func (w *Worklist) orderingPriority(q queued) int {
	p := w.effectivePriority(q)
	if w.policy != nil && w.policy.DistinctToolFirst && w.spentByTool[q.job.Tool] > 0 {
		p -= distinctToolRepeatPenalty
	}
	return p
}

func (w *Worklist) pop() queued {
	best := 0
	for i := 1; i < len(w.queue); i++ {
		a, b := w.queue[i], w.queue[best]
		pa, pb := w.orderingPriority(a), w.orderingPriority(b)
		switch {
		case pa > pb:
			best = i
		case pa == pb && w.policy != nil && w.policy.CheapFirstTieBreak && a.job.Cost != b.job.Cost:
			if a.job.Cost < b.job.Cost {
				best = i
			}
		case pa == pb && a.seq < b.seq:
			// With cheap-first on and equal cost this still
			// resolves FIFO; without policy it is the exact
			// legacy ordering.
			if w.policy == nil || !w.policy.CheapFirstTieBreak || a.job.Cost == b.job.Cost {
				best = i
			}
		}
	}
	q := w.queue[best]
	w.queue = append(w.queue[:best], w.queue[best+1:]...)
	return q
}

func (w *Worklist) drainDeferred(reason string) {
	for len(w.queue) > 0 {
		q := w.pop()
		w.finish(q.job, StateDeferred, reason, 0, true)
	}
}

// finish appends the terminal record. Retryable states
// (blocked/deferred) release the dedup key so a later Seed
// after approval or with fresh budget can recreate the job;
// ran/failed/deduped/superseded keep it forever.
func (w *Worklist) finish(job Job, state State, reason string, emitted int, retryable bool) {
	if retryable {
		delete(w.seen, job.Key())
		// Never-ran job must not eat a MaxJobs slot forever:
		// budget/gate/policy deferral re-mints at checkpoint
		// top-up; counting it made retry hit max-jobs permanently.
		if w.flowJobs[job.FlowID] > 0 {
			w.flowJobs[job.FlowID]--
		}
	}
	w.records = append(w.records, Record{
		Job: job, State: state, Reason: reason, SignalsEmitted: emitted,
	})
}

// copyAttrs clones attrs per job: siblings from one signal
// (host.live fans out ~110) must not share a map, or only-when-
// empty execution stamps leak across siblings.
func copyAttrs(in map[string]string) map[string]string {
	if in == nil {
		return nil
	}
	out := make(map[string]string, len(in))
	for k, v := range in {
		out[k] = v
	}
	return out
}

// Fingerprint hashes the given parts into a stable input
// fingerprint, e.g. Fingerprint(host, "22,80,443") for an
// exact-port job whose input is the open-port set.
func Fingerprint(parts ...string) string {
	sum := sha256.Sum256([]byte(strings.Join(parts, "\x00")))
	return hex.EncodeToString(sum[:8])
}

func signalFingerprint(s Signal) string {
	if s.Fingerprint != "" {
		return s.Fingerprint
	}
	keys := make([]string, 0, len(s.Attrs))
	for k := range s.Attrs {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	parts := []string{s.Kind, s.Target}
	for _, k := range keys {
		parts = append(parts, k+"="+s.Attrs[k])
	}
	return Fingerprint(parts...)
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}
