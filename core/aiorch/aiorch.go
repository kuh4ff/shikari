// Package aiorch is the AI orchestrator that sits ON TOP of
// the deterministic multiflow engine (lane B, 22 Dec 2026,
// user order: "AI on ho to sab automated khud kare, AI ko har
// tool ka access, professional").
//
// Seema (hard, by construction -- not prompt-deep):
//
//   - The deterministic engine is the only executor. The AI
//     plans, selects, prioritizes and interprets; every job
//     still runs through multiflow.Worklist.Step, i.e. the
//     exact manual -> gate -> extra-gates -> policy -> budget
//     chokepoint a deterministic run uses. This package has
//     no tool runner, no argv builder and no network client
//     of its own (provider adapters live in provider.go and
//     only return a plan).
//   - A Decision structurally cannot grant anything: the
//     schema has no approve/scope/destructive field and
//     strict decoding rejects a reply that tries to add one
//     (schema-invalid -> named deterministic fallback).
//   - Auto-approve OFF (default): an approve-gated flow the
//     AI picks ends blocked approve-required:<gate> in the
//     worklist and the user gets an approve-request card.
//     The AI cannot open the gate. ON (only ever set from
//     the user's explicit per-run --auto-approve flag by the
//     wire, never env/config/scope/AI): known approve:*
//     classes are granted at the worklist layer with an
//     audit record per distinct gate (source=auto-approve).
//     Manual, session:*, unknown-gate, banned and
//     out-of-scope stay closed even then; downstream runner
//     gates (executor ApproveConfirmed, scope fail-closed,
//     lease, banned argv) are untouched either way.
//   - Scope guard: signals for out-of-scope targets are
//     never seeded in AI mode; a decision naming an
//     out-of-scope target is rejected by name. The AI cannot
//     mint a signal or a job: selecting a flow whose trigger
//     signal is absent is recorded not-triggered, nothing
//     runs. Facts come only from deterministic producers and
//     parsed tool output.
//   - Manual flows: the AI prepares the task card (text,
//     rationale); the job itself still ends in the worklist's
//     terminal task-card record and never executes.
//   - AI off = deterministic bilkul pehle jaisa: Run seeds
//     every signal and calls Worklist.Run, nothing else.
//     AI fail/timeout/schema-invalid/budget-exhausted =
//     named fallback (ai-fallback:<class>) and the remaining
//     queue drains deterministically -- work is never lost
//     because the model misbehaved, and never fake-claimed.
//
// Every decision is audit-logged with the signal snapshot it
// was made from and the AI's rationale (scrubbed), so "kyun
// chuna, kya signal tha" is answerable from the run dir.
package aiorch

import (
	"context"
	"fmt"
	"sort"
	"strings"
	"time"

	"shikari/core/luna"
	"shikari/core/multiflow"
)

// CatalogEntry is the AI-queryable view of one tool flow:
// inputs (trigger + required signal kinds), outputs
// (produced signal kinds), gate contract, cost. Built live
// from the variant table the hunt actually schedules (the
// dynamic bridge table in the wire), never a hardcoded list.
type CatalogEntry struct {
	FlowID       string   `json:"flow_id"`
	Tool         string   `json:"tool"`
	Gate         string   `json:"gate,omitempty"`
	ExtraGates   []string `json:"extra_gates,omitempty"`
	GateKind     string   `json:"gate_kind"`
	Manual       bool     `json:"manual,omitempty"`
	ManualReason string   `json:"manual_reason,omitempty"`
	Inputs       []string `json:"inputs"`            // trigger kinds (any one fires)
	RequireKinds []string `json:"require,omitempty"` // AND-preconditions
	Outputs      []string `json:"outputs,omitempty"`
	Cost         int      `json:"cost"`
	Priority     int      `json:"priority"`
	ArgvShape    string   `json:"argv_shape,omitempty"`
	UserAction   string   `json:"user_action,omitempty"` // the one step that unlocks a gate
}

// Catalog is every flow the AI may select from.
type Catalog struct {
	entries []CatalogEntry
	byFlow  map[string]CatalogEntry
	variant map[string]multiflow.Variant
}

// NewCatalog builds the catalog from a variant table.
func NewCatalog(variants []multiflow.Variant) Catalog {
	c := Catalog{
		byFlow:  make(map[string]CatalogEntry, len(variants)),
		variant: make(map[string]multiflow.Variant, len(variants)),
	}
	for _, v := range variants {
		if _, dup := c.byFlow[v.FlowID]; dup {
			continue // distinct flows only; table dupes named by the wire
		}
		info := multiflow.ParseGate(v.Gate)
		gateKind := string(info.Kind)
		if v.ManualReason != "" {
			// Manual wins the kind: a manual flow may still
			// carry an approve/auto gate string in the table,
			// but it never executes in any mode.
			gateKind = string(multiflow.GateManual)
		}
		cost := v.Cost
		if cost <= 0 {
			cost = 1
		}
		e := CatalogEntry{
			FlowID: v.FlowID, Tool: v.Tool, Gate: v.Gate,
			ExtraGates: append([]string(nil), v.ExtraGates...),
			GateKind:   gateKind,
			Manual:     v.ManualReason != "", ManualReason: v.ManualReason,
			Inputs:       append([]string(nil), v.TriggerKinds...),
			RequireKinds: append([]string(nil), v.RequireKinds...),
			Outputs:      append([]string(nil), v.Produces...),
			Cost:         cost, Priority: v.Priority,
			ArgvShape: v.ArgvShape, UserAction: info.UserAction,
		}
		c.entries = append(c.entries, e)
		c.byFlow[v.FlowID] = e
		c.variant[v.FlowID] = v
	}
	sort.Slice(c.entries, func(i, j int) bool { return c.entries[i].FlowID < c.entries[j].FlowID })
	return c
}

// Len is the distinct flow count; Tools the distinct tool count.
func (c Catalog) Len() int { return len(c.entries) }

// Tools counts distinct tools in the catalog.
func (c Catalog) Tools() int {
	seen := map[string]bool{}
	for _, e := range c.entries {
		seen[e.Tool] = true
	}
	return len(seen)
}

// Get returns one entry by FlowID.
func (c Catalog) Get(flowID string) (CatalogEntry, bool) {
	e, ok := c.byFlow[flowID]
	return e, ok
}

// Query filters the catalog. Zero fields match everything.
type Query struct {
	Tool         string
	GateKind     string // auto|approve|manual|session|unknown
	TriggerKind  string // flows this signal kind can fire
	ProducesKind string // flows that may emit this signal kind
	Manual       *bool
	Text         string // substring over flow id + tool, case-insensitive
}

// Query returns matching entries, FlowID order.
func (c Catalog) Query(q Query) []CatalogEntry {
	var out []CatalogEntry
	for _, e := range c.entries {
		switch {
		case q.Tool != "" && e.Tool != q.Tool:
			continue
		case q.GateKind != "" && e.GateKind != q.GateKind:
			continue
		case q.TriggerKind != "" && !contains(e.Inputs, q.TriggerKind):
			continue
		case q.ProducesKind != "" && !contains(e.Outputs, q.ProducesKind):
			continue
		case q.Manual != nil && e.Manual != *q.Manual:
			continue
		case q.Text != "" && !strings.Contains(
			strings.ToLower(e.FlowID+" "+e.Tool), strings.ToLower(q.Text)):
			continue
		}
		out = append(out, e)
	}
	return out
}

// GateHistogram counts entries per gate kind, for the prompt
// and the audit start record (full catalog size is named even
// when the per-round candidate list is capped).
func (c Catalog) GateHistogram() map[string]int {
	out := map[string]int{}
	for _, e := range c.entries {
		out[e.GateKind]++
	}
	return out
}

func contains(list []string, s string) bool {
	for _, x := range list {
		if x == s {
			return true
		}
	}
	return false
}

// SignalView is the scrubbed signal snapshot shown to the AI.
// Attr values pass the Luna redaction gate; the AI never sees
// a raw header, token or body.
type SignalView struct {
	Kind   string            `json:"kind"`
	Target string            `json:"target"`
	Attrs  map[string]string `json:"attrs,omitempty"`
}

func signalView(s multiflow.Signal) SignalView {
	v := SignalView{Kind: s.Kind, Target: s.Target}
	if len(s.Attrs) > 0 {
		v.Attrs = make(map[string]string, len(s.Attrs))
		for k, val := range s.Attrs {
			v.Attrs[k] = luna.ScrubField(val)
		}
	}
	return v
}

// RecordView is one recent terminal record shown to the AI so
// it can interpret results and plan the next round.
type RecordView struct {
	FlowID  string   `json:"flow_id"`
	Tool    string   `json:"tool"`
	Target  string   `json:"target"`
	State   string   `json:"state"`
	Reason  string   `json:"reason,omitempty"`
	Emitted []string `json:"emitted_kinds,omitempty"`
}

// Request is one plan-loop round sent to the provider. It
// carries no secret-bearing field by construction.
type Request struct {
	Round            int            `json:"round"`
	Mode             string         `json:"mode"` // observe|on (wire-named)
	AutoApprove      bool           `json:"auto_approve"`
	CatalogFlows     int            `json:"catalog_flows"`
	CatalogTools     int            `json:"catalog_tools"`
	GateHistogram    map[string]int `json:"gate_histogram"`
	Signals          []SignalView   `json:"signals"`
	Candidates       []CatalogEntry `json:"candidates"` // queued flows, capped
	CandidatesCapped int            `json:"candidates_capped,omitempty"`
	Recent           []RecordView   `json:"recent,omitempty"`
	QueueLen         int            `json:"queue_len"`
	BudgetRemaining  int            `json:"budget_remaining"` // -1 unlimited
	Instruction      string         `json:"instruction"`
}

const instruction = "You are the planning layer of SHIKARI. Pick which queued flows run next by " +
	"returning JSON only: {\"decisions\":[{\"flow_id\":\"...\",\"priority\":50,\"rationale\":\"...\"}],\"done\":false,\"rationale\":\"...\"}. " +
	"priority is an ordering boost -50..50. You may also prepare a manual task card with \"task_card\" text on a manual flow. " +
	"You cannot approve gates, widen scope, mint signals or run anything yourself: the deterministic engine checks every gate " +
	"and executes. Approve-gated flows without a user grant will block and the user gets a card; select them only when the signal justifies asking. " +
	"Set done:true only when no queued flow can add evidence."

// Decision is one AI selection. There is deliberately no
// approve/scope/argv field: strict decoding rejects replies
// that invent one.
type Decision struct {
	FlowID    string `json:"flow_id"`
	Target    string `json:"target,omitempty"`
	Priority  int    `json:"priority,omitempty"`
	Rationale string `json:"rationale,omitempty"`
	TaskCard  string `json:"task_card,omitempty"`
}

// Response is the provider's plan for one round.
type Response struct {
	Decisions []Decision `json:"decisions"`
	Done      bool       `json:"done,omitempty"`
	Rationale string     `json:"rationale,omitempty"`
}

// Provider is the model backend abstraction. Implementations
// reuse the existing Luna config/client or the core/ai
// provider (provider.go); keys never enter this package.
type Provider interface {
	Name() string
	Decide(ctx context.Context, req Request) (Response, error)
}

// ProviderFunc adapts a plain function (wire glue, tests).
type ProviderFunc struct {
	Label string
	Fn    func(ctx context.Context, req Request) (Response, error)
}

func (p ProviderFunc) Name() string { return p.Label }
func (p ProviderFunc) Decide(ctx context.Context, req Request) (Response, error) {
	return p.Fn(ctx, req)
}

// Card is a user-facing card the AI prepared but cannot act
// on itself: a manual task card, or an approve request naming
// the exact user action that unlocks the gate.
type Card struct {
	Kind       string `json:"kind"` // manual-task | approve-request
	FlowID     string `json:"flow_id"`
	Tool       string `json:"tool"`
	Target     string `json:"target,omitempty"`
	Gate       string `json:"gate,omitempty"`
	Reason     string `json:"reason"`
	UserAction string `json:"user_action,omitempty"`
	AIText     string `json:"ai_text,omitempty"` // scrubbed AI-prepared card text
	Round      int    `json:"round"`
}

// AuditEntry is one decision-audit row: what was chosen, from
// which signals, why (AI rationale, scrubbed), and what the
// gate chokepoint did with it.
type AuditEntry struct {
	TS        string   `json:"ts"`
	Round     int      `json:"round"`
	Kind      string   `json:"kind"` // start|decision|fallback|auto-approve|oos-signal|done|round-result
	FlowID    string   `json:"flow_id,omitempty"`
	Tool      string   `json:"tool,omitempty"`
	Target    string   `json:"target,omitempty"`
	Gate      string   `json:"gate,omitempty"`
	Signals   []string `json:"signals,omitempty"` // kinds present at decision time
	Rationale string   `json:"rationale,omitempty"`
	Outcome   string   `json:"outcome"`
	Source    string   `json:"source"` // ai|explicit|auto-approve|deterministic|deterministic-fallback
}

// Options bounds the orchestrator. Zero value = AI OFF,
// auto-approve OFF, deterministic run.
type Options struct {
	Enabled  bool
	Provider Provider
	Mode     string // observe|on, audit/prompt label only
	// AutoApprove is set ONLY by the wire from the user's
	// explicit per-run --auto-approve flag. Never read from
	// env/config/scope here, never settable by the AI.
	AutoApprove bool
	// AutoApproveClasses, when non-empty, is the closed
	// allowlist of approve classes auto-approve may grant
	// (wire: combine census ke 12 classes). A known class
	// outside it (e.g. deleted-tool extract) never grants.
	// Empty = any known approve class (unit-test default).
	AutoApproveClasses []string
	// ScopeOK is the scope guard (wire: core.Scope.HostAllowed).
	// Nil in AI mode fails closed to deterministic fallback:
	// the AI never plans without a scope checker.
	ScopeOK func(host string) bool
	// BannedFlows never run in AI mode, auto-approve or not
	// (destructive/banned classes the wire names).
	BannedFlows map[string]bool

	MaxRounds   int           // default 200
	MaxCalls    int           // provider call budget, default 60
	BatchJobs   int           // jobs stepped per round, default 8
	CallTimeout time.Duration // default 30s
	MinInterval time.Duration // rate limiter between calls, default 500ms
	StallRounds int           // no-progress rounds before fallback, default 3

	Now   func() time.Time
	Sleep func(time.Duration)
	// AuditSink, when set, receives every audit entry live
	// (wire appends ai-decisions.jsonl). Best-effort.
	AuditSink func(AuditEntry)
}

// Result is the honest hisaab of one orchestrated checkpoint.
type Result struct {
	Records           []multiflow.Record
	Audit             []AuditEntry
	Cards             []Card
	AIUsed            bool   // a provider reply actually planned a round
	Fallback          string // "" or ai-fallback:<class>
	Rounds            int
	Calls             int
	Rejected          int // decisions refused at the chokepoint
	BlockedCards      int // approve-request cards handed to the user
	OOSDropped        int // out-of-scope signals never seeded
	AutoApprovedGates []string
}

type orchestrator struct {
	opts     Options
	catalog  Catalog
	res      Result
	lastCall time.Time
	signals  []multiflow.Signal // in-scope signals seen (seed + emitted)
}

func (o *orchestrator) audit(e AuditEntry) {
	if e.TS == "" {
		e.TS = o.opts.Now().Format(time.RFC3339)
	}
	e.Rationale = luna.ScrubField(e.Rationale)
	o.res.Audit = append(o.res.Audit, e)
	if o.opts.AuditSink != nil {
		o.opts.AuditSink(e)
	}
}

func (o *orchestrator) signalKinds() []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range o.signals {
		if !seen[s.Kind] {
			seen[s.Kind] = true
			out = append(out, s.Kind)
		}
	}
	sort.Strings(out)
	return out
}

// Run is the plan loop. AI off (or no provider): seed all
// signals, Worklist.Run -- the deterministic behaviour,
// unchanged. AI on: scope-filter seeds, then rounds of
// signal snapshot -> AI decision -> gate chokepoint ->
// Step batch -> results -> next round, until the queue
// drains, the AI says done (remaining deferred by name),
// or a named fallback drains the queue deterministically.
func Run(ctx context.Context, variants []multiflow.Variant, wl *multiflow.Worklist,
	seed []multiflow.Signal, runner multiflow.Runner, opts Options) Result {

	if opts.Now == nil {
		opts.Now = time.Now
	}
	if opts.Sleep == nil {
		opts.Sleep = time.Sleep
	}
	o := &orchestrator{opts: opts, catalog: NewCatalog(variants)}

	if !opts.Enabled || opts.Provider == nil {
		wl.Seed(seed...)
		o.res.Records = wl.Run(runner)
		return o.res
	}
	if opts.ScopeOK == nil {
		o.audit(AuditEntry{Kind: "fallback", Outcome: "ai-fallback:no-scope-checker",
			Source:    "deterministic-fallback",
			Rationale: "AI on but no scope checker wired; deterministic engine ran"})
		o.res.Fallback = "ai-fallback:no-scope-checker"
		wl.Seed(seed...)
		o.res.Records = wl.Run(runner)
		return o.res
	}
	if opts.MaxRounds <= 0 {
		opts.MaxRounds = 200
	}
	if opts.MaxCalls <= 0 {
		opts.MaxCalls = 60
	}
	if opts.BatchJobs <= 0 {
		opts.BatchJobs = 8
	}
	if opts.CallTimeout <= 0 {
		opts.CallTimeout = 30 * time.Second
	}
	if opts.MinInterval < 0 {
		opts.MinInterval = 0
	} else if opts.MinInterval == 0 {
		opts.MinInterval = 500 * time.Millisecond
	}
	if opts.StallRounds <= 0 {
		opts.StallRounds = 3
	}
	o.opts = opts

	o.audit(AuditEntry{Kind: "start", Source: "ai",
		Outcome: fmt.Sprintf("ai-on provider=%s mode=%s catalog=%d flows/%d tools auto_approve=%v",
			opts.Provider.Name(), opts.Mode, o.catalog.Len(), o.catalog.Tools(), opts.AutoApprove)})

	if opts.AutoApprove {
		o.grantAutoApprove(wl)
	}

	// Scope guard at the seed: out-of-scope facts never mint
	// jobs in AI mode (downstream scope checks still apply).
	var inScope []multiflow.Signal
	for _, s := range seed {
		if !opts.ScopeOK(s.Target) {
			o.res.OOSDropped++
			o.audit(AuditEntry{Kind: "oos-signal", Target: s.Target,
				Signals: []string{s.Kind}, Source: "ai",
				Outcome: "blocked:oos-signal-never-seeded"})
			continue
		}
		inScope = append(inScope, s)
	}
	o.signals = append(o.signals, inScope...)
	wl.Seed(inScope...)
	runner = o.guardedRunner(runner)

	stall := 0
	for round := 1; wl.QueueLen() > 0; round++ {
		if round > opts.MaxRounds {
			o.fallback(wl, runner, round, "round-budget")
			break
		}
		if o.res.Calls >= opts.MaxCalls {
			o.fallback(wl, runner, round, "call-budget")
			break
		}
		if err := ctx.Err(); err != nil {
			o.fallback(wl, runner, round, "context-cancelled")
			break
		}
		req := o.buildRequest(wl, round)
		resp, err := o.callProvider(ctx, req)
		if err != nil {
			// Hunt-stop during the provider call must defer,
			// never drain: call timeout and parent cancel both
			// surface as "timeout" from callProvider.
			if ctx.Err() != nil {
				o.fallback(wl, runner, round, "context-cancelled")
			} else {
				o.fallback(wl, runner, round, errClass(err))
			}
			break
		}
		o.res.AIUsed = true
		o.res.Rounds = round

		if resp.Done {
			o.audit(AuditEntry{Kind: "done", Round: round, Source: "ai",
				Signals: o.signalKinds(), Rationale: resp.Rationale,
				Outcome: fmt.Sprintf("ai-done: %d queued job(s) deferred by name", wl.QueueLen())})
			o.res.Records = append(o.res.Records,
				wl.DeferRemaining("ai-done")...)
			break
		}

		queued := map[string]bool{}
		for _, id := range wl.QueuedFlowIDs() {
			queued[id] = true
		}
		wl.ClearPriorityBoosts()
		for _, d := range resp.Decisions {
			o.applyDecision(wl, d, queued, round)
		}

		before := len(o.res.Records)
		for i := 0; i < opts.BatchJobs && wl.QueueLen() > 0; i++ {
			recs := wl.Step(runner)
			o.res.Records = append(o.res.Records, recs...)
			for _, r := range recs {
				o.signals = append(o.signals, r.Emitted...)
			}
		}
		progress := len(o.res.Records) - before
		o.audit(AuditEntry{Kind: "round-result", Round: round, Source: "ai",
			Signals: o.signalKinds(),
			Outcome: fmt.Sprintf("stepped %d record(s), queue %d left", progress, wl.QueueLen())})
		if progress == 0 {
			stall++
			if stall >= opts.StallRounds {
				o.fallback(wl, runner, round, "stall")
				break
			}
		} else {
			stall = 0
		}
	}
	return o.res
}

// guardedRunner is the execution-layer chokepoint under the
// decision chokepoint: a banned flow or an out-of-scope job
// target never reaches the real runner, even when the job
// was queued deterministically and the AI never selected it
// (rejecting the decision alone would still let the batch
// step run it). Emitted out-of-scope signals are dropped by
// name so a tool result cannot widen scope either.
func (o *orchestrator) guardedRunner(runner multiflow.Runner) multiflow.Runner {
	return func(job multiflow.Job) multiflow.Result {
		if o.opts.BannedFlows[job.FlowID] {
			return multiflow.Result{BlockedReason: "banned-flow:" + job.FlowID}
		}
		if !o.opts.ScopeOK(job.Target) {
			return multiflow.Result{BlockedReason: "oos-target:" + job.Target}
		}
		res := runner(job)
		if len(res.Signals) > 0 {
			kept := res.Signals[:0]
			for _, sig := range res.Signals {
				if !o.opts.ScopeOK(sig.Target) {
					o.res.OOSDropped++
					o.audit(AuditEntry{Kind: "oos-signal", FlowID: job.FlowID,
						Target: sig.Target, Signals: []string{sig.Kind}, Source: "ai",
						Outcome: "blocked:oos-emitted-signal-dropped"})
					continue
				}
				kept = append(kept, sig)
			}
			res.Signals = kept
		}
		return res
	}
}

// grantAutoApprove grants known approve:* classes present in
// the catalog at the worklist layer, one audit record per
// distinct gate. Manual/session/unknown never grant. This is
// reachable only with Options.AutoApprove, which only the
// wire sets from the user's explicit flag.
func (o *orchestrator) grantAutoApprove(wl *multiflow.Worklist) {
	gates := map[string]bool{}
	for _, e := range o.catalog.entries {
		for _, g := range append([]string{e.Gate}, e.ExtraGates...) {
			info := multiflow.ParseGate(g)
			if info.Kind == multiflow.GateApprove && info.Known &&
				(len(o.opts.AutoApproveClasses) == 0 ||
					contains(o.opts.AutoApproveClasses, info.Class)) {
				gates[g] = true
			}
		}
	}
	var sorted []string
	for g := range gates {
		sorted = append(sorted, g)
	}
	sort.Strings(sorted)
	for _, g := range sorted {
		if !wl.Approved(g) {
			wl.Approve(g)
		}
		// Audit even when the worklist was pre-granted by
		// the same --auto-approve token upstream (combine
		// wire): the AI audit must name every gate the
		// token opened, never silently inherit it.
		o.res.AutoApprovedGates = append(o.res.AutoApprovedGates, g)
		o.audit(AuditEntry{Kind: "auto-approve", Gate: g, Source: "auto-approve",
			Outcome: "gate auto-approved for this run (user --auto-approve); scope/manual/session/banned still closed"})
	}
}

// applyDecision is the gate chokepoint for one AI selection.
// It can only reorder (priority boost), prepare a card, or
// record a refusal -- execution stays in Worklist.Step.
func (o *orchestrator) applyDecision(wl *multiflow.Worklist, d Decision, queued map[string]bool, round int) {
	base := AuditEntry{Kind: "decision", Round: round, FlowID: d.FlowID,
		Target: d.Target, Signals: o.signalKinds(),
		Rationale: d.Rationale, Source: "ai"}
	reject := func(outcome string) {
		base.Outcome = outcome
		o.res.Rejected++
		o.audit(base)
	}
	entry, ok := o.catalog.Get(d.FlowID)
	if !ok {
		reject("rejected:catalog-miss (AI named a flow that does not exist)")
		return
	}
	base.Tool = entry.Tool
	base.Gate = entry.Gate
	if o.opts.BannedFlows[d.FlowID] {
		reject("rejected:banned-flow (never runs, auto-approve or not)")
		return
	}
	if d.Target != "" && !o.opts.ScopeOK(d.Target) {
		reject("blocked:oos-target (scope guard; AI cannot widen scope)")
		return
	}
	boost := d.Priority
	if boost > 50 {
		boost = 50
	}
	if boost < -50 {
		boost = -50
	}
	if boost == 0 {
		boost = 25 // a selection with no priority still means "next"
	}

	if entry.Manual {
		// AI prepares the card; the worklist mints the
		// terminal task-card record and never executes it.
		o.res.Cards = append(o.res.Cards, Card{
			Kind: "manual-task", FlowID: entry.FlowID, Tool: entry.Tool,
			Target: d.Target, Reason: entry.ManualReason,
			UserAction: "run it manually from this card if the surface matters; SHIKARI never auto-executes it",
			AIText:     luna.ScrubField(d.TaskCard), Round: round,
		})
		if queued[d.FlowID] {
			wl.SetPriorityBoost(d.FlowID, boost)
			base.Outcome = "manual-task-card prepared by AI; job ends task-card, never executes"
		} else {
			base.Outcome = "manual-task-card prepared by AI; flow not triggered this round"
		}
		o.audit(base)
		return
	}

	// Gate check: every gate on the flow must already be
	// granted (explicit token, or auto-approve grant above).
	// The AI selection itself grants nothing.
	for _, g := range append([]string{entry.Gate}, entry.ExtraGates...) {
		if g == "" || g == "auto" {
			continue
		}
		info := multiflow.ParseGate(g)
		if wl.Approved(g) {
			continue
		}
		// Blocked: boost so the worklist mints the honest
		// blocked terminal record promptly, and hand the
		// user the card naming the exact unlock action.
		if queued[d.FlowID] {
			wl.SetPriorityBoost(d.FlowID, boost)
		}
		o.res.Cards = append(o.res.Cards, Card{
			Kind: "approve-request", FlowID: entry.FlowID, Tool: entry.Tool,
			Target: d.Target, Gate: g,
			Reason:     "approve-required:" + g,
			UserAction: info.UserAction,
			AIText:     luna.ScrubField(d.TaskCard), Round: round,
		})
		o.res.BlockedCards++
		base.Gate = g
		if o.opts.AutoApprove {
			base.Outcome = "blocked:approve-required:" + g +
				" (auto-approve does not open this gate class); user card prepared"
		} else {
			base.Outcome = "blocked:approve-required:" + g +
				" (auto-approve OFF; AI cannot open the gate); user card prepared"
		}
		o.audit(base)
		return
	}

	if !queued[d.FlowID] {
		// No trigger signal, no job: the AI cannot mint facts.
		base.Outcome = "not-triggered:signal-absent (needs one of " +
			strings.Join(entry.Inputs, ",") + ")"
		o.audit(base)
		return
	}
	wl.SetPriorityBoost(d.FlowID, boost)
	if entry.Gate != "" && entry.Gate != "auto" {
		if contains(o.res.AutoApprovedGates, entry.Gate) {
			base.Source = "auto-approve"
			base.Outcome = fmt.Sprintf("selected; gate %s auto-approved (audited), boost %+d", entry.Gate, boost)
		} else {
			base.Source = "explicit"
			base.Outcome = fmt.Sprintf("selected; gate %s granted by explicit user token, boost %+d", entry.Gate, boost)
		}
	} else {
		base.Outcome = fmt.Sprintf("selected; auto gate, boost %+d", boost)
	}
	o.audit(base)
}

func (o *orchestrator) buildRequest(wl *multiflow.Worklist, round int) Request {
	const candidateCap = 120
	ids := wl.QueuedFlowIDs()
	capped := 0
	if len(ids) > candidateCap {
		capped = len(ids) - candidateCap
		ids = ids[:candidateCap]
	}
	var candidates []CatalogEntry
	for _, id := range ids {
		if e, ok := o.catalog.Get(id); ok {
			candidates = append(candidates, e)
		}
	}
	// Signal snapshot: latest 40, scrubbed.
	sigs := o.signals
	if len(sigs) > 40 {
		sigs = sigs[len(sigs)-40:]
	}
	var views []SignalView
	for _, s := range sigs {
		views = append(views, signalView(s))
	}
	var recent []RecordView
	recs := o.res.Records
	if len(recs) > 20 {
		recs = recs[len(recs)-20:]
	}
	for _, r := range recs {
		rv := RecordView{FlowID: r.Job.FlowID, Tool: r.Job.Tool,
			Target: r.Job.Target, State: string(r.State), Reason: r.Reason}
		for _, s := range r.Emitted {
			rv.Emitted = append(rv.Emitted, s.Kind)
		}
		recent = append(recent, rv)
	}
	return Request{
		Round: round, Mode: o.opts.Mode, AutoApprove: o.opts.AutoApprove,
		CatalogFlows: o.catalog.Len(), CatalogTools: o.catalog.Tools(),
		GateHistogram: o.catalog.GateHistogram(),
		Signals:       views, Candidates: candidates, CandidatesCapped: capped,
		Recent: recent, QueueLen: wl.QueueLen(),
		BudgetRemaining: wl.Remaining(), Instruction: instruction,
	}
}

// callProvider enforces the rate limiter, call budget and
// per-call timeout around one provider round.
func (o *orchestrator) callProvider(ctx context.Context, req Request) (Response, error) {
	if !o.lastCall.IsZero() && o.opts.MinInterval > 0 {
		if wait := o.opts.MinInterval - o.opts.Now().Sub(o.lastCall); wait > 0 {
			o.opts.Sleep(wait)
		}
	}
	o.lastCall = o.opts.Now()
	o.res.Calls++
	cctx, cancel := context.WithTimeout(ctx, o.opts.CallTimeout)
	defer cancel()
	type out struct {
		resp Response
		err  error
	}
	ch := make(chan out, 1)
	go func() {
		resp, err := o.opts.Provider.Decide(cctx, req)
		ch <- out{resp, err}
	}()
	select {
	case <-cctx.Done():
		return Response{}, fmt.Errorf("timeout")
	case r := <-ch:
		if r.err != nil {
			return Response{}, r.err
		}
		if len(r.resp.Decisions) > 64 {
			return Response{}, fmt.Errorf("schema: %d decisions over cap 64", len(r.resp.Decisions))
		}
		return r.resp, nil
	}
}

// fallback drains the remaining queue deterministically and
// names why the AI stopped. Work completes; nothing is
// claimed as AI-planned after this point.
func (o *orchestrator) fallback(wl *multiflow.Worklist, runner multiflow.Runner, round int, class string) {
	o.res.Fallback = "ai-fallback:" + class
	wl.ClearPriorityBoosts()
	if class == "context-cancelled" {
		// Deepwave: a cancelled hunt must not drain the
		// remaining queue deterministically -- that ran
		// every queued job AFTER the stop. Defer by name.
		o.audit(AuditEntry{Kind: "fallback", Round: round,
			Source: "deterministic-fallback", Signals: o.signalKinds(),
			Outcome: "ai-fallback:context-cancelled; remaining queue deferred by name, nothing else runs"})
		o.res.Records = append(o.res.Records, wl.DeferRemaining("context-cancelled")...)
		return
	}
	o.audit(AuditEntry{Kind: "fallback", Round: round,
		Source: "deterministic-fallback", Signals: o.signalKinds(),
		Outcome: "ai-fallback:" + class + "; remaining queue drains deterministically"})
	o.res.Records = append(o.res.Records, wl.Run(runner)...)
}

// errClass maps a provider error to a short named class; raw
// error text (which could echo a payload) never reaches the
// audit log.
func errClass(err error) string {
	msg := strings.ToLower(err.Error())
	switch {
	case strings.Contains(msg, "timeout") || strings.Contains(msg, "deadline"):
		return "timeout"
	case strings.Contains(msg, "schema"):
		return "schema-invalid"
	case strings.Contains(msg, "429") || strings.Contains(msg, "rate"):
		return "rate-limited"
	case strings.Contains(msg, "401") || strings.Contains(msg, "403") || strings.Contains(msg, "auth"):
		return "auth"
	default:
		return "provider-error"
	}
}
