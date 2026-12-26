// Package orchestrate is SHIKARI's tool-orchestration DAG (plan/62):
// the pipeline as an explicit ordered graph — subdomains -> live
// hosts -> ports -> crawl -> endpoints -> fingerprint -> targettype
// -> hunters -> validate -> report — where every step declares its
// outputs, an empty or erroring step triggers its fallback chain or
// a bounded retry with backoff, and the reason is logged.
//
// The one rule the DAG exists to enforce: a run NEVER silently
// continues on empty input. When a required step ends with 0
// results and every fallback also yields 0, every downstream step
// that needs that step's output is SKIPPED with a named reason, and
// Run returns an error naming the step. Advisory steps (ports,
// fingerprint) may end empty, but only with their caveat attached
// to the output — VM port data is never presented as real (plan/29).
//
// Runners are injected functions, so the DAG is testable without
// live tools: DefaultDAG wires the real tool runners (runners.go),
// tests and the demo inject fakes. The hunters/validate/report
// steps are adapters — their real runners live in main.go
// (cmdHunt/cmdValidate/cmdReport) and are wired by the final agent
// (see plan/62 §6); until wired they report "skipped: adapter not
// wired" and downstream steps skip, never fake counts.
package orchestrate

import (
	"context"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"

	"shikari/core/selfsolve"
	"shikari/core/strategy"
	"shikari/core/targettype"
)

// Step IDs, in pipeline order. The order is the DAG: each step's
// Inputs must be Outputs of an earlier step (validated by
// Validate).
const (
	StepSubdomains  StepID = "subdomains"
	StepLiveHosts   StepID = "live-hosts"
	StepPorts       StepID = "ports"
	StepCrawl       StepID = "crawl"
	StepEndpoints   StepID = "endpoints"
	StepFingerprint StepID = "fingerprint"
	StepTargetType  StepID = "targettype"
	StepHunters     StepID = "hunters"
	StepValidate    StepID = "validate"
	StepReport      StepID = "report"
)

// PipelineOrder is the canonical step order.
var PipelineOrder = []StepID{
	StepSubdomains, StepLiveHosts, StepPorts, StepCrawl, StepEndpoints,
	StepFingerprint, StepTargetType, StepHunters, StepValidate, StepReport,
}

// StepStatus values recorded per step.
const (
	StatusOK      = "ok"      // produced >0 results
	StatusEmpty   = "empty"   // advisory step: 0 results, caveat logged, run continued
	StatusFailed  = "failed"  // errored after retries + fallbacks
	StatusSkipped = "skipped" // an input was empty / adapter not wired — never run on empty input
)

// State keys — the named inputs/outputs steps declare.
const (
	KeySubdomains  = "subdomains"
	KeyLiveHosts   = "live-hosts"
	KeyPorts       = "ports"
	KeyURLs        = "urls"
	KeyEndpoints   = "endpoints"
	KeyFingerprint = "fingerprint"
	KeyCandidates  = "candidates"
	KeyConfirmed   = "confirmed"
	KeyReport      = "report"
	KeyJSChunks    = "js-chunks" // JS chunk URLs fetched (plan/64)
	KeyHeaders     = "headers"   // response headers per host (plan/64)
	// KeyTargetType is the targettype plan (plan/68): the
	// classification + strategy produced from the discovered
	// structure, after fingerprint, before hunters.
	KeyTargetType = "targettype"
)

// VMEgressCaveat is attached to EVERY port-step output (plan/29):
// this VM's egress proxy accepts raw TCP connects, so a TCP probe
// would report ports open that are not. Only naabu/nmap output is
// real port data, and even that is labelled with its tool.
const VMEgressCaveat = "VM egress proxy accepts raw TCP connects — raw TCP port data is false-positive-prone here; " +
	"only naabu/nmap output counts as scanned port data, and no TCP-connect fallback probe is ever run (plan/29)"

// ErrAdapterNotWired is returned by the default hunters/validate/
// report runners. It is NOT a failure to retry: it means the final
// agent has not wired the step to cmdHunt/cmdValidate/cmdReport
// yet (plan/62 §6). The DAG turns it into StatusSkipped.
var ErrAdapterNotWired = errors.New("orchestrate: adapter not wired — final agent must supply this step's runner (plan/62 §6)")

// ErrToolNotFound marks a runner failure that must NOT be retried:
// the binary is absent, so retrying would just fail identically.
// Fallbacks still run.
var ErrToolNotFound = errors.New("orchestrate: tool binary not found")

// ErrToolWatchKill marks a toolwatch stall/timeout/hard-cap
// kill (lane C). It must NEVER be retried with the same argv:
// a hung tool retried 3x burns 3x the bound and never reaches
// the fallback (the dusra way). Transient errors still retry.
var ErrToolWatchKill = errors.New("orchestrate: tool watch kill (stalled/timeout)")

// softTimeoutKey carries the step soft bound to runTool so
// the toolwatch watcher judges extension at soft while the
// DAG context is only the hard backstop (1.5x soft).
type softTimeoutKey struct{}

// StepID identifies one DAG step.
type StepID string

// PortRow is one scanned port. Source names the tool that saw it;
// an empty Source means the row is ASSUMED, never scanned.
type PortRow struct {
	Host    string `json:"host"`
	Port    int    `json:"port"`
	Service string `json:"service"`
	Source  string `json:"source"` // e.g. "naabu", "nmap"; "" = assumed, not scanned
}

// StepOutput is what one runner returns. Count is the headline
// number of results (0 = empty). Runners fill only the fields
// their step owns; the DAG merges them into State.
type StepOutput struct {
	Count       int
	Note        string
	Subdomains  []string
	LiveHosts   []string
	Ports       []PortRow
	URLs        []string
	Endpoints   []string
	Fingerprint map[string]string
	Candidates  int
	Confirmed   int
	// JSChunks is the JS-chunk inventory (plan/64): chunk URLs the
	// crawl/JS step fetched, in order. They feed the secret scanners
	// (jsluice/jsleak/jsubfinder) and the correlation layer.
	JSChunks []string
	// Headers is per-host response-header evidence (plan/64):
	// host -> "Header: value, Header: value". Feeds fingerprint
	// and correlation (missing security headers, Server leaks).
	Headers map[string]string
	// TargetTypePlan is the targettype strategy plan (plan/68):
	// classification + hunter/payload order, produced from the
	// discovered structure. Advisory only — it never executes
	// anything and never bypasses the scope guard.
	TargetTypePlan *targettype.Plan
	// StrategySelections is the Brain v2 strategy audit (Phase
	// B): every strategy the engine selected during this step,
	// with its context and outcome. Merged into State and
	// written to strategy.json by WriteArtifacts.
	StrategySelections []strategy.Selection
	// OutcomeHint (Lane A) lets a runner declare the outcome
	// truth finishStep cannot derive from Count alone:
	// "error" | "degraded" | "skipped" (+ Note as reason).
	// Empty = derive from Count/Note as before.
	OutcomeHint string
	// EmptyOK (backend next7): the runner RAN and 0 is a
	// real result (hunters found 0 candidates, validate
	// confirmed 0, report written). The step succeeds and
	// its Outputs are produced, so downstream steps run --
	// a clean hunt still owes validate + report. Without
	// it, Count 0 keeps the never-silent rule: fallback
	// chain, then empty/failed, key never produced.
	// EmptyOK never rescues an errored runner.
	EmptyOK bool
}

// Runner executes one attempt of one step. It must be safe
// (--safe, scope-checked, rate-limited by the caller) and must
// never invent results: Count 0 with nil error means "ran, found
// nothing", which triggers the fallback chain.
type Runner func(ctx context.Context, st *State) (*StepOutput, error)

// Step is one DAG node.
type Step struct {
	ID       StepID
	Name     string
	Inputs   []string // State keys that must be present before this step runs
	Outputs  []string // State keys this step produces
	Required bool     // true: empty output blocks downstream steps that need it
	Primary  Runner
	// Union runners ALWAYS run (wave9): outputs merge into
	// State even when primary succeeded. Fallback-only-on-
	// missing/empty is for Fallbacks; union sources (enum,
	// archive crawl) must not be starved by a first success.
	Union      []NamedRunner
	Fallbacks  []NamedRunner // tried in order when primary+union yield 0
	MaxRetries int           // retries AFTER the first attempt (0 = try once); default 2
	Timeout    time.Duration
}

// NamedRunner is a fallback with a loggable name.
type NamedRunner struct {
	Name string
	Run  Runner
}

// State is the DAG's shared blackboard: typed bags plus a
// produced-key set. Has(key) is the only presence test the DAG
// uses — a step that yields 0 never sets its key, so downstream
// steps can never silently consume an empty input.
type State struct {
	Target      string
	BaseURL     string // e.g. https://kuashal.tech or http://127.0.0.1:12777
	Subdomains  []string
	LiveHosts   []string
	Ports       []PortRow
	PortsCaveat string // always VMEgressCaveat once the ports step has run
	URLs        []string
	Endpoints   []string
	Fingerprint map[string]string
	Candidates  int
	Confirmed   int
	// JSChunks + Headers: the plan/64 structured artifacts. Like
	// every other field they are merged only from non-empty runner
	// output, and written to disk by WriteArtifacts (artifacts.go).
	JSChunks []string
	Headers  map[string]string
	// TargetTypePlan is the targettype strategy plan (plan/68),
	// written to targettype-plan.json by WriteArtifacts.
	TargetTypePlan *targettype.Plan
	// StrategySelections is the Brain v2 strategy audit (Phase
	// B): every strategy the engine selected during the run,
	// with its context and outcome, in selection order. Written
	// to strategy.json by WriteArtifacts.
	StrategySelections []strategy.Selection
	produced           map[string]bool
}

// NewState builds a State for a target.
func NewState(target, baseURL string) *State {
	return &State{Target: target, BaseURL: baseURL, produced: map[string]bool{}}
}

// Has reports whether key was produced with a non-empty result.
func (s *State) Has(key string) bool { return s.produced[key] }

func (s *State) set(key string) {
	if s.produced == nil {
		s.produced = map[string]bool{}
	}
	s.produced[key] = true
}

// merge folds a runner's output into the State and marks produced
// keys. Only non-empty results mark a key — except ports, which
// marks KeyPorts even when empty so the caveat (not the data) is
// what downstream steps see. A nil output merges nothing.
// merge folds output in and returns the DISTINCT new-result
// count it contributed (backend next7): union sources overlap,
// and summing per-source Count inflated the headline (5
// claimed, 4 distinct in State). Slice/map/candidate deltas
// are distinct by construction; a headline-only output
// (targettype plan, report, fingerprint verdict) contributes
// its Count.
func (s *State) merge(out *StepOutput) int {
	if out == nil {
		return 0
	}
	before := len(s.Subdomains) + len(s.LiveHosts) + len(s.Ports) +
		len(s.URLs) + len(s.Endpoints) + len(s.JSChunks) +
		s.Candidates + s.Confirmed
	if len(out.Subdomains) > 0 {
		s.Subdomains = dedupeAppend(s.Subdomains, out.Subdomains...)
		s.set(KeySubdomains)
	}
	if len(out.LiveHosts) > 0 {
		s.LiveHosts = dedupeAppend(s.LiveHosts, out.LiveHosts...)
		s.set(KeyLiveHosts)
	}
	if len(out.Ports) > 0 {
		seen := map[string]bool{}
		for _, r := range s.Ports {
			seen[r.Host+"|"+fmt.Sprint(r.Port)+"|"+r.Source] = true
		}
		for _, r := range out.Ports {
			k := r.Host + "|" + fmt.Sprint(r.Port) + "|" + r.Source
			if !seen[k] {
				seen[k] = true
				s.Ports = append(s.Ports, r)
			}
		}
		s.set(KeyPorts)
	}
	if len(out.URLs) > 0 {
		s.URLs = dedupeAppend(s.URLs, out.URLs...)
		s.set(KeyURLs)
	}
	if len(out.Endpoints) > 0 {
		s.Endpoints = dedupeAppend(s.Endpoints, out.Endpoints...)
		s.set(KeyEndpoints)
	}
	if len(out.Fingerprint) > 0 {
		if s.Fingerprint == nil {
			s.Fingerprint = map[string]string{}
		}
		for k, v := range out.Fingerprint {
			s.Fingerprint[k] = v
		}
		s.set(KeyFingerprint)
	}
	if out.Candidates > 0 {
		s.Candidates += out.Candidates
		s.set(KeyCandidates)
	}
	if out.Confirmed > 0 {
		s.Confirmed += out.Confirmed
		s.set(KeyConfirmed)
	}
	if len(out.JSChunks) > 0 {
		s.JSChunks = dedupeAppend(s.JSChunks, out.JSChunks...)
		s.set(KeyJSChunks)
	}
	if len(out.Headers) > 0 {
		if s.Headers == nil {
			s.Headers = map[string]string{}
		}
		for k, v := range out.Headers {
			s.Headers[k] = v
		}
		s.set(KeyHeaders)
	}
	if out.TargetTypePlan != nil {
		s.TargetTypePlan = out.TargetTypePlan
		s.set(KeyTargetType)
	}
	if len(out.StrategySelections) > 0 {
		s.StrategySelections = append(s.StrategySelections, out.StrategySelections...)
	}
	after := len(s.Subdomains) + len(s.LiveHosts) + len(s.Ports) +
		len(s.URLs) + len(s.Endpoints) + len(s.JSChunks) +
		s.Candidates + s.Confirmed
	if d := after - before; d > 0 {
		return d
	}
	// No distinct slice/candidate delta: headline-only output
	// (plan/report/fingerprint) counts by Count; an output
	// whose rows were all duplicates contributes 0 distinct.
	if len(out.Subdomains)+len(out.LiveHosts)+len(out.Ports)+
		len(out.URLs)+len(out.Endpoints)+len(out.JSChunks) > 0 ||
		out.Candidates > 0 || out.Confirmed > 0 {
		return 0
	}
	if out.Count > 0 {
		return out.Count
	}
	return 0
}

// StepResult is the audit record for one step.
type StepResult struct {
	ID           StepID `json:"id"`
	Status       string `json:"status"`
	Attempts     int    `json:"attempts"` // primary attempts only (retries included)
	FallbackUsed bool   `json:"fallback_used"`
	FallbackName string `json:"fallback,omitempty"`
	Count        int    `json:"count"`
	Note         string `json:"note,omitempty"`
	Reason       string `json:"reason,omitempty"`
	DurationMS   int64  `json:"duration_ms"`
}

// RunResult is the whole DAG run: every step's audit record, the
// final State, and the ordered log. OK is false when a required
// step ended empty/failed; Err names the blocking step and reason.
// Re-run decisions come from this struct only (see NeedsRerun).
type RunResult struct {
	Target string       `json:"target"`
	OK     bool         `json:"ok"`
	Err    string       `json:"error,omitempty"`
	Steps  []StepResult `json:"steps"`
	State  *State       `json:"-"`
	Log    []string     `json:"log"`
}

// NeedsRerun returns the steps a re-run must redo, from errors/logs
// only: required steps that ended failed/empty, plus every step
// skipped because of them. An empty return means nothing to redo.
func (r *RunResult) NeedsRerun() (steps []StepID, reason string) {
	for _, s := range r.Steps {
		if s.Status == StatusFailed || s.Status == StatusEmpty {
			steps = append(steps, s.ID)
		}
	}
	if len(steps) > 0 {
		return steps, "re-run from the first failed/empty required step: " + string(steps[0])
	}
	for _, s := range r.Steps {
		if s.Status == StatusSkipped {
			steps = append(steps, s.ID)
		}
	}
	if len(steps) > 0 {
		return steps, "skipped steps have no input to run on — fix the producer step first"
	}
	return nil, ""
}

// DAG is the ordered step list plus run policy.
type DAG struct {
	Steps []*Step
	// Sleep is the backoff sleeper; tests inject a recorder.
	// Nil means time.Sleep.
	Sleep func(time.Duration)
	// Backoff returns the wait before attempt n (1-based retry
	// number). Nil means DefaultBackoff.
	Backoff func(retry int) time.Duration
	// Solver is the self-solving engine (plan/69, core/selfsolve).
	// Nil means "no self-solving": failed steps are reported as
	// before. When set, a failed step is classified from its
	// error text and the engine's recommended strategy is logged
	// and recorded in run history (advise-only — the DAG never
	// re-runs a step on the solver's say-so, and a step's status
	// is never upgraded by advice).
	Solver *selfsolve.Engine
	// Strategy is the Brain v2 strategy engine (Phase B,
	// core/strategy). Nil means "no strategy selection": the
	// pilot runners use their fixed argv (old behaviour). When
	// set, the pilot tools (nuclei via the hunt phase, ffuf via
	// the Endpoints fallback) get engine-selected strategies.
	Strategy *strategy.Engine
	// RunDir is the run directory the strategy audit is written
	// to (strategy.json). Empty means "no audit write".
	RunDir string
	// RunID is the per-run identifier that seeds strategy
	// selection (strategy.NewRunID format). Empty means a fresh
	// run ID is generated when the DAG is built (NewDAG), so
	// each DAG run explores a different part of the strategy
	// space; tests set it explicitly for determinism.
	RunID string
}

// DefaultBackoff is exponential backoff, capped: 500ms, 1s, 2s, 4s, 5s…
func DefaultBackoff(retry int) time.Duration {
	d := 500 * time.Millisecond
	for i := 1; i < retry; i++ {
		d *= 2
	}
	if d > 5*time.Second {
		d = 5 * time.Second
	}
	return d
}

// Validate checks the DAG's shape: steps in PipelineOrder, no
// duplicate IDs, every Input produced by an earlier step's Outputs
// (or the seed — subdomains has no inputs), every step has a
// Primary runner. A bad DAG fails loudly at construction, never
// mid-run.
func (d *DAG) Validate() error {
	if len(d.Steps) == 0 {
		return errors.New("orchestrate: DAG has no steps")
	}
	seen := map[StepID]bool{}
	produced := map[string]bool{}
	for i, st := range d.Steps {
		if st == nil {
			return fmt.Errorf("orchestrate: step %d is nil", i)
		}
		if i >= len(PipelineOrder) || st.ID != PipelineOrder[i] {
			want := ""
			if i < len(PipelineOrder) {
				want = string(PipelineOrder[i])
			}
			return fmt.Errorf("orchestrate: step %d is %q, want %q in pipeline order", i, st.ID, want)
		}
		if seen[st.ID] {
			return fmt.Errorf("orchestrate: duplicate step %q", st.ID)
		}
		seen[st.ID] = true
		if st.Primary == nil {
			return fmt.Errorf("orchestrate: step %q has no primary runner", st.ID)
		}
		for _, in := range st.Inputs {
			if !produced[in] {
				return fmt.Errorf("orchestrate: step %q needs input %q, which no earlier step produces", st.ID, in)
			}
		}
		for _, out := range st.Outputs {
			produced[out] = true
		}
	}
	return nil
}

// Run executes the DAG in order against a fresh State. It never
// panics on a runner error: errors are logged, fallbacks tried,
// and the step recorded. ctx cancellation stops the run between
// steps (a running tool is killed by its own timeout).
func (d *DAG) Run(ctx context.Context, st *State) *RunResult {
	sleep := d.Sleep
	if sleep == nil {
		sleep = time.Sleep
	}
	backoff := d.Backoff
	if backoff == nil {
		backoff = DefaultBackoff
	}
	res := &RunResult{Target: st.Target, State: st, OK: true}
	logf := func(format string, args ...any) {
		res.Log = append(res.Log, fmt.Sprintf(format, args...))
	}
	for _, step := range d.Steps {
		if err := ctx.Err(); err != nil {
			res.OK = false
			res.Err = fmt.Sprintf("run cancelled before step %q: %s", step.ID, err)
			logf("dag: cancelled before step %s: %s", step.ID, err)
			return res
		}
		// Never-silent input gate: a step whose input key was
		// never produced (producer yielded 0 / failed) is
		// SKIPPED with a named reason — never run on empty input.
		missing := missingInputs(st, step)
		if len(missing) > 0 {
			sr := StepResult{ID: step.ID, Status: StatusSkipped,
				Reason: fmt.Sprintf("input %q empty — producer yielded 0 results; step skipped, not run on empty input", strings.Join(missing, ", "))}
			res.Steps = append(res.Steps, sr)
			logf("dag [%s]: SKIPPED — %s", step.ID, sr.Reason)
			continue
		}
		sr := d.runStep(ctx, st, step, sleep, backoff, logf)
		res.Steps = append(res.Steps, sr)
		// Self-solving lifecycle point (plan/69 §5): a failed
		// step is classified from its error text and the
		// engine's recommended strategy is logged and recorded
		// in run history. Advise-only: the status above stands
		// — advice never upgrades a failure to ok.
		if sr.Status == StatusFailed && d.Solver != nil {
			ev := selfsolve.Evidence{
				Stderr: sr.Reason, Step: string(step.ID), Target: st.Target,
			}
			if out, ok := d.Solver.Advise(ev); ok {
				logf("dag [%s]: selfsolve [%s]: %s", step.ID, out.Mode, out.Detail)
				if sr.Status == StatusFailed && len(res.Steps) > 0 {
					res.Steps[len(res.Steps)-1].Note = out.Detail
				}
			}
		}
		if sr.Status == StatusFailed {
			res.OK = false
			if step.Required {
				res.Err = fmt.Sprintf("step %q failed: %s", step.ID, sr.Reason)
				logf("dag: STOP — required step %s failed; downstream steps that need %q will be skipped, not run on empty input",
					step.ID, strings.Join(step.Outputs, ", "))
				// Mark the remaining steps skipped (their inputs
				// will be missing) by letting the loop's input
				// gate handle them — it records each skip.
				continue
			}
			logf("dag [%s]: failed but advisory — run continues", step.ID)
		}
		if sr.Status == StatusEmpty {
			if step.Required {
				res.OK = false
				res.Err = fmt.Sprintf("step %q yielded 0 results after fallbacks: %s", step.ID, sr.Reason)
				logf("dag: STOP — required step %s empty after fallbacks; downstream steps skipped, not run on empty input", step.ID)
				continue
			}
			logf("dag [%s]: empty but advisory — run continues with caveat logged", step.ID)
		}
	}
	return res
}

func missingInputs(st *State, step *Step) []string {
	var missing []string
	for _, in := range step.Inputs {
		// Ports is advisory output: the ports step always marks
		// it produced (with the caveat) even when it finds 0
		// ports, so no step ever blocks on ports.
		if !st.Has(in) {
			missing = append(missing, in)
		}
	}
	return missing
}

// inProcessFallbacks are the terminal fallbacks (DESIGN.md §4.2
// H2b/H4): they have no binary and no argv to vary, so they are
// never Selected — they run last, after every binary fallback is
// exhausted or absent, whatever the engine says. Their strategy
// is WHEN they run, which is decided by H2b, not by an engine
// param.
var inProcessFallbacks = map[string]bool{
	"seed-target-only":   true,
	"builtin-http-probe": true,
	"builtin-headers":    true,
	"js-chunk-parse":     true,
}

// orderedFallbacks returns the step's fallback chain in try order
// (H2b, DESIGN.md §4.2). Without an engine it is the declared
// order (unchanged — the pre-Phase-C behaviour, byte-identical).
// With an engine the BINARY fallbacks are rotated by a
// deterministic seed (sha256 of runID + step ID — the same
// seeding idea as strategy.deriveSeed, applied to the step's
// tool set as the dimension): different runs try a different
// binary fallback first, so a run does not always burn its
// budget on the same first fallback. The in-process fallbacks
// stay terminal — they keep their declared relative order after
// all binary fallbacks. History-driven ordering (prefer the
// fallback that worked before) is C3 feedback work; C2 varies
// the order by seed only.
func (d *DAG) orderedFallbacks(step *Step) []NamedRunner {
	fbs := step.Fallbacks
	if d.Strategy == nil || len(fbs) < 2 {
		return fbs
	}
	var binFbs, termFbs []NamedRunner
	for _, fb := range fbs {
		if inProcessFallbacks[fb.Name] {
			termFbs = append(termFbs, fb)
		} else {
			binFbs = append(binFbs, fb)
		}
	}
	if len(binFbs) < 2 {
		return fbs
	}
	sum := sha256.Sum256([]byte(d.RunID + "|" + string(step.ID)))
	off := int(binary.BigEndian.Uint64(sum[:8]) % uint64(len(binFbs)))
	if off == 0 {
		return fbs
	}
	rotated := append(append([]NamedRunner{}, binFbs[off:]...), binFbs[:off]...)
	return append(rotated, termFbs...)
}

// runStep runs one step: primary with bounded retries on error,
// then fallbacks in order when the primary errors or yields 0.
// Empty output is NOT retried — a 0-result run is a real signal
// (katana crawls 0 URLs on JS-heavy targets), and retrying the
// same empty crawl would just burn rate budget. Retries are for
// transient errors only, and a missing binary is never retried.
func (d *DAG) runStep(ctx context.Context, st *State, step *Step, sleep func(time.Duration), backoff func(int) time.Duration, logf func(string, ...any)) StepResult {
	start := time.Now()
	sr := StepResult{ID: step.ID}
	maxRetries := step.MaxRetries
	if maxRetries == 0 {
		maxRetries = 2 // default: 3 attempts total, bounded
	}
	timeout := step.Timeout
	if timeout == 0 {
		timeout = 5 * time.Minute
	}
	runOnce := func(r Runner) (*StepOutput, error) {
		// Lane C: step timeout is the toolwatch SOFT bound;
		// the context is the hard backstop (1.5x) so a
		// progressing tool can earn its extension. In-process
		// runners that ignore the watcher are still bounded
		// by the hard cap, never unbounded.
		c, cancel := context.WithTimeout(ctx, timeout+timeout/2)
		defer cancel()
		c = context.WithValue(c, softTimeoutKey{}, timeout)
		return r(c, st)
	}

	// Primary, with bounded retry on transient errors only.
	var out *StepOutput
	var err error
	for attempt := 1; ; attempt++ {
		sr.Attempts = attempt
		out, err = runOnce(step.Primary)
		if err == nil {
			break
		}
		if errors.Is(err, ErrAdapterNotWired) {
			sr.Status = StatusSkipped
			sr.Reason = err.Error()
			sr.DurationMS = time.Since(start).Milliseconds()
			logf("dag [%s]: SKIPPED — %s", step.ID, sr.Reason)
			return sr
		}
		if errors.Is(err, ErrToolNotFound) {
			logf("dag [%s]: primary tool not found (%s) — no retry, trying fallbacks", step.ID, trimErr(err))
			break
		}
		if errors.Is(err, ErrToolWatchKill) {
			logf("dag [%s]: primary watch-killed (%s) — no same-argv retry, trying fallbacks", step.ID, trimErr(err))
			break
		}
		if attempt > maxRetries {
			logf("dag [%s]: primary errored after %d attempt(s) (retry bound reached): %s", step.ID, attempt, trimErr(err))
			break
		}
		wait := backoff(attempt)
		logf("dag [%s]: primary attempt %d failed (%s) — retrying after %s (attempt %d/%d)", step.ID, attempt, trimErr(err), wait, attempt+1, maxRetries+1)
		sleep(wait)
	}
	// Wave9 union: run every union source regardless of
	// primary outcome; merge all outputs (State.merge dedups
	// and returns the distinct contribution, backend next7).
	total := 0
	emptyOK := false
	var notes []string
	if err != nil {
		// Named even when union rescues the step: a hidden
		// primary failure is a false clean bill.
		notes = append(notes, "primary failed: "+trimErr(err))
	}
	if err == nil && out != nil && (out.Count > 0 || out.EmptyOK) {
		total += st.merge(out)
		if out.EmptyOK {
			emptyOK = true
			for _, k := range step.Outputs {
				st.set(k)
			}
		}
		notes = append(notes, out.Note)
	}
	for _, u := range step.Union {
		uOut, uErr := runOnce(u.Run)
		if uErr != nil {
			logf("dag [%s]: union %q failed: %s", step.ID, u.Name, trimErr(uErr))
			notes = append(notes, u.Name+" failed")
			continue
		}
		if uOut != nil && (uOut.Count > 0 || uOut.EmptyOK) {
			total += st.merge(uOut)
			if uOut.EmptyOK {
				emptyOK = true
				for _, k := range step.Outputs {
					st.set(k)
				}
			}
			notes = append(notes, uOut.Note)
		} else {
			notes = append(notes, u.Name+": 0")
		}
	}
	if total > 0 || emptyOK {
		sr.Status = StatusOK
		sr.Count = total
		sr.Note = joinNotes(notes)
		if len(step.Union) > 0 && len(notes) > 1 {
			sr.Note = "union: " + sr.Note
		}
		sr.DurationMS = time.Since(start).Milliseconds()
		logf("dag [%s]: ok — %d result(s) union (%s)", step.ID, total, trimNote(sr.Note))
		return sr
	}
	// Primary empty or errored: fallbacks, in H2b order (DESIGN.md
	// §4.2 H2b — orderedFallbacks below). Each fallback gets the
	// same bounded retry policy on transient errors.
	if err == nil {
		logf("dag [%s]: primary yielded 0 results — triggering fallback chain", step.ID)
	} else {
		logf("dag [%s]: primary failed (%s) — triggering fallback chain", step.ID, trimErr(err))
	}
	for _, fb := range d.orderedFallbacks(step) {
		var fbOut *StepOutput
		var fbErr error
		for attempt := 1; ; attempt++ {
			fbOut, fbErr = runOnce(fb.Run)
			if fbErr == nil || errors.Is(fbErr, ErrToolNotFound) || errors.Is(fbErr, ErrToolWatchKill) {
				break
			}
			if errors.Is(fbErr, ErrAdapterNotWired) {
				break
			}
			if attempt > maxRetries {
				break
			}
			sleep(backoff(attempt))
		}
		if fbErr != nil {
			logf("dag [%s]: fallback %q failed: %s", step.ID, fb.Name, trimErr(fbErr))
			continue
		}
		if fbOut == nil || (fbOut.Count == 0 && !fbOut.EmptyOK) {
			logf("dag [%s]: fallback %q yielded 0 results", step.ID, fb.Name)
			continue
		}
		distinct := st.merge(fbOut)
		if fbOut.EmptyOK {
			for _, k := range step.Outputs {
				st.set(k)
			}
		}
		sr.Status = StatusOK
		sr.Count = distinct
		sr.FallbackUsed = true
		sr.FallbackName = fb.Name
		sr.Note = fbOut.Note
		sr.DurationMS = time.Since(start).Milliseconds()
		logf("dag [%s]: ok via fallback %q — %d distinct result(s) (%s)", step.ID, fb.Name, distinct, trimNote(fbOut.Note))
		return sr
	}
	// Every runner yielded 0 or errored.
	sr.DurationMS = time.Since(start).Milliseconds()
	if err != nil {
		if !step.Required {
			// Advisory step that errored: same handling as
			// advisory-empty — loud, caveated, run continues.
			sr.Status = StatusEmpty
			sr.Reason = fmt.Sprintf("primary + %d fallback(s) failed; last error: %s", len(step.Fallbacks), trimErr(err))
			if step.ID == StepPorts {
				sr.Reason += " — " + VMEgressCaveat
				st.PortsCaveat = VMEgressCaveat
				st.set(KeyPorts)
			}
			logf("dag [%s]: EMPTY (advisory) — %s", step.ID, sr.Reason)
			return sr
		}
		sr.Status = StatusFailed
		sr.Reason = fmt.Sprintf("primary + %d fallback(s) failed; last error: %s", len(step.Fallbacks), trimErr(err))
	} else {
		sr.Reason = fmt.Sprintf("primary + %d fallback(s) all yielded 0 results", len(step.Fallbacks))
		if step.ID == StepPorts {
			// Ports is the known advisory-empty case: no scanner
			// in the VM, and a TCP fallback would lie (plan/29).
			sr.Status = StatusEmpty
			sr.Reason += " — " + VMEgressCaveat
			// Mark ports produced (empty) so nothing blocks on
			// it, and attach the caveat to the state.
			st.PortsCaveat = VMEgressCaveat
			st.set(KeyPorts)
			logf("dag [%s]: EMPTY (advisory) — %s", step.ID, sr.Reason)
			return sr
		}
		if step.Required {
			sr.Status = StatusFailed
		} else {
			sr.Status = StatusEmpty
		}
	}
	logf("dag [%s]: %s — %s", step.ID, sr.Status, sr.Reason)
	return sr
}

func trimErr(err error) string {
	s := err.Error()
	if len(s) > 200 {
		s = s[:200] + "…"
	}
	return s
}

func trimNote(note string) string {
	if note == "" {
		return "no note"
	}
	if len(note) > 160 {
		return note[:160] + "…"
	}
	return note
}

func dedupeAppend(dst []string, items ...string) []string {
	seen := map[string]bool{}
	for _, v := range dst {
		seen[v] = true
	}
	for _, v := range items {
		if v == "" || seen[v] {
			continue
		}
		seen[v] = true
		dst = append(dst, v)
	}
	return dst
}

// SortedStrings is a test/demo helper: deterministic ordering.
func SortedStrings(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}

func joinNotes(notes []string) string {
	out := ""
	for i, n := range notes {
		if i > 0 {
			out += "; "
		}
		out += n
	}
	return out
}
