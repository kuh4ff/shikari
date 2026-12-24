// Package watchdog is Resilience Phase A (DESIGN.md §6.1 A2/A3):
// no hunt step may ever sit silent forever.
//
// Every hunt step runs under a deadline (payloads step 60 min
// by default, one deep runner 10 min, both configurable by
// environment — see PayloadsTimeout / DeepRunnerTimeout). While
// step_heartbeat event is emitted at least every 10 s (last probe
// time, probes sent, current sub-step), so a silent step is visible
// in events.jsonl long before the deadline. On the deadline the
// step times out: the checkpoint records `skipped:
// watchdog-timeout`, stuck.json is written into the session dir
// (step, elapsed, last heartbeat, gate-pending), and RunStep
// returns ErrTimeout so the hunt continues to the next step.
//
// Safety contract (why a timeout cannot corrupt the hunt): the
// timed-out step's goroutine keeps running to completion in the
// background — Go cannot kill a goroutine. Callers MUST therefore
// give the wrapped step private state: results the step writes go
// to locals the caller only merges back on success (RunStep
// returns nil), never on timeout. The payloads-step wiring in
// main.go does exactly this (localCands + a deep-copied
// inventory). Shared, mutex-guarded sinks (the events emitter,
// the gate, the HTTP client) are safe to touch from the abandoned
// goroutine; the checkpoint log is mutex-guarded since this
// change (see core/checkpoint). A step that only reads shared
// state (deep runners) is safe as written.
package watchdog

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"sync"
	"time"

	"shikari/core/events"
)

// Default deadlines (DESIGN.md §6.1 A2). Configurable per call
// through Options; the test suite uses millisecond deadlines.
const (
	DefaultPayloadsTimeout   = 30 * time.Minute
	DefaultDeepRunnerTimeout = 10 * time.Minute
	DefaultHeartbeatInterval = 10 * time.Second
	// DefaultStallTimeout (Lane D): no progress (payload/request/
	// tool event, tool raw-output growth, or Beat) for this long
	// is a stall. First stall extends once with a named event;
	// a second consecutive stall skips the step. The 14.5-minute
	// silent payloads step (live run 19 Dec) is impossible: worst
	// silence is 2x this bound. SHIKARI_STALL_TIMEOUT_SEC overrides
	// (30-600); a negative Options.StallTimeout disables.
	DefaultStallTimeout = 120 * time.Second
)

// StallTimeout is the effective default stall bound.
func StallTimeout() time.Duration {
	v := os.Getenv("SHIKARI_STALL_TIMEOUT_SEC")
	if v == "" {
		return DefaultStallTimeout
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 30 || n > 600 {
		return DefaultStallTimeout
	}
	return time.Duration(n) * time.Second
}

// PayloadsTimeout / DeepRunnerTimeout are the effective hunt
// deadlines (fix-all 2026-12-03 gap 5): r6/r7 were both
// truncated by the fixed cliffs (payloads stuck.json elapsed
// 1800s; sqli-deep "did not finish within 10m0s"), and the
// deep candidates they had found were discarded with the step
// (gap 2 fixed the discard; this fixes the cliff). The payloads
// default is 60 minutes — the old 30-minute constant stays as
// the documented floor reference, not the effective default.
// Env values are whole minutes, clamped to the documented
// bounds; unset, unparseable or out-of-range values fall back
// to the default.
func PayloadsTimeout() time.Duration {
	return envTimeout("SHIKARI_PAYLOADS_TIMEOUT_MINUTES", 60, 10, 180)
}

// DeepRunnerTimeout is the per-deep-runner deadline: 10 minutes
// by default, SHIKARI_DEEP_RUNNER_TIMEOUT_MINUTES 5–30.
func DeepRunnerTimeout() time.Duration {
	return envTimeout("SHIKARI_DEEP_RUNNER_TIMEOUT_MINUTES", 10, 5, 30)
}

func envTimeout(name string, def, min, max int) time.Duration {
	v := os.Getenv(name)
	if v == "" {
		return time.Duration(def) * time.Minute
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < min || n > max {
		return time.Duration(def) * time.Minute
	}
	return time.Duration(n) * time.Minute
}

// ErrTimeout is returned by RunStep when the step's deadline
// fires before the step's work returns. The checkpoint already
// records `skipped: watchdog-timeout` by then.
var ErrTimeout = errors.New("watchdog: step timed out")

// ErrStall is returned by RunStep when the stall watchdog skips a
// step after two consecutive no-progress windows (extend-once,
// then skip). Distinct from ErrTimeout: the step was not slow, it
// was silent. The checkpoint records `skipped:
// stall-no-progress` and stuck.json is written, same as timeout.
var ErrStall = errors.New("watchdog: step stalled (no progress)")

// ErrPanic is returned by RunStep when the step's work panics.
// The panic is recovered in the work goroutine and delivered as
// this error (wrapped with the panic value): a deep runner
// panic must degrade to a named skip, never kill the whole
// hunt process (24 Dec 2026 silent-exit P0: the pipeline died
// inside xpath-deep with no error line, no validate, no report
// bundle, .running stale -- an unrecovered panic in a watchdog
// goroutine is one of the few in-process paths that produces
// exactly that shape, and RunStep had no recover at all).
var ErrPanic = errors.New("watchdog: step panicked")

// Skipper records a skipped step. *checkpoint.Log satisfies it;
// a nil Skipper means "no checkpoint" (tests, library use).
type Skipper interface {
	Skipped(step, item, detail string) error
}

// Options configures one watched step. Zero values take the
// defaults above (Timeout 0 means DefaultPayloadsTimeout is NOT
// implied — a zero Timeout disables the deadline; callers that
// want a deadline must pass one explicitly, so a forgotten
// timeout can never silently arm a 30-minute kill).
type Options struct {
	Timeout           time.Duration
	HeartbeatInterval time.Duration
	// StallTimeout (Lane D): no-progress bound. 0 takes
	// StallTimeout() (default 120s); negative disables the stall
	// watchdog for steps whose silence is expected and bounded
	// by Timeout alone. Callers wrapping a single long tool run
	// (external tail: nuclei 5m) pass a bound above that tool's
	// own timeout instead of disabling.
	StallTimeout time.Duration
	// GatePending, when non-nil, is consulted when stuck.json
	// is written: true means the step was waiting on a gate
	// decision (not on a probe) when the deadline fired.
	GatePending func() bool
	// JoinTimeout bounds how long RunStep waits, after
	// cancelling the step context on timeout/stall, for the
	// work goroutine to observe the cancellation and return
	// before RunStep returns (P0 2026-12-22: timeout used to
	// abandon the goroutine outright, so the next step ran
	// while the old one still sent requests and wrote the
	// journal). 0 takes 30s; negative skips the join.
	JoinTimeout time.Duration
	// HardCap (lane C toolwatch semantics for in-process
	// steps): when > Timeout, Timeout becomes the SOFT
	// bound — at soft, a step with recent measured progress
	// (payload/request/tool events or real output growth,
	// never a timer) earns extension to HardCap, named via
	// step_stall extend-once; a silent step still dies at
	// soft, and HardCap always bounds. 0 = flat Timeout
	// (budget-bound steps: external tail, arjun).
	HardCap time.Duration
}

// Step is the handle a watched step's work receives. Beat
// records progress at safe points inside the work; the
// heartbeat ticker emits the last recorded values even when
// the work never calls Beat (stale values ARE the stuck
// signal). TimedOut reports whether the deadline has fired —
// work that does a final checkpoint write must check it first
// (see the package doc: a late Done after a watchdog skip
// would contradict the skip).
type Step struct {
	Step string
	Item string

	started time.Time
	timeout time.Duration

	ctx    context.Context
	cancel context.CancelFunc

	mu        sync.Mutex
	probes    int
	subStep   string
	lastProbe time.Time
	timedOut  bool
}

// Beat records progress: the current sub-step and how many
// probes the step has sent so far. Safe for concurrent use.
func (s *Step) Beat(subStep string, probes int) {
	// Lane C: Beat(name, 0) is a sub-step label, NOT
	// progress. Only a probe count that actually grew is
	// progress evidence; the old unconditional NoteProgress
	// was a fake heartbeat in miniature (a transition into
	// a hung sub-step reset the stall clock).
	s.mu.Lock()
	s.subStep = subStep
	grew := probes > s.probes
	if grew {
		s.probes = probes
		s.lastProbe = time.Now()
	}
	s.mu.Unlock()
	if grew {
		events.NoteProgress()
	}
}

// Context is cancelled when the watchdog fires (timeout or
// stall). Work that sends requests or spawns tools must derive
// its request/tool contexts from this one so a timed-out step
// actually stops instead of running on as an orphan.
func (s *Step) Context() context.Context {
	if s.ctx == nil {
		return context.Background()
	}
	return s.ctx
}

// TimedOut reports whether the deadline fired.
func (s *Step) TimedOut() bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.timedOut
}

// Elapsed returns how long the step has been running.
func (s *Step) Elapsed() time.Duration { return time.Since(s.started) }

func (s *Step) snapshot() (probes int, subStep string, lastProbe time.Time) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.probes, s.subStep, s.lastProbe
}

// StuckInfo is the content of stuck.json (DESIGN.md §1.3 Layer
// 3): the evidence a later diagnosis needs, written the moment
// the watchdog fires. No payload values, no URLs, no secrets —
// step/item/timing only.
type StuckInfo struct {
	Step          string  `json:"step"`
	Item          string  `json:"item"`
	ElapsedSec    float64 `json:"elapsed_s"`
	TimeoutSec    float64 `json:"timeout_s"`
	LastHeartbeat string  `json:"last_heartbeat"`
	LastProbe     string  `json:"last_probe,omitempty"`
	ProbesSent    int     `json:"probes_sent"`
	SubStep       string  `json:"sub_step,omitempty"`
	GatePending   bool    `json:"gate_pending"`
	TS            string  `json:"ts"`
}

// WriteStuckJSON writes info as stuck.json in dir (best effort:
// a failure is returned, never fatal to the caller — the
// checkpoint skip is the primary record).
func WriteStuckJSON(dir string, info StuckInfo) error {
	if dir == "" {
		return fmt.Errorf("watchdog: no dir for stuck.json")
	}
	if info.TS == "" {
		info.TS = time.Now().UTC().Format(time.RFC3339)
	}
	data, err := json.MarshalIndent(info, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(filepath.Join(dir, "stuck.json"), append(data, '\n'), 0o644)
}

// RunStep runs work under a deadline with a heartbeat.
//
//   - Every HeartbeatInterval it emits a step_heartbeat event
//     (a no-op when no events emitter is set).
//   - When work returns, its error is returned unchanged
//     (nil on success).
//   - When the deadline fires first, the step is recorded as
//     `skipped: watchdog-timeout` (when skip != nil), stuck.json
//     is written (when dir != ""), and ErrTimeout is returned.
//     The work goroutine is abandoned (see the package doc for
//     the caller's obligations); its late results are ignored.
//
// A zero Options.Timeout disables the deadline (heartbeat still
// runs); a zero HeartbeatInterval takes DefaultHeartbeatInterval.
func RunStep(step, item string, o Options, skip Skipper, dir string, work func(*Step) error) error {
	hbInterval := o.HeartbeatInterval
	if hbInterval <= 0 {
		hbInterval = DefaultHeartbeatInterval
	}
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	s := &Step{Step: step, Item: item, started: time.Now(), timeout: o.Timeout, ctx: ctx, cancel: cancel}

	done := make(chan error, 1)
	go func() {
		// Panic containment (silent-exit P0, 24 Dec 2026): work
		// runs on this goroutine, so a panic here cannot be
		// recovered by any caller -- unrecovered, it kills the
		// whole process mid-step (no error line, defers in the
		// hunt never run, validate/report never reached). The
		// recover must live in THIS goroutine. The panic becomes
		// a named ErrPanic on done, exactly like a returned
		// error, so the caller's degrade-and-continue path runs.
		// This also contains a late panic from an abandoned
		// (timed-out) step: joinWork discards the value, but the
		// process survives it either way.
		defer func() {
			if r := recover(); r != nil {
				done <- fmt.Errorf("%w: %s/%s: %v", ErrPanic, step, item, r)
			}
		}()
		done <- work(s)
	}()
	// joinWork cancels the step context and waits a bounded
	// time for the work goroutine to return, so the next step
	// never overlaps a still-running predecessor that honours
	// cancellation. Work that ignores the context is still
	// abandoned after the bound (Go cannot kill a goroutine),
	// but that is now the exception, not the design.
	joinWork := func() {
		cancel()
		join := o.JoinTimeout
		if join == 0 {
			// Default bound scales with the step bound so a
			// millisecond-deadline step never waits 30s to be
			// declared timed out.
			join = 30 * time.Second
			if o.Timeout > 0 && o.Timeout < join {
				join = o.Timeout
			}
			if o.StallTimeout > 0 && o.StallTimeout < join {
				join = o.StallTimeout
			}
		}
		if join < 0 {
			return
		}
		select {
		case <-done:
		case <-time.After(join):
			// Orphan record (lane C): a goroutine that
			// ignored cancellation is named in the journal,
			// never silently abandoned.
			events.Emit(events.OrphanGoroutine(step, item, join))
		}
	}

	ticker := time.NewTicker(hbInterval)
	defer ticker.Stop()
	var timeoutCh <-chan time.Time
	var timer *time.Timer
	if o.Timeout > 0 {
		timer = time.NewTimer(o.Timeout)
		defer timer.Stop()
		timeoutCh = timer.C
	}
	extended := false
	// Lane D heartbeat truth: Beat() had zero production
	// callers, so the heartbeat repeated stale zeros ("no probe
	// yet" after probes started). Merge the live progress
	// counters (fed at the events emit choke point) over the
	// Beat snapshot: probes = payload_sent since step start,
	// lastProbe = last payload/progress time. After the first
	// probe the heartbeat can never say "no probe yet" again.
	base := events.ProgressSnapshot()
	merged := func() (probes int, sub string, last time.Time) {
		probes, sub, last = s.snapshot()
		now := events.ProgressSnapshot()
		if d := int(now.PayloadSent - base.PayloadSent); d > probes {
			probes = d
		}
		if now.PayloadSent > base.PayloadSent && now.LastPayload.After(last) {
			last = now.LastPayload
		}
		// Lane H1 P7: last PROGRESS, not last payload. The
		// external-tools step sends no payload probes; tool /
		// request events and NoteProgress (raw-output growth)
		// are its progress, but the heartbeat kept repeating
		// the payload step's last payload time for 7 minutes.
		// Any progress since this step started advances it.
		if now.LastProgress.After(base.LastProgress) && now.LastProgress.After(last) {
			last = now.LastProgress
		}
		if sub == "" && probes > 0 {
			sub = item
		}
		return probes, sub, last
	}
	emit := func() {
		probes, sub, last := merged()
		events.Emit(events.Heartbeat(step, item, probes, sub, last))
	}
	// One heartbeat immediately, so a step that dies in its
	// first seconds still leaves a liveness record.
	emit()
	// Lane D stall watchdog: progress = any payload/request/tool
	// event, tool raw-output growth (events.NoteProgress), or
	// Beat since the last check. First silent window: named
	// step_stall event, decision extend-once. Second consecutive
	// silent window: step_stall decision skip-step, checkpoint
	// `skipped: stall-no-progress`, stuck.json, ErrStall. The
	// abandoned-goroutine contract is the same as timeout.
	stallBound := o.StallTimeout
	if stallBound == 0 {
		stallBound = StallTimeout()
	}
	recentWindow := stallBound
	if recentWindow <= 0 {
		recentWindow = o.Timeout / 2
	}
	lastProgressAt := time.Now()
	lastProgressMark := base.LastProgress
	stalls := 0
	checkStall := func() (skipStep bool) {
		if stallBound < 0 {
			return false
		}
		if o.GatePending != nil && o.GatePending() {
			// Waiting on a human gate decision is not a stall.
			lastProgressAt = time.Now()
			stalls = 0
			return false
		}
		now := events.ProgressSnapshot()
		if now.LastProgress.After(lastProgressMark) {
			lastProgressMark = now.LastProgress
			lastProgressAt = now.LastProgress
			stalls = 0
			return false
		}
		silent := time.Since(lastProgressAt)
		if silent < stallBound {
			return false
		}
		stalls++
		if stalls == 1 {
			events.Emit(events.StepStall(step, item, silent, lastProgressMark, "extend-once"))
			lastProgressAt = time.Now()
			return false
		}
		events.Emit(events.StepStall(step, item, silent, lastProgressMark, "skip-step"))
		return true
	}
	for {
		select {
		case err := <-done:
			if errors.Is(err, ErrPanic) {
				// Named in the journal like timeout/stall: the
				// checkpoint is the record a later diagnosis
				// reads, and stuck.json carries step/timing.
				probes, sub, last := merged()
				lastProbe := ""
				if !last.IsZero() {
					lastProbe = last.UTC().Format(time.RFC3339)
				}
				if dir != "" {
					_ = WriteStuckJSON(dir, StuckInfo{
						Step: step, Item: item,
						ElapsedSec: s.Elapsed().Seconds(), TimeoutSec: o.Timeout.Seconds(),
						LastHeartbeat: time.Now().UTC().Format(time.RFC3339),
						LastProbe:     lastProbe,
						ProbesSent:    probes, SubStep: sub,
					})
				}
				if skip != nil {
					_ = skip.Skipped(step, item,
						fmt.Sprintf("watchdog-panic: %v (last sub-step %q, %d probe(s)) - step degraded, hunt continues",
							err, sub, probes))
				}
			}
			return err
		case <-ticker.C:
			emit()
			if checkStall() {
				s.mu.Lock()
				s.timedOut = true
				s.mu.Unlock()
				probes, sub, last := merged()
				lastProbe := ""
				if !last.IsZero() {
					lastProbe = last.UTC().Format(time.RFC3339)
				}
				gatePending := false
				if o.GatePending != nil {
					gatePending = o.GatePending()
				}
				if dir != "" {
					_ = WriteStuckJSON(dir, StuckInfo{
						Step: step, Item: item,
						ElapsedSec: s.Elapsed().Seconds(), TimeoutSec: stallBound.Seconds(),
						LastHeartbeat: time.Now().UTC().Format(time.RFC3339),
						LastProbe:     lastProbe,
						ProbesSent:    probes, SubStep: sub, GatePending: gatePending,
					})
				}
				if skip != nil {
					_ = skip.Skipped(step, item,
						fmt.Sprintf("stall-no-progress: no progress for %s x2 windows (last sub-step %q, %d probe(s))",
							stallBound, sub, probes))
				}
				joinWork()
				return ErrStall
			}
		case <-timeoutCh:
			if o.HardCap > o.Timeout && !extended {
				// Soft bound reached: extension only on
				// measured recent progress (global counters
				// fed by real events/output growth). Silent
				// at soft = timeout, exactly as before.
				now := events.ProgressSnapshot()
				recent := now.LastProgress.After(base.LastProgress) &&
					time.Since(now.LastProgress) < recentWindow
				if recent || (o.GatePending != nil && o.GatePending()) {
					extended = true
					events.Emit(events.StepStall(step, item,
						time.Since(now.LastProgress), now.LastProgress, "extend-once"))
					timer.Reset(o.HardCap - o.Timeout)
					continue
				}
			}
			s.mu.Lock()
			s.timedOut = true
			s.mu.Unlock()
			probes, sub, last := merged()
			lastProbe := ""
			if !last.IsZero() {
				lastProbe = last.UTC().Format(time.RFC3339)
			}
			gatePending := false
			if o.GatePending != nil {
				gatePending = o.GatePending()
			}
			if dir != "" {
				_ = WriteStuckJSON(dir, StuckInfo{
					Step: step, Item: item,
					ElapsedSec: s.Elapsed().Seconds(), TimeoutSec: o.Timeout.Seconds(),
					LastHeartbeat: time.Now().UTC().Format(time.RFC3339),
					LastProbe:     lastProbe,
					ProbesSent:    probes, SubStep: sub, GatePending: gatePending,
				})
			}
			if skip != nil {
				_ = skip.Skipped(step, item,
					fmt.Sprintf("watchdog-timeout: no completion within %s (last sub-step %q, %d probe(s))",
						o.Timeout, sub, probes))
			}
			joinWork()
			return ErrTimeout
		}
	}
}
