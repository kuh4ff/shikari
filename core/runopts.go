// RunOptions is the single plumbed-through run-options value for
// cred-lane Batch 6 (DESIGN.md §4.1). It carries the per-run
// aggression choice — depth only — from flag parsing (main.go) and
// the TUI run setup (tui.ConfirmAggressive) into every runner
// that has a depth dial: payload probing, the deep runners,
// sqlmap, nuclei, recon, and crawl depth.
//
// Binding rules (DESIGN.md §4.1, §4.4):
//   - Aggression is NEVER default-on and NEVER persistable: it is
//     set only from the --aggressive argv flag (ParseRunOptions)
//     or a per-run TUI confirm. No config-file key, no scope-file
//     key, and no environment variable may turn it on.
//     ParseRunOptions reads argv only; LoadScope refuses a scope
//     file that tries `aggressive: true`; there is no
//     SHIKARI_AGGRESSIVE env var by design.
//   - Aggression NEVER implies approval: --aggressive without
//     --approve payloads still runs payload-free. That composition
//     is enforced at the call sites (cmdHunt), not here — this
//     type only reports depth.
//   - Aggression NEVER changes scope, the confirmation gates, the
//     destructive ban, or the rate cap: it is depth, not speed.
//     EffectiveRateLimit returns the scope rate unchanged.
//   - --auto-approve (user order, 22 Dec 2026) is the ONE
//     explicit per-run opt-in that pre-answers every approve
//     gate for that run only: default OFF, set only by the
//     exact --auto-approve argv flag or the TUI per-run
//     toggle, never by env var, config or scope file, and
//     never saved to the consent store. There is still no
//     --yes flag. Auto-approve never bypasses scope, the
//     destructive/Banned ban, OOS or the rate cap: the gate
//     still denies out-of-scope and Banned cards (core/gate).
package core

import (
	"bufio"
	"context"
	"fmt"
	"os"
	"strings"
	"time"

	"shikari/core/gate"
)

// RunOptions is one run's depth choice plus, since cred-lane
// Batch 7, the run's confirmation gate handle. The zero value is
// a normal (non-aggressive) run with no gate attached (a nil
// Gate means the operation runs ungated — library callers and
// old tests only; production hunt/validate always attach one).
// Depth and permission stay separate: Aggressive is depth only,
// Gate is permission only, and neither implies the other.
type RunOptions struct {
	// Aggressive is true only when the run explicitly opted in
	// with --aggressive (CLI) or the TUI per-run toggle.
	Aggressive bool
	// AutoApprove is true only when the run explicitly opted
	// in with --auto-approve (CLI) or the TUI per-run toggle
	// for THIS run. Default false; never persisted, never
	// env/config/scope enabled. When true, every approve
	// gate in the run is auto-approved (audited per gate,
	// source=auto-approve) while scope/OOS/destructive/rate
	// guards stay fully in force.
	AutoApprove bool
	// Gate is the run's Batch 7 confirmation gate, consulted
	// at each Read/write operation site (pack deep runners,
	// arjun, race, OAST registration). It is plumbed here
	// because RunOptions is already threaded to every runner
	// (Batch 6); the gate itself lives in core/gate and is
	// created once per run in main.go.
	Gate *gate.Gate
	// OnDeepCandidate, when non-nil, is called with each candidate
	// a deep runner finds, the moment it is found (defect (f),
	// 2026-12-03). A runner that only returns candidates in
	// memory loses them all when its watchdog deadline fires —
	// watchedDeep discards the timed-out return — so the hunt
	// hands sqli-deep a sink that appends each candidate to the
	// run dir's candidates-partial.jsonl, and the hunt merges
	// that file back afterwards (the gap-2 pattern). Nil means
	// no sink: library callers and old tests are unaffected, and
	// the runner's returned slice is unchanged. The sink must be
	// safe to call from the runner's goroutine after the watchdog
	// fired (appendPartialCandidates is mutex-guarded for
	// exactly this); it must never block the runner.
	OnDeepCandidate func(Candidate)
	// OnCell, when non-nil, receives one CellRecord per
	// endpoint x param x class x method cell a wired deep
	// runner closes (NEXT124 cell-level negative ledger):
	// candidate / proven-clean (control-backed) / not-tested
	// (reason named) / degraded (reason named). The hunt
	// attaches a mutex-guarded sink appending to the run dir's
	// cells.jsonl, so a watchdog-killed runner's closed cells
	// survive like its candidates do. Nil means no sink:
	// library callers and old tests are unaffected. The sink
	// must never block the runner and must be safe to call
	// after the watchdog fired.
	OnCell func(CellRecord)
	// OnLadder, when non-nil, receives one LadderRecord per
	// adaptive-ladder rung a wired deep runner sends (NEXT132
	// design 3): signal-in -> variant-ref -> wajah -> natija,
	// hash-chained to ladder.jsonl by the hunt sink. Nil =
	// no journal (library callers, old tests); queue order
	// still applies. Sink must never block the runner.
	OnLadder func(LadderRecord)
	// OnProfileObservation, when non-nil, receives the
	// transient signal of probes a runner already sent
	// (baseline/probe) for endpoint-profile live enrichment
	// (NEXT132 design 2 charan B). No extra request is ever
	// sent for the profile. Body/Server are memory-only.
	OnProfileObservation func(ProfileObservation)
	// ProfileRole is the observation role of the session this
	// run's cookie belongs to (NEXT141): owner|peer|unknown
	// via ProfileRoleFor. Empty = anon (no cookie run, purana
	// vyavhaar). A cookie response must never be labelled anon
	// shape — that was the pre-NEXT141 jhooth.
	ProfileRole string
	// SessionCookie (NEXT141 chain hop): own-session cookie
	// har probe par thread hota hai taaki auth-wall endpoint
	// authenticated baseline de. Khaali = purana vyavhaar
	// (cookie sirf cookie-points par). Secret: kabhi log nahi.
	SessionCookie string
	// Ctx, when non-nil, is the watchdog step context for
	// this runner (lane C, 23 Dec 2026 sqli-deep orphan):
	// cancelled on watchdog timeout/stall and hunt stop.
	// Deep runners MUST derive their HTTP client from it
	// (Client.WithContext) and stop between probes when it
	// fires - a timed-out runner that keeps sending is an
	// orphan with live side effects. Nil = no step deadline
	// (library callers, unit tests), behaviour unchanged.
	Ctx context.Context
	// WAFAuditDir is the run dir for the WAF-bypass audit
	// trail (strategy.json, Resilience Phase B). Empty = no
	// file audit (library callers, unit tests). Set by
	// main.go to the session dir for production hunts.
	WAFAuditDir string
	// WAFTargetType is the plan.Class for WAF-bypass history
	// records (Resilience Phase B). Empty = "unknown" (the
	// payloads block in main.go has no TargetTypePlan; the
	// DAG owns it — Phase C threads it through).
	WAFTargetType string
	// WAFRecorder records WAF-bypass outcomes into
	// strategy_history (Resilience Phase B). Nil = no store
	// recording (the audit file, when WAFAuditDir is set, is
	// still written). Set by main.go to the run's store.
	WAFRecorder WAFHistoryRecorder
	// WAFMaxPerHunt overrides the per-hunt bypass budget
	// (default 50, DESIGN.md §3.3). 0 = default. The
	// per-point bound (3) is not overridable here.
	WAFMaxPerHunt int
	// WAFBudget is the SHARED per-hunt bypass budget
	// (Resilience Phase C §3.5): one counter for the whole
	// hunt, created in main.go's payloads block and handed to
	// both pilot Sessions (and, in C4, to the login-bypass).
	// Nil = no shared budget (each Session keeps its own
	// counter — library callers, unit tests). This is an
	// interface, not *waf.HuntBudget, because core/waf
	// imports core — a concrete field here would be an import
	// cycle. *waf.HuntBudget implements it (TrySpend/Spent/
	// Max); the budget stays reachable on this field so C4
	// can draw from the same counter.
	WAFBudget WAFBudget
	// BudgetLease (NEXT133 design 4): budget allocator ka
	// diya hua per-runner probe lease. 0 = lease nahi, base
	// cap waisa hi. Lease base cap ko sirf ghata sakta hai
	// (chain/authz reserve), kabhi badha nahi sakta --
	// volume seema allocator se bhi nahi toot-ti.
	BudgetLease int
	// OASTChainID/OASTStepID/OASTRunDir (NEXT143 Seam A):
	// chain-origin probe ka context. Sirf chain generation
	// executor bharta hai; baki runner khaali chhodte hain —
	// unke late hit candidate-mint raaste se jayenge, chain
	// reopen nahi. RunDir basename pehchan hai, pura path nahi.
	OASTChainID string
	OASTStepID  string
	OASTRunDir  string
}

// WAFBudget is the shared per-hunt bypass budget (Resilience
// Phase C §3.5). Implemented by *waf.HuntBudget. TrySpend
// spends n attempts when the budget remains (false, spending
// nothing, when exhausted); Spent/Max are reporting reads.
type WAFBudget interface {
	TrySpend(n int) bool
	Spent() int
	Max() int
}

// WAFHistoryRecorder records one WAF-bypass outcome into the
// strategy history (Resilience Phase B). Implemented by
// *store.Store (RecordWAFBypass); tests use a fake. Nil means
// no store recording. The outcome is the ValidStrategyOutcomes
// closed set ("confirmed" = the bypass got a non-blocked
// response, "empty" = still blocked).
type WAFHistoryRecorder interface {
	RecordWAFBypass(tool, targetType string, variants []string, outcome string, attempts int, note string) error
}

// ParseRunOptions reads the aggression and auto-approve
// choices from argv only. It deliberately ignores environment
// variables and config files: both must be explicit, visible
// choices at run time, every run. "--aggressive=false" and
// "--auto-approve=false" do not exist — the flags are
// boolean-present; a "=..." spelling is treated as absent so
// no config-style spelling can smuggle either in (main.go
// additionally refuses the "=..." auto-approve spelling
// loudly). No env var (SHIKARI_AUTO_APPROVE or any other)
// turns auto-approve on.
func ParseRunOptions(args []string) RunOptions {
	var o RunOptions
	for _, a := range args {
		switch a {
		case "--aggressive":
			o.Aggressive = true
		case "--auto-approve":
			o.AutoApprove = true
		}
	}
	return o
}

// EmitCell hands one closed cell to the run's cell sink
// (NEXT124). Nil sink is a no-op. Invalid records are dropped
// here rather than filed: a runner bug must never smuggle an
// unexplained cell into the ledger (the append path refuses
// them again, belt and braces).
func (o RunOptions) EmitCell(rec CellRecord) {
	if o.OnCell == nil {
		return
	}
	if ok, _ := ValidCellRecord(rec); !ok {
		return
	}
	o.OnCell(rec)
}

// EmitLadder hands one rung to the run's ladder sink
// (NEXT132). Nil sink no-op; invalid rows dropped here and
// refused again at the append path.
func (o RunOptions) EmitLadder(rec LadderRecord) {
	if o.OnLadder == nil {
		return
	}
	if ok, _ := ValidLadderRecord(rec); !ok {
		return
	}
	o.OnLadder(rec)
}

// EmitProfileObservation hands one already-sent probe's
// signal to the profile enrichment collector (NEXT132).
func (o RunOptions) EmitProfileObservation(obs ProfileObservation) {
	if o.OnProfileObservation == nil || obs.Target == "" {
		return
	}
	o.OnProfileObservation(obs)
}

// AutoApproveLabel is the one-word auto-approve state for run
// headers: "on" or "off".
func (o RunOptions) AutoApproveLabel() string {
	if o.AutoApprove {
		return "on"
	}
	return "off"
}

// Label is the one-word aggression state for run headers and
// summaries: "aggressive" or "normal".
func (o RunOptions) Label() string {
	if o.Aggressive {
		return "aggressive"
	}
	return "normal"
}

// HeaderLine is the run-header line printed at the start of
// every hunt/discover/validate run, so the aggression state is
// visible before any request is sent.
func (o RunOptions) HeaderLine(command, target string) string {
	return fmt.Sprintf("%s: aggression=%s auto-approve=%s target=%s rate=%s", command, o.Label(), o.AutoApproveLabel(), target, "scope rate_limit (unchanged)")
}

// ProbeSample is the payloads sent per point per class
// (modules/pack ProbeSample, normal 5). Aggressive raises it so
// every payload class is exercised more deeply per point, one
// payload at a time.
func (o RunOptions) ProbeSample() int {
	if o.Aggressive {
		return 25
	}
	return 5
}

// ProbeCap is the maximum payload probes in one hunt run
// (modules/pack ProbeCap, normal 600). Aggressive raises the
// per-run cap; it never removes the cap.
func (o RunOptions) ProbeCap() int {
	if o.Aggressive {
		return 3000
	}
	return 600
}

// DeepCap scales one deep runner's own probe budget. The base is
// the runner's existing cap (SQLIDeepCap 1200, XSSDeepCap 600,
// the 200-cap runners); aggressive runs it 5x deeper.
func (o RunOptions) DeepCap(base int) int {
	cap := base
	if o.Aggressive {
		cap = base * 5
	}
	if o.BudgetLease > 0 && o.BudgetLease < cap {
		return o.BudgetLease
	}
	return cap
}

// SQLMapLevel is the sqlmap --level for the confirm step
// (DESIGN.md §5 S2): 1 normally, 2 aggressive. Level 2 stays
// Read-class per opclass.ClassifySQLMapLevel; level >= 3 would
// be Read/write and is never passed (see runSQLMap's guard).
func (o RunOptions) SQLMapLevel() int {
	if o.Aggressive {
		return 2
	}
	return 1
}

// SQLMapRisk is the sqlmap --risk for the confirm step: 1
// normally, 2 aggressive (same Read-class bound as level).
func (o RunOptions) SQLMapRisk() int {
	if o.Aggressive {
		return 2
	}
	return 1
}

// MaxSQLMapConfirm caps sqlmap confirmations per hunt (normal
// 3). Aggressive confirms more of the deep runner's candidates.
func (o RunOptions) MaxSQLMapConfirm() int {
	if o.Aggressive {
		return 6
	}
	return 3
}

// NucleiTimeout bounds one nuclei run (normal 5m). Aggressive
// runs the full template set, which takes longer.
func (o RunOptions) NucleiTimeout() time.Duration {
	if o.Aggressive {
		// External deadline 15m ka <=40%: baaki tools ke liye
		// >=25% reserve bachta hai (pehle nuclei akela poora
		// external budget kha jata tha).
		return 6 * time.Minute
	}
	return 5 * time.Minute
}

// NucleiFull reports whether nuclei runs the full template set
// with an explicit all-severities selection, rather than the
// default invocation. (The default already points at the full
// bundled template dir; aggressive makes the full-set choice
// explicit in the argv so a future fast default cannot
// silently narrow it.)
func (o RunOptions) NucleiFull() bool { return o.Aggressive }

// DeepPagesMax is the RunDeepPages page cap (normal 20).
// Aggressive removes the cap: -1 means unbounded within scope.
func (o RunOptions) DeepPagesMax() int {
	if o.Aggressive {
		return -1
	}
	return 20
}

// JSChunksMax is the FetchJSChunks chunk cap (normal 20).
// Aggressive follows every JS chunk in the inventory.
func (o RunOptions) JSChunksMax() int {
	if o.Aggressive {
		return 1 << 20
	}
	return 256 // fix20261221: was 20; JS corpus is the surface (182 chunks, shared cache)
}

// ForceDeep reports whether the run forces the --deep recon set
// (katana, gospider, hakrawler, cariddi, subjs, whatweb, tlsx,
// sslscan, testssl, openssl fallback, gowitness) even without
// --deep. Aggressive recon runs every wired recon tool, not the
// fast subset.
func (o RunOptions) ForceDeep() bool { return o.Aggressive }

// EffectiveRateLimit returns the rate the run actually uses:
// the scope rate, unchanged. Aggression is depth, not speed —
// more payloads at the same rate, never a faster rate.
func (o RunOptions) EffectiveRateLimit(scopeRate int) int {
	if scopeRate < 1 {
		return 1
	}
	if scopeRate > 5 {
		return 5
	}
	return scopeRate
}

// AggressiveInScopeFile reports whether a scope file tries to
// enable aggressive mode. A scope file may NOT enable it
// (DESIGN.md §4.1): LoadScope refuses `aggressive: true` with
// an error, and this helper lets tests and tooling check a file
// without loading it. `aggressive: false` (or absent) is fine.
func AggressiveInScopeFile(path string) (bool, error) {
	f, err := os.Open(path)
	if err != nil {
		return false, err
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	for sc.Scan() {
		trim := strings.TrimSpace(sc.Text())
		if strings.HasPrefix(trim, "#") {
			continue
		}
		parts := strings.SplitN(trim, ":", 2)
		if len(parts) != 2 {
			continue
		}
		if strings.TrimSpace(parts[0]) == "aggressive" && strings.TrimSpace(parts[1]) == "true" {
			return true, nil
		}
	}
	return false, sc.Err()
}

// Context returns opts.Ctx, or context.Background() when no
// step deadline was plumbed through.
func (o RunOptions) Context() context.Context {
	if o.Ctx != nil {
		return o.Ctx
	}
	return context.Background()
}

// Cancelled reports whether the step context has fired.
func (o RunOptions) Cancelled() bool {
	if o.Ctx == nil {
		return false
	}
	select {
	case <-o.Ctx.Done():
		return true
	default:
		return false
	}
}
