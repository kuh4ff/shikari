// WAF-bypass session (Resilience Phase B, DESIGN.md §3.3).
//
// The Session is one run's bypass state for ONE pilot tool
// ("sqli-deep" or "xss-deep"): it classifies responses
// (session-aware — ip-reputation needs the recent pattern),
// selects the next bypass variant within the hard bounds,
// enforces the backoff, rotates the proxy on a rate limit,
// and records every attempt in the audit trail.
//
// Bounds (approved defaults, DESIGN.md §3.3): max 3 bypass
// attempts per injectable point, max 50 per hunt, backoff
// 1s / 5s / 30s, challenge → 0 retries. A bound hit is a
// "blocked" verdict, never a hammer.
//
// Determinism: variant selection is the fixed catalog order
// (encoding → header → method) REORDERED by history (Phase C
// §3.3 — confirmed-first, untried middle, demoted last; the
// order is fixed per point, cached on first use) + a per-point
// cursor — the same (target, tool, runID, point, attempt,
// history) always yields the same variant. The seed (sha256
// target|tool|runID, the Brain v2 seed rule) is recorded in the
// audit trail for replayability. There is no unseeded
// randomness anywhere. The per-hunt bound is the SHARED budget
// when one is configured (Phase C §3.5 — one counter for the
// whole hunt); huntTotal stays as a per-Session reporting
// counter only.
//
// Audit: every attempt is recorded in strategy.json (via
// strategy.WriteStrategyRecord — the Brain v2 audit writer)
// AND in strategy_history (via the Recorder, *store.Store)
// when both are configured. No second history is built.
// Outcome mapping (the ValidStrategyOutcomes closed set):
// bypass got a non-blocked response → "confirmed"; still
// blocked → "empty". A challenge is "empty" too (the point
// is blocked, not the strategy's fault to retry).
package waf

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"math"
	"sort"
	"strings"
	"sync"
	"time"

	"shikari/core"
	"shikari/core/proxy"
	"shikari/core/store"
	"shikari/core/strategy"
)

// Defaults (approved, DESIGN.md §3.3).
const (
	// DefaultMaxPerPoint is the max bypass attempts per
	// injectable point.
	DefaultMaxPerPoint = 3
	// DefaultMaxPerHunt is the max bypass attempts per hunt.
	DefaultMaxPerHunt = 50
	// recentWindow is how many recent responses the
	// ip-reputation upgrade looks at.
	recentWindow = 20
	// ipReputationThreshold is the fraction of recent
	// responses that must be 429 for a rate-limit to
	// upgrade to ip-reputation (with CF headers present).
	// The DESIGN (§3.1) is strict — "sab kuch 429, kuch
	// bhi 200 nahi" — so the window must be ALL 429s: one
	// 200 breaks the storm.
	ipReputationThreshold = 1.0
)

// Outcomes (the ValidStrategyOutcomes closed set, reused).
const (
	// OutcomeWorked: the bypass got a non-blocked response.
	OutcomeWorked = "confirmed"
	// OutcomeBlocked: the response is still blocked.
	OutcomeBlocked = "empty"
)

// HistoryRecorder records one bypass outcome into the
// strategy history. It is core.WAFHistoryRecorder, satisfied
// by *store.Store (RecordWAFBypass). Nil = no store
// recording (audit file only, or nothing).
type HistoryRecorder = core.WAFHistoryRecorder

// HistoryLookup is the history read side the variant-order
// feedback loop needs (Resilience Phase C §3.3): the Brain v2
// Phase C aged lookup (exact-strategy recency-first + the
// same-type confirmed fallback, §5.1) and the aged-out signal
// (§5.2). It is satisfied by *store.Store. A Session consults
// it through its Recorder when the Recorder implements it
// (a type assertion in Next — no new config field: the hunt
// path already passes the real store as Recorder, and a
// recorder that does not implement lookup simply means "no
// history", fixed order). LookupStrategyAged rule 3
// (cross-type confirmed, LookupConfirmedToolAged) is
// deliberately NOT consulted here: cross-type promotion
// belongs to the engine's strategy Select, not to WAF variant
// order (§3.3 — a variant that worked on e-commerce is not
// tried first on api-only).
//
// The lookup is reused, not reimplemented: LookupStrategyAged
// already encodes the recency rule (a newer rejected/empty row
// vetoes an older confirmed one, for the exact strategy and,
// via its NOT EXISTS guard, for the same-type promotion too)
// and the 30-day aging window (HistoryMaxAge — the engine's
// default, strategy.DefaultHistoryMaxAge; no new flag: the
// engine already exposes --strategy-history-age and the WAF
// loop reuses its default).
type HistoryLookup interface {
	LookupStrategyAged(tool, targetType, strategyHash string, maxAge time.Duration) (store.StrategyRecord, bool, error)
	HistoryAgedOut(tool string, maxAge time.Duration) (float64, bool, error)
}

// SessionConfig is how a runner builds a Session.
type SessionConfig struct {
	Tool        string          // "sqli-deep" | "xss-deep"
	Target      string          // scope target, e.g. "hostinger.com"
	TargetType  string          // plan.Class, e.g. "e-commerce" ("" = "unknown")
	RunID       string          // run identifier (part of the seed)
	AuditDir    string          // run dir for strategy.json ("" = no file audit)
	Recorder    HistoryRecorder // nil = no store recording
	Pool        *proxy.Pool     // nil = no proxy rotation
	MaxPerPoint int             // 0 = DefaultMaxPerPoint
	MaxPerHunt  int             // 0 = DefaultMaxPerHunt
	// Budget is the SHARED per-hunt budget (Resilience Phase
	// C §3.5, *waf.HuntBudget via the core.WAFBudget
	// interface). Nil = own counter (library callers keep
	// today's behaviour — huntTotal is the limit); the hunt
	// path always passes the shared budget, so the 50/hunt
	// bound is one counter for both pilot Sessions.
	Budget core.WAFBudget
	// Sleep is the backoff sleep (default time.Sleep; tests
	// inject a recorder so no real delays happen).
	Sleep func(time.Duration)
}

// Session is one run's bypass state for one pilot tool.
type Session struct {
	mu          sync.Mutex
	tool        string
	target      string
	targetType  string
	runID       string
	seed        string
	auditDir    string
	recorder    HistoryRecorder
	pool        *proxy.Pool
	maxPerPoint int
	maxPerHunt  int
	budget      core.WAFBudget
	sleep       func(time.Duration)

	perPoint   map[string]int // bypass attempts consumed per point key
	variantIdx map[string]int // next variant index per point key
	huntTotal  int            // total bypass attempts this hunt (reporting counter; the LIMIT comes from budget when set)
	attempts   int            // attempts recorded (== huntTotal)
	worked     int            // attempts that got a non-blocked response
	blocked    int            // attempts that stayed blocked
	challenges int            // challenge signals seen
	recent     []bool         // last recentWindow responses: was it a 429?
	// pointOrder caches the history-ordered variant list per
	// point key (computed once, on the point's first
	// waf-block Next — §3.3). The order MUST be stable across
	// a point's attempts: the per-point cursor indexes into
	// it, and Report writes fresh history rows between
	// attempts, so recomputing per Next would move the
	// cursor's target (a demoted variant could be picked
	// twice, an untried one skipped). Feedback reorders the
	// NEXT point/hunt, never the current point mid-flight.
	pointOrder map[string]*pointOrder
	// selAudit caches the audit fields of the last selection
	// per point key, so Report's fallback path (no pending
	// selection record — e.g. a direct Report call with no
	// preceding Next) can still write a full §3.2 record.
	selAudit map[string]selectionAudit
}

// pointOrder is one point's history-ordered variant list plus
// the per-variant audit facts the selection records carry.
type pointOrder struct {
	ordered []Variant          // variants in try order (rank, then recency, then catalog order)
	rank    map[string]int     // variant ID -> 0 confirmed-first, 1 untried, 2 demoted-last
	source  map[string]string  // variant ID -> "exact" | "same-type" | "none"
	ageDays map[string]float64 // variant ID -> age of the history row used, days 1 decimal; -1 = no history
	agedOut bool               // true when the tool has rows but none usable inside the window
	demoted []string           // rank-2 variant IDs, in order
}

// selectionAudit is the §3.2 audit trail for one selection:
// which lookup rule ordered it, how old the row was, which
// variants were demoted for the point.
type selectionAudit struct {
	source  string
	ageDays float64
	agedOut bool
	demoted []string
}

// NewSession builds a Session from the config. Zero values
// get the approved defaults. A nil config is a usable
// zero Session (bounds on, no audit, no pool).
func NewSession(cfg SessionConfig) *Session {
	s := &Session{
		tool:        cfg.Tool,
		target:      cfg.Target,
		targetType:  cfg.TargetType,
		runID:       cfg.RunID,
		auditDir:    cfg.AuditDir,
		recorder:    cfg.Recorder,
		pool:        cfg.Pool,
		maxPerPoint: cfg.MaxPerPoint,
		maxPerHunt:  cfg.MaxPerHunt,
		budget:      cfg.Budget,
		sleep:       cfg.Sleep,
		perPoint:    map[string]int{},
		variantIdx:  map[string]int{},
		pointOrder:  map[string]*pointOrder{},
		selAudit:    map[string]selectionAudit{},
	}
	if s.maxPerPoint <= 0 {
		s.maxPerPoint = DefaultMaxPerPoint
	}
	if s.maxPerHunt <= 0 {
		s.maxPerHunt = DefaultMaxPerHunt
	}
	if s.targetType == "" {
		s.targetType = "unknown"
	}
	if s.sleep == nil {
		s.sleep = time.Sleep
	}
	sum := sha256.Sum256([]byte(s.target + "|" + s.tool + "|" + s.runID))
	s.seed = hex.EncodeToString(sum[:])[:16]
	return s
}

// Signal classifies a response session-aware: Detect first,
// then upgrade rate-limit to ip-reputation when the recent
// pattern is "everything is 429" (DESIGN.md §3.1). The
// response is recorded in the recent window either way, so
// the pattern builds up across probes.
func (s *Session) Signal(r *core.Result) Signal {
	sig := Detect(r)
	s.mu.Lock()
	defer s.mu.Unlock()
	is429 := sig == SignalRateLimit
	s.recent = append(s.recent, is429)
	if len(s.recent) > recentWindow {
		s.recent = s.recent[len(s.recent)-recentWindow:]
	}
	if sig == SignalRateLimit && s.isIPReputationLocked(r) {
		return SignalIPReputation
	}
	return sig
}

// isIPReputationLocked reports whether the recent window is
// a 429 storm with Cloudflare headers on this response.
// Caller holds s.mu.
func (s *Session) isIPReputationLocked(r *core.Result) bool {
	if r == nil || !HasCloudflareHeaders(r.Headers) {
		return false
	}
	if len(s.recent) < recentWindow {
		return false
	}
	n429 := 0
	for _, b := range s.recent {
		if b {
			n429++
		}
	}
	return float64(n429)/float64(len(s.recent)) >= ipReputationThreshold
}

// Next selects the next bypass step for a blocked probe.
// It returns the variant to try, the backoff to sleep before
// sending it, and whether a retry is allowed at all.
//
//   - challenge / not-blocked → (zero, 0, false): 0 retries
//     for a challenge (bypass is impossible), nothing to do
//     for a clean response.
//   - rate-limit / ip-reputation → (RetrySame, backoff, true):
//     same delivery, backoff, proxy rotated (Pool.Rotate when
//     a pool is configured). Consumes one per-point attempt.
//   - waf-block → (next variant, 0, true): the next untried
//     variant for this point, in HISTORY order (§3.3 — a
//     variant that worked before for this (tool, target-type)
//     goes first, one that failed goes last, untried sit in
//     the middle in catalog order; the order is fixed per
//     point, cached on first use). Consumes one per-point
//     attempt.
//   - budget exhausted (per-point or per-hunt) → false.
//
// A returned variant consumes one per-point attempt AND one
// per-hunt attempt immediately (the attempt is spent when
// the variant is selected). The per-hunt attempt is spent on
// the SHARED budget when one is configured (§3.5) —
// huntTotal stays as a per-Session reporting counter only.
// The caller applies the variant, sends, and reports the
// outcome via Report. Every granted attempt writes a
// selection record (outcome "" pending, §3.4) that Report
// updates.
func (s *Session) Next(signal Signal, pointKey, kind string) (Variant, time.Duration, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	switch signal {
	case SignalChallenge, SignalNotBlocked:
		return Variant{}, 0, false
	}
	if s.perPoint[pointKey] >= s.maxPerPoint {
		return Variant{}, 0, false
	}
	if signal == SignalRateLimit || signal == SignalIPReputation {
		// IP problem: same delivery, backoff, new proxy.
		// The backoff is indexed by the per-point attempt
		// count (0 → 1s, 1 → 5s, 2+ → 30s).
		d := Backoff(s.perPoint[pointKey])
		if !s.spendLocked() {
			return Variant{}, 0, false
		}
		s.perPoint[pointKey]++
		s.huntTotal++
		if s.pool != nil {
			// Resilience Phase C C1 (§1.4): the 429 came
			// from the current proxy — cool it (exponential
			// cooldown, class multiplier when configured)
			// as well as rotating away from it. Phase B
			// only rotated, so the same 429 proxy came
			// back after rotateEvery requests.
			cur := s.pool.Current()
			reason := proxy.ReasonRateLimit
			if signal == SignalIPReputation {
				reason = proxy.ReasonIPReputation
			}
			s.pool.RotateForReason(s.targetType, reason)
			if cur != nil {
				s.pool.ReportFailureFor(cur, s.targetType)
			}
		}
		s.recordSelectionLocked(pointKey, RetrySame, signal, selectionAudit{source: "none", ageDays: -1})
		return RetrySame, d, true
	}
	// waf-block: next untried variant for this point, in
	// history order (§3.3 — cached per point, so the cursor
	// cannot drift as Report writes fresh rows).
	po := s.orderedLocked(pointKey, kind)
	idx := s.variantIdx[pointKey]
	if idx >= len(po.ordered) {
		return Variant{}, 0, false
	}
	if !s.spendLocked() {
		return Variant{}, 0, false
	}
	v := po.ordered[idx]
	s.variantIdx[pointKey] = idx + 1
	s.perPoint[pointKey]++
	s.huntTotal++
	s.recordSelectionLocked(pointKey, v, signal, selectionAudit{
		source: po.source[v.ID], ageDays: po.ageDays[v.ID],
		agedOut: po.agedOut, demoted: po.demoted,
	})
	return v, 0, true
}

// spendLocked spends one hunt-budget attempt: the shared
// counter when a budget is configured (§3.5), the per-Session
// huntTotal bound otherwise (Phase B behaviour — nil budget
// means "own counter"). It spends nothing and reports false
// when the budget is exhausted. Caller holds s.mu. The spend
// happens only when the attempt is actually granted — the
// per-point and variant-exhaustion checks run first, so a
// refused attempt never burns shared budget.
func (s *Session) spendLocked() bool {
	if s.budget != nil {
		return s.budget.TrySpend(1)
	}
	if s.huntTotal >= s.maxPerHunt {
		return false
	}
	return true
}

// orderedLocked returns the history-ordered variant list for
// a point, computing and caching it on first use (§3.3 — the
// order is fixed per point for the cursor's sake). Caller
// holds s.mu.
//
// Resilience Phase C C4a (§4.2): a login point (pointKey
// "login:..." — the sqli-deep login-bypass key) never gets a
// method variant. Re-sending a login POST as a GET would break
// the login flow (405/redirect, no session is ever created),
// so the method family is filtered here even though the kind
// is "post-form". A login point keeps encoding + header only
// (2 + 1 = 3, exactly the per-point bound).
func (s *Session) orderedLocked(pointKey, kind string) *pointOrder {
	if po, ok := s.pointOrder[pointKey]; ok {
		return po
	}
	base := VariantsFor(SignalWAFBlock, s.tool, kind)
	if strings.HasPrefix(pointKey, "login:") {
		kept := make([]Variant, 0, len(base))
		for _, v := range base {
			if v.Family != FamilyMethod {
				kept = append(kept, v)
			}
		}
		base = kept
	}
	po := orderVariants(s.tool, s.targetType, base, s.historyLocked())
	s.pointOrder[pointKey] = po
	return po
}

// historyLocked returns the history lookup for this Session:
// the Recorder when it implements HistoryLookup (*store.Store
// does). Nil when there is no Recorder or it does not
// implement lookup — then the variant order is the fixed
// catalog order (today's behaviour). Caller holds s.mu.
func (s *Session) historyLocked() HistoryLookup {
	if s.recorder == nil {
		return nil
	}
	hl, ok := s.recorder.(HistoryLookup)
	if !ok {
		return nil
	}
	return hl
}

// recordSelectionLocked writes the selection-time audit
// record for a granted attempt (§3.4): one strategy.json
// entry per selection, outcome "" (pending), via
// strategy.WriteSelections — the existing ""-allowing path
// (WriteStrategyRecord rejects "" — it validates against
// ValidStrategyOutcomes; same file, same shape). Report
// updates this record's outcome via
// strategy.UpdateStrategyRecordOutcome; when no pending
// record exists (a direct Report with no preceding Next),
// Report falls back to WriteStrategyRecord. Best-effort: an
// audit failure never fails the scan. The audit fields travel
// on the Strategy struct (Brain v2 §6.3, reused — no new
// audit struct). Caller holds s.mu.
func (s *Session) recordSelectionLocked(pointKey string, v Variant, signal Signal, audit selectionAudit) {
	s.selAudit[pointKey] = audit
	if s.auditDir == "" {
		return
	}
	strat := strategy.Strategy{
		Tool: s.tool, Variants: []string{v.ID}, Seed: s.seed,
		Reason:         selectionReason(signal, v),
		HistoryUsed:    audit.source != "none",
		HistorySource:  audit.source,
		HistoryAgeDays: audit.ageDays,
		HistoryAgedOut: audit.agedOut,
		Demoted:        append([]string{}, audit.demoted...),
		PointKey:       pointKey,
	}
	ctx := strategy.InvocationContext{
		Tool: s.tool, Phase: "hunt", Target: s.target,
		TargetType: s.targetType, RunID: s.runID,
		WAFSignal: string(signal), BypassAttempts: s.attempts,
	}
	_ = strategy.WriteSelections(s.auditDir, []strategy.Selection{{Strategy: strat, Context: ctx, Outcome: ""}})
}

// selectionReason is the selection record's reason: the signal
// and the variant chosen, marked pending (no status yet —
// the status arrives with Report).
func selectionReason(signal Signal, v Variant) string {
	return fmt.Sprintf("waf %s -> %s (selected, pending outcome)", signal, v.ID)
}

// orderVariants ranks the fixed catalog order by history
// (Resilience Phase C §3.3, exact rule):
//
//	base = VariantsFor(...) — fixed catalog order, unchanged.
//	For each variant, key = StrategyHash([v.ID]); rec =
//	LookupStrategyAged(tool, targetType, key, HistoryMaxAge)
//	(the Brain v2 Phase C aged lookup — reused, §5.1/§5.2).
//	rank 0 when the EXACT row is confirmed (worked before —
//	try first); rank 1 when no exact row (untried — middle,
//	catalog order); rank 2 when the EXACT row is empty /
//	rejected (failed before — try last). Demote NEVER deletes:
//	rank-2 variants are still tried, last.
//
// Tie-break within a rank: fixed catalog order; across
// confirmed variants: most recent first (RecordedAt DESC).
// Only rules 1 (exact) + 2 (same-type) apply — cross-type
// confirmed (Brain v2 §5.1 rule 3) does NOT apply to WAF
// variant order. Rule 2's role here is audit-only: a variant
// with no exact row whose (tool, target-type) HAS a confirmed
// row for a DIFFERENT variant reports history_source
// "same-type" (the ordering itself is unchanged — promoting
// every untried variant whenever any variant was ever
// confirmed would make the confirmed variant's first place
// depend on catalog order rather than its own history, which
// is false learning; see REPORT.md deviation D2).
//
// targetType "unknown" skips the lookup (§5.6 — "unknown" is
// not a class; mixing other targets' "unknown" rows would be
// false learning). hl == nil skips it too. A lookup error for
// one variant counts as "no row" for that variant (the audit
// never fails the scan). Challenge rows are ignored: an exact
// row whose note records a challenge ("waf challenge -> ...")
// is not the variant's failure (a challenge means no bypass
// was attempted against it — 0 retries), so the variant stays
// rank 1. Rows whose variants are empty or RetrySame can never
// match a real variant's hash, so they are ignored by
// construction.
func orderVariants(tool, targetType string, base []Variant, hl HistoryLookup) *pointOrder {
	po := &pointOrder{
		ordered: append([]Variant{}, base...),
		rank:    map[string]int{},
		source:  map[string]string{},
		ageDays: map[string]float64{},
	}
	for _, v := range base {
		po.rank[v.ID] = 1
		po.source[v.ID] = "none"
		po.ageDays[v.ID] = -1
	}
	if targetType == "unknown" || hl == nil {
		return po
	}
	maxAge := strategy.DefaultHistoryMaxAge
	recency := map[string]time.Time{}
	anyExact := false
	for _, v := range base {
		key := store.StrategyHash([]string{v.ID})
		rec, found, err := hl.LookupStrategyAged(tool, targetType, key, maxAge)
		if err != nil || !found {
			continue
		}
		if rec.Strategy != key {
			// Same-type confirmed row for a DIFFERENT
			// variant (rule 2): audit only — see the doc
			// comment above. Rank stays 1 (untried).
			if rec.Outcome == store.StrategyConfirmed {
				po.source[v.ID] = "same-type"
				po.ageDays[v.ID] = ageDaysOf(rec.RecordedAt)
			}
			continue
		}
		// Exact row (rule 1). A challenge-caused "empty"
		// is not the variant's failure — ignore it.
		if rec.Outcome == store.StrategyEmpty && isChallengeNote(rec.Note) {
			continue
		}
		anyExact = true
		po.source[v.ID] = "exact"
		po.ageDays[v.ID] = ageDaysOf(rec.RecordedAt)
		if at, err := time.Parse(time.RFC3339, rec.RecordedAt); err == nil {
			recency[v.ID] = at
		}
		switch rec.Outcome {
		case store.StrategyConfirmed:
			po.rank[v.ID] = 0
		case store.StrategyEmpty, store.StrategyRejected:
			po.rank[v.ID] = 2
			po.demoted = append(po.demoted, v.ID)
		}
	}
	// history_aged_out (§3.3): true when the tool has rows
	// but none usable inside the window. An exact row found
	// above IS a usable row in the window, so agedOut is
	// false then by construction — only ask the store when
	// no exact row was found.
	if !anyExact {
		if _, agedOut, err := hl.HistoryAgedOut(tool, maxAge); err == nil {
			po.agedOut = agedOut
		}
	}
	// Rank, then (confirmed only) most-recent-first, then
	// catalog order. SliceStable keeps catalog order for
	// equal keys.
	catalog := map[string]int{}
	for i, v := range base {
		catalog[v.ID] = i
	}
	sort.SliceStable(po.ordered, func(i, j int) bool {
		a, b := po.ordered[i], po.ordered[j]
		if po.rank[a.ID] != po.rank[b.ID] {
			return po.rank[a.ID] < po.rank[b.ID]
		}
		if po.rank[a.ID] == 0 {
			ra, rb := recency[a.ID], recency[b.ID]
			if !ra.Equal(rb) {
				return ra.After(rb)
			}
		}
		return catalog[a.ID] < catalog[b.ID]
	})
	return po
}

// ageDaysOf returns the age of an RFC3339 UTC timestamp in
// days, 1 decimal (the audit's history_age_days precision,
// Brain v2 §6.3); -1 when the timestamp does not parse.
func ageDaysOf(recordedAt string) float64 {
	at, err := time.Parse(time.RFC3339, recordedAt)
	if err != nil {
		return -1
	}
	return math.Round(time.Since(at).Hours()/24*10) / 10
}

// isChallengeNote reports whether a history note records a
// challenge outcome: the note is Report's own format, "waf
// challenge -> <variant> ...". A challenge row is not the
// variant's failure (§3.3), so the exact lookup ignores it.
func isChallengeNote(note string) bool {
	return strings.HasPrefix(note, "waf challenge -> ")
}

// proxyHostOf returns the redacted proxy host serving the
// current request (hostname only — never credentials, never
// the full URL), or "" when no pool is configured (§3.2 —
// the note's proxy= field is transport context, never a
// selection input).
func proxyHostOf(p *proxy.Pool) string {
	if p == nil {
		return ""
	}
	cur := p.Current()
	if cur == nil {
		return ""
	}
	return cur.Hostname()
}

// Report records one bypass attempt + outcome in the audit
// trail (strategy.json and/or strategy_history when
// configured) and updates the counters. signal is the
// classification of the response the variant produced;
// status is its HTTP status (0 when the send failed).
// A nil variant (zero Variant) records nothing.
func (s *Session) Report(pointKey string, v Variant, signal Signal, status int) {
	if v.ID == "" {
		return
	}
	s.mu.Lock()
	outcome := OutcomeBlocked
	if signal == SignalNotBlocked {
		outcome = OutcomeWorked
	}
	if signal == SignalChallenge {
		s.challenges++
	}
	s.attempts++
	if outcome == OutcomeWorked {
		s.worked++
	} else {
		s.blocked++
	}
	// Per-point attempt index (§3.2): the attempt Next
	// granted for this point. perPoint was incremented by
	// Next before the send, so it IS the index (1, 2, 3).
	// A direct Report with no preceding Next has 0 — clamp
	// to 1 (the first attempt), never 0.
	attemptIdx := s.perPoint[pointKey]
	if attemptIdx < 1 {
		attemptIdx = 1
	}
	tool, target, targetType, runID, seed, auditDir := s.tool, s.target, s.targetType, s.runID, s.seed, s.auditDir
	recorder := s.recorder
	audit := s.selAudit[pointKey]
	if audit.source == "" {
		// No selection preceded this Report (a direct call):
		// no history was consulted for it.
		audit = selectionAudit{source: "none", ageDays: -1}
	}
	proxyHost := proxyHostOf(s.pool)
	maxPerPoint := s.maxPerPoint
	s.mu.Unlock()

	reason := fmt.Sprintf("waf %s -> %s (status %d) point=%s attempt=%d/%d proxy=%s", signal, v.ID, status, pointKey, attemptIdx, maxPerPoint, proxyHost)
	// strategy.json: update the pending selection record Next
	// wrote (§3.4). When there is none (a direct Report with
	// no preceding Next — the Phase B tests call Report
	// directly), write a full record instead (today's
	// behaviour, with the §3.2 fields from the selection
	// audit when one exists).
	if auditDir != "" {
		key := strategy.Strategy{Variants: []string{v.ID}}.Key()
		updated, err := strategy.UpdateStrategyRecordOutcome(auditDir, tool, key, pointKey, outcome)
		if err == nil && !updated {
			strat := strategy.Strategy{
				Tool:           tool,
				Variants:       []string{v.ID},
				Seed:           seed,
				Reason:         reason,
				HistoryUsed:    audit.source != "none",
				HistorySource:  audit.source,
				HistoryAgeDays: audit.ageDays,
				HistoryAgedOut: audit.agedOut,
				Demoted:        append([]string{}, audit.demoted...),
				PointKey:       pointKey,
			}
			ctx := strategy.InvocationContext{
				Tool:           tool,
				Phase:          "hunt",
				Target:         target,
				TargetType:     targetType,
				RunID:          runID,
				WAFSignal:      string(signal),
				BypassAttempts: s.Attempts(),
			}
			// Best-effort: an audit failure never fails the scan.
			_ = strategy.WriteStrategyRecord(auditDir, strat, ctx, outcome)
		}
	}
	// strategy_history (the store, reused).
	if recorder != nil {
		_ = recorder.RecordWAFBypass(tool, targetType, []string{v.ID}, outcome, attemptIdx, reason)
	}
}

// Tool returns the pilot tool this session serves
// ("sqli-deep" / "xss-deep").
func (s *Session) Tool() string {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.tool
}

// Attempts returns the total bypass attempts recorded.
func (s *Session) Attempts() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.attempts
}

// Worked returns how many bypass attempts got a non-blocked
// response.
func (s *Session) Worked() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.worked
}

// Blocked returns how many bypass attempts stayed blocked.
func (s *Session) Blocked() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.blocked
}

// Challenges returns how many challenge signals were seen.
func (s *Session) Challenges() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.challenges
}

// PointAttempts returns the bypass attempts consumed for one
// point key (0 when the point never needed a bypass).
func (s *Session) PointAttempts(pointKey string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.perPoint[pointKey]
}

// Sleep sleeps the backoff (the injected sleep in tests).
func (s *Session) Sleep(d time.Duration) {
	if d <= 0 {
		return
	}
	s.sleep(d)
}
