package events

// Lane D (fix-wave 19 Dec 2026): progress truth, coverage-cap
// ledger, auth-surface bucket, payload single-source counter.
//
// Root causes this file fixes (live run muse.ai 0.139.0):
//   - Step.Beat() had ZERO production callers, so step_heartbeat
//     said "no probe yet" for 14.5 min and kept saying it after
//     probes started. The heartbeat now merges the live progress
//     counters below, which are fed at the ONE emit choke point
//     (Emitter.Emit -> NoteEvent), so they cannot go stale while
//     payload_sent / request_sent / tool events are flowing.
//   - payload-stats.json (2,799) and payload_sent events (8,123)
//     were two counters with two truths. PayloadCount() is now
//     incremented exactly where a payload_sent event is journalled,
//     and payload-stats derives its total from it: one counter,
//     one truth, race-safe.
//   - Silent caps (JS chunks 8/196, param points 8/29, responses
//     12/492) lived only inside hunter skip strings. Every cap is
//     now a structured coverage_cap journal record {owner, cap,
//     total, sampled, reason}, deduped by owner+total.
//   - 6,111 x 401 unauthenticated with authenticated surface 0 and
//     no named coverage hole. 401/403 responses now fold into an
//     auth-surface bucket (distinct path patterns, deduped) that
//     drives the coverage-hole banner and the IDOR plan.

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Lane D event types.
const (
	TypePhaseBudgetExceeded = "phase_budget_exceeded"
	TypeStepStall           = "step_stall"
	TypeCoverageCap         = "coverage_cap"
	TypeAuthCoverage        = "auth_coverage"
	TypeToolPartial         = "tool_partial"
	TypeToolHeartbeat       = "tool_heartbeat"
	TypeOrphanGoroutine     = "orphan_goroutine"
)

// Progress is a snapshot of the live progress counters.
type Progress struct {
	PayloadSent  int64
	RequestSent  int64
	ToolEvents   int64
	LastProgress time.Time // last payload/request/tool event or NoteProgress
	LastPayload  time.Time
}

var (
	progPayload  atomic.Int64
	progRequest  atomic.Int64
	progTool     atomic.Int64
	progLastNano atomic.Int64
	progLastPay  atomic.Int64
)

// NoteProgress records non-event progress (tool raw-output growth)
// so stall detection sees a tool that is writing output even
// between tool_start/tool_done events.
func NoteProgress() {
	progLastNano.Store(time.Now().UnixNano())
}

// ProgressSnapshot returns the current counters.
func ProgressSnapshot() Progress {
	p := Progress{
		PayloadSent: progPayload.Load(),
		RequestSent: progRequest.Load(),
		ToolEvents:  progTool.Load(),
	}
	if n := progLastNano.Load(); n > 0 {
		p.LastProgress = time.Unix(0, n)
	}
	if n := progLastPay.Load(); n > 0 {
		p.LastPayload = time.Unix(0, n)
	}
	return p
}

// PayloadCount is THE payload-sent total: incremented once per
// journalled payload_sent event, nowhere else. payload-stats.json
// derives its total from this counter (single source, Lane D D1).
func PayloadCount() int64 { return progPayload.Load() }

// ResetPayloadCounter zeroes only the payload counter (hunt start
// in a process that already ran discover / a previous hunt).
func ResetPayloadCounter() {
	progPayload.Store(0)
	progLastPay.Store(0)
}

// SeedPayloadCounter sets the payload counter from a journal
// fold (resume: the counter must equal payload_sent events
// already in events.jsonl, not restart at zero).
func SeedPayloadCounter(n int64) { progPayload.Store(n) }

// ResetProgress zeroes every Lane D counter/ledger. Called at
// discover start (new run) and by tests. It never touches the
// journal file itself.
func ResetProgress() {
	progPayload.Store(0)
	progRequest.Store(0)
	progTool.Store(0)
	progLastNano.Store(0)
	progLastPay.Store(0)
	capMu.Lock()
	capRecords = nil
	capSeen = map[string]bool{}
	capMu.Unlock()
	authMu.Lock()
	authPatterns = map[string]*AuthPattern{}
	authMu.Unlock()
}

// NoteEvent is called by Emitter.Emit for every journalled event.
// It is the single increment site for the payload counter and the
// single fold site for progress, caps and the auth bucket.
func NoteEvent(ev Event) {
	now := time.Now()
	switch ev.Type {
	case TypePayloadSent:
		progPayload.Add(1)
		progLastPay.Store(now.UnixNano())
		progLastNano.Store(now.UnixNano())
		noteAuthStatus(ev)
	case TypeRequestSent:
		progRequest.Add(1)
		progLastNano.Store(now.UnixNano())
		noteAuthStatus(ev)
	case TypeToolStart, TypeToolDone, TypeHunterStart, TypeHunterDone:
		progTool.Add(1)
		progLastNano.Store(now.UnixNano())
		if ev.Type == TypeHunterDone {
			parseCapNotes(ev.Detail)
		}
	}
}

// ---- coverage-cap ledger -------------------------------------------

// CapRecord is one named truncation: owner sampled `Sampled` of
// `Total` surfaces because of `Cap` (reason named). Distinct by
// owner+total; repeats of the same cap collapse to one record.
type CapRecord struct {
	Owner   string `json:"owner"`
	Cap     int    `json:"cap"`
	Total   int    `json:"total"`
	Sampled int    `json:"sampled"`
	Reason  string `json:"reason"`
}

var (
	capMu      sync.Mutex
	capRecords []CapRecord
	capSeen    = map[string]bool{}
)

// RecordCap ledgers one cap truncation and emits a coverage_cap
// journal event. A cap that did not actually truncate
// (sampled >= total) is not recorded: no fake gaps. Dedup is by
// owner+total, first record wins (direct call sites record exact
// sampled counts before any skip-string parse can approximate).
func RecordCap(owner string, cap, total, sampled int, reason string) bool {
	if owner == "" || total <= 0 || sampled < 0 || sampled >= total {
		return false
	}
	key := owner + "|" + strconv.Itoa(total)
	capMu.Lock()
	if capSeen[key] {
		capMu.Unlock()
		return false
	}
	capSeen[key] = true
	rec := CapRecord{Owner: owner, Cap: cap, Total: total, Sampled: sampled, Reason: reason}
	capRecords = append(capRecords, rec)
	capMu.Unlock()
	Emit(CoverageCap(rec))
	return true
}

// CapRecords returns the deduped cap ledger, owner-sorted.
func CapRecords() []CapRecord {
	capMu.Lock()
	defer capMu.Unlock()
	out := append([]CapRecord{}, capRecords...)
	sort.Slice(out, func(i, j int) bool {
		if out[i].Owner != out[j].Owner {
			return out[i].Owner < out[j].Owner
		}
		return out[i].Total < out[j].Total
	})
	return out
}

// CapLedgerLines renders the cap ledger for report/TUI text.
func CapLedgerLines(recs []CapRecord) []string {
	var lines []string
	for _, r := range recs {
		lines = append(lines, fmt.Sprintf("coverage-cap %s: sampled %d of %d (cap %d, %s)",
			r.Owner, r.Sampled, r.Total, r.Cap, r.Reason))
	}
	return lines
}

// CoverageCap builds the coverage_cap event for one cap record.
func CoverageCap(r CapRecord) Event {
	return Event{Type: TypeCoverageCap, Step: currentStep(), Item: r.Owner,
		Detail: fmt.Sprintf("sampled %d of %d (cap %d): %s", r.Sampled, r.Total, r.Cap, r.Reason),
		Probes: r.Sampled, Verdict: "capped"}
}

// Standard hunter cap-note phrasings, parsed at the hunter_done
// choke point so every existing cap site ledgers without each
// hunter file carrying its own record call. Direct RecordCap
// call sites (spec helpers) win dedup with exact sampled counts.
var (
	capProbedRe  = regexp.MustCompile(`([\w-]+): (?:probed|scanned|checked) (\d+) of (\d+) [^(]*\(cap (\d+)`)
	capMintedRe  = regexp.MustCompile(`([\w-]+): (\d+) (?:sinks found|points identified|distinct patterns|upload surfaces), (\d+) minted \(cap (\d+)`)
	capNoteRe    = regexp.MustCompile(`([\w-]+): (\d+) distinct surface\(s\), notes capped at (\d+)`)
	capJSChunkRe = regexp.MustCompile(`js chunks: (\d+) in-scope chunks, budget capped at (\d+)`)
	capDoSRe     = regexp.MustCompile(`denial-of-service: checked (\d+) endpoints \(cap (\d+)[^)]*\), (\d+) excluded`)
)

func parseCapNotes(detail string) {
	if detail == "" {
		return
	}
	for _, m := range capProbedRe.FindAllStringSubmatch(detail, -1) {
		sampled, _ := strconv.Atoi(m[2])
		total, _ := strconv.Atoi(m[3])
		capN, _ := strconv.Atoi(m[4])
		RecordCap(m[1], capN, total, sampled, "hunter cap, rest not probed")
	}
	for _, m := range capMintedRe.FindAllStringSubmatch(detail, -1) {
		total, _ := strconv.Atoi(m[2])
		sampled, _ := strconv.Atoi(m[3])
		capN, _ := strconv.Atoi(m[4])
		RecordCap(m[1], capN, total, sampled, "mint cap, rest not minted")
	}
	for _, m := range capNoteRe.FindAllStringSubmatch(detail, -1) {
		total, _ := strconv.Atoi(m[2])
		capN, _ := strconv.Atoi(m[3])
		RecordCap(m[1], capN, total, capN, "notes capped")
	}
	for _, m := range capJSChunkRe.FindAllStringSubmatch(detail, -1) {
		total, _ := strconv.Atoi(m[1])
		capN, _ := strconv.Atoi(m[2])
		RecordCap("js-chunks", capN, total, capN, "js chunk budget capped, app-code first")
	}
	for _, m := range capDoSRe.FindAllStringSubmatch(detail, -1) {
		checked, _ := strconv.Atoi(m[1])
		capN, _ := strconv.Atoi(m[2])
		excluded, _ := strconv.Atoi(m[3])
		RecordCap("denial-of-service", capN, checked+excluded, checked, "endpoint cap, relevant-first")
	}
}

// ---- auth-surface bucket -------------------------------------------

// AuthPattern is one distinct 401/403 path pattern (ids folded to
// {id}) with its unauthenticated hit count. Distinct patterns are
// the dedup unit: 6,111 raw 401s collapse to the real auth surface.
type AuthPattern struct {
	Pattern string `json:"pattern"`
	Method  string `json:"method,omitempty"`
	Status  int    `json:"status"`
	Count   int    `json:"count"`
}

var (
	authMu       sync.Mutex
	authPatterns = map[string]*AuthPattern{}
)

var (
	authNumericSeg = regexp.MustCompile(`^\d+$`)
	authUUIDSeg    = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	authHexSeg     = regexp.MustCompile(`(?i)^[0-9a-f]{16,}$`)
)

// AuthPathPattern folds a URL to its auth-surface pattern: path
// only, numeric/uuid/long-hex segments become {id}, query dropped.
func AuthPathPattern(rawURL string) string {
	u, err := url.Parse(rawURL)
	path := rawURL
	if err == nil && u.Path != "" {
		path = u.Path
	}
	if i := strings.IndexAny(path, "?#"); i >= 0 {
		path = path[:i]
	}
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if authNumericSeg.MatchString(s) || authUUIDSeg.MatchString(s) || authHexSeg.MatchString(s) {
			segs[i] = "{id}"
		}
	}
	out := strings.Join(segs, "/")
	if out == "" {
		out = "/"
	}
	return out
}

func noteAuthStatus(ev Event) {
	if ev.Status != 401 && ev.Status != 403 {
		return
	}
	if ev.URL == "" {
		return
	}
	pat := AuthPathPattern(ev.URL)
	method := ev.Method
	if method == "" && ev.Type == TypePayloadSent {
		method = "GET"
	}
	key := method + " " + pat + " " + strconv.Itoa(ev.Status)
	authMu.Lock()
	defer authMu.Unlock()
	if p, ok := authPatterns[key]; ok {
		p.Count++
		return
	}
	authPatterns[key] = &AuthPattern{Pattern: pat, Method: method, Status: ev.Status, Count: 1}
}

// AuthSurface returns the deduped 401/403 bucket, count-desc then
// pattern-asc. RawTotal is the un-deduped hit count.
func AuthSurface() (patterns []AuthPattern, rawTotal int) {
	authMu.Lock()
	defer authMu.Unlock()
	for _, p := range authPatterns {
		patterns = append(patterns, *p)
		rawTotal += p.Count
	}
	sort.Slice(patterns, func(i, j int) bool {
		if patterns[i].Count != patterns[j].Count {
			return patterns[i].Count > patterns[j].Count
		}
		return patterns[i].Pattern < patterns[j].Pattern
	})
	return patterns, rawTotal
}

// FoldAuthSurface rebuilds the bucket from journalled events
// (report-time truth: discover+hunt, across processes).
func FoldAuthSurface(evs []Event) (patterns []AuthPattern, rawTotal int) {
	m := map[string]*AuthPattern{}
	for _, ev := range evs {
		if (ev.Type != TypeRequestSent && ev.Type != TypePayloadSent) ||
			(ev.Status != 401 && ev.Status != 403) || ev.URL == "" {
			continue
		}
		pat := AuthPathPattern(ev.URL)
		method := ev.Method
		if method == "" {
			method = "GET"
		}
		key := method + " " + pat + " " + strconv.Itoa(ev.Status)
		if p, ok := m[key]; ok {
			p.Count++
		} else {
			m[key] = &AuthPattern{Pattern: pat, Method: method, Status: ev.Status, Count: 1}
		}
		rawTotal++
	}
	for _, p := range m {
		patterns = append(patterns, *p)
	}
	sort.Slice(patterns, func(i, j int) bool {
		if patterns[i].Count != patterns[j].Count {
			return patterns[i].Count > patterns[j].Count
		}
		return patterns[i].Pattern < patterns[j].Pattern
	})
	return patterns, rawTotal
}

// AuthCoverageBanner is the named coverage hole. Empty when a
// live session exists (authenticated surface was testable); never
// invents a session. sessions is the LIVE session count.
func AuthCoverageBanner(sessions, raw401 int, distinctPatterns int) string {
	if sessions >= 2 {
		return ""
	}
	if sessions == 1 {
		// NEXT21: one live session was read as "authenticated"
		// everywhere (hunt prompt, coverage line, report) while
		// the IDOR swap -- the whole point of test-a/test-b --
		// cannot run on one account. That is degraded, named.
		return fmt.Sprintf("Authenticated IDOR swap NOT tested - degraded: only 1 live test-account session, cross-account IDOR/access-control coverage 0 "+
			"(single-account surface testable, swap needs test-a AND test-b live+distinct; %d unauthenticated 401/403 response(s) across %d distinct auth-surface pattern(s); "+
			"capture or re-capture the missing/expired role with `shikari auth capture --role test-b --target <host> --own-account`, verify `shikari auth test`, and re-run)",
			raw401, distinctPatterns)
	}
	return fmt.Sprintf("Authenticated surface NOT tested - IDOR/access-control coverage 0 "+
		"(no live test-account session; %d unauthenticated 401/403 response(s) across %d distinct auth-surface pattern(s); "+
		"capture test-a/test-b with `shikari auth capture --role test-a --target <host> --own-account` then test-b, and re-run)",
		raw401, distinctPatterns)
}

// IDORPlanEntry is one deterministic own-objects swap-plan row:
// the same pattern replayed as test-a, test-b and no-session.
// Plan only - execution needs real user-supplied sessions.
type IDORPlanEntry struct {
	Pattern string   `json:"pattern"`
	Method  string   `json:"method"`
	Status  int      `json:"unauth_status"`
	Arms    []string `json:"arms"`
}

// IDORPlan builds the a/b/no-session matrix from the auth bucket.
func IDORPlan(patterns []AuthPattern) []IDORPlanEntry {
	out := make([]IDORPlanEntry, 0, len(patterns))
	for _, p := range patterns {
		method := p.Method
		if method == "" {
			method = "GET"
		}
		out = append(out, IDORPlanEntry{
			Pattern: p.Pattern, Method: method, Status: p.Status,
			Arms: []string{"test-a", "test-b", "no-session"},
		})
	}
	return out
}

// ---- Lane D event builders ------------------------------------------

// PhaseBudgetExceeded builds the phase_budget_exceeded event:
// phase, cap, elapsed, and the deferred item names.
func PhaseBudgetExceeded(phase string, cap, elapsed time.Duration, deferred []string) Event {
	return Event{Type: TypePhaseBudgetExceeded, Step: phase, Item: phase,
		Detail: fmt.Sprintf("phase %s exceeded soft cap %s (elapsed %s); remaining items skipped budget-exhausted:%s and deferred to deep-discover lane: %s",
			phase, cap.Round(time.Second), elapsed.Round(time.Second), phase, strings.Join(deferred, ",")),
		Verdict: "budget-exhausted:" + phase}
}

// StepStall builds the step_stall event: silent duration, last
// progress, and the recorded decision (extend-once / skip-step /
// kill-tool).
func StepStall(step, item string, silent time.Duration, lastProgress time.Time, decision string) Event {
	last := "never"
	if !lastProgress.IsZero() {
		last = lastProgress.Format(time.TimeOnly)
	}
	// Lane B run-2: an extend-once granted BECAUSE progress is
	// recent read as "no progress for 0s", which is the
	// opposite of what happened (amass). Name the decision
	// truthfully per kind.
	detail := fmt.Sprintf("no progress for %s (last progress %s); decision: %s",
		silent.Round(time.Second), last, decision)
	if decision == "extend-once" && silent < 30*time.Second {
		detail = fmt.Sprintf("progress recent (last progress %s, %s ago); decision: %s",
			last, silent.Round(time.Second), decision)
	}
	return Event{Type: TypeStepStall, Step: step, Item: item,
		Detail:  detail,
		Verdict: decision}
}

// AuthCoverage builds the auth_coverage event: live sessions,
// raw 401/403 count, distinct patterns, banner verdict.
func AuthCoverage(sessions, raw401, distinctPatterns int) Event {
	verdict := "authenticated"
	detail := fmt.Sprintf("%d live session(s); auth surface %d pattern(s), %d unauthenticated 401/403 response(s)",
		sessions, distinctPatterns, raw401)
	if sessions == 0 {
		verdict = "coverage-hole"
		detail = AuthCoverageBanner(0, raw401, distinctPatterns)
	} else if sessions == 1 {
		verdict = "degraded-single-session"
		detail = AuthCoverageBanner(1, raw401, distinctPatterns)
	}
	return Event{Type: TypeAuthCoverage, Step: currentStep(), Item: "auth-surface",
		Detail: detail, Probes: raw401, Verdict: verdict}
}

// ToolPartial builds the tool_partial event: a timeout/stall kill
// with its partial-output harvest (bytes + parsed record count),
// first-class in the journal instead of buried in a note string.
func ToolPartial(tool, status string, partialBytes, parsedRecords int) Event {
	return Event{Type: TypeToolPartial, Step: currentStep(), Item: tool,
		Detail: fmt.Sprintf("%s %s: partial output harvested partial_bytes=%d parsed_records=%d",
			tool, status, partialBytes, parsedRecords),
		Probes: parsedRecords, Verdict: status}
}

// ToolHeartbeat builds the tool_heartbeat event (lane C
// toolwatch): measured counters only — elapsed/soft, output
// and file bytes, child CPU ms (-1 unavailable), seconds
// since last measured progress. It is evidence for the
// journal/TUI; emitting it is NOT progress and must never
// call NoteProgress (that was the fake-heartbeat bug).
func ToolHeartbeat(tool string, elapsed, soft time.Duration, outBytes, fileBytes, cpuMillis int64, lastProgressAgo time.Duration) Event {
	return Event{Type: TypeToolHeartbeat, Step: currentStep(), Item: tool,
		Detail: fmt.Sprintf("%s running elapsed=%s soft=%s stdout_stderr_bytes=%d file_bytes=%d cpu_ms=%d last_progress_ago=%s",
			tool, elapsed.Round(time.Second), soft.Round(time.Second),
			outBytes, fileBytes, cpuMillis, lastProgressAgo.Round(time.Second)),
		Probes: int(outBytes + fileBytes), Verdict: "running"}
}

// OrphanGoroutine builds the orphan_goroutine event: a step
// work goroutine that ignored cancellation past the bounded
// join. Named, never a silent abandon (watchdog audit §3).
func OrphanGoroutine(step, item string, joinWaited time.Duration) Event {
	return Event{Type: TypeOrphanGoroutine, Step: step, Item: item,
		Detail: fmt.Sprintf("orphan goroutine: %s/%s ignored cancellation, still running after %s join wait; its late results are discarded but side effects may continue",
			step, item, joinWaited.Round(time.Second)),
		Verdict: "orphan"}
}
