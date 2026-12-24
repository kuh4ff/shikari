package authz

// authz.go — session-swap replay driver (DESIGN.md §4.3).
//
// For each recorded request the driver replays three arms:
// (a) as recorded, with account A's session (baseline),
// (b) with account B's session, (c) with no auth at all.
// An admin arm runs only when an admin session is supplied.
// Verdicts follow §4.5: bypassed needs same status AND
// normalised-body similarity >= 0.95 AND the response
// containing the other account's object — status-only equality
// is NOT enough (a 200 with an empty list is enforced).
//
// Think-time (Gap 3): --think-time-ms, default 1500, is a
// FIXED pause applied by the driver between sends (and between
// replay rows) — not the Repeater's random 1–3s default.
// Repeater.Replay is not the send path here, and the REPORT
// records why: (a) a session swap changes the whole
// Cookie/Authorization set, which is multi-field by
// construction and would trip the Repeater's exactly-one
// invariant; (b) the Repeater's from-disk rebuild sends the
// recorded (redacted) cookie values, not the live session;
// (c) Repeater.ThinkTime == 0 means "random 1–3s", so a
// fixed 0ms pause cannot be expressed through it. The driver
// therefore sends via core.Client.DoRaw (scope guard + 5/sec
// limiter apply), enforces the one-field invariant on
// substitutions with the shared intercept.Mutation type +
// CountSendDiffs, and diffs via intercept.ResponseDiff +
// IsStaleSession.
//
// Replay order (Gap 10): the filtered set (authRequired OR
// stateChanging, DESIGN §4.2) replays FIRST, then the rest —
// the §4.2 "first" is an ordering rule, not an exclusion.
// --limit caps the number of recorded requests replayed;
// the summary records the cap and how many were skipped.
//
// Sessions: the driver reads R1 proxy session files ONLY
// (Gap 1). Missing session file -> "sessions: 0, authz not
// run", never faked. Session values are never copied into
// evidence files and never printed: every response body
// written out comes from core.Result (redacted by DoRaw).

import (
	"bufio"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/events"
	"shikari/core/intercept"
)

// SimilarityThreshold is the normalised-body similarity a
// bypassed verdict requires (DESIGN §4.5 / Q-R2-3).
const SimilarityThreshold = 0.95

// DefaultThinkTimeMs is the Gap 3 default think-time.
const DefaultThinkTimeMs = 1500

// Normalisation list (DESIGN §6.3.1, fixed and documented):
// ISO-8601 timestamps, 10/13-digit epochs, UUIDs that change
// per response, csrf/_token/nonce values, request-id values,
// Set-Cookie values, Date header values. Adding a pattern
// needs a design note, not a silent edit — an over-broad
// normalisation hides real diffs.
var (
	iso8601Re  = regexp.MustCompile(`\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?`)
	epochRe    = regexp.MustCompile(`\b\d{10}(\d{3})?\b`)
	uuidNormRe = regexp.MustCompile(`(?i)\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b`)
	// JSON key/value pairs for dynamic fields.
	dynKeyRe = regexp.MustCompile(`(?i)"(csrf|_token|nonce|request_?id|session_?id|set-cookie|date)"\s*:\s*"[^"]*"`)
	// Bare header-style lines for dynamic fields.
	dynLineRe = regexp.MustCompile(`(?im)^(set-cookie|date|x-request-id|request-id):.*$`)
)

// NormalizeBody strips dynamic fields from a response body
// before comparison (DESIGN §6.3.1). The exclusion list is
// recorded in the summary output.
func NormalizeBody(body string) string {
	body = iso8601Re.ReplaceAllString(body, "[TIMESTAMP]")
	body = epochRe.ReplaceAllString(body, "[EPOCH]")
	body = uuidNormRe.ReplaceAllString(body, "[UUID]")
	body = dynKeyRe.ReplaceAllString(body, `"$1":"[DYNAMIC]"`)
	body = dynLineRe.ReplaceAllString(body, "$1: [DYNAMIC]")
	return body
}

// NormalisationExclusions names the stripped patterns for
// the summary output (DESIGN §4.5: the exclusion list is
// recorded in the output).
func NormalisationExclusions() []string {
	return []string{
		"ISO-8601 timestamps",
		"10/13-digit epochs",
		"UUIDs",
		`csrf/_token/nonce values`,
		"request-id/session-id values",
		"Set-Cookie values",
		"Date header values",
	}
}

// Similarity is the token-set Jaccard similarity of two
// bodies AFTER normalisation (DESIGN §6.3 / Q-R4-3).
func Similarity(a, b string) float64 {
	ta := tokenSet(NormalizeBody(a))
	tb := tokenSet(NormalizeBody(b))
	if len(ta) == 0 && len(tb) == 0 {
		return 1
	}
	inter := 0
	for w := range ta {
		if tb[w] {
			inter++
		}
	}
	union := len(ta) + len(tb) - inter
	if union == 0 {
		return 1
	}
	return float64(inter) / float64(union)
}

func tokenSet(s string) map[string]bool {
	out := map[string]bool{}
	for _, w := range strings.FieldsFunc(s, func(r rune) bool {
		return !(r >= 'a' && r <= 'z' || r >= 'A' && r <= 'Z' || r >= '0' && r <= '9')
	}) {
		out[w] = true
	}
	return out
}

// CompareBodies compares two response bodies after
// normalisation: "same" when similarity >= 0.95, else
// "differs". Two responses differing only in a
// timestamp/CSRF token compare as "same"; differing in a
// data field compare as "differs".
func CompareBodies(a, b string) (string, float64) {
	sim := Similarity(a, b)
	if sim >= SimilarityThreshold {
		return "same", sim
	}
	return "differs", sim
}

var emptyBodyRe = regexp.MustCompile(`(?i)^\s*(\[\s*\]|\{\s*\}|null|""|''|"\[\]"|"\{\}")\s*$`)
var emptyListRe = regexp.MustCompile(`(?i)^\s*\{\s*"(data|items|results|objects)"\s*:\s*\[\s*\]\s*\}\s*$`)

// IsEmptyBody reports whether a (normalised) body carries no
// data: an empty list/object is enforced, not bypassed —
// status-only equality is not enough (DESIGN §4.5).
func IsEmptyBody(body string) bool {
	t := strings.TrimSpace(body)
	return t == "" || emptyBodyRe.MatchString(t) || emptyListRe.MatchString(t)
}

// ArmResult is one replay arm's redacted response.
type ArmResult struct {
	Arm        string `json:"arm"` // baseline | account-b | no-session | admin
	Status     int    `json:"status"`
	BodyLength int    `json:"body_length"`
	Body       string `json:"body,omitempty"` // redacted (DoRaw), never a live secret
	Stale      bool   `json:"stale_session"`
	// LoginRedirect is true when the response is a redirect
	// to a login page (3xx Location, or a final URL on a
	// login page). It is the R2 staleness signal for a
	// NON-baseline arm: a plain 401/403 on the B arm is the
	// enforced verdict (§4.8), not a dead session.
	LoginRedirect bool   `json:"login_redirect,omitempty"`
	Error         string `json:"error,omitempty"`
	DurationMs    int64  `json:"duration_ms"`
}

// Record is one row of replay/authz-<run-id>.json: one
// recorded request (Kind "swap") or one substitution/JWT
// replay (Kind "enumeration"/"jwt") with its arms + verdict.
type Record struct {
	Kind          string              `json:"kind"` // swap | enumeration | jwt
	RequestID     string              `json:"request_id"`
	Method        string              `json:"method"`
	URL           string              `json:"url"`
	Path          string              `json:"path"`
	StateChanging bool                `json:"state_changing"`
	AuthRequired  bool                `json:"auth_required"`
	Mutation      *intercept.Mutation `json:"mutation,omitempty"`
	Baseline      *ArmResult          `json:"baseline,omitempty"`
	AccountB      *ArmResult          `json:"account_b,omitempty"`
	AccountC      *ArmResult          `json:"account_c,omitempty"`
	Cell          *SwapCell           `json:"cell,omitempty"` // wave4-C matrix cell (Kind swap-cell)
	NoSession     *ArmResult          `json:"no_session,omitempty"`
	Admin         *ArmResult          `json:"admin,omitempty"`
	Similarity    float64             `json:"similarity_b_vs_baseline,omitempty"`
	PairID        string              `json:"pair_id,omitempty"`
	Verdict       string              `json:"verdict"` // bypassed | enforced | needs-review | stale-session | error
	ObjectIDs     []string            `json:"object_ids,omitempty"`
	Notes         []string            `json:"notes,omitempty"`
}

// VerdictFor computes the three-way verdict from the baseline
// (account A) and B-arm responses. otherObjectPresent is true
// when B's response contains the other account's object.
// Rules (DESIGN §4.5): bypassed = same status AND similarity
// >= 0.95 AND the other account's object present AND a
// non-empty body; enforced = B gets 401/403/404-differing
// body, or a 200 with an empty list; needs-review = ambiguous
// (same status, similar body, but no object evidence; or a
// redirect-to-login vs 200 confusion); stale-session is
// inherited from IsStaleSession.
func VerdictFor(baseline, b *ArmResult, otherObjectPresent bool) string {
	if baseline == nil || b == nil {
		return "error"
	}
	// Stale-session is inherited from R1's IsStaleSession —
	// but only the BASELINE arm can stale the verdict: when
	// account A's own session is dead, the reference is gone
	// and nothing can be decided. A plain 401/403 on the B
	// arm is the enforced verdict (§4.8: B's session on A's
	// object -> enforced), NOT staleness. Only a
	// redirect-to-login on the B arm stales the verdict (the
	// server says the session is dead via redirect, rather
	// than denying the object).
	if baseline.Stale {
		return "stale-session"
	}
	if b.LoginRedirect {
		return "stale-session"
	}
	if b.Error != "" || baseline.Error != "" {
		return "error"
	}
	if b.Status == 401 || b.Status == 403 {
		return "enforced"
	}
	// Redirect-to-login vs 200 confusion: ambiguous, never a
	// bypass and never an enforcement claim.
	if (b.Status >= 300 && b.Status < 400) || (baseline.Status >= 300 && baseline.Status < 400) {
		return "needs-review"
	}
	if b.Status == 404 {
		return "enforced"
	}
	if b.Status != baseline.Status {
		return "enforced"
	}
	// Same status from here on.
	sim := Similarity(baseline.Body, b.Body)
	if IsEmptyBody(b.Body) {
		return "enforced"
	}
	if sim >= SimilarityThreshold {
		if otherObjectPresent {
			return "bypassed"
		}
		return "needs-review"
	}
	return "enforced"
}

// Summary is summary.json/summary.md: counts with the dedup
// rule stated for every count (DESIGN §2.1).
type Summary struct {
	RunID                string            `json:"run_id"`
	RunDir               string            `json:"run_dir"`
	SessionsLoaded       int               `json:"sessions_loaded"`
	Accounts             []string          `json:"accounts"`
	AuthzNotRun          bool              `json:"authz_not_run"`
	NotRunReason         string            `json:"not_run_reason,omitempty"`
	RequestsRecorded     int               `json:"requests_recorded"`
	RequestsReplayed     int               `json:"requests_replayed"`
	RequestsSkippedLimit int               `json:"requests_skipped_by_limit"`
	Limit                int               `json:"limit"`
	ThinkTimeMs          int               `json:"think_time_ms"`
	EnumBound            int               `json:"enum_bound"`
	Refused              int               `json:"refused_needs_approve"`
	VerdictCounts        map[string]int    `json:"verdict_counts"`
	DistinctEndpoints    int               `json:"distinct_endpoints"`
	DistinctBypassed     int               `json:"distinct_bypassed"`
	DistinctNeedsReview  int               `json:"distinct_needs_review"`
	DistinctObjects      int               `json:"distinct_objects"`
	MatrixCounts         map[string]int    `json:"matrix_counts"`
	JWTCasesRun          int               `json:"jwt_cases_run"`
	JWTCandidates        int               `json:"jwt_candidates"`
	ManualCases          []ManualTestCase  `json:"manual_cases,omitempty"`
	SecretHits           int               `json:"secret_hits_in_outputs"`
	Swap                 *SwapSummary      `json:"swap_matrix,omitempty"` // wave4-C staged matrix counts
	DedupRules           map[string]string `json:"dedup_rules"`
	Exclusions           []string          `json:"normalisation_exclusions"`
}

// Driver is the R2 session-swap replay driver.
type Driver struct {
	Client       *core.Client
	Approved     bool
	ThinkTime    time.Duration
	AccountA     string
	AccountB     string
	AccountC     string // wave4-C third peer (optional)
	AdminAccount string
	SessionA     *intercept.SessionFile
	SessionB     *intercept.SessionFile
	SessionC     *intercept.SessionFile
	SessionAdmin *intercept.SessionFile
	SwapMaxCells int // 0 = default cap; excess cells queued in journal for resume
	// CloneObjectID: declared own disposable clone for
	// write-BOLA confirm (improvement 6).
	CloneObjectID string
	// csrfByAccount holds refreshed CSRF tokens per arm
	// (memory only, never recorded; hash only in evidence).
	csrfByAccount map[string]map[string]string
	EnumBound     int
	Limit         int // 0 = replay all (Gap 10)
	Emit          func(events.Event)
}

func (d *Driver) emit(ev events.Event) {
	if d.Emit != nil {
		d.Emit(ev)
	}
}

func (d *Driver) thinkMs() int {
	return int(d.ThinkTime / time.Millisecond)
}

func (d *Driver) sleepThink() {
	if d.ThinkTime > 0 {
		time.Sleep(d.ThinkTime)
	}
}

func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// loadRequests reads requests.jsonl from the run dir.
func loadRequests(runDir string) ([]*intercept.RecordedRequest, error) {
	f, err := os.Open(filepath.Join(runDir, "requests.jsonl"))
	if err != nil {
		return nil, fmt.Errorf("authz: open requests.jsonl: %w", err)
	}
	defer f.Close()
	var out []*intercept.RecordedRequest
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var req intercept.RecordedRequest
		if err := json.Unmarshal([]byte(line), &req); err != nil {
			return nil, fmt.Errorf("authz: parse requests.jsonl: %w", err)
		}
		out = append(out, &req)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("authz: read requests.jsonl: %w", err)
	}
	return out, nil
}

// orderRequests implements the Gap 10 replay order: the
// filtered set (authRequired OR stateChanging) first, then
// the rest; each group ordered by Ts then ID.
func orderRequests(reqs []*intercept.RecordedRequest) []*intercept.RecordedRequest {
	byTsID := func(a, b *intercept.RecordedRequest) bool {
		if !a.Ts.Equal(b.Ts) {
			return a.Ts.Before(b.Ts)
		}
		return a.ID < b.ID
	}
	var filtered, rest []*intercept.RecordedRequest
	for _, r := range reqs {
		if r.AuthRequired || r.StateChanging {
			filtered = append(filtered, r)
		} else {
			rest = append(rest, r)
		}
	}
	sort.SliceStable(filtered, func(i, j int) bool { return byTsID(filtered[i], filtered[j]) })
	sort.SliceStable(rest, func(i, j int) bool { return byTsID(rest[i], rest[j]) })
	return append(filtered, rest...)
}

// buildSendParams builds the send for one arm from the
// recorded request. The session supplies the live Cookie /
// Authorization values; nil session means the no-session arm.
// The recorded headers are redacted values, so only
// Content-Type is carried over — anything else would send a
// "[REDACTED:...]" placeholder to the target. Requests whose
// URL or body still carries a redacted placeholder cannot be
// replayed from disk and are refused with a note.
func buildSendParams(req *intercept.RecordedRequest, sf *intercept.SessionFile) (SendParams, string) {
	p := SendParams{
		Method:  req.Method,
		URL:     req.URL,
		Headers: map[string]string{},
	}
	if strings.Contains(req.URL, "[REDACTED:") {
		return p, "redacted URL — cannot replay from disk; re-record with the proxy"
	}
	if ct := req.Headers["Content-Type"]; ct != "" {
		p.Headers["Content-Type"] = ct
	}
	if req.BodyRaw != "" {
		if strings.Contains(req.BodyRaw, "[REDACTED:") {
			return p, "redacted body — cannot replay from disk; re-record with the proxy"
		}
		p.Body = []byte(req.BodyRaw)
	}
	if sf != nil {
		cookies, authHeaders := SessionHeadersEx(sf, req.Host)
		auth := authHeaders["Authorization"]
		if len(cookies) == 0 && auth == "" {
			// Arm-health gate (P0-2): a named session arm with
			// no material for this host is a GUEST arm. Refuse
			// it loudly — never send it labelled test-b/c/admin
			// and never read its denial as "enforced".
			return p, "arm unhealthy: session " + sf.Account + " holds no cookies/Authorization for host " + req.Host + " (guest arm refused, nothing sent)"
		}
		if len(cookies) > 0 {
			names := make([]string, 0, len(cookies))
			for name := range cookies {
				names = append(names, name)
			}
			sort.Strings(names)
			var parts []string
			for _, name := range names {
				parts = append(parts, name+"="+cookies[name])
			}
			p.Headers["Cookie"] = strings.Join(parts, "; ")
		}
		if auth != "" {
			p.Headers["Authorization"] = auth
		}
		// CSRF carry: arm's own token only, never the
		// recorded request's (redacted on disk anyway).
		for _, hn := range CSRFHeaderNames {
			if v := authHeaders[hn]; v != "" {
				p.Headers[hn] = v
			}
		}
	}
	return p, ""
}

// sendArm sends one arm via core.Client.DoRaw (scope guard +
// 5/sec limiter apply) and returns the redacted result.
func (d *Driver) sendArm(p SendParams) *ArmResult {
	return d.sendArmPair(p, "", "", "", "")
}

// sendArmPair is sendArm with pair-id capture context
// (improvement 5) and CSRF refresh: a fresh token in the
// response replaces the arm's stored token for later cells.
func (d *Driver) sendArmPair(p SendParams, pairID, pairRole, principal, objectRef string) *ArmResult {
	ct := p.Headers["Content-Type"]
	client := d.Client
	if pairID != "" && client != nil {
		client = client.WithPairContext(pairID, pairRole, principal, objectRef)
	}
	res, err := client.DoRaw(p.Method, p.URL, p.Headers, p.Body, ct, d.Approved)
	if err != nil {
		return &ArmResult{Status: 0, Error: core.Redact(err.Error())}
	}
	arm := &ArmResult{
		Status:     res.Status,
		BodyLength: res.BodyLength,
		Body:       res.Body,
		Stale:      intercept.IsStaleSession(res),
		DurationMs: res.Duration.Milliseconds(),
	}
	// Login-redirect detection (the R1 stale predicate's
	// redirect conjuncts, recorded separately so VerdictFor
	// can tell a dead B session from a denied object).
	if res.Status >= 300 && res.Status < 400 {
		if loc := res.Headers.Get("Location"); loc != "" && strings.Contains(strings.ToLower(loc), "login") {
			arm.LoginRedirect = true
		}
	}
	if res.FinalURL != "" {
		if u, err := url.Parse(res.FinalURL); err == nil && strings.Contains(strings.ToLower(u.Path), "login") {
			arm.LoginRedirect = true
		}
	}
	if principal != "" && principal != "no-session" {
		if name, value := ExtractCSRFToken(res.Headers); value != "" {
			if d.csrfByAccount == nil {
				d.csrfByAccount = map[string]map[string]string{}
			}
			if d.csrfByAccount[principal] == nil {
				d.csrfByAccount[principal] = map[string]string{}
			}
			d.csrfByAccount[principal][name] = value
		}
	}
	return arm
}

// refreshedCSRF returns the arm's refreshed CSRF headers.
func (d *Driver) refreshedCSRF(account string) map[string]string {
	if d.csrfByAccount == nil {
		return nil
	}
	return d.csrfByAccount[account]
}

// Run executes the R2 driver over a run dir and writes every
// output (DESIGN §4.4). runID names the replay file
// (replay/authz-<run-id>.json).
func (d *Driver) Run(runDir, runID string) (*Summary, error) {
	if d.EnumBound <= 0 {
		d.EnumBound = DefaultEnumBound
	}
	if d.EnumBound > HardEnumCap {
		d.EnumBound = HardEnumCap
	}
	sum := &Summary{
		RunID: runID, RunDir: runDir,
		Limit: d.Limit, ThinkTimeMs: d.thinkMs(), EnumBound: d.EnumBound,
		VerdictCounts: map[string]int{},
		DedupRules: map[string]string{
			"distinct endpoints":    "distinct (method, path) pairs",
			"distinct bypassed":     "distinct (method, path) pairs with verdict bypassed",
			"distinct needs-review": "distinct (method, path) pairs with verdict needs-review",
			"distinct objects":      "distinct (kind, value) pairs in objects.jsonl",
			"requests replayed":     "one row per recorded request replayed (swap kind); enumeration/JWT rows are extra and counted separately in the replay file",
			"verdict counts":        "swap rows only; enumeration/JWT rows are listed in the replay file, not in verdict_counts",
			"matrix cells":          "one cell per (endpoint, role) pair",
		},
		Exclusions: NormalisationExclusions(),
	}
	reqs, err := loadRequests(runDir)
	if err != nil {
		return sum, err
	}
	sum.RequestsRecorded = len(reqs)

	// Sessions: R1 proxy session files ONLY (Gap 1).
	if d.SessionA == nil && d.AccountA != "" {
		if sf, err := LoadSessionFile(filepath.Join(runDir, "sessions", d.AccountA+".json")); err == nil {
			d.SessionA = sf
		}
	}
	if d.SessionB == nil && d.AccountB != "" {
		if sf, err := LoadSessionFile(filepath.Join(runDir, "sessions", d.AccountB+".json")); err == nil {
			d.SessionB = sf
		}
	}
	if d.SessionC == nil && d.AccountC != "" {
		if sf, err := LoadSessionFile(filepath.Join(runDir, "sessions", d.AccountC+".json")); err == nil {
			d.SessionC = sf
		}
	}
	if d.SessionAdmin == nil && d.AdminAccount != "" {
		if sf, err := LoadSessionFile(filepath.Join(runDir, "sessions", d.AdminAccount+".json")); err == nil {
			d.SessionAdmin = sf
		}
	}
	for _, sf := range []*intercept.SessionFile{d.SessionA, d.SessionB, d.SessionC, d.SessionAdmin} {
		if sf != nil {
			sum.SessionsLoaded++
			sum.Accounts = append(sum.Accounts, sf.Account)
		}
	}
	if d.SessionA == nil {
		sum.AuthzNotRun = true
		sum.NotRunReason = "sessions: 0, authz not run — no account-A session file (runs/<run-dir>/sessions/<account>.json); capture with `shikari proxy --account <name>` or import with `shikari idor --run-dir <dir> --import-session --account <name> --from <file>`"
		fmt.Println("authz: " + sum.NotRunReason)
		if err := d.writeOutputs(runDir, sum, nil, nil, nil); err != nil {
			return sum, err
		}
		return sum, nil
	}

	ordered := orderRequests(reqs)
	replay := ordered
	skipped := 0
	if d.Limit > 0 && len(ordered) > d.Limit {
		replay = ordered[:d.Limit]
		skipped = len(ordered) - d.Limit
	}
	sum.RequestsSkippedLimit = skipped

	var records []*Record
	var pool []HarvestedObject
	jwtWarned := false
	firstSend := true
	for _, req := range replay {
		if !firstSend {
			d.sleepThink()
		}
		rec := &Record{
			Kind: "swap", RequestID: req.ID, Method: req.Method,
			URL: req.URL, Path: req.Path,
			StateChanging: req.StateChanging, AuthRequired: req.AuthRequired,
		}
		if req.StateChanging && !d.Approved {
			rec.Verdict = "error"
			rec.Notes = append(rec.Notes, "state-changing replay needs --approve (refused, nothing sent)")
			sum.Refused++
			sum.VerdictCounts["error"]++
			records = append(records, rec)
			firstSend = false
			continue
		}
		// Baseline (account A).
		baseParams, note := buildSendParams(req, d.SessionA)
		if note != "" {
			rec.Verdict = "error"
			rec.Notes = append(rec.Notes, note)
			sum.VerdictCounts["error"]++
			records = append(records, rec)
			firstSend = false
			continue
		}
		rec.PairID = "pair-" + hashShort(rec.RequestID+"|swap")
		rec.Baseline = d.sendArmPair(baseParams, rec.PairID, "baseline-a", d.AccountA, "")
		firstSend = false
		d.sleepThink()
		// Account-B arm (when a B session exists). An
		// unhealthy arm is recorded as an error, never sent
		// as a guest labelled test-b.
		if d.SessionB != nil {
			bParams, bNote := buildSendParams(req, d.SessionB)
			if bNote != "" {
				rec.AccountB = &ArmResult{Error: bNote}
				rec.Notes = append(rec.Notes, bNote)
			} else {
				rec.AccountB = d.sendArmPair(bParams, rec.PairID, "swapped-b", d.AccountB, "")
				d.sleepThink()
			}
		}
		// Account-C arm (wave4-C third peer, when captured).
		if d.SessionC != nil {
			cParams, cNote := buildSendParams(req, d.SessionC)
			if cNote != "" {
				rec.AccountC = &ArmResult{Error: cNote}
				rec.Notes = append(rec.Notes, cNote)
			} else {
				rec.AccountC = d.sendArm(cParams)
				d.sleepThink()
			}
		}
		// No-session arm.
		nsParams, _ := buildSendParams(req, nil)
		rec.NoSession = d.sendArmPair(nsParams, rec.PairID, "control-anon", "no-session", "")
		// Admin arm (only when an admin session is supplied).
		if d.SessionAdmin != nil {
			adminParams, adminNote := buildSendParams(req, d.SessionAdmin)
			if adminNote != "" {
				rec.Admin = &ArmResult{Error: adminNote}
				rec.Notes = append(rec.Notes, adminNote)
			} else {
				d.sleepThink()
				rec.Admin = d.sendArm(adminParams)
			}
		}
		// Harvest objects from the baseline body (owner A)
		// + the recorded request.
		pool = append(pool, HarvestFromRequest(req)...)
		if rec.Baseline != nil && rec.Baseline.Body != "" {
			pool = append(pool, HarvestFromText(rec.Baseline.Body, req.ID, d.AccountA, req.Ts.Format("2006-01-02T15:04:05Z07:00"))...)
		}
		// Verdict.
		if d.SessionB == nil {
			rec.Verdict = "needs-review"
			rec.Notes = append(rec.Notes, "no account-B session — single-account run, BOLA verdict cannot be decided")
		} else {
			baselineIDs := HarvestFromText(rec.Baseline.Body, req.ID, d.AccountA, "")
			var otherIDs []string
			for _, o := range baselineIDs {
				otherIDs = append(otherIDs, o.ID)
			}
			otherPresent := false
			if rec.AccountB != nil {
				for _, id := range otherIDs {
					if id != "" && strings.Contains(rec.AccountB.Body, id) {
						otherPresent = true
						rec.ObjectIDs = append(rec.ObjectIDs, id)
					}
				}
			}
			rec.Similarity = Similarity(rec.Baseline.Body, rec.AccountB.Body)
			rec.Verdict = VerdictFor(rec.Baseline, rec.AccountB, otherPresent)
			if rec.Verdict == "bypassed" {
				rec.Notes = append(rec.Notes, "candidate, not a finding — confirm by hand (replay in Repeater, read the data, confirm it is the other account's)")
			}
		}
		sum.VerdictCounts[rec.Verdict]++
		if rec.Verdict == "bypassed" || rec.Verdict == "needs-review" {
			d.emit(events.AuthzCandidate(rec.Method+" "+rec.Path, []string{d.AccountA, d.AccountB}, rec.Verdict, "replay/authz-"+runID+".json:"+rec.RequestID))
		}
		records = append(records, rec)

		// Harvested-object substitution + JWT (approve-gated).
		if d.Approved {
			records = append(records, d.runEnumeration(req, rec.Baseline, baseParams, pool)...)
			jwtRecs, warned, jwtRun, jwtCand := d.runJWT(req, rec.Baseline, baseParams, jwtWarned)
			jwtWarned = warned
			sum.JWTCasesRun += jwtRun
			sum.JWTCandidates += jwtCand
			records = append(records, jwtRecs...)
		}
	}
	sum.RequestsReplayed = len(replay)
	pool = DedupObjects(pool)
	// Wave4-C staged swap matrix: every arm (A/B/C/admin/anon)
	// x every replayed request x method variants, object-swap
	// and cross cells, journalled for resume. Stage-1 results
	// already sent above are seeded, never re-sent.
	if swapSum, swapCells := d.runSwapMatrix(runDir, runID, replay, records, pool); swapSum != nil {
		sum.Swap = swapSum
		for i := range swapCells {
			c := swapCells[i]
			records = append(records, &Record{
				Kind: "swap-cell", RequestID: c.TemplateID, Method: c.Method,
				URL: c.URL, Verdict: c.Verdict, Cell: &c,
				Notes: []string{c.Reason},
			})
		}
	}
	sum.DistinctObjects = len(pool)

	// Distinct counts (dedup by method+path).
	bypassedEPs := map[string]bool{}
	reviewEPs := map[string]bool{}
	endpoints := map[string]bool{}
	for _, r := range records {
		if r.Kind != "swap" {
			continue
		}
		endpoints[r.Method+" "+r.Path] = true
		if r.Verdict == "bypassed" {
			bypassedEPs[r.Method+" "+r.Path] = true
		}
		if r.Verdict == "needs-review" {
			reviewEPs[r.Method+" "+r.Path] = true
		}
	}
	for _, req := range reqs {
		endpoints[req.Method+" "+req.Path] = true
	}
	sum.DistinctEndpoints = len(endpoints)
	sum.DistinctBypassed = len(bypassedEPs)
	sum.DistinctNeedsReview = len(reviewEPs)

	// Role matrix over every recorded endpoint.
	matrix := d.buildMatrix(reqs, records)
	sum.MatrixCounts = MatrixCounts(matrix)
	sum.ManualCases = []ManualTestCase{BuildKidX5UManualCase()}

	if err := d.writeOutputs(runDir, sum, records, pool, matrix); err != nil {
		return sum, err
	}
	return sum, nil
}

// HarvestOnly implements --objects (harvest-only mode): it
// scans the recorded requests for object IDs, writes
// objects.jsonl + summary.json/md, and sends nothing.
func HarvestOnly(runDir string) (*Summary, error) {
	reqs, err := loadRequests(runDir)
	if err != nil {
		return nil, err
	}
	sum := &Summary{
		RunID: filepath.Base(filepath.Clean(runDir)), RunDir: runDir,
		Limit: 0, ThinkTimeMs: DefaultThinkTimeMs, EnumBound: DefaultEnumBound,
		RequestsRecorded: len(reqs),
		VerdictCounts:    map[string]int{},
		DedupRules: map[string]string{
			"distinct objects": "distinct (kind, value) pairs in objects.jsonl",
		},
		Exclusions: NormalisationExclusions(),
	}
	sum.NotRunReason = "harvest-only mode — no replays run"
	var pool []HarvestedObject
	for _, req := range reqs {
		pool = append(pool, HarvestFromRequest(req)...)
	}
	pool = DedupObjects(pool)
	sum.DistinctObjects = len(pool)
	if err := WriteObjectsJSONL(filepath.Join(runDir, "objects.jsonl"), pool); err != nil {
		return sum, fmt.Errorf("authz: write objects.jsonl: %w", err)
	}
	sdata, err := json.MarshalIndent(sum, "", "  ")
	if err != nil {
		return sum, fmt.Errorf("authz: marshal summary: %w", err)
	}
	if err := writeFileAtomic(filepath.Join(runDir, "summary.json"), sdata); err != nil {
		return sum, fmt.Errorf("authz: write summary.json: %w", err)
	}
	if err := writeFileAtomic(filepath.Join(runDir, "summary.md"), []byte(summaryMarkdown(sum))); err != nil {
		return sum, fmt.Errorf("authz: write summary.md: %w", err)
	}
	return sum, nil
}

// one request (approve-gated, DESIGN §4.6). Each substitution
// is exactly one field (counted before send); anything else
// is refused. The substituted value is sent with account B's
// session (or A's when no B session exists).
func (d *Driver) runEnumeration(req *intercept.RecordedRequest, baseline *ArmResult, baseParams SendParams, pool []HarvestedObject) []*Record {
	if baseline == nil || baseline.Error != "" {
		return nil
	}
	subs := SubstitutionsForRequest(req, pool, d.EnumBound)
	// next20261222 own-object gate: registry-outside IDs
	// refused before send (enumeration band, code-level).
	subs, _ = FilterOwnSubstitutions(subs, RegistryFromHarvested(pool))
	// Numeric enumeration only in this arm: UUID/username
	// substitutions are one-field replays of the same shape
	// and ride the same path, but the enumeration bound caps
	// the numeric set; keep every substitution the engine
	// built, each sent once.
	var out []*Record
	sess := d.SessionB
	if sess == nil {
		sess = d.SessionA
	}
	for _, sub := range subs {
		mutParams, armNote := buildSendParams(req, sess)
		if armNote != "" {
			out = append(out, &Record{
				Kind: "enumeration", RequestID: req.ID, Method: req.Method,
				URL: req.URL, Path: req.Path, StateChanging: req.StateChanging,
				AuthRequired: req.AuthRequired,
				Mutation:     &sub.Mutation, Verdict: "error",
				Notes: []string{armNote},
			})
			continue
		}
		// Rebuild the mutated send from the SESSION send
		// params (not the baseline params): the substitution
		// applies to the URL/body, the session supplies auth.
		mutated := sub.Apply(mutParams)
		if CountSendDiffs(mutParams, mutated) != 1 {
			out = append(out, &Record{
				Kind: "enumeration", RequestID: req.ID, Method: req.Method,
				URL: req.URL, Path: req.Path, StateChanging: req.StateChanging,
				AuthRequired: req.AuthRequired,
				Mutation:     &sub.Mutation, Verdict: "error",
				Notes: []string{"substitution changed != 1 field — refused, nothing sent"},
			})
			continue
		}
		d.sleepThink()
		arm := d.sendArm(mutated)
		rec := &Record{
			Kind: "enumeration", RequestID: req.ID, Method: req.Method,
			URL: req.URL, Path: req.Path, StateChanging: req.StateChanging,
			AuthRequired: req.AuthRequired,
			Mutation:     &sub.Mutation, Baseline: baseline, AccountB: arm,
		}
		// Enumeration verdict: the substituted object is
		// someone else's when the server returns it (200 +
		// body carries the substituted ID, non-empty).
		switch {
		case arm.LoginRedirect:
			rec.Verdict = "stale-session"
		case arm.Error != "":
			rec.Verdict = "error"
		case arm.Status == 401 || arm.Status == 403 || arm.Status == 404:
			rec.Verdict = "enforced"
		case arm.Status == 200 && !IsEmptyBody(arm.Body) && strings.Contains(arm.Body, sub.Mutation.New):
			rec.Verdict = "bypassed"
			rec.ObjectIDs = []string{sub.Mutation.New}
			rec.Notes = append(rec.Notes, "candidate, not a finding — confirm by hand")
		case arm.Status == 200 && IsEmptyBody(arm.Body):
			rec.Verdict = "enforced"
			rec.Notes = append(rec.Notes, "200 with an empty body — status-only equality is not enough")
		default:
			rec.Verdict = "needs-review"
		}
		out = append(out, rec)
	}
	return out
}

// runJWT runs the JWT manipulation cases for one request
// (approve-gated, DESIGN §4.3). The bearer token comes from
// account A's session Authorization header. Each case is a
// one-field mutation of the Authorization header, sent with
// no cookies. Returns the records and whether the warning
// was printed (so it prints once per run).
func (d *Driver) runJWT(req *intercept.RecordedRequest, baseline *ArmResult, baseParams SendParams, warned bool) ([]*Record, bool, int, int) {
	if baseline == nil || baseline.Error != "" || d.SessionA == nil {
		return nil, warned, 0, 0
	}
	_, auth := SessionHeaders(d.SessionA, req.Host)
	token := BearerToken(auth)
	if token == "" || !IsJWT(token) {
		return nil, warned, 0, 0
	}
	cases, err := BuildJWTCases(token, req.Host, "")
	if err != nil || len(cases) == 0 {
		return nil, warned, 0, 0
	}
	if !warned {
		fmt.Println(JWTWarning)
		warned = true
	}
	var out []*Record
	jwtRun, jwtCand := 0, 0
	for _, c := range cases {
		p, _ := buildSendParams(req, nil)
		p.Headers["Authorization"] = "Bearer " + c.Token
		d.sleepThink()
		arm := d.sendArm(p)
		jwtRun++
		rec := &Record{
			Kind: "jwt", RequestID: req.ID, Method: req.Method,
			URL: req.URL, Path: req.Path, StateChanging: req.StateChanging,
			AuthRequired: req.AuthRequired,
			Mutation:     &intercept.Mutation{Kind: "header", Name: "Authorization", Old: "[REDACTED:auth]", New: "[REDACTED:auth]"},
			Baseline:     baseline, AccountB: arm,
		}
		notes := "JWT case " + c.Kind + ": " + c.Description
		switch {
		case arm.LoginRedirect:
			rec.Verdict = "stale-session"
		case arm.Error != "":
			rec.Verdict = "error"
		case arm.Status == 401 || arm.Status == 403:
			rec.Verdict = "enforced"
		case arm.Status == baseline.Status && Similarity(baseline.Body, arm.Body) >= SimilarityThreshold:
			rec.Verdict = "bypassed"
			rec.Notes = append(rec.Notes, notes+" — server accepted a forged token; candidate, not a finding, confirm by hand")
		default:
			rec.Verdict = "needs-review"
			rec.Notes = append(rec.Notes, notes)
		}
		if rec.Verdict == "bypassed" || rec.Verdict == "needs-review" {
			jwtCand++
			d.emit(events.AuthzCandidate(req.Method+" "+req.Path, []string{d.AccountA}, rec.Verdict+" (jwt:"+c.Kind+")", "replay/authz-*.json:"+req.ID))
		}
		out = append(out, rec)
	}
	return out, warned, jwtRun, jwtCand
}

// buildMatrix builds the Wave-1 role matrix over every
// recorded endpoint from the swap records.
func (d *Driver) buildMatrix(reqs []*intercept.RecordedRequest, records []*Record) RoleMatrix {
	byEP := map[string]*Record{}
	for _, r := range records {
		if r.Kind != "swap" {
			continue
		}
		byEP[r.Method+" "+r.Path] = r
	}
	eps := map[string]Endpoint{}
	for _, req := range reqs {
		eps[req.Method+" "+req.Path] = Endpoint{Method: req.Method, Path: req.Path}
	}
	var inputs []MatrixInput
	for _, ep := range eps {
		in := MatrixInput{Endpoint: ep, GuestStatus: -1, UserStatus: -1, AdminStatus: -1}
		if rec, ok := byEP[ep.Key()]; ok {
			if rec.NoSession != nil {
				in.GuestStatus = rec.NoSession.Status
			}
			if rec.Baseline != nil {
				in.UserStatus = rec.Baseline.Status
			}
			in.Bypassed = rec.Verdict == "bypassed"
			in.NeedsReview = rec.Verdict == "needs-review"
			if in.Bypassed || in.NeedsReview {
				in.ProofID = rec.RequestID
			}
			in.LeakedFields = rec.ObjectIDs
			if rec.Admin != nil {
				in.AdminMeasured = true
				in.AdminStatus = rec.Admin.Status
			}
		}
		inputs = append(inputs, in)
	}
	sort.Slice(inputs, func(i, j int) bool { return inputs[i].Endpoint.Key() < inputs[j].Endpoint.Key() })
	return BuildMatrix(inputs)
}

// writeOutputs writes every R2 output under the run dir and
// runs the LooksLikeSecret grep over them (excluding the 0600
// session files, which are checked for permissions, not
// content — DESIGN §2.4).
func (d *Driver) writeOutputs(runDir string, sum *Summary, records []*Record, pool []HarvestedObject, matrix RoleMatrix) error {
	if records == nil {
		records = []*Record{}
	}
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return fmt.Errorf("authz: marshal replay: %w", err)
	}
	replayPath := filepath.Join(runDir, "replay", "authz-"+sum.RunID+".json")
	if err := writeFileAtomic(replayPath, data); err != nil {
		return fmt.Errorf("authz: write %s: %w", replayPath, err)
	}
	if err := WriteObjectsJSONL(filepath.Join(runDir, "objects.jsonl"), pool); err != nil {
		return fmt.Errorf("authz: write objects.jsonl: %w", err)
	}
	mdata, err := json.MarshalIndent(matrix, "", "  ")
	if err != nil {
		return fmt.Errorf("authz: marshal matrix: %w", err)
	}
	if err := writeFileAtomic(filepath.Join(runDir, "role-matrix.json"), mdata); err != nil {
		return fmt.Errorf("authz: write role-matrix.json: %w", err)
	}
	if err := d.writeCandidates(runDir, sum, records); err != nil {
		return err
	}
	sdata, err := json.MarshalIndent(sum, "", "  ")
	if err != nil {
		return fmt.Errorf("authz: marshal summary: %w", err)
	}
	if err := writeFileAtomic(filepath.Join(runDir, "summary.json"), sdata); err != nil {
		return fmt.Errorf("authz: write summary.json: %w", err)
	}
	if err := writeFileAtomic(filepath.Join(runDir, "summary.md"), []byte(summaryMarkdown(sum))); err != nil {
		return fmt.Errorf("authz: write summary.md: %w", err)
	}
	// Secret grep over the outputs just written.
	for _, p := range []string{replayPath, filepath.Join(runDir, "objects.jsonl"), filepath.Join(runDir, "role-matrix.json"), filepath.Join(runDir, "authz-candidates.md"), filepath.Join(runDir, "summary.json"), filepath.Join(runDir, "summary.md")} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if core.LooksLikeSecret(string(b)) {
			sum.SecretHits++
		}
	}
	if sum.SecretHits > 0 {
		// Re-write the summaries with the true count.
		sdata, _ = json.MarshalIndent(sum, "", "  ")
		_ = writeFileAtomic(filepath.Join(runDir, "summary.json"), sdata)
		_ = writeFileAtomic(filepath.Join(runDir, "summary.md"), []byte(summaryMarkdown(sum)))
	}
	return nil
}

// writeCandidates writes authz-candidates.md: candidates ONLY
// (bypassed + needs-review), each with the A/B request pair,
// both full redacted responses, the object ID each response
// carried, both accounts' roles, and the manual confirmation
// step still owed. A candidate is NOT a finding.
func (d *Driver) writeCandidates(runDir string, sum *Summary, records []*Record) error {
	var b strings.Builder
	b.WriteString("# Authz candidates\n\n")
	b.WriteString("Candidates ONLY (`bypassed` + `needs-review`). A candidate is NOT a finding: each one needs the manual confirmation step (replay by hand, read the data, confirm it is the other account's). Accounts: A = " + d.AccountA + ", B = " + d.AccountB + ".\n\n")
	n := 0
	for _, r := range records {
		if r.Verdict != "bypassed" && r.Verdict != "needs-review" {
			continue
		}
		n++
		fmt.Fprintf(&b, "## %d. %s %s — %s\n\n", n, r.Method, r.Path, r.Verdict)
		fmt.Fprintf(&b, "- Kind: %s; request: %s; accounts: A (%s, baseline) / B (%s)\n", r.Kind, r.RequestID, d.AccountA, d.AccountB)
		if r.Mutation != nil {
			fmt.Fprintf(&b, "- Mutation: %s %s (old/new redacted)\n", r.Mutation.Kind, r.Mutation.Name)
		}
		if len(r.ObjectIDs) > 0 {
			fmt.Fprintf(&b, "- Object IDs in the B response: %s\n", strings.Join(r.ObjectIDs, ", "))
		}
		if r.Baseline != nil {
			fmt.Fprintf(&b, "- Baseline (A) status: %d; B status: %d; similarity: %.3f\n", r.Baseline.Status, statusOf(r.AccountB), r.Similarity)
			fmt.Fprintf(&b, "\n### Baseline (A) response (redacted)\n\n```\n%s\n```\n", r.Baseline.Body)
		}
		if r.AccountB != nil {
			fmt.Fprintf(&b, "\n### Account-B response (redacted)\n\n```\n%s\n```\n", r.AccountB.Body)
		}
		for _, note := range r.Notes {
			fmt.Fprintf(&b, "- Note: %s\n", note)
		}
		b.WriteString("\n**Confirmation still owed:** replay both requests by hand (Repeater), read the data, confirm the B response carries account A's object. Do not file on this candidate alone.\n\n")
	}
	if n == 0 {
		b.WriteString("No candidates in this run.\n")
	}
	return writeFileAtomic(filepath.Join(runDir, "authz-candidates.md"), []byte(b.String()))
}

func statusOf(a *ArmResult) int {
	if a == nil {
		return 0
	}
	return a.Status
}

func summaryMarkdown(sum *Summary) string {
	var b strings.Builder
	b.WriteString("# Authz summary\n\n")
	fmt.Fprintf(&b, "Run: %s (dir %s)\n\n", sum.RunID, sum.RunDir)
	if sum.AuthzNotRun {
		fmt.Fprintf(&b, "Authz NOT run: %s\n\n", sum.NotRunReason)
	}
	fmt.Fprintf(&b, "- Sessions loaded: %d (%s)\n", sum.SessionsLoaded, strings.Join(sum.Accounts, ", "))
	fmt.Fprintf(&b, "- Requests recorded: %d; replayed: %d; skipped by --limit %d (limit %d)\n", sum.RequestsRecorded, sum.RequestsReplayed, sum.RequestsSkippedLimit, sum.Limit)
	fmt.Fprintf(&b, "- Think-time: %d ms; enum bound: %d; refused (needs --approve): %d\n", sum.ThinkTimeMs, sum.EnumBound, sum.Refused)
	fmt.Fprintf(&b, "- Distinct endpoints: %d; distinct bypassed: %d; distinct needs-review: %d; distinct objects: %d\n", sum.DistinctEndpoints, sum.DistinctBypassed, sum.DistinctNeedsReview, sum.DistinctObjects)
	fmt.Fprintf(&b, "- Verdicts: %v\n", sum.VerdictCounts)
	fmt.Fprintf(&b, "- Matrix cells: %v\n", sum.MatrixCounts)
	fmt.Fprintf(&b, "- JWT cases run: %d; JWT candidates: %d\n", sum.JWTCasesRun, sum.JWTCandidates)
	fmt.Fprintf(&b, "- Secret hits in outputs: %d\n", sum.SecretHits)
	b.WriteString("\n## Dedup rules\n\n")
	keys := make([]string, 0, len(sum.DedupRules))
	for k := range sum.DedupRules {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&b, "- %s: %s\n", k, sum.DedupRules[k])
	}
	b.WriteString("\n## Normalisation exclusions (stripped before comparison)\n\n")
	for _, e := range sum.Exclusions {
		fmt.Fprintf(&b, "- %s\n", e)
	}
	return b.String()
}
