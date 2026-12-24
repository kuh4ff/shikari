package flow

// send.go — the R3 sequence driver + per-request session
// send (DECISIONS.md PQ-6).
//
// R2's Driver.Run is a whole-run driver and there is NO
// exported per-request swap primitive in R2 — that gap is
// why this file exists. It is built from R2's EXPORTED
// primitives only: authz.LoadSessionFile / SessionHeaders /
// NormalizeBody / Similarity / VerdictFor /
// HarvestFromRequest / EnumerateNumeric, plus
// core.Client.DoRaw (the ONLY send path, DESIGN §0). The
// send construction mirrors R2's unexported sendArm
// (authz.go ~line 430) line-for-line in behaviour:
// recorded request + session headers swapped in, DoRaw with
// scope guard + Approved flag, fixed think-time (R2's
// DefaultThinkTimeMs = 1500, owned by R2 — passed through,
// never redefined here).
//
// Repeater.Replay is NOT the send path for R3 sequences
// (exactly-one-mutation invariant + same-session only);
// ReplayBatch is NOT a sequence runner. The one-field
// Mutation invariant still applies to every VALUE
// manipulation (via intercept.Mutation +
// authz.CountSendDiffs, as in R2's objects.go).
//
// Known debt (PQ-6): a shared send helper is a job for R4
// to factor out if a third phase needs it; R3 does not
// modify core/authz/ (R2 API frozen).

import (
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/authz"
	"shikari/core/events"
	"shikari/core/intercept"
)

// MaxDeviationTests is the per-run volume cap (PQ-12):
// at most 100 deviation tests per run, longest flows
// first (operator-selected flows first when --flows is
// given). The count and the cap are stated in
// summary.json/summary.md.
const MaxDeviationTests = 100

// Sender is the per-request session send (PQ-6). Sent
// counts DoRaw calls made (a driver-level refusal before
// DoRaw does not increment it — but a DoRaw approval-gate
// refusal happens inside DoRaw, before any byte is sent).
type Sender struct {
	Client    *core.Client
	Approved  bool
	ThinkTime time.Duration // R2's DefaultThinkTimeMs passed through
	Emit      func(events.Event)
	Sent      int
}

// SleepThink applies the fixed think-time pause between
// sends (R2 Gap 3 semantics: fixed, not random 1-3s).
func (s *Sender) SleepThink() {
	if s.ThinkTime > 0 {
		time.Sleep(s.ThinkTime)
	}
}

// BuildSendParams builds the send for one request with one
// session swapped in — mirroring R2's buildSendParams
// (authz.go): only Content-Type is carried over from the
// recorded headers (recorded values are redacted — anything
// else would send a "[REDACTED:...]" placeholder); a
// request whose URL or body still carries a redacted
// placeholder is refused with a note. A nil session means
// the no-session send.
func BuildSendParams(req *intercept.RecordedRequest, sf *intercept.SessionFile) (authz.SendParams, string) {
	p := authz.SendParams{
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
		cookies, auth := authz.SessionHeaders(sf, req.Host)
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
	}
	return p, ""
}

// isLoginPath reports whether a request URL targets a login
// endpoint (a "login" path segment). R1's stale predicate
// (intercept.IsStaleSession) treats a FinalURL ending in
// /login as a redirect-to-login — true for any other
// request, but a request TO a login endpoint ends there by
// construction: the FinalURL IS the login path even when no
// redirect happened. For such requests only a 401/403 (or a
// 3xx Location: ...login) is stale. Without this exception
// every recorded login replay — including the refresh macro
// itself — is flagged stale, and the refresh rule fires on
// a healthy login.
func isLoginPath(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	return strings.Contains(strings.ToLower(u.Path), "login")
}

// SendParams sends pre-built send params (a mutated
// send, or any send not built from a recorded request)
// and returns both the redacted arm result and the raw
// client result.
func (s *Sender) SendParams(p authz.SendParams, arm string) (*authz.ArmResult, *core.Result) {
	ct := p.Headers["Content-Type"]
	res, err := s.Client.DoRaw(p.Method, p.URL, p.Headers, p.Body, ct, s.Approved)
	s.Sent++
	if err != nil {
		return &authz.ArmResult{Arm: arm, Status: 0, Error: core.Redact(err.Error())}, nil
	}
	stale := intercept.IsStaleSession(res)
	if isLoginPath(p.URL) {
		// The request itself is a login: the FinalURL
		// conjunct of R1's predicate cannot fire (the
		// FinalURL is the login path by construction).
		// Only a failed login (401/403) or a 3xx back to
		// /login is stale.
		stale = res.Status == 401 || res.Status == 403 ||
			(res.Status >= 300 && res.Status < 400 && strings.Contains(strings.ToLower(res.Headers.Get("Location")), "login"))
	}
	armRes := &authz.ArmResult{
		Arm:        arm,
		Status:     res.Status,
		BodyLength: res.BodyLength,
		Body:       res.Body,
		Stale:      stale,
		DurationMs: res.Duration.Milliseconds(),
	}
	// Login-redirect detection (the R1 stale predicate's
	// redirect conjuncts, recorded separately — same rule as
	// R2's sendArm). The FinalURL conjunct does not fire for
	// a request to a login endpoint (see isLoginPath).
	if res.Status >= 300 && res.Status < 400 {
		if loc := res.Headers.Get("Location"); loc != "" && strings.Contains(strings.ToLower(loc), "login") {
			armRes.LoginRedirect = true
		}
	}
	if res.FinalURL != "" && !isLoginPath(p.URL) {
		if u, err := url.Parse(res.FinalURL); err == nil && strings.Contains(strings.ToLower(u.Path), "login") {
			armRes.LoginRedirect = true
		}
	}
	return armRes, res
}

// SendRaw sends one recorded request with one session and
// returns both the redacted arm result and the raw client
// result (the raw result is needed only for Set-Cookie
// capture after a refresh-macro login; callers that do not
// need it use Send).
func (s *Sender) SendRaw(req *intercept.RecordedRequest, sf *intercept.SessionFile, arm string) (*authz.ArmResult, *core.Result) {
	params, note := BuildSendParams(req, sf)
	if note != "" {
		return &authz.ArmResult{Arm: arm, Error: note}, nil
	}
	return s.SendParams(params, arm)
}

// Send sends one recorded request with one session.
func (s *Sender) Send(req *intercept.RecordedRequest, sf *intercept.SessionFile, arm string) *authz.ArmResult {
	armRes, _ := s.SendRaw(req, sf, arm)
	return armRes
}

// SendSequence sends a list of recorded requests in order
// with one session, with the fixed think-time between
// sends. It returns one ArmResult per request, in order.
func (s *Sender) SendSequence(reqs []*intercept.RecordedRequest, sf *intercept.SessionFile, arm string) []*authz.ArmResult {
	var out []*authz.ArmResult
	for i, req := range reqs {
		if i > 0 {
			s.SleepThink()
		}
		out = append(out, s.Send(req, sf, arm))
	}
	return out
}

// TestRecord is one deviation-test row of
// replay/flow-<run-id>.json (DESIGN §5.4).
type TestRecord struct {
	FlowID        string              `json:"flow_id"`
	Kind          string              `json:"kind"` // skip | order | replay | lifecycle | value
	StepRequestID string              `json:"step_request_id"`
	StepIndex     int                 `json:"step_index,omitempty"`
	Baseline      *authz.ArmResult    `json:"baseline,omitempty"`
	Mutant        *authz.ArmResult    `json:"mutant,omitempty"`
	Mutation      *intercept.Mutation `json:"mutation,omitempty"`
	Similarity    float64             `json:"similarity,omitempty"`
	Verdict       string              `json:"verdict"`
	Notes         []string            `json:"notes,omitempty"`
}

// Summary is summary.json/summary.md: counts with the
// dedup rule stated for every count (DESIGN §2.1).
type Summary struct {
	RunID              string            `json:"run_id"`
	RunDir             string            `json:"run_dir"`
	FlowsLearned       int               `json:"flows_learned"`
	FlowsDeclared      int               `json:"flows_declared"`
	FlowsTotal         int               `json:"flows_total"`
	DeviationTestsRun  int               `json:"deviation_tests_run"`
	DeviationTestsCap  int               `json:"deviation_tests_cap"`
	TestsSkippedByCap  int               `json:"tests_skipped_by_cap"`
	Refused            int               `json:"refused_needs_approve"`
	VerdictCounts      map[string]int    `json:"verdict_counts"`
	DistinctCandidates int               `json:"distinct_candidates"`
	CandidatesByKind   map[string]int    `json:"candidates_by_kind"`
	PaymentLearnOnly   int               `json:"payment_flows_learn_only"`
	SessionsLoaded     int               `json:"sessions_loaded"`
	Accounts           []string          `json:"accounts"`
	ThinkTimeMs        int               `json:"think_time_ms"`
	SecretHits         int               `json:"secret_hits_in_outputs"`
	DedupRules         map[string]string `json:"dedup_rules"`
	Exclusions         []string          `json:"normalisation_exclusions"`
	NotRunReason       string            `json:"not_run_reason,omitempty"`
}

// Engine is the R3 run-dir driver: learn (or declare)
// flows, run the bounded deviation tests, write every
// output (DESIGN §5.4).
type Engine struct {
	Client        *core.Client
	RunDir        string
	RunID         string
	Approved      bool
	ThinkTimeMs   int // R2-owned default; 0 means DefaultThinkTimeMs
	AccountA      string
	AccountB      string
	AccountC      string                 // wave4 integrator: third peer (optional)
	SessionA      *intercept.SessionFile // explicit override, optional
	SessionB      *intercept.SessionFile // explicit override, optional
	SessionC      *intercept.SessionFile // explicit override, optional
	FlowsFilePath string
	Emit          func(events.Event)
	Cap           int // 0 = MaxDeviationTests
}

func (e *Engine) emit(ev events.Event) {
	if e.Emit != nil {
		e.Emit(ev)
	}
}

func (e *Engine) cap() int {
	if e.Cap > 0 {
		return e.Cap
	}
	return MaxDeviationTests
}

func (e *Engine) thinkTime() time.Duration {
	ms := e.ThinkTimeMs
	if ms == 0 {
		ms = authz.DefaultThinkTimeMs
	}
	return time.Duration(ms) * time.Millisecond
}

// runner holds the per-run mutable state shared by the
// test kinds: the sender, the working sessions (the
// macro may refresh cookies in the in-memory copy only —
// the 0600 file on disk is never rewritten), the macro,
// and the test budget.
type runner struct {
	e        *Engine
	sender   *Sender
	byID     map[string]*intercept.RecordedRequest
	sessionA *intercept.SessionFile
	sessionB *intercept.SessionFile
	sessionC *intercept.SessionFile
	macro    *RefreshMacro
	fr       *flowRefresh // per-flow refresh state (macro once per flow)
	records  []*TestRecord
	testsRun int
	skipped  int
	refused  int
}

func (r *runner) budgetLeft() bool {
	return r.testsRun < r.e.cap()
}

// needsApprove reports whether a deviation test touching
// req needs --approve: any non-GET/HEAD send (DESIGN
// §5.5). Learning + GET-step replays need none.
func needsApprove(req *intercept.RecordedRequest) bool {
	return req.Method != "GET" && req.Method != "HEAD"
}

// refuse records a deviation test refused for lack of
// --approve with ZERO requests sent (the refusal happens
// before any send — asserted by T12 via the fixture's
// request counter).
func (r *runner) refuse(flowID, kind, stepID string, stepIndex int) {
	r.refused++
	r.records = append(r.records, &TestRecord{
		FlowID: flowID, Kind: kind, StepRequestID: stepID, StepIndex: stepIndex,
		Verdict: "error",
		Notes:   []string{"state-changing deviation test needs --approve (refused, nothing sent)"},
	})
}

// sendStep sends one step with the refresh rule (DESIGN
// §5.3): on stale-session, run the operator-marked macro
// ONCE per flow, retry the step exactly once, then stop.
// r.fr is the per-flow refresh state, set by runFlowTests.
// The returned bool reports whether a refresh happened for
// this step.
func (r *runner) sendStep(req *intercept.RecordedRequest, sf **intercept.SessionFile, arm string) (*authz.ArmResult, bool) {
	res := r.sender.Send(req, *sf, arm)
	fr := r.fr
	if !res.Stale || r.macro == nil || fr == nil || fr.refreshed {
		return res, false
	}
	if !r.e.Approved {
		// The macro performs a login as the user's own test
		// account: covered by the same --approve, never
		// run without it.
		return res, false
	}
	// One refresh per flow, then exactly one retry.
	fr.refreshed = true
	fr.refreshes++
	updated, ok, reason := RunMacro(r.sender, r.macro, r.byID, *sf)
	if !ok {
		fr.macroNote = reason
		return res, false
	}
	if updated != nil {
		*sf = updated
	}
	r.sender.SleepThink()
	fr.retries++
	return r.sender.Send(req, *sf, arm+"-retry"), true
}

// freshSession returns a session that never performed the
// flow. The refresh macro is preferred when marked (each
// call logs in fresh, so each test gets clean state); else
// account B's session (which never performed the flow in
// the recorded traffic — but note it is REUSED across the
// tests of one flow, so its state accumulates across them;
// see runSkipTests). Nil when neither exists.
func (r *runner) freshSession() *intercept.SessionFile {
	if r.macro != nil && r.e.Approved {
		if updated, ok, _ := RunMacro(r.sender, r.macro, r.byID, nil); ok {
			return updated
		}
	}
	// Wave4: account C is the cleanest fresh arm when present
	// (B may carry recorded-flow state); B remains the fallback.
	if r.sessionC != nil {
		return r.sessionC
	}
	if r.sessionB != nil {
		return r.sessionB
	}
	return nil
}

// Run executes the R3 engine over a run dir and writes
// every output (DESIGN §5.4). runID names the replay file
// (replay/flow-<run-id>.json).
func (e *Engine) Run() (*Summary, error) {
	sum := &Summary{
		RunID: e.RunID, RunDir: e.RunDir,
		DeviationTestsCap: e.cap(), ThinkTimeMs: int(e.thinkTime() / time.Millisecond),
		VerdictCounts:    map[string]int{},
		CandidatesByKind: map[string]int{},
		DedupRules: map[string]string{
			"distinct flows":      "distinct (session, boundary) groups in flows.json; declared flows are distinct flow_id values",
			"distinct candidates": "distinct (flow_id, kind, step_request_id) triples with a candidate verdict",
			"deviation tests run": "one record per deviation test in replay/flow-<run-id>.json; refused (needs --approve) rows are recorded, not run",
			"verdict counts":      "one count per deviation-test record, by verdict",
		},
		Exclusions: authz.NormalisationExclusions(),
	}
	reqs, err := LoadRequests(e.RunDir)
	if err != nil {
		return sum, err
	}
	byID := ByID(reqs)

	// Sessions: R1 proxy session files ONLY (PQ-7 / R2
	// Gap 1). Missing files are never faked.
	r := &runner{e: e, byID: byID}
	sender := &Sender{Client: e.Client, Approved: e.Approved, ThinkTime: e.thinkTime(), Emit: e.Emit}
	r.sender = sender
	if e.SessionA != nil {
		r.sessionA = e.SessionA
	} else if e.AccountA != "" {
		if sf, err := authz.LoadSessionFile(filepath.Join(e.RunDir, "sessions", e.AccountA+".json")); err == nil {
			r.sessionA = sf
		}
	}
	if e.SessionB != nil {
		r.sessionB = e.SessionB
	} else if e.AccountB != "" {
		if sf, err := authz.LoadSessionFile(filepath.Join(e.RunDir, "sessions", e.AccountB+".json")); err == nil {
			r.sessionB = sf
		}
	}
	if e.SessionC != nil {
		r.sessionC = e.SessionC
	} else if e.AccountC != "" {
		if sf, err := authz.LoadSessionFile(filepath.Join(e.RunDir, "sessions", e.AccountC+".json")); err == nil {
			r.sessionC = sf
		}
	}
	if r.sessionA == nil && r.sessionB == nil {
		accounts, _ := authz.ResolveSessionAccounts(e.RunDir)
		if len(accounts) > 0 {
			if sf, err := authz.LoadSessionFile(filepath.Join(e.RunDir, "sessions", accounts[0]+".json")); err == nil {
				r.sessionA = sf
				e.AccountA = accounts[0]
			}
		}
		if len(accounts) > 1 {
			if sf, err := authz.LoadSessionFile(filepath.Join(e.RunDir, "sessions", accounts[1]+".json")); err == nil {
				r.sessionB = sf
				e.AccountB = accounts[1]
			}
		}
	}
	for _, sf := range []*intercept.SessionFile{r.sessionA, r.sessionB, r.sessionC} {
		if sf != nil {
			sum.SessionsLoaded++
			sum.Accounts = append(sum.Accounts, sf.Account)
		}
	}
	// The macro refresh mutates cookies in the in-memory
	// session copy only — clone so the operator's loaded
	// session is never mutated in place.
	if r.sessionA != nil {
		r.sessionA = CloneSessionFile(r.sessionA)
	}
	if r.sessionB != nil {
		r.sessionB = CloneSessionFile(r.sessionB)
	}
	if r.sessionC != nil {
		r.sessionC = CloneSessionFile(r.sessionC)
	}
	// Refresh macro (operator-marked only, never
	// auto-discovered).
	if macro, err := LoadRefreshMacro(e.RunDir); err == nil && macro != nil {
		r.macro = macro
	}

	// Flows: declared take precedence over learned.
	var flows []Flow
	var declared *FlowsFile
	if e.FlowsFilePath != "" {
		data, err := os.ReadFile(e.FlowsFilePath)
		if err != nil {
			return sum, fmt.Errorf("flow: read --flows file: %w", err)
		}
		declared, err = ParseFlowsFile(data)
		if err != nil {
			return sum, err
		}
		flows, err = BuildDeclaredFlows(reqs, declared.Flows)
		if err != nil {
			return sum, err
		}
		sum.FlowsDeclared = len(flows)
	} else {
		flows = LearnFlows(reqs, nil)
		sum.FlowsLearned = len(flows)
	}
	sum.FlowsTotal = len(flows)
	if err := WriteFlowsJSON(filepath.Join(e.RunDir, "flows.json"), flows); err != nil {
		return sum, err
	}

	// Test order (PQ-12): operator-selected flows first
	// (declared, in file order), then longest first.
	ordered := make([]Flow, len(flows))
	copy(ordered, flows)
	sort.SliceStable(ordered, func(i, j int) bool {
		di, dj := ordered[i].LearnedFrom == "declared", ordered[j].LearnedFrom == "declared"
		if di != dj {
			return di
		}
		return len(ordered[i].Steps) > len(ordered[j].Steps)
	})
	allowList := map[string]bool{}
	if declared != nil {
		for _, id := range declared.PaymentAllowList {
			allowList[id] = true
		}
	}
	for _, flow := range ordered {
		if IsPaymentFlow(flow, byID) && !allowList[flow.FlowID] {
			// Payment flows are learn-only by default
			// (T11): learned and reported, never
			// deviation-tested.
			sum.PaymentLearnOnly++
			continue
		}
		r.runFlowTests(flow)
	}
	sum.DeviationTestsRun = r.testsRun
	sum.TestsSkippedByCap = r.skipped
	sum.Refused = r.refused
	for _, rec := range r.records {
		sum.VerdictCounts[rec.Verdict]++
		if isCandidateVerdict(rec.Verdict) {
			sum.CandidatesByKind[rec.Kind]++
		}
	}
	candSet := map[string]bool{}
	for _, rec := range r.records {
		if isCandidateVerdict(rec.Verdict) {
			candSet[rec.FlowID+"|"+rec.Kind+"|"+rec.StepRequestID] = true
		}
	}
	sum.DistinctCandidates = len(candSet)
	if sum.SessionsLoaded == 0 && sum.DeviationTestsRun == 0 && len(flows) > 0 {
		sum.NotRunReason = "sessions: 0, deviation tests not run — no account session file (runs/<run-dir>/sessions/<account>.json); capture with `shikari proxy --account <name>` or import with `shikari idor --run-dir <dir> --import-session --account <name> --from <file>`"
	}
	if err := r.writeOutputs(sum); err != nil {
		return sum, err
	}
	return sum, nil
}

// runFlowTests runs every deviation-test kind for one
// flow, in kind order, respecting the volume cap. The
// per-flow refresh state is fresh for each flow: the macro
// runs at most once per flow.
func (r *runner) runFlowTests(flow Flow) {
	r.fr = &flowRefresh{}
	if len(flow.Steps) < 2 && flow.LearnedFrom == "traffic" {
		// A 1-step flow has no sequence to deviate from;
		// value tests still apply to its single step.
		r.runValueTests(flow)
		return
	}
	r.runSkipTests(flow)
	r.runOrderTests(flow)
	r.runLifecycleTests(flow)
	r.runValueTests(flow)
}

// isCandidateVerdict reports whether a verdict names a
// flow-abuse candidate (not a pass, not an error).
func isCandidateVerdict(v string) bool {
	switch v {
	case "skip-bypassed", "order-accepted", "replay-succeeded", "resurrection", "revoke-bypassed", "value-persisted":
		return true
	}
	return false
}

func writeFileAtomic(path string, data []byte) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return err
	}
	return os.WriteFile(path, data, 0o644)
}

// writeOutputs writes every R3 output under the run dir
// and runs the LooksLikeSecret grep over them (excluding
// the 0600 session files, checked for permissions not
// content — DESIGN §2.4).
func (r *runner) writeOutputs(sum *Summary) error {
	records := r.records
	if records == nil {
		records = []*TestRecord{}
	}
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return fmt.Errorf("flow: marshal replay: %w", err)
	}
	replayPath := filepath.Join(r.e.RunDir, "replay", "flow-"+sum.RunID+".json")
	if err := writeFileAtomic(replayPath, data); err != nil {
		return fmt.Errorf("flow: write %s: %w", replayPath, err)
	}
	if err := r.writeCandidates(sum); err != nil {
		return err
	}
	sdata, err := json.MarshalIndent(sum, "", "  ")
	if err != nil {
		return fmt.Errorf("flow: marshal summary: %w", err)
	}
	if err := writeFileAtomic(filepath.Join(r.e.RunDir, "summary.json"), sdata); err != nil {
		return fmt.Errorf("flow: write summary.json: %w", err)
	}
	if err := writeFileAtomic(filepath.Join(r.e.RunDir, "summary.md"), []byte(summaryMarkdown(sum))); err != nil {
		return fmt.Errorf("flow: write summary.md: %w", err)
	}
	// Secret grep over the outputs just written.
	for _, p := range []string{replayPath, filepath.Join(r.e.RunDir, "flows.json"), filepath.Join(r.e.RunDir, "flow-candidates.md"), filepath.Join(r.e.RunDir, "summary.json"), filepath.Join(r.e.RunDir, "summary.md")} {
		b, err := os.ReadFile(p)
		if err != nil {
			continue
		}
		if core.LooksLikeSecret(string(b)) {
			sum.SecretHits++
		}
	}
	if sum.SecretHits > 0 {
		sdata, _ = json.MarshalIndent(sum, "", "  ")
		_ = writeFileAtomic(filepath.Join(r.e.RunDir, "summary.json"), sdata)
		_ = writeFileAtomic(filepath.Join(r.e.RunDir, "summary.md"), []byte(summaryMarkdown(sum)))
	}
	return nil
}

// writeCandidates writes flow-candidates.md: candidates
// ONLY, each with the full step sequence, the
// skipped/violated precondition, and both responses. A
// candidate is NOT a finding.
func (r *runner) writeCandidates(sum *Summary) error {
	var b strings.Builder
	b.WriteString("# Flow candidates\n\n")
	b.WriteString("Candidates ONLY (`skip-bypassed`, `order-accepted`, `replay-succeeded`, `resurrection`, `revoke-bypassed`, `value-persisted`). A candidate is NOT a finding: each one needs the manual confirmation step (replay by hand, confirm the business rule exists). A deviation from a learned flow is a candidate, never a verdict, because the learned \"normal\" may itself be an incomplete observation.\n\n")
	n := 0
	for _, rec := range r.records {
		if !isCandidateVerdict(rec.Verdict) {
			continue
		}
		n++
		fmt.Fprintf(&b, "## %d. %s — %s (flow %s, step %s)\n\n", n, rec.Kind, rec.Verdict, rec.FlowID, rec.StepRequestID)
		if rec.Mutation != nil {
			fmt.Fprintf(&b, "- Mutation: %s %s (old/new redacted)\n", rec.Mutation.Kind, rec.Mutation.Name)
		}
		if rec.Baseline != nil {
			fmt.Fprintf(&b, "- Baseline status: %d; mutant status: %d; similarity: %.3f\n", rec.Baseline.Status, statusOf(rec.Mutant), rec.Similarity)
			fmt.Fprintf(&b, "\n### Baseline response (redacted)\n\n```\n%s\n```\n", rec.Baseline.Body)
		}
		if rec.Mutant != nil {
			fmt.Fprintf(&b, "\n### Mutant response (redacted)\n\n```\n%s\n```\n", rec.Mutant.Body)
		}
		for _, note := range rec.Notes {
			fmt.Fprintf(&b, "- Note: %s\n", note)
		}
		b.WriteString("\n**Confirmation still owed:** replay both requests by hand, confirm the business rule the deviation breaks. Do not file on this candidate alone.\n\n")
		// Emit the flow_deviation event per candidate
		// (DESIGN §2.5) — never per replay row.
		r.e.emit(events.FlowDeviation(rec.FlowID, rec.Kind, rec.Verdict, "replay/flow-"+sum.RunID+".json:"+rec.StepRequestID))
	}
	if n == 0 {
		b.WriteString("No candidates in this run.\n")
	}
	return writeFileAtomic(filepath.Join(r.e.RunDir, "flow-candidates.md"), []byte(b.String()))
}

func statusOf(a *authz.ArmResult) int {
	if a == nil {
		return 0
	}
	return a.Status
}

func summaryMarkdown(sum *Summary) string {
	var b strings.Builder
	b.WriteString("# Flow summary\n\n")
	fmt.Fprintf(&b, "Run: %s (dir %s)\n\n", sum.RunID, sum.RunDir)
	if sum.NotRunReason != "" {
		fmt.Fprintf(&b, "Deviation tests NOT run: %s\n\n", sum.NotRunReason)
	}
	fmt.Fprintf(&b, "- Flows: %d total (%d learned, %d declared)\n", sum.FlowsTotal, sum.FlowsLearned, sum.FlowsDeclared)
	fmt.Fprintf(&b, "- Deviation tests run: %d (cap %d; skipped by cap: %d); refused (needs --approve): %d\n", sum.DeviationTestsRun, sum.DeviationTestsCap, sum.TestsSkippedByCap, sum.Refused)
	fmt.Fprintf(&b, "- Payment flows learn-only (not deviation-tested): %d\n", sum.PaymentLearnOnly)
	fmt.Fprintf(&b, "- Distinct candidates: %d %v\n", sum.DistinctCandidates, sum.CandidatesByKind)
	fmt.Fprintf(&b, "- Verdicts: %v\n", sum.VerdictCounts)
	fmt.Fprintf(&b, "- Sessions loaded: %d (%s); think-time: %d ms\n", sum.SessionsLoaded, strings.Join(sum.Accounts, ", "), sum.ThinkTimeMs)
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
