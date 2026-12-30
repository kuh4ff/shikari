package race

// race.go — the R5 race engine (DESIGN.md §7).
//
// Target list = R1 ∩ R3: a request is raceable only when it
// is BOTH a recorded request (R1 requests.jsonl) AND a step
// in a learned flow (R3 flows.json). A request that was
// recorded but never placed in a flow has no sequence
// context (no lifecycle, no value, no refresh) — racing it
// blind is payload-cannon thinking. flows.json absent
// means: run `shikari flow --learn` first.
//
// Order of checks (all before any send): approve gate,
// target resolution (R1∩R3), session resolution, payment
// allow-list gate, scope guard (per request + state URL),
// redaction refusal (via flow.BuildSendParams). A refusal
// at any step sends ZERO requests — the engine reports
// "not run" with the reason instead of a verdict.
//
// Evidence: races.jsonl (one record per round, full
// per-request statuses + state values + verdict),
// race-candidates.md (race-won rounds only, one section
// per operation), summary.json / summary.md (counts,
// dedup rules, authorised-vs-sent audit, secret grep).
// Secrets never enter evidence: the state field must be
// numeric, and the summary is grepped for the secret
// regexes (R3's secretRe family, re-implemented locally
// so race does not depend on flow's internals).

import (
	"context"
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
	"shikari/core/authz"
	"shikari/core/events"
	"shikari/core/flow"
	"shikari/core/intercept"
)

// Engine runs one race operation (one request, or one
// TOCTOU list) over N rounds.
type Engine struct {
	RunDir     string   // run dir holding requests.jsonl + flows.json + sessions/
	RunID      string   // for the summary + events
	Account    string   // --account (sessions/<account>.json); "" = first available
	Session    string   // --session (explicit session file path); wins over --account
	RequestID  string   // --request (identical-copies mode)
	RequestIDs []string // --requests (different-requests / TOCTOU mode)
	Burst      int      // identical-copies burst (default 10)
	Rounds     int      // rounds (default 3)
	State      StateSpec
	AllowList  string // --allow-list file (request IDs allowed to race payment operations)
	Approved   bool   // --approve race was passed
	Scope      *core.Scope
	Client     *core.Client // state reads (DoRaw)
	H1User     string
	Emit       func(events.Event) // may be nil (tests)
}

// Operation is one resolved race target.
type Operation struct {
	RequestID string `json:"request_id"`
	FlowID    string `json:"flow_id"`
	Payment   bool   `json:"payment"`
}

// RaceRecord is one round of one operation, written to
// races.jsonl.
type RaceRecord struct {
	Operation string `json:"operation"`
	// Endpoint is the raced request URL with query/fragment
	// stripped (NEXT164: hunt cell ledger pul — bina endpoint
	// ke state-delta natija ledger me jud hi nahi sakta tha;
	// query kabhi nahi, usme secret ho sakta hai). Different
	// (TOCTOU) mode me pehle spec ka endpoint hai, Mode se
	// saaf hai ki operation multi-request tha.
	Endpoint string `json:"endpoint,omitempty"`
	// StateField/StateMode name the state definition the
	// verdict came from, so a ledger reader can re-derive
	// applied = post-pre (count) / pre-post (debit) instead
	// of trusting the verdict string.
	StateField  string        `json:"state_field,omitempty"`
	StateMode   string        `json:"state_mode,omitempty"`
	Mode        string        `json:"mode"` // "identical" | "different"
	Round       int           `json:"round"`
	Burst       int           `json:"burst"`
	PreState    *StateValue   `json:"pre_state"`
	PostState   *StateValue   `json:"post_state"`
	Applied     float64       `json:"applied"`
	Results     []BurstResult `json:"results"`
	Verdict     string        `json:"verdict"`
	Notes       []string      `json:"notes,omitempty"`
	Authorised  int           `json:"authorised"`
	Sent        int           `json:"sent"`
	SpreadP95Ms float64       `json:"start_spread_p95_ms"`
}

// Summary is the race summary.json shape.
type Summary struct {
	RunID           string   `json:"run_id"`
	RunDir          string   `json:"run_dir"`
	Mode            string   `json:"mode"`
	Operations      []string `json:"operations"`
	Rounds          int      `json:"rounds"`
	BurstSize       int      `json:"burst_size"`
	TotalAuthorised int      `json:"total_authorised"`
	TotalSent       int      `json:"total_sent"`
	RaceWon         int      `json:"race_won_rounds"`
	RaceLost        int      `json:"race_lost_rounds"`
	Inconclusive    int      `json:"inconclusive_rounds"`
	DistinctWon     []string `json:"distinct_race_won_operations"`
	DedupRules      []string `json:"dedup_rules"`
	SecretHits      []string `json:"secret_hits"`
	NotRunReason    string   `json:"not_run_reason,omitempty"`
	StateURL        string   `json:"state_url"`
	StateField      string   `json:"state_field"`
	StateMode       string   `json:"state_mode"`
	StartedAt       string   `json:"started_at"`
	FinishedAt      string   `json:"finished_at"`
}

// secretRes is the secret grep for the summary (R3's
// secretRe family, re-implemented so race does not depend
// on flow's internals — the summary must never hold a live
// secret even if a state field rendering leaked one).
var secretRes = []*regexp.Regexp{
	regexp.MustCompile(`(?i)(api[_-]?key|secret|token|password|passwd|pwd)\s*[:=]\s*["']?[A-Za-z0-9_\-]{16,}`),
	regexp.MustCompile(`(?i)authorization\s*:\s*(bearer|basic)\s+\S+`),
	regexp.MustCompile(`(?i)cookie\s*:\s*[^;]{8,}`),
	regexp.MustCompile(`\b[A-Za-z0-9+/]{40,}={0,2}\b`),
	regexp.MustCompile(`(?i)(sk|ghp|gho|glpat|AKIA)[A-Za-z0-9]{16,}`),
}

// raceEndpointOf returns the first spec's URL stripped of
// query/fragment for the ledger record (NEXT164). An
// unparsable/empty URL yields "" — the pul then names the
// gap instead of inventing an endpoint.
func raceEndpointOf(specs []RequestSpec) string {
	if len(specs) == 0 {
		return ""
	}
	u, err := url.Parse(specs[0].URL)
	if err != nil || u.Host == "" {
		return ""
	}
	u.RawQuery = ""
	u.Fragment = ""
	u.User = nil
	return u.String()
}

// loadAllowList reads the allow-list file (one request ID
// per line, # comments, blank lines skipped). A missing
// file is an error — an allow-list that cannot be read
// cannot authorise anything.
func loadAllowList(path string) (map[string]bool, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("race: read allow-list %s: %w", path, err)
	}
	allowed := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		allowed[line] = true
	}
	return allowed, nil
}

// emit sends one event when an emitter is configured.
func (e *Engine) emit(ev events.Event) {
	if e.Emit != nil {
		e.Emit(ev)
	}
}

// Run executes the race operation and writes the evidence
// files into <run-dir>/race/. It returns the summary. A
// refusal (gate, missing flow, missing session, payment
// without allow-list, scope, redaction) returns a summary
// with NotRunReason set and nil error — the caller prints
// it; no requests were sent.
func (e *Engine) Run(ctx context.Context) (*Summary, error) {
	started := time.Now().UTC()
	sum := &Summary{
		RunID:      e.RunID,
		RunDir:     e.RunDir,
		Rounds:     e.Rounds,
		BurstSize:  e.Burst,
		StateURL:   e.State.URL,
		StateField: e.State.Field,
		StateMode:  e.State.Mode,
		StartedAt:  started.Format(time.RFC3339),
		DedupRules: []string{
			"one operation = one request ID (identical mode) or one request-ID list (different mode)",
			"a race-won operation is counted once in distinct_race_won_operations no matter how many rounds won",
			"rounds are not findings — only distinct operations with >= 1 race-won round count",
		},
	}

	// 1. Approve gate — before ANYTHING else, before any
	//    send, before any session load.
	if !e.Approved {
		sum.NotRunReason = "refused: --approve race is required (race testing sends a concurrent burst — it is never on by default)"
		return sum, nil
	}

	// 2. Mode + caps (before any send).
	mode := "identical"
	ids := []string{e.RequestID}
	if len(e.RequestIDs) > 0 {
		mode = "different"
		ids = e.RequestIDs
	}
	sum.Mode = mode
	sum.Operations = ids
	if mode == "identical" {
		if err := ValidateIdentical(e.Burst, e.Rounds); err != nil {
			sum.NotRunReason = err.Error()
			return sum, nil
		}
	} else {
		if err := ValidateDifferent(len(ids), e.Rounds); err != nil {
			sum.NotRunReason = err.Error()
			return sum, nil
		}
	}
	if e.State.URL == "" || e.State.Field == "" {
		sum.NotRunReason = "refused: --state-url and --state-field are required (no state definition = no verdict possible)"
		return sum, nil
	}
	if e.State.Mode != "count" && e.State.Mode != "debit" {
		sum.NotRunReason = fmt.Sprintf("refused: --state-mode %q is not count|debit", e.State.Mode)
		return sum, nil
	}

	// 3. Target list = R1 ∩ R3.
	reqs, err := flow.LoadRequests(e.RunDir)
	if err != nil {
		sum.NotRunReason = "cannot load requests: " + err.Error()
		return sum, nil
	}
	byID := flow.ByID(reqs)
	flows, err := flow.LoadFlowsJSON(filepath.Join(e.RunDir, "flows.json"))
	if err != nil {
		sum.NotRunReason = "cannot load flows: " + err.Error() + " — run `shikari flow --learn` first"
		return sum, nil
	}
	flowSteps := map[string]string{} // request ID -> flow ID
	for _, f := range flows {
		for _, step := range f.Steps {
			flowSteps[step.RequestID] = f.FlowID
		}
	}
	ops := make([]Operation, 0, len(ids))
	for _, id := range ids {
		rec, ok := byID[id]
		if !ok {
			sum.NotRunReason = fmt.Sprintf("request %q is not in requests.jsonl — race only runs on recorded requests", id)
			return sum, nil
		}
		flowID, ok := flowSteps[id]
		if !ok {
			sum.NotRunReason = fmt.Sprintf("request %q is recorded but is not a step in any learned flow — run `shikari flow --learn` and confirm it belongs to a flow first", id)
			return sum, nil
		}
		u, err := url.Parse(rec.URL)
		if err != nil {
			sum.NotRunReason = fmt.Sprintf("request %q has an unparsable URL: %v", id, err)
			return sum, nil
		}
		ops = append(ops, Operation{RequestID: id, FlowID: flowID, Payment: IsPaymentPath(u.Path)})
	}

	// 4. Session resolution (R1 proxy session files only —
	//    the same store R2 reads; the Wave-1 store is not
	//    read here, same reason as R2's Gap 1 decision).
	//    A missing session file is never faked.
	var sf *intercept.SessionFile
	needsSession := false
	for _, op := range ops {
		if byID[op.RequestID].AuthRequired {
			needsSession = true
			break
		}
	}
	if needsSession {
		var sessionPath string
		if e.Session != "" {
			sessionPath = e.Session
		} else {
			account := e.Account
			if account == "" {
				accounts, err := authz.ResolveSessionAccounts(e.RunDir)
				if err != nil {
					sum.NotRunReason = "cannot list sessions: " + err.Error()
					return sum, nil
				}
				if len(accounts) == 0 {
					sum.NotRunReason = "no session file in <run-dir>/sessions/ — the target requires auth; record a proxy session first (`shikari proxy --account <name>`)"
					return sum, nil
				}
				account = accounts[0]
			}
			sessionPath = filepath.Join(e.RunDir, "sessions", account+".json")
		}
		sf, err = authz.LoadSessionFile(sessionPath)
		if err != nil {
			sum.NotRunReason = "cannot load session: " + err.Error()
			return sum, nil
		}
	}

	// 5. Payment allow-list gate (DESIGN §7.5): a payment
	//    operation needs BOTH --approve race AND its
	//    request ID on the explicit allow-list file.
	for _, op := range ops {
		if op.Payment && e.AllowList == "" {
			sum.NotRunReason = fmt.Sprintf("operation %q looks like a money-movement operation (path matches a payment hint) — it needs --allow-list <file> naming the request ID, plus --approve race", op.RequestID)
			return sum, nil
		}
	}
	if e.AllowList != "" {
		allowed, err := loadAllowList(e.AllowList)
		if err != nil {
			sum.NotRunReason = err.Error()
			return sum, nil
		}
		for _, op := range ops {
			if op.Payment && !allowed[op.RequestID] {
				sum.NotRunReason = fmt.Sprintf("operation %q is a payment operation but is not on the allow-list %s", op.RequestID, e.AllowList)
				return sum, nil
			}
		}
	}

	// 6. Build the send specs (redaction-safe: a redacted
	//    URL/body is refused here, before any send) and
	//    scope-check every target + the state URL.
	//    BuildSendParams returns a note (not an error) for
	//    a redacted URL/body — a note is a refusal.
	specs := make([]RequestSpec, 0, len(ops))
	for _, op := range ops {
		rec := byID[op.RequestID]
		params, note := flow.BuildSendParams(rec, sf)
		if note != "" {
			sum.NotRunReason = fmt.Sprintf("request %q: %s", op.RequestID, note)
			return sum, nil
		}
		spec := RequestSpec{
			Method:      params.Method,
			URL:         params.URL,
			Headers:     params.Headers,
			Body:        params.Body,
			ContentType: params.ContentType,
		}
		specs = append(specs, spec)
	}
	// The state read uses the session headers for the
	// STATE URL's host (usually the same host as the
	// operation, but the state endpoint is its own URL).
	stateHeaders := map[string]string{}
	if stateURL, err := url.Parse(e.State.URL); err == nil && stateURL.Host != "" {
		cookies, authHeader := authz.SessionHeaders(sf, stateURL.Host)
		if len(cookies) > 0 {
			names := make([]string, 0, len(cookies))
			for name := range cookies {
				names = append(names, name)
			}
			sort.Strings(names)
			parts := make([]string, 0, len(names))
			for _, name := range names {
				parts = append(parts, name+"="+cookies[name])
			}
			stateHeaders["Cookie"] = strings.Join(parts, "; ")
		}
		if authHeader != "" {
			stateHeaders["Authorization"] = authHeader
		}
	}
	// Identical-copies mode: one spec, Burst copies.
	if mode == "identical" {
		copies := make([]RequestSpec, 0, e.Burst)
		for i := 0; i < e.Burst; i++ {
			copies = append(copies, specs[0])
		}
		specs = copies
	}
	runner := &Runner{Scope: e.Scope, StateClient: e.Client, H1User: e.H1User}
	for _, spec := range specs {
		if err := runner.checkScope(spec); err != nil {
			sum.NotRunReason = err.Error()
			return sum, nil
		}
	}
	if err := runner.checkScope(RequestSpec{Method: "GET", URL: e.State.URL}); err != nil {
		sum.NotRunReason = "state URL scope check: " + err.Error()
		return sum, nil
	}

	// 7. Run the rounds.
	outDir := filepath.Join(e.RunDir, "race")
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return nil, fmt.Errorf("race: create %s: %w", outDir, err)
	}
	recordsPath := filepath.Join(outDir, "races.jsonl")
	recordsFile, err := os.OpenFile(recordsPath, os.O_CREATE|os.O_WRONLY|os.O_APPEND, 0o644)
	if err != nil {
		return nil, fmt.Errorf("race: open %s: %w", recordsPath, err)
	}
	defer recordsFile.Close()

	wonOps := map[string]bool{}
	enc := json.NewEncoder(recordsFile)
	for round := 1; round <= e.Rounds; round++ {
		roundCtx, cancel := context.WithTimeout(ctx, RoundTimeout)
		rr, err := runner.RunRound(roundCtx, specs, e.State, stateHeaders)
		cancel()
		if err != nil {
			return nil, fmt.Errorf("race: round %d: %w", round, err)
		}
		rr.Round = round
		rec := RaceRecord{
			Operation:   strings.Join(ids, "+"),
			Endpoint:    raceEndpointOf(specs),
			StateField:  e.State.Field,
			StateMode:   e.State.Mode,
			Mode:        mode,
			Round:       round,
			Burst:       len(specs),
			PreState:    rr.PreState,
			PostState:   rr.PostState,
			Applied:     rr.Applied,
			Results:     rr.Results,
			Verdict:     rr.Verdict,
			Notes:       rr.Notes,
			Authorised:  rr.Authorised,
			Sent:        rr.Sent,
			SpreadP95Ms: rr.StartSpreadP95Ms,
		}
		if err := enc.Encode(rec); err != nil {
			return nil, fmt.Errorf("race: write %s: %w", recordsPath, err)
		}
		sum.TotalAuthorised += rr.Authorised
		sum.TotalSent += rr.Sent
		switch rr.Verdict {
		case "race-won":
			sum.RaceWon++
			wonOps[strings.Join(ids, "+")] = true
		case "race-lost":
			sum.RaceLost++
		default:
			sum.Inconclusive++
		}
		// One race_result event per round (DESIGN §2).
		evidenceRef := ""
		if rr.Verdict == "race-won" {
			evidenceRef = fmt.Sprintf("races.jsonl round %d applied %.0f", round, rr.Applied)
		}
		e.emit(events.RaceResult(strings.Join(ids, "+"), len(specs), int(rr.Applied), rr.Verdict, evidenceRef))
	}

	// 8. Evidence files.
	for op := range wonOps {
		sum.DistinctWon = append(sum.DistinctWon, op)
	}
	sort.Strings(sum.DistinctWon)
	sum.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	if err := e.writeCandidates(outDir, sum, mode, ids); err != nil {
		return nil, err
	}
	if err := e.writeSummary(outDir, sum); err != nil {
		return nil, err
	}
	return sum, nil
}

// writeCandidates writes race-candidates.md (race-won
// rounds only). No candidates means an honest empty file,
// not a missing one.
func (e *Engine) writeCandidates(outDir string, sum *Summary, mode string, ids []string) error {
	var b strings.Builder
	b.WriteString("# R5 race candidates\n\n")
	b.WriteString("Race-won rounds only. A race-won round means the effect was applied >= 2 times in one burst (pre/post state reads), not merely that the server returned 200 twice.\n\n")
	if len(sum.DistinctWon) == 0 {
		b.WriteString("No race-won rounds in this run. This is a negative result, not an error: the tested operation(s) serialised the burst (race-lost) or the state could not be read (inconclusive) — see summary.json for the per-round verdicts.\n")
	} else {
		for _, op := range sum.DistinctWon {
			fmt.Fprintf(&b, "## %s (%s)\n\n", op, mode)
			fmt.Fprintf(&b, "- Rounds won: %d of %d\n", sum.RaceWon, sum.Rounds)
			fmt.Fprintf(&b, "- State: %s field %q (%s mode)\n", sum.StateURL, sum.StateField, sum.StateMode)
			b.WriteString("- Full evidence: races.jsonl (per-request statuses, pre/post state, start-spread p95)\n\n")
		}
	}
	return os.WriteFile(filepath.Join(outDir, "race-candidates.md"), []byte(b.String()), 0o644)
}

// writeSummary writes summary.json + summary.md, grepping
// the JSON for secrets first (the state URL/field must
// never carry a live secret into evidence).
func (e *Engine) writeSummary(outDir string, sum *Summary) error {
	data, err := json.MarshalIndent(sum, "", "  ")
	if err != nil {
		return fmt.Errorf("race: marshal summary: %w", err)
	}
	for _, re := range secretRes {
		if loc := re.FindString(string(data)); loc != "" {
			sum.SecretHits = append(sum.SecretHits, "summary.json matches "+re.String())
		}
	}
	data, err = json.MarshalIndent(sum, "", "  ")
	if err != nil {
		return fmt.Errorf("race: marshal summary: %w", err)
	}
	if err := os.WriteFile(filepath.Join(outDir, "summary.json"), data, 0o644); err != nil {
		return fmt.Errorf("race: write summary.json: %w", err)
	}
	var b strings.Builder
	b.WriteString("# R5 race summary\n\n")
	fmt.Fprintf(&b, "- Run: %s\n- Mode: %s\n- Operations: %s\n- Rounds: %d, burst: %d\n", sum.RunID, sum.Mode, strings.Join(sum.Operations, ", "), sum.Rounds, sum.BurstSize)
	fmt.Fprintf(&b, "- State: %s field %q (%s)\n", sum.StateURL, sum.StateField, sum.StateMode)
	fmt.Fprintf(&b, "- Authorised: %d, sent: %d\n", sum.TotalAuthorised, sum.TotalSent)
	fmt.Fprintf(&b, "- Verdicts: race-won %d, race-lost %d, inconclusive %d\n", sum.RaceWon, sum.RaceLost, sum.Inconclusive)
	fmt.Fprintf(&b, "- Distinct race-won operations: %d\n", len(sum.DistinctWon))
	b.WriteString("- Dedup: one operation counts once no matter how many rounds won; rounds are not findings.\n")
	if sum.NotRunReason != "" {
		fmt.Fprintf(&b, "- Not run: %s\n", sum.NotRunReason)
	}
	if len(sum.SecretHits) > 0 {
		fmt.Fprintf(&b, "- Secret hits in summary.json: %d (see summary.json — the values are NOT reproduced here)\n", len(sum.SecretHits))
	}
	return os.WriteFile(filepath.Join(outDir, "summary.md"), []byte(b.String()), 0o644)
}
