package intercept

import (
	"bytes"
	"encoding/json"
	"fmt"
	"math/rand/v2"
	"net/http"
	"net/url"
	"sort"
	"strings"
	"time"
	"unicode"

	"shikari/core"
)

// Mutation is exactly one field change (DESIGN.md §3.4). Kind is
// one of "query-param" | "header" | "cookie" | "body-key" |
// "method". Name is the param/header/cookie/body-key name (""
// for method). Old is the value before (redacted in logs — the
// repeater fills it from the record when the caller leaves it
// empty, and refuses when a caller-supplied Old does not match
// the recorded value). New is the value after. Method is the new
// method for Kind == "method".
type Mutation struct {
	Kind   string
	Name   string
	Old    string
	New    string
	Method string
}

// ResponseDiff is the shared differ output (DESIGN.md §2.3 —
// FROZEN). Bodies are never copied wholesale into diff
// artifacts: BodyDiff carries a word-level summary (counts +
// first differing tokens), and the full redacted bodies stay in
// responses.jsonl (recorded) or in the fresh replay results.
// Verdict is "same" | "differs" | "stale-session" | "error" |
// "inconclusive".
type ResponseDiff struct {
	BaselineID string
	MutantID   string
	Mutation   Mutation
	StatusA    int
	StatusB    int
	LengthA    int
	LengthB    int
	HeaderDiff []string
	BodyDiff   string
	TimingA    time.Duration
	TimingB    time.Duration
	Verdict    string
}

// Replayable is one replay input: the redacted record (what the
// operator sees) plus the raw material (what is actually sent,
// when present) plus the recorded response summary (what the
// fresh baseline is compared against for drift). Raw and
// RecordedResponse are nil when replaying from disk (JSONL).
type Replayable struct {
	Record           *RecordedRequest
	Raw              *RawRequest
	RecordedResponse *ResponseSummary
}

// ReplayResult is one replay: the baseline send, the mutated
// send, and their diff. StaleSession is true when either
// response says the session is dead — the replay is NOT
// silently re-authed, the staleness is surfaced here and in the
// summary. RecordedDrift is true when the fresh baseline
// status differs from the RECORDED response status: the app
// state moved since recording, so the mutant comparison is
// against the fresh baseline, not the stale recording (§3.4
// rule 3). Mutation is stored REDACTED (Old/New pass through
// the §2.4 name rule); the live New value is never retained
// after the send.
type ReplayResult struct {
	Mutation      Mutation
	Baseline      *core.Result
	Mutated       *core.Result
	Diff          ResponseDiff
	StaleSession  bool
	BaselineStale bool
	RecordedDrift bool
	AppliedRules  []string
	Error         string
}

// Repeater resends a recorded request with exactly one field
// mutated, through the same core.Client (same session, same
// scope guard, same 5/sec rate cap). Human-like pacing (§3.4
// rule 4): the scope rate cap is enforced by the client on
// every send, PLUS think-time between the baseline and mutated
// sends. ThinkTime 0 means the default: a randomised 1–3s
// pause (the design's "default 1500" is the midpoint of that
// range — see REPORT.md for the reconciliation). Tests set a
// small fixed ThinkTime (e.g. 1ms). No bursts, ever.
//
// Approved gates state-changing and method-mutated replays
// (§3.9): without it the repeater refuses the replay (counted
// in Refused) and sends nothing. Safe-method replays need no
// approval. CanaryHeader/CanaryValue (the --canary built-in,
// §3.6) inject a per-run marker into a named header on replays
// ONLY — never live traffic — so a response that echoes the
// marker proves the replay path.
type Repeater struct {
	Client       *core.Client
	Rules        RuleSet
	ThinkTime    time.Duration
	Approved     bool
	CanaryHeader string
	CanaryValue  string
	Refused      int // state-changing/method replays refused for lack of --approve
}

// IsStaleSession reports whether a response says the session is
// dead (DESIGN.md §3.5): 401/403, a 3xx whose Location points
// at a login page, or a final (post-redirect) URL on a login
// page (the same predicate as Resilience C4-fixround's
// sqliFinalURLIsLoginPage). The "final URL equals the recorded
// login page" conjunct is not implemented in R1: the repeater
// does not know the login-page URL (R3's refresh flows will
// carry it). It never refreshes a token — that decision belongs
// to the operator (R2/R3).
func IsStaleSession(res *core.Result) bool {
	if res == nil {
		return false
	}
	if res.Status == http.StatusUnauthorized || res.Status == http.StatusForbidden {
		return true
	}
	if res.Status >= 300 && res.Status < 400 {
		if loc := res.Headers.Get("Location"); loc != "" && strings.Contains(strings.ToLower(loc), "login") {
			return true
		}
	}
	if res.FinalURL != "" {
		if u, err := url.Parse(res.FinalURL); err == nil && strings.Contains(strings.ToLower(u.Path), "login") {
			return true
		}
	}
	return false
}

// Replay sends the recorded request as-is (baseline), then with
// exactly one field mutated, and diffs the two responses. muts
// must have length exactly 1 — 0 or 2+ is an error and nothing
// is sent (§3.4 rule 1: the invariant that makes diffs
// interpretable). Rules apply to the mutated send only — the
// baseline is the request as recorded, so the diff measures the
// mutation under the rules, not the rules. The send goes through
// core.Client (scope guard, path blocklist, method allowlist,
// 5/sec rate cap, X-Bug-Bounty header, as always); the Approved
// flag is passed through as the client's approval gate, so a
// state-changing replay without --approve is refused twice
// (here, and by the client).
//
// A send error on the BASELINE returns (nil, err) — there is no
// result to diff. A send error on the MUTANT returns the result
// with Verdict "error" AND the error, so a batch can record it.
func (r *Repeater) Replay(rep *Replayable, muts []Mutation) (*ReplayResult, error) {
	if len(muts) != 1 {
		return nil, fmt.Errorf("repeater: want exactly 1 mutation, got %d — refusing to send", len(muts))
	}
	mut := muts[0]
	if rep == nil || rep.Record == nil {
		return nil, fmt.Errorf("repeater: nil replayable")
	}
	if !r.Approved && (rep.Record.StateChanging || mut.Kind == "method") {
		r.Refused++
		return nil, fmt.Errorf("repeater: state-changing/method replay needs --approve (refused: %d)", r.Refused)
	}
	base, err := r.buildSend(rep, nil)
	if err != nil {
		return nil, err
	}
	mutated, err := r.buildSend(rep, &mut)
	if err != nil {
		return nil, err
	}
	fields := countSendDiffs(base, mutated)
	if fields != 1 {
		return nil, fmt.Errorf("repeater: mutation %s %q changed %d fields, want exactly 1", mut.Kind, mut.Name, fields)
	}
	// Rules apply to the mutated send only, AFTER the
	// invariant check: the invariant counts the mutation, and
	// rules are a separate, operator-declared transformation
	// (e.g. R2's token swap). The diff therefore measures the
	// mutation under the rules.
	appliedRules := r.applyRulesToSend(mutated)
	baseline, err := r.send(base)
	if err != nil {
		return nil, fmt.Errorf("repeater: baseline send: %w", err)
	}
	if d := r.thinkDuration(); d > 0 {
		time.Sleep(d)
	}
	mutRes, err := r.send(mutated)
	res := &ReplayResult{
		Mutation:      redactMutation(mut),
		Baseline:      baseline,
		Mutated:       mutRes,
		AppliedRules:  appliedRules,
		BaselineStale: IsStaleSession(baseline),
	}
	if rep.RecordedResponse != nil {
		res.RecordedDrift = baseline.Status != rep.RecordedResponse.Status
	}
	if err != nil {
		res.Diff = ResponseDiff{
			BaselineID: rep.Record.ID,
			MutantID:   rep.Record.ID + ":mutant",
			Mutation:   res.Mutation,
			StatusA:    baseline.Status,
			LengthA:    baseline.BodyLength,
			TimingA:    baseline.Duration,
			Verdict:    "error",
		}
		res.Error = err.Error()
		res.StaleSession = res.BaselineStale
		return res, fmt.Errorf("repeater: mutated send: %w", err)
	}
	res.Diff = diffReplays(rep.Record.ID, res.Mutation, baseline, mutRes)
	res.StaleSession = res.BaselineStale || IsStaleSession(mutRes)
	if res.StaleSession {
		res.Diff.Verdict = "stale-session"
	}
	return res, nil
}

// ReplayBatch runs a list of mutations against one recorded
// request, in order, and STOPS after the first stale-session
// verdict (§3.5: it does not keep firing replays into a dead
// session and recording 403s as if they were data). It returns
// the results so far and whether it stopped on staleness. A
// refused or failed replay is recorded as an "error"-verdict
// result and the batch continues past it — only staleness
// stops the batch.
func (r *Repeater) ReplayBatch(rep *Replayable, muts []Mutation) ([]*ReplayResult, bool) {
	var out []*ReplayResult
	for _, mut := range muts {
		res, err := r.Replay(rep, []Mutation{mut})
		if err != nil && res == nil {
			out = append(out, &ReplayResult{
				Mutation: redactMutation(mut),
				Diff: ResponseDiff{
					BaselineID: rep.Record.ID,
					MutantID:   rep.Record.ID + ":mutant",
					Mutation:   redactMutation(mut),
					Verdict:    "error",
				},
				Error: err.Error(),
			})
			continue
		}
		out = append(out, res)
		if res.StaleSession {
			return out, true
		}
	}
	return out, false
}

// thinkDuration returns the pause between the baseline and
// mutated sends: the fixed ThinkTime when set, else a uniform
// random 1–3s (the design's default).
func (r *Repeater) thinkDuration() time.Duration {
	if r.ThinkTime > 0 {
		return r.ThinkTime
	}
	return time.Duration(1000+rand.IntN(2000)) * time.Millisecond
}

// redactMutation returns the mutation with Old/New passed
// through the §2.4 name rule by field name, so a token swap's
// live values never land in a diff artifact or log. Method
// mutations carry no values and pass through unchanged.
func redactMutation(mut Mutation) Mutation {
	if mut.Kind == "method" {
		return mut
	}
	out := mut
	if mut.Old != "" {
		if red, fired := redactByName(mut.Name, mut.Old); fired {
			out.Old = red
		}
	}
	if mut.New != "" {
		if red, fired := redactByName(mut.Name, mut.New); fired {
			out.New = red
		}
	}
	return out
}

// sendRequest is the reconstructed outbound request the
// Repeater is about to send — the unit the exactly-one-field
// invariant is counted on.
type sendRequest struct {
	Method  string
	URL     string
	Headers map[string]string
	Cookies map[string]string
	Body    []byte
}

// buildSend reconstructs the outbound request from the record
// (or the raw material when present) and applies one mutation
// when mut is non-nil. Headers are rebuilt from the raw headers
// when present, else from the redacted record — with the
// Cookie header rebuilt from the cookie map in both cases. A
// caller-supplied Mutation.Old that does not match the recorded
// (redacted) value is refused: mutating a stale record is a
// different request than the operator thinks they are sending.
func (r *Repeater) buildSend(rep *Replayable, mut *Mutation) (*sendRequest, error) {
	rec := rep.Record
	sr := &sendRequest{
		Method:  rec.Method,
		URL:     rec.URL,
		Headers: map[string]string{},
		Cookies: map[string]string{},
	}
	var body []byte
	contentType := ""
	if rep.Raw != nil {
		for name, vals := range rep.Raw.Headers {
			if isHopByHop(name) {
				continue
			}
			sr.Headers[http.CanonicalHeaderKey(name)] = strings.Join(vals, ", ")
		}
		for _, c := range rep.Raw.Cookies {
			sr.Cookies[c.Name] = c.Value
		}
		body = append([]byte(nil), rep.Raw.Body...)
		contentType = rep.Raw.ContentType
	} else {
		for name, v := range rec.Headers {
			sr.Headers[http.CanonicalHeaderKey(name)] = v
		}
		for name, v := range rec.Cookies {
			sr.Cookies[name] = v
		}
		// From disk the raw body is the redacted record — the
		// documented limitation (see RawRequest). The body is
		// still the right SHAPE (re-encoded JSON / form), so a
		// from-disk replay sends the right fields with
		// placeholder secrets.
		if rec.BodyRaw != "" {
			body = []byte(rec.BodyRaw)
		}
		contentType = sr.Headers["Content-Type"]
	}
	if contentType != "" {
		sr.Headers["Content-Type"] = contentType
	}
	if mut != nil {
		if err := r.checkOld(rep, sr, *mut); err != nil {
			return nil, err
		}
		if err := applyMutation(sr, body, contentType, *mut); err != nil {
			return nil, err
		}
	} else {
		sr.Body = body
	}
	// The canary (replays only, §3.6) goes on BOTH sends, so
	// the marker proves the replay path without perturbing
	// the baseline-vs-mutant diff.
	if r.CanaryHeader != "" {
		sr.Headers[http.CanonicalHeaderKey(r.CanaryHeader)] = r.CanaryValue
	}
	// The Cookie header is always rebuilt from the cookie map
	// so a cookie mutation lands in exactly one place.
	if len(sr.Cookies) > 0 {
		parts := make([]string, 0, len(sr.Cookies))
		for name, v := range sr.Cookies {
			parts = append(parts, name+"="+v)
		}
		sort.Strings(parts)
		sr.Headers["Cookie"] = strings.Join(parts, "; ")
	} else {
		delete(sr.Headers, "Cookie")
	}
	return sr, nil
}

// checkOld verifies a caller-supplied Mutation.Old against the
// recorded (redacted) value of the target field. An empty Old
// skips the check (the repeater fills it from the record in
// the result).
func (r *Repeater) checkOld(rep *Replayable, sr *sendRequest, mut Mutation) error {
	if mut.Old == "" {
		return nil
	}
	var recorded string
	var ok bool
	switch mut.Kind {
	case "query-param":
		u, err := url.Parse(sr.URL)
		if err != nil {
			return fmt.Errorf("repeater: parse URL: %w", err)
		}
		vals, present := u.Query()[mut.Name]
		if present && len(vals) > 0 {
			recorded, ok = vals[0], true
		}
	case "header":
		recorded, ok = sr.Headers[http.CanonicalHeaderKey(mut.Name)]
	case "cookie":
		recorded, ok = sr.Cookies[mut.Name]
	case "body-key":
		recorded, ok = recordedBodyValue(rep.Record, mut.Name)
	case "method":
		recorded, ok = sr.Method, true
	default:
		return fmt.Errorf("repeater: unknown mutation kind %q", mut.Kind)
	}
	if !ok {
		return fmt.Errorf("repeater: %s %q not present in the recorded request", mut.Kind, mut.Name)
	}
	if recorded != mut.Old {
		return fmt.Errorf("repeater: mutation Old %q does not match the recorded value — refusing to mutate a stale record", core.Redact(mut.Old))
	}
	return nil
}

// recordedBodyValue returns the recorded (redacted) value of a
// JSON/form body key.
func recordedBodyValue(rec *RecordedRequest, name string) (string, bool) {
	if rec.Body.JSON != nil {
		if v, ok := rec.Body.JSON[name]; ok {
			if s, ok := v.(string); ok {
				return s, true
			}
			return fmt.Sprint(v), true
		}
	}
	if rec.Body.Form != nil {
		if vs, ok := rec.Body.Form[name]; ok && len(vs) > 0 {
			return vs[0], true
		}
	}
	return "", false
}

// applyMutation changes exactly one field of sr. Body mutations
// rewrite the body (JSON key / form field); multipart bodies
// cannot be mutated field-wise in R1 and are refused —
// rebuilding a multipart body byte-exact except one part is R8
// work, and a wrong rebuild would break the invariant.
func applyMutation(sr *sendRequest, body []byte, contentType string, mut Mutation) error {
	switch mut.Kind {
	case "query-param":
		u, err := url.Parse(sr.URL)
		if err != nil {
			return fmt.Errorf("repeater: parse URL: %w", err)
		}
		q := u.Query()
		if _, ok := q[mut.Name]; !ok {
			return fmt.Errorf("repeater: query param %q not present", mut.Name)
		}
		q.Set(mut.Name, mut.New)
		u.RawQuery = q.Encode()
		sr.URL = u.String()
		sr.Body = body
	case "header":
		key := http.CanonicalHeaderKey(mut.Name)
		if _, ok := sr.Headers[key]; !ok {
			return fmt.Errorf("repeater: header %q not present", mut.Name)
		}
		sr.Headers[key] = mut.New
		sr.Body = body
	case "cookie":
		if _, ok := sr.Cookies[mut.Name]; !ok {
			return fmt.Errorf("repeater: cookie %q not present", mut.Name)
		}
		sr.Cookies[mut.Name] = mut.New
		sr.Body = body
	case "body-key":
		nb, err := mutateBody(body, contentType, mut.Name, mut.New)
		if err != nil {
			return err
		}
		sr.Body = nb
	case "method":
		if mut.Method == "" {
			return fmt.Errorf("repeater: method mutation needs the new method in Mutation.Method")
		}
		sr.Method = mut.Method
		sr.Body = body
	default:
		return fmt.Errorf("repeater: unknown mutation kind %q", mut.Kind)
	}
	return nil
}

// mutateBody rewrites one key of a JSON or form body. The key
// must exist — inventing a new field is a different operation
// (mass assignment, R8), not a one-field mutation of a recorded
// request.
func mutateBody(body []byte, contentType, name, value string) ([]byte, error) {
	mt := strings.ToLower(strings.TrimSpace(strings.SplitN(contentType, ";", 2)[0]))
	switch mt {
	case "application/json":
		var m map[string]any
		if err := json.Unmarshal(body, &m); err != nil {
			return nil, fmt.Errorf("repeater: body is not JSON: %w", err)
		}
		if _, ok := m[name]; !ok {
			return nil, fmt.Errorf("repeater: body key %q not present", name)
		}
		m[name] = value
		nb, err := json.Marshal(m)
		if err != nil {
			return nil, fmt.Errorf("repeater: re-marshal JSON body: %w", err)
		}
		return nb, nil
	case "application/x-www-form-urlencoded":
		vals, err := url.ParseQuery(string(body))
		if err != nil {
			return nil, fmt.Errorf("repeater: parse form body: %w", err)
		}
		if _, ok := vals[name]; !ok {
			return nil, fmt.Errorf("repeater: form field %q not present", name)
		}
		vals.Set(name, value)
		return []byte(vals.Encode()), nil
	default:
		return nil, fmt.Errorf("repeater: body mutation unsupported for content type %q (R1 supports JSON + form only)", mt)
	}
}

// countSendDiffs counts how many fields differ between two
// reconstructed sends: method (1), URL (1), each header name
// (1 per name), each cookie name (1 per name), body bytes (1).
// The Cookie header itself is excluded from the header count —
// it is rebuilt from the cookie map, so counting it as well
// would double-count one cookie mutation as two changes.
// The repeater refuses to send unless this is exactly 1.
func countSendDiffs(a, b *sendRequest) int {
	n := 0
	if a.Method != b.Method {
		n++
	}
	if a.URL != b.URL {
		n++
	}
	for k, v := range a.Headers {
		if k == "Cookie" {
			continue
		}
		if bv, ok := b.Headers[k]; !ok || bv != v {
			n++
		}
	}
	for k := range b.Headers {
		if k == "Cookie" {
			continue
		}
		if _, ok := a.Headers[k]; !ok {
			n++
		}
	}
	for k, v := range a.Cookies {
		if bv, ok := b.Cookies[k]; !ok || bv != v {
			n++
		}
	}
	for k := range b.Cookies {
		if _, ok := a.Cookies[k]; !ok {
			n++
		}
	}
	if !bytes.Equal(a.Body, b.Body) {
		n++
	}
	return n
}

// applyRulesToSend applies a RuleSet to a reconstructed send:
// header and body rules via the shared Apply path, first-line
// rules with re-parse validation (an invalid rewritten
// first-line is ignored rather than sent). It mutates sr in
// place and returns the names of the rules that fired.
func (r *Repeater) applyRulesToSend(sr *sendRequest) []string {
	if len(r.Rules) == 0 {
		return nil
	}
	// Header + body rules through the shared path (first-line
	// rules excluded — they need re-parse validation here).
	nonFirstLine := make(RuleSet, 0, len(r.Rules))
	var firstLineRules RuleSet
	for _, rule := range r.Rules {
		if rule.Location == "first-line" {
			firstLineRules = append(firstLineRules, rule)
		} else {
			nonFirstLine = append(nonFirstLine, rule)
		}
	}
	target := &RuleTarget{
		FirstLine: sr.Method + " " + sr.URL + " HTTP/1.1",
		Headers:   sr.Headers,
		Body:      sr.Body,
	}
	applied := nonFirstLine.Apply("request", target)
	sr.Body = target.Body
	// First-line rules, first match wins, with validation: the
	// rewritten line must still parse as "METHOD target
	// HTTP/1.1" with a parseable target, or the rule is
	// ignored (never sent half-rewritten).
	for _, rule := range firstLineRules {
		if rule.Direction != "request" {
			continue
		}
		if rule.re == nil || !rule.re.MatchString(target.FirstLine) {
			continue
		}
		out := rule.re.ReplaceAllLiteralString(target.FirstLine, rule.Replace)
		parts := strings.SplitN(out, " ", 3)
		if len(parts) != 3 {
			continue
		}
		if _, err := url.Parse(parts[1]); err != nil {
			continue
		}
		target.FirstLine = out
		sr.Method = parts[0]
		sr.URL = parts[1]
		applied = append(applied, rule.Name)
		break
	}
	return applied
}

// send dispatches one reconstructed request through core.Client
// (scope guard + rate cap + X-Bug-Bounty header, as always).
// Approved is passed through as the client's approval gate.
func (r *Repeater) send(sr *sendRequest) (*core.Result, error) {
	ct := sr.Headers["Content-Type"]
	return r.Client.DoRaw(sr.Method, sr.URL, sr.Headers, sr.Body, ct, r.Approved)
}

// diffReplays builds the replay diff from two core.Results:
// status/length from the results, header names whose values
// differ (names only — response header values are never
// compared, a Set-Cookie value is a secret), and a word-level
// body summary (counts + first differing tokens, never the full
// bodies). Verdict: "stale-session" is set by the caller (it
// needs the stale predicate on both responses);
// "inconclusive" when the baseline itself is unusable as a
// comparison point (5xx, or a non-login 3xx — the app state
// moved, so the mutant comparison cannot be attributed);
// "same" when nothing differs; "differs" otherwise.
func diffReplays(baselineID string, mut Mutation, baseline, mutated *core.Result) ResponseDiff {
	d := ResponseDiff{
		BaselineID: baselineID,
		MutantID:   baselineID + ":mutant",
		Mutation:   mut,
		StatusA:    baseline.Status,
		StatusB:    mutated.Status,
		LengthA:    baseline.BodyLength,
		LengthB:    mutated.BodyLength,
		TimingA:    baseline.Duration,
		TimingB:    mutated.Duration,
	}
	d.HeaderDiff = headerNameDiff(baseline.Headers, mutated.Headers)
	d.BodyDiff = wordDiffSummary(baseline.Body, mutated.Body)
	switch {
	case baseline.Status >= 500 || (baseline.Status >= 300 && baseline.Status < 400 && !strings.Contains(strings.ToLower(baseline.Headers.Get("Location")), "login")):
		d.Verdict = "inconclusive"
	case baseline.Status == mutated.Status && baseline.BodyLength == mutated.BodyLength && len(d.HeaderDiff) == 0 && d.BodyDiff == "words identical":
		d.Verdict = "same"
	default:
		d.Verdict = "differs"
	}
	return d
}

// headerNameDiff returns the sorted names whose values differ
// between two response header sets (names only).
func headerNameDiff(a, b http.Header) []string {
	var out []string
	for name := range a {
		if strings.Join(a[name], ",") != strings.Join(b[name], ",") {
			out = append(out, name)
		}
	}
	for name := range b {
		if _, ok := a[name]; !ok {
			out = append(out, name)
		}
	}
	sort.Strings(out)
	return out
}

// wordDiffSummary is the §2.3 body diff: counts of added /
// removed distinct word tokens + the first 10 differing tokens
// (redacted, truncated). It never carries the full bodies.
func wordDiffSummary(a, b string) string {
	tokenize := func(s string) map[string]bool {
		out := map[string]bool{}
		for _, w := range strings.FieldsFunc(s, func(r rune) bool {
			return !unicode.IsLetter(r) && !unicode.IsDigit(r)
		}) {
			out[w] = true
		}
		return out
	}
	ta, tb := tokenize(a), tokenize(b)
	var added, removed []string
	for w := range tb {
		if !ta[w] {
			added = append(added, w)
		}
	}
	for w := range ta {
		if !tb[w] {
			removed = append(removed, w)
		}
	}
	if len(added) == 0 && len(removed) == 0 {
		return "words identical"
	}
	sort.Strings(added)
	sort.Strings(removed)
	var show []string
	for _, w := range added {
		show = append(show, "+"+truncateToken(w))
	}
	for _, w := range removed {
		show = append(show, "-"+truncateToken(w))
	}
	if len(show) > 10 {
		show = show[:10]
	}
	return fmt.Sprintf("words +%d -%d: [%s]", len(added), len(removed), strings.Join(show, " "))
}

// truncateToken redacts + truncates one differing token for the
// summary (a token could be a secret-shaped string; the summary
// must never become a second copy of it).
func truncateToken(w string) string {
	w = core.Redact(w)
	if len(w) > 40 {
		return w[:40] + "…"
	}
	return w
}
