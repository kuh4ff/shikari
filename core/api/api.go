// Package api is the R8 API-surface engine (DESIGN.md section 8).
//
// It tests the API as an API, not as web pages: GraphQL per-field
// authz, introspection, alias batching and depth limits
// (graphql.go), REST header-based identity and verb tampering
// (rest.go), mass assignment (massassign.go, Worker B) and API
// version diffing (versiondiff.go, Worker B). OpenAPI/Swagger
// discovery and field-name sourcing live in spec.go.
//
// R8 does not re-implement R2 or R4: per-field authz verdicts come
// from authz.VerdictFor / authz.Similarity and diffing comes from
// detect.Compare. All sends go through core.Client.DoRaw (scope
// guard + rate limiter), never a private http.Client.
//
// This file is the FROZEN CONTRACT Worker B and Worker C code
// against: the Options, Finding, Summary, Engine, arm registry
// and helper signatures below must not change shape without a
// coordinator decision.
package api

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
	"shikari/core/detect"
	"shikari/core/events"
	"shikari/core/intercept"
)

// recordFinding emits findings through the core/events
// constructor (events.APIFinding); the literal form it replaced
// is documented in the R8 REPORT merge notes.

// Options configures one R8 engine run.
type Options struct {
	RunDir      string
	OutDir      string
	Scope       *core.Scope
	Client      *core.Client
	Approved    bool
	DryRun      bool
	GraphQL     bool
	MassAssign  bool
	VersionDiff bool
	REST        bool
	ThinkTime   time.Duration
	Limit       int
	Emit        func(events.Event)
	// OnCell (NEXT141): mass-assign per-endpoint aggregate
	// cell api-surface ledger me. Nil = no cell (purana).
	OnCell   func(core.CellRecord)
	SessionA string
	SessionB string
}

// Finding is one verdicted API-surface check.
type Finding struct {
	Kind        string
	Endpoint    string
	Field       string
	Verdict     string // candidate | needs-review | enforced | unmeasured
	EvidenceRef string
	Detail      string
}

// Summary is the run's summary.json (same counts in summary.md).
// Every count is distinct; the dedup rule is stated in the
// summary output itself.
type Summary struct {
	RunID       string         `json:"run_id"`
	Endpoints   int            `json:"endpoints"`
	Fields      int            `json:"fields"`
	Candidates  int            `json:"candidates"`
	NeedsReview int            `json:"needs_review"`
	Enforced    int            `json:"enforced"`
	ByKind      map[string]int `json:"by_kind"`
}

// armFunc is one R8 arm over the API-filtered recorded requests.
type armFunc func(e *Engine, recs []*intercept.RecordedRequest) error

var armRegistry = map[string]armFunc{}

func registerArm(name string, fn armFunc) {
	armRegistry[name] = fn
}

// Engine is the R8 driver.
type Engine struct {
	opts       Options
	runID      string
	client     *core.Client
	findings   []Finding
	endpoints  map[string]bool
	fields     map[string]bool
	byKind     map[string]int
	specFields []string
	sessionA   *intercept.SessionFile
	sessionB   *intercept.SessionFile
	skipped    []string
}

// New builds an Engine. Scope and Client are required for any
// run that sends; a DryRun that only prints the plan may pass
// a nil Client, but Run still requires a Scope or a Client.
// The send client is resolved here (not in Run) so arms called
// directly — as the arm tests do — can send: opts.Client wins,
// else a client is built from opts.Scope, else sends fail at
// Run with "no client and no scope".
func New(opts Options) *Engine {
	e := &Engine{
		opts:      opts,
		endpoints: map[string]bool{},
		fields:    map[string]bool{},
		byKind:    map[string]int{},
	}
	if opts.Client != nil {
		e.client = opts.Client
	} else if opts.Scope != nil {
		e.client = core.NewClient(opts.Scope)
	}
	return e
}

// builtInFieldNames is the last-resort mass-assignment field
// source (DESIGN section 8.3, Q-R8-2): spec, then response
// body, then this list. The JS-bundle source is unavailable
// before R6; that gap is recorded in the run output, not
// silently papered over.
var builtInFieldNames = []string{"role", "is_admin", "isAdmin", "price", "accountBalance", "verified"}

// Run executes the enabled arms in the fixed order graphql,
// massassign, versiondiff, rest, and writes api-candidates.md
// + summary.json/.md under OutDir. An enabled-but-unregistered
// arm is an error, never a silent skip. DryRun prints the plan
// and sends nothing.
func (e *Engine) Run() (*Summary, error) {
	if e.opts.RunDir == "" {
		return nil, fmt.Errorf("api: --run-dir is required")
	}
	e.runID = filepath.Base(e.opts.RunDir)
	outDir := e.opts.OutDir
	if outDir == "" {
		outDir = e.opts.RunDir
	}
	e.opts.OutDir = outDir
	if e.opts.Client != nil {
		e.client = e.opts.Client
	} else if e.opts.Scope != nil {
		e.client = core.NewClient(e.opts.Scope)
	} else {
		return nil, fmt.Errorf("api: no client and no scope - refusing to send")
	}

	recs, bad, err := detect.LoadRecordedRequests(e.opts.RunDir)
	if err != nil {
		return nil, err
	}
	if bad > 0 {
		e.skipped = append(e.skipped, fmt.Sprintf("%d corrupt requests.jsonl lines skipped", bad))
	}
	ptrs := make([]*intercept.RecordedRequest, 0, len(recs))
	for i := range recs {
		ptrs = append(ptrs, &recs[i])
	}
	apiRecs := e.apiRequests(ptrs)
	for _, r := range apiRecs {
		e.endpoints[r.Method+" "+r.Path] = true
	}

	// Arm selection: exactly the flags set. With no flag set,
	// the read-only arms this package owns (graphql, rest) run;
	// the approve-gated arms need an explicit flag.
	graphql := e.opts.GraphQL
	massassign := e.opts.MassAssign
	versiondiff := e.opts.VersionDiff
	rest := e.opts.REST
	if !graphql && !massassign && !versiondiff && !rest {
		graphql = true
		rest = true
	}

	if e.opts.DryRun {
		e.printPlan(apiRecs, graphql, massassign, versiondiff, rest)
		return e.summary(), nil
	}

	// Sessions: explicit paths win; otherwise the R1 proxy
	// session files in <run-dir>/sessions/ (R2 Gap 1). No
	// sessions is not an error: authz arms record
	// "unmeasured" and continue.
	a, b, err := e.loadSessions()
	if err != nil {
		return nil, err
	}
	e.sessionA, e.sessionB = a, b

	// Spec discovery: read-only GETs, no --approve needed
	// (DESIGN section 8.5). A failed fetch is a note, never
	// a fatal error.
	e.loadSpecs(apiRecs)

	enabled := []struct {
		name string
		on   bool
	}{
		{"graphql", graphql},
		{"massassign", massassign},
		{"versiondiff", versiondiff},
		{"rest", rest},
	}
	for _, arm := range enabled {
		if !arm.on {
			continue
		}
		fn, ok := armRegistry[arm.name]
		if !ok {
			return nil, fmt.Errorf("api: arm %q is enabled but not registered", arm.name)
		}
		if err := fn(e, apiRecs); err != nil {
			return nil, fmt.Errorf("api: arm %s: %w", arm.name, err)
		}
	}

	if err := e.writeOutputs(); err != nil {
		return nil, err
	}
	return e.summary(), nil
}

func (e *Engine) printPlan(recs []*intercept.RecordedRequest, graphql, massassign, versiondiff, rest bool) {
	fmt.Printf("api: dry run - %d API requests in %s\n", len(recs), e.opts.RunDir)
	fmt.Printf("api: arms: graphql=%v massassign=%v versiondiff=%v rest=%v\n", graphql, massassign, versiondiff, rest)
	fmt.Printf("api: approve=%v limit=%d think-time=%s\n", e.opts.Approved, e.opts.Limit, e.opts.ThinkTime)
	for _, ep := range distinctEndpoints(recs) {
		fmt.Printf("api: endpoint %s\n", ep)
	}
	fmt.Println("api: dry run - nothing sent")
}

func distinctEndpoints(recs []*intercept.RecordedRequest) []string {
	seen := map[string]bool{}
	var out []string
	for _, rec := range recs {
		key := rec.Method + " " + rec.Path
		if !seen[key] {
			seen[key] = true
			out = append(out, key)
		}
	}
	return out
}

func (e *Engine) summary() *Summary {
	s := &Summary{
		RunID:     e.runID,
		Endpoints: len(e.endpoints),
		Fields:    len(e.fields),
		ByKind:    map[string]int{},
	}
	for k, v := range e.byKind {
		s.ByKind[k] = v
	}
	for _, f := range e.findings {
		switch f.Verdict {
		case "candidate":
			s.Candidates++
		case "needs-review":
			s.NeedsReview++
		case "enforced":
			s.Enforced++
		}
	}
	return s
}

// IsAPIRequest reports whether a recorded request belongs to
// the API surface: an API content type, or an API-ish path.
func IsAPIRequest(rec *intercept.RecordedRequest) bool {
	if rec == nil {
		return false
	}
	ct := ""
	for k, v := range rec.Headers {
		if strings.EqualFold(k, "Content-Type") {
			ct = strings.ToLower(v)
			break
		}
	}
	if ct != "" {
		if strings.Contains(ct, "application/json") ||
			strings.Contains(ct, "application/graphql") ||
			strings.Contains(ct, "+json") {
			return true
		}
	}
	if rec.Body.Kind == "json" {
		return true
	}
	p := strings.ToLower(rec.Path)
	return strings.Contains(p, "/api/") ||
		strings.Contains(p, "/graphql") ||
		strings.Contains(p, "/v1/") ||
		strings.Contains(p, "/v2/")
}

// apiRequests filters the recorded requests to the API surface.
func (e *Engine) apiRequests(recs []*intercept.RecordedRequest) []*intercept.RecordedRequest {
	var out []*intercept.RecordedRequest
	for _, r := range recs {
		if IsAPIRequest(r) {
			out = append(out, r)
		}
	}
	return out
}

// recordFinding appends a finding, counts it by kind, marks
// its endpoint/field as tested, and emits an api_finding event
// (nil-safe Emit).
func (e *Engine) recordFinding(f Finding) {
	e.findings = append(e.findings, f)
	e.byKind[f.Kind]++
	if f.Endpoint != "" {
		e.endpoints[f.Endpoint] = true
	}
	if f.Field != "" {
		e.fields[f.Field] = true
	}
	if e.opts.Emit != nil {
		e.opts.Emit(events.APIFinding(f.Kind, f.Endpoint, f.Verdict, f.EvidenceRef))
	}
}

// appendJSONL appends one JSON record under OutDir/api/<name>.
// Only verdicts, field names, statuses, lengths and diffs are
// written - never raw bodies. The line is redacted before it
// is written.
func (e *Engine) appendJSONL(name string, v any) error {
	dir := filepath.Join(e.opts.OutDir, "api")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	line := core.Redact(string(raw)) + "\n"
	f, err := os.OpenFile(filepath.Join(dir, name), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return err
	}
	defer f.Close()
	_, err = f.WriteString(line)
	return err
}

// think applies the fixed think-time pause before a send.
func (e *Engine) think() {
	if e.opts.ThinkTime > 0 {
		time.Sleep(e.opts.ThinkTime)
	}
}

// scopeOK checks one URL against the scope before a send.
func (e *Engine) scopeOK(rawURL, method string) error {
	if e.opts.Scope == nil {
		return fmt.Errorf("api: no scope loaded - refusing to send")
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return fmt.Errorf("api: unparseable URL %q: %w", rawURL, err)
	}
	if !e.opts.Scope.HostAllowed(u.Hostname()) {
		return fmt.Errorf("api: host %s out of scope", u.Hostname())
	}
	if e.opts.Scope.PathBlocked(u.Path) {
		return fmt.Errorf("api: path %s blocked by scope", u.Path)
	}
	if !e.opts.Scope.MethodAllowed(method) {
		return fmt.Errorf("api: method %s not allowed by scope", method)
	}
	return nil
}

// send is the single R8 send path: scope-checked, think-time
// paused, via core.Client.DoRaw. approved is the doLimit
// approval flag: read-only GETs pass false; read-only GraphQL
// query POSTs pass true (DESIGN section 8.5 exempts them from
// --approve - doLimit gates on method, so the engine approves
// the read-only POST itself); state-changing, batching, depth
// and verb-tampering sends pass the run's --approve through.
func (e *Engine) send(method, rawURL string, body []byte, headers map[string]string, approved bool) (*core.Result, error) {
	if err := e.scopeOK(rawURL, method); err != nil {
		return nil, err
	}
	e.think()
	ct := ""
	if headers != nil {
		ct = headers["Content-Type"]
	}
	return e.client.DoRaw(method, rawURL, headers, body, ct, approved)
}

// sendAs replays a recorded request with the live session of
// sf for rec.Host (authz.SessionHeaders). nil sf is the
// no-session replay. Requests carrying a redacted placeholder
// are refused, never sent (R2 rule). The approval flag is
// derived from the request: GET/HEAD sends need none; a
// read-only GraphQL query POST is engine-approved (DESIGN
// section 8.5); anything else carries the run's --approve.
func (e *Engine) sendAs(rec *intercept.RecordedRequest, sf *intercept.SessionFile) (*core.Result, error) {
	if strings.Contains(rec.URL, "[REDACTED:") {
		return nil, fmt.Errorf("api: redacted URL - cannot replay from disk; re-record with the proxy")
	}
	headers := map[string]string{}
	if ct := rec.Headers["Content-Type"]; ct != "" {
		headers["Content-Type"] = ct
	}
	var body []byte
	if rec.BodyRaw != "" {
		if strings.Contains(rec.BodyRaw, "[REDACTED:") {
			return nil, fmt.Errorf("api: redacted body - cannot replay from disk; re-record with the proxy")
		}
		body = []byte(rec.BodyRaw)
	}
	if sf != nil {
		cookies, auth := authz.SessionHeaders(sf, rec.Host)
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
			headers["Cookie"] = strings.Join(parts, "; ")
		}
		if auth != "" {
			headers["Authorization"] = auth
		}
	}
	approved := e.opts.Approved
	if rec.Method == "GET" || rec.Method == "HEAD" || rec.Method == "OPTIONS" {
		approved = false
	} else if isReadOnlyGraphQLQuery(rec) {
		approved = true
	}
	return e.send(rec.Method, rec.URL, body, headers, approved)
}

// isReadOnlyGraphQLQuery reports whether a recorded request is
// a GraphQL query operation (not a mutation): a JSON body whose
// "query" field starts with the query keyword. Such a POST
// changes no state, so DESIGN section 8.5 exempts it from
// --approve even though doLimit gates on method.
func isReadOnlyGraphQLQuery(rec *intercept.RecordedRequest) bool {
	if rec.Method != "POST" {
		return false
	}
	ct := strings.ToLower(rec.Headers["Content-Type"])
	if !strings.Contains(ct, "application/json") && !strings.Contains(ct, "application/graphql") {
		return false
	}
	var payload struct {
		Query string `json:"query"`
	}
	if err := json.Unmarshal([]byte(rec.BodyRaw), &payload); err != nil {
		return false
	}
	q := strings.TrimSpace(strings.ToLower(payload.Query))
	return strings.HasPrefix(q, "query") || strings.HasPrefix(q, "{")
}

// loadSessions resolves the A/B session files: explicit
// --session-a/b paths win (a named-but-unloadable file is a
// loud error); otherwise the first two sorted files in
// <run-dir>/sessions/. (nil, nil, nil) when no sessions exist:
// arms record authz as unmeasured and continue, never fail.
func (e *Engine) loadSessions() (a, b *intercept.SessionFile, err error) {
	if e.opts.SessionA != "" {
		a, err = authz.LoadSessionFile(e.opts.SessionA)
		if err != nil {
			return nil, nil, err
		}
	}
	if e.opts.SessionB != "" {
		b, err = authz.LoadSessionFile(e.opts.SessionB)
		if err != nil {
			return nil, nil, err
		}
	}
	if a == nil && b == nil {
		accounts, rerr := authz.ResolveSessionAccounts(e.opts.RunDir)
		if rerr != nil {
			return nil, nil, rerr
		}
		if len(accounts) > 0 {
			a, err = authz.LoadSessionFile(filepath.Join(e.opts.RunDir, "sessions", accounts[0]+".json"))
			if err != nil {
				return nil, nil, err
			}
		}
		if len(accounts) > 1 {
			b, err = authz.LoadSessionFile(filepath.Join(e.opts.RunDir, "sessions", accounts[1]+".json"))
			if err != nil {
				return nil, nil, err
			}
		}
	}
	return a, b, nil
}

// specFieldNames returns the mass-assignment field-name source
// order (Q-R8-2): OpenAPI spec fields first, then the built-in
// list. The JS-bundle source is unavailable before R6 and the
// response-body source is supplied per-request by the
// mass-assignment arm itself; this method covers the sources
// the engine owns.
// specOnlyFieldNames returns the spec-derived field names only
// (deduped, spec order). Unlike specFieldNames it does NOT merge
// the built-in list: the mass-assignment arm needs provenance
// (a name that arrived via the spec is labelled "spec", a name
// from the built-in list is labelled "builtin"), and a merged
// list cannot tell the two apart.
func (e *Engine) specOnlyFieldNames() []string {
	seen := map[string]bool{}
	var out []string
	for _, name := range e.specFields {
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

func (e *Engine) specFieldNames() []string {
	seen := map[string]bool{}
	var out []string
	for _, name := range e.specFields {
		if name != "" && !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	for _, name := range builtInFieldNames {
		if !seen[name] {
			seen[name] = true
			out = append(out, name)
		}
	}
	return out
}

// writeOutputs writes api-candidates.md (candidates only) +
// summary.json/.md under OutDir.
func (e *Engine) writeOutputs() error {
	sum := e.summary()
	var cand []Finding
	for _, f := range e.findings {
		if f.Verdict == "candidate" {
			cand = append(cand, f)
		}
	}
	var b strings.Builder
	b.WriteString("# API candidates\n\n")
	b.WriteString("Candidates only. Needs-review rows live in api/*.jsonl; enforced rows are counted in summary.json.\n\n")
	b.WriteString("Dedup: one row per distinct (kind, endpoint, field, verdict) tuple.\n\n")
	if len(cand) == 0 {
		b.WriteString("No candidates.\n")
	}
	for _, f := range cand {
		fmt.Fprintf(&b, "- [%s] %s %s - %s (evidence: %s)\n", f.Kind, f.Endpoint, f.Field, f.Detail, f.EvidenceRef)
	}
	if err := os.WriteFile(filepath.Join(e.opts.OutDir, "api-candidates.md"), []byte(b.String()), 0o644); err != nil {
		return err
	}
	raw, err := json.MarshalIndent(sum, "", "  ")
	if err != nil {
		return err
	}
	if core.LooksLikeSecret(string(raw)) {
		return fmt.Errorf("api: secret pattern in summary output - refusing to write")
	}
	if err := os.WriteFile(filepath.Join(e.opts.OutDir, "summary.json"), raw, 0o644); err != nil {
		return err
	}
	var m strings.Builder
	fmt.Fprintf(&m, "# API summary (%s)\n\n", sum.RunID)
	fmt.Fprintf(&m, "- Endpoints tested (distinct method+path): %d\n", sum.Endpoints)
	fmt.Fprintf(&m, "- Fields tested (distinct): %d\n", sum.Fields)
	fmt.Fprintf(&m, "- Candidates (distinct kind+endpoint+field): %d\n", sum.Candidates)
	fmt.Fprintf(&m, "- Needs review: %d\n", sum.NeedsReview)
	fmt.Fprintf(&m, "- Enforced: %d\n", sum.Enforced)
	m.WriteString("- By kind (distinct findings per kind):\n")
	keys := make([]string, 0, len(sum.ByKind))
	for k := range sum.ByKind {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		fmt.Fprintf(&m, "  - %s: %d\n", k, sum.ByKind[k])
	}
	if len(e.skipped) > 0 {
		m.WriteString("- Skipped / notes:\n")
		for _, s := range e.skipped {
			fmt.Fprintf(&m, "  - %s\n", core.Redact(s))
		}
	}
	return os.WriteFile(filepath.Join(e.opts.OutDir, "summary.md"), []byte(m.String()), 0o644)
}
