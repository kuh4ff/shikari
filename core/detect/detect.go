package detect

import (
	"bufio"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/events"
	"shikari/core/intercept"
	"shikari/core/oast"
	"shikari/core/payloads"
)

// detect.go — the R4 driver: replays recorded requests (R1
// requests.jsonl) with exactly one field mutated, diffs
// baseline-vs-mutant, and promotes candidates only through the
// two-signal rule (confirm.go). DESIGN.md §6.
//
// v1 limits, stated plainly:
//   - GET query points are fully probed. POST form/JSON points
//     are probed only under --approve (a POST is state-changing
//     even with a benign value; R1's repeater gates the same
//     way). Multipart / header / cookie points are skipped with
//     a note.
//   - The driver is UNAUTHENTICATED: recorded cookies/headers
//     are redacted values, so nothing is sent that could carry a
//     live session. Authenticated differential testing needs the
//     R2 session files — a follow-up, not v1 (same documented
//     limitation as R1's from-disk repeater).
//   - A request whose URL or body still carries a
//     "[REDACTED:...]" placeholder is refused, never sent with
//     the placeholder as a value (R2's rule, same reason).

// BaselineMarkerValue is the benign value the baseline replay
// sends for the target parameter. It matches
// pack.BaselineMarker ("SHIKARI_BASELINE_7x9") so baselines are
// comparable across the R-program; the literal is repeated here
// (not imported) because core must not import modules/pack.
const BaselineMarkerValue = "SHIKARI_BASELINE_7x9"

// CanaryMarker is the inert marker carried by XSS probes. It
// matches payloads.Marker ("SHIKARI7X7").
const CanaryMarker = payloads.Marker

// ParamMineMaxEndpoints bounds the hidden-param arm per run:
// guessing is volumetric (one request per wordlist name per
// endpoint), so the arm never runs away. The operator sees the
// endpoint list in --dry-run first (§6.5).
const ParamMineMaxEndpoints = 10

// StoredRevisitMax bounds the stored-XSS revisit walk (distinct
// recorded GET URLs, same host, in recorded order).
const StoredRevisitMax = 20

// Options configures one Detector run.
type Options struct {
	RunDir          string // R1 proxy run dir (requests.jsonl lives here)
	OutDir          string // where outputs go (default RunDir)
	Scope           *core.Scope
	Client          *core.Client
	Approved        bool          // --approve: stored plants, param mining, OAST, cache-poisoning
	DryRun          bool          // print the normalisation list + plan; send nothing
	Stored          bool          // enable the stored-XSS arm (needs Approved)
	ParamMine       bool          // enable the hidden-param arm (needs Approved)
	CachePoison     bool          // enable the cache-poisoning arm (needs Approved)
	OAST            bool          // enable the OAST arm (needs Approved + a configured OASTURL)
	OASTWaitSeconds int           // post-probe OAST cooldown window (0 = 60s / $SHIKARI_OAST_WAIT)
	ThinkTime       time.Duration // fixed pause between sends (R2-owned --think-time-ms, default 1500ms); 0 = none (tests)
	Limit           int           // max recorded requests probed (0 = all)
	Emit            func(events.Event)
}

// Detector runs the R4 differential engine over one recorded run.
type Detector struct {
	opts   Options
	runID  string
	emitFn func(events.Event)

	// Output writers, opened in Run.
	diffsFile  *os.File
	storedFile *os.File
	paramsFile *os.File
	diffsW     *bufio.Writer
	storedW    *bufio.Writer
	paramsW    *bufio.Writer

	// Accumulators.
	diffSeq       int
	verdictCounts map[string]int
	candidates    []Candidate
	needsReview   []Candidate
	skipped       []string
	tests         int
	points        int
	storedN       int
	hiddenLeads   int
	oastPending   []pendingOAST
	oastSeq       int
	oastHits      int
}

// pendingOAST is one sent blind probe awaiting its callback:
// immediate poll missed, cooldown/late-poll may still catch it.
type pendingOAST struct {
	rec       oast.Record
	method    string
	url       string
	param     string
	kind      string
	reflected bool
}

// Candidate is one two-signal-confirmed (or needs-review) result.
type Candidate struct {
	ID       string   `json:"id"`
	Kind     string   `json:"kind"` // boolean-blind | time-based | reflected-xss | stored-xss | hidden-param | cache-poisoning | blind-oast
	Method   string   `json:"method"`
	URL      string   `json:"url"`
	Param    string   `json:"param"`
	Signals  []string `json:"signals"`
	Evidence []string `json:"evidence_refs"`
	Detail   string   `json:"detail"`
}

// DiffRecord is one row of diffs.jsonl: one differential test.
type DiffRecord struct {
	ID         string       `json:"id"`
	Kind       string       `json:"kind"`
	Method     string       `json:"method"`
	URL        string       `json:"url"`
	Param      string       `json:"param"`
	Similarity float64      `json:"similarity,omitempty"`
	Verdict    string       `json:"verdict"` // same | differs | candidate | none | needs-review | refused
	Signals    []string     `json:"signals,omitempty"`
	Evidence   []string     `json:"evidence_refs,omitempty"`
	Words      []string     `json:"differing_words,omitempty"`
	Timing     *TimingStats `json:"timing,omitempty"`
	Detail     string       `json:"detail"`
}

// StoredRecord is one row of stored-xss.jsonl.
type StoredRecord struct {
	PlantID  string `json:"plant_id"`
	Param    string `json:"param"`
	Endpoint string `json:"endpoint"`
	Canary   string `json:"canary"`
	Status   string `json:"status"` // confirmed-on-render | planted-unrendered | needs-review
	Detail   string `json:"detail"`
}

// HiddenParamRecord is one row of hidden-params.jsonl.
type HiddenParamRecord struct {
	Endpoint string `json:"endpoint"`
	Name     string `json:"name"`
	Kind     string `json:"kind"` // param | header
	Lead     bool   `json:"lead"`
	Status   string `json:"status"` // lead-unconfirmed | no-lead
	Detail   string `json:"detail"`
}

// Summary is the run's summary.json (same counts in summary.md).
// Every count states its dedup rule in Dedup.
type Summary struct {
	RunID          string         `json:"run_id"`
	DryRun         bool           `json:"dry_run"`
	Requests       int            `json:"requests"`      // distinct recorded requests read
	Points         int            `json:"points"`        // distinct (method, url, param) injection points tested
	Tests          int            `json:"tests"`         // distinct differential tests (rows in diffs.jsonl)
	Candidates     int            `json:"candidates"`    // distinct two-signal-confirmed candidates
	NeedsReview    int            `json:"needs_review"`  // distinct needs-review rows
	ByKind         map[string]int `json:"by_kind"`       // distinct confirmed candidates by kind
	StoredPlants   int            `json:"stored_plants"` // distinct stored plants
	HiddenLeads    int            `json:"hidden_leads"`  // distinct hidden-param/header leads
	OASTConfigured bool           `json:"oast_configured"`
	OASTHits       int            `json:"oast_hits"`    // distinct probe tokens with an observed callback
	OASTPending    int            `json:"oast_pending"` // distinct tokens still pending (late-poll next run)
	OASTNote       string         `json:"oast_note,omitempty"`
	Skipped        []string       `json:"skipped,omitempty"`
	SecretHits     int            `json:"secret_hits"` // LooksLikeSecret hits over outputs (must be 0)
	Dedup          string         `json:"dedup"`
}

// NewDetector builds a Detector. Scope and Client are required;
// RunDir defaults to "" (Run refuses without it).
func NewDetector(opts Options) *Detector {
	emitFn := opts.Emit
	if emitFn == nil {
		emitFn = events.Emit
	}
	runID := ""
	if opts.RunDir != "" {
		runID = filepath.Base(opts.RunDir)
	}
	return &Detector{opts: opts, runID: runID, emitFn: emitFn}
}

// LoadRecordedRequests reads requests.jsonl (R1 format) from
// dir, one RecordedRequest per line. Blank lines are skipped; a
// corrupt line is counted and skipped (the count is returned).
func LoadRecordedRequests(dir string) ([]intercept.RecordedRequest, int, error) {
	f, err := os.Open(filepath.Join(dir, "requests.jsonl"))
	if err != nil {
		return nil, 0, fmt.Errorf("detect: open requests.jsonl: %w (run shikari proxy first)", err)
	}
	defer f.Close()
	var out []intercept.RecordedRequest
	bad := 0
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var rec intercept.RecordedRequest
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			bad++
			continue
		}
		out = append(out, rec)
	}
	if err := sc.Err(); err != nil {
		return out, bad, fmt.Errorf("detect: read requests.jsonl: %w", err)
	}
	return out, bad, nil
}

// injectionPoint is one (request, param, location) to probe.
type injectionPoint struct {
	rec   intercept.RecordedRequest
	param string
	loc   string // "query" | "form" | "json"
	class string // ParamClasses value, "" when unknown
}

// collectPoints extracts the probeable points from the recorded
// requests: every query param and every form/JSON body key.
// free-text params are the injection surface (§2.2.3); other
// classes are probed too (the differ, not the class, judges),
// but the class is recorded on the point.
func collectPoints(recs []intercept.RecordedRequest) []injectionPoint {
	var out []injectionPoint
	for _, rec := range recs {
		for name := range rec.Query {
			out = append(out, injectionPoint{rec: rec, param: name, loc: "query", class: rec.ParamClasses[name]})
		}
		if rec.Body.Kind == "form" {
			for name := range rec.Body.Form {
				out = append(out, injectionPoint{rec: rec, param: name, loc: "form", class: rec.ParamClasses[name]})
			}
		}
		if rec.Body.Kind == "json" {
			for name := range rec.Body.JSON {
				out = append(out, injectionPoint{rec: rec, param: name, loc: "json", class: rec.ParamClasses[name]})
			}
		}
	}
	return out
}

// DryRunEndpoints returns the distinct (method, path) pairs of
// the recorded requests, in recorded order — the endpoint list
// the operator confirms before --param-mine (§6.5).
func DryRunEndpoints(recs []intercept.RecordedRequest) []string {
	return distinctEndpoints(recs)
}

// distinctEndpoints returns the distinct (method, path) pairs in
// recorded order.
func distinctEndpoints(recs []intercept.RecordedRequest) []string {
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

func (d *Detector) think() {
	if d.opts.ThinkTime > 0 {
		time.Sleep(d.opts.ThinkTime)
	}
}

func (d *Detector) emit(ev events.Event) {
	if d.emitFn != nil {
		d.emitFn(ev)
	}
}

// scopeOK enforces the scope guard on every probe URL (§1.2).
func (d *Detector) scopeOK(rawURL, method string) (bool, string) {
	if d.opts.Scope == nil {
		return false, "no scope loaded — refusing to send"
	}
	u, err := url.Parse(rawURL)
	if err != nil {
		return false, "unparseable URL — refusing to send"
	}
	if !d.opts.Scope.HostAllowed(u.Hostname()) {
		return false, fmt.Sprintf("host %s out of scope", u.Hostname())
	}
	if d.opts.Scope.PathBlocked(u.Path) {
		return false, fmt.Sprintf("path %s blocked by scope", u.Path)
	}
	if !d.opts.Scope.MethodAllowed(method) {
		return false, fmt.Sprintf("method %s not allowed by scope", method)
	}
	return true, ""
}

// hasRedactedPlaceholder refuses a request whose URL or body
// still carries a redacted placeholder — sending "[REDACTED:...]"
// as a value would test a placeholder, not the app (R2's rule).
func hasRedactedPlaceholder(s string) bool {
	return strings.Contains(s, "[REDACTED:")
}

// buildURL rebuilds the recorded request's URL with the target
// param set to value. Other params are kept as recorded.
func buildURL(rec intercept.RecordedRequest, param, value string) (string, error) {
	u, err := url.Parse(rec.URL)
	if err != nil {
		return "", err
	}
	q := u.Query()
	q.Set(param, value)
	u.RawQuery = q.Encode()
	return u.String(), nil
}

// buildBody rebuilds a form/JSON body with the target field set
// to value. It returns (body, contentType, ok): ok is false when
// the recorded body carries a redacted placeholder.
func buildBody(rec intercept.RecordedRequest, param, value string) ([]byte, string, bool) {
	switch rec.Body.Kind {
	case "form":
		v := url.Values{}
		for name, vals := range rec.Body.Form {
			for _, old := range vals {
				if hasRedactedPlaceholder(old) {
					return nil, "", false
				}
				v.Add(name, old)
			}
		}
		v.Set(param, value)
		return []byte(v.Encode()), "application/x-www-form-urlencoded", true
	case "json":
		m := map[string]any{}
		for name, old := range rec.Body.JSON {
			switch t := old.(type) {
			case string:
				if hasRedactedPlaceholder(t) {
					return nil, "", false
				}
			}
			m[name] = old
		}
		m[param] = value
		b, err := json.Marshal(m)
		if err != nil {
			return nil, "", false
		}
		return b, "application/json", true
	}
	return nil, "", false
}

// send performs one scope-guarded probe send for a point. It
// returns nil, nil when the point is un-sendable (skipped with a
// note) rather than an error.
func (d *Detector) send(pt injectionPoint, value string, method string, approved bool) *core.Result {
	var rawURL string
	var body []byte
	var contentType string
	switch pt.loc {
	case "query":
		u, err := buildURL(pt.rec, pt.param, value)
		if err != nil {
			d.skipped = append(d.skipped, fmt.Sprintf("point %s %s param=%s: unparseable URL", pt.rec.Method, pt.rec.Path, pt.param))
			return nil
		}
		rawURL = u
		if hasRedactedPlaceholder(rawURL) {
			d.skipped = append(d.skipped, fmt.Sprintf("point %s %s param=%s: redacted placeholder in URL — refused", pt.rec.Method, pt.rec.Path, pt.param))
			return nil
		}
	default:
		b, ct, ok := buildBody(pt.rec, pt.param, value)
		if !ok {
			d.skipped = append(d.skipped, fmt.Sprintf("point %s %s param=%s: redacted placeholder in body — refused", pt.rec.Method, pt.rec.Path, pt.param))
			return nil
		}
		body, contentType = b, ct
		rawURL = pt.rec.URL
	}
	if ok, reason := d.scopeOK(rawURL, method); !ok {
		d.skipped = append(d.skipped, fmt.Sprintf("point %s %s param=%s: %s", pt.rec.Method, pt.rec.Path, pt.param, reason))
		return nil
	}
	d.think()
	res, err := d.opts.Client.DoRaw(method, rawURL, nil, body, contentType, approved)
	if err != nil || res == nil {
		return nil
	}
	return res
}

// probeApproved returns the approval flag for a probe send:
// POST (state-changing) sends carry the run's --approve; GET
// sends do not need it. doLimit refuses a destructive method
// without approved=true, so a POST point probed without it
// would fail every send — the Run loop already skips POST
// points entirely when --approve is absent.
func (d *Detector) probeApproved(method string) bool {
	if method == "GET" || method == "HEAD" || method == "OPTIONS" {
		return false
	}
	return d.opts.Approved
}

// recordDiff appends one DiffRecord to diffs.jsonl and counts it.
func (d *Detector) recordDiff(rec DiffRecord) string {
	d.diffSeq++
	d.tests++
	if d.verdictCounts == nil {
		d.verdictCounts = map[string]int{}
	}
	d.verdictCounts[rec.Verdict]++
	rec.ID = fmt.Sprintf("diff-%s-%d", d.runID, d.diffSeq)
	line, _ := json.Marshal(rec)
	// Nil-safe: arm-level callers (tests, and any future
	// single-arm use) may call recordDiff before openOutputs.
	// The row is still counted; only the file write is skipped.
	if d.diffsW != nil {
		_, _ = d.diffsW.Write(line)
		_ = d.diffsW.WriteByte('\n')
		_ = d.diffsW.Flush() // per-write: force-kill keeps findings (wave3c)
	}
	return rec.ID
}

// addCandidate records a confirmed candidate and emits the
// diff_candidate event (§2.5).
func (d *Detector) addCandidate(c Candidate) {
	d.candidates = append(d.candidates, c)
	d.emit(events.DiffCandidate(c.Kind, c.URL, "confirmed", "diff-candidates.md#"+c.ID))
}

// addNeedsReview records a needs-review row (never a finding).
func (d *Detector) addNeedsReview(c Candidate) {
	d.needsReview = append(d.needsReview, c)
}

// confirm wraps confirm.go with the driver's config: BOLA is
// unavailable until R2 merges; OAST is configured only when the
// scope carries an OASTURL (D4).
func (d *Detector) confirm(signals []Signal, refs []string) Confirmation {
	oastURL, _ := core.ResolveOASTURL(d.opts.Scope.OASTURL)
	return Confirm(ConfirmConfig{BOLAAvailable: false, OASTConfigured: oastURL != ""}, signals, refs)
}

// probeBoolean runs the boolean-blind arm for one point: each
// context pair in turn, with a repeat run on a hit. It returns
// (hit, errorOracleHit, detail). A hit is the arm-level signal
// only — the caller assembles the second signal and confirms.
// Non-hits are recorded here as "none" rows; a hit is NOT
// recorded here (the caller records it with the confirmation
// outcome, so one hit is one row).
func (d *Detector) probeBoolean(pt injectionPoint, method string) (bool, bool, string) {
	base := d.send(pt, BaselineMarkerValue, method, d.probeApproved(method))
	if base == nil {
		_ = d.recordDiff(DiffRecord{Kind: "boolean-blind", Method: method, URL: pt.rec.URL, Param: pt.param, Verdict: "error", Detail: "boolean-blind: baseline send failed — no verdict"})
		return false, false, "boolean-blind: baseline send failed"
	}
	for _, pair := range BooleanPairs() {
		trueResp := d.send(pt, pair.True, method, d.probeApproved(method))
		if trueResp == nil {
			return false, false, "boolean-blind: true leg send failed"
		}
		falseResp := d.send(pt, pair.False, method, d.probeApproved(method))
		if falseResp == nil {
			return false, false, "boolean-blind: false leg send failed"
		}
		// Error oracle on the pair responses: a dialect error
		// in the false response is the second signal.
		_, errHit := ErrorOracle(base.Body, falseResp.Body)
		// Repeat run for the confirmation.
		trueRep := d.send(pt, pair.True, method, d.probeApproved(method))
		falseRep := d.send(pt, pair.False, method, d.probeApproved(method))
		verdict, reason := BooleanVerdict(base, trueResp, falseResp, trueRep, falseRep)
		detail := fmt.Sprintf("boolean-blind (%s): %s", pair.Context, reason)
		if verdict == "candidate" {
			return true, errHit, detail
		}
		_ = d.recordDiff(DiffRecord{Kind: "boolean-blind", Method: method, URL: pt.rec.URL, Param: pt.param, Verdict: "none", Detail: detail})
	}
	return false, false, "boolean-blind: no context pair fired"
}

// probeTiming runs the time-based arm for one point: n>=5
// baseline samples (benign marker) + n>=5 control samples
// (SLEEP(0), same shape, no delay) + n>=5 mutant samples
// (SLEEP(5)). Wiring gap 1 (2026-12-18): the verdict must pass
// BOTH TimingVerdict (baseline vs mutant) AND TimingGuard
// (baseline/control/payload statistical guard) - a slow server
// delays the control too, and one slow response among fast
// ones is jitter; neither confirms. It returns (stats,
// armVerdict, sleepReflected, err). The arm verdict
// "candidate" is the timing signal only - the caller assembles
// the second signal (reflection of the sleep payload, per the
// "reflection + timing" pair) and confirms. A non-candidate is
// recorded here as a "none" row; a candidate is NOT recorded
// here (the caller records it with the confirmation outcome,
// so one hit is one row). A sample-count error is returned,
// never a candidate.
func (d *Detector) probeTiming(pt injectionPoint, method string) (*TimingStats, string, bool, error) {
	sleep, control, ok := SleepPair("mysql")
	if !ok {
		return nil, "none", false, fmt.Errorf("no sleep pair for dbms")
	}
	var baseSamples, ctrlSamples, mutSamples []time.Duration
	var reflected bool
	for i := 0; i < TimingMinSamples; i++ {
		if r := d.send(pt, BaselineMarkerValue, method, d.probeApproved(method)); r != nil {
			baseSamples = append(baseSamples, r.Duration)
		}
	}
	for i := 0; i < TimingMinSamples; i++ {
		if r := d.send(pt, control, method, d.probeApproved(method)); r != nil {
			ctrlSamples = append(ctrlSamples, r.Duration)
		}
	}
	for i := 0; i < TimingMinSamples; i++ {
		if r := d.send(pt, sleep, method, d.probeApproved(method)); r != nil {
			mutSamples = append(mutSamples, r.Duration)
			if strings.Contains(r.Body, "SLEEP(5)") {
				reflected = true
			}
		}
	}
	st, verdict, err := TimingVerdict(baseSamples, mutSamples)
	if err != nil {
		return nil, "none", false, err
	}
	st.Control = ctrlSamples
	if len(ctrlSamples) > 0 {
		cs := append([]time.Duration(nil), ctrlSamples...)
		sort.Slice(cs, func(i, j int) bool { return cs[i] < cs[j] })
		_, st.ControlMedian, _ = quartiles(cs)
	}
	detail := TimingVerdictReason(st)
	if verdict == "candidate" {
		if pass, why := TimingGuard(baseSamples, ctrlSamples, mutSamples); !pass {
			verdict = "none"
			detail += " | timing guard refused: " + why
		} else {
			detail += " | timing guard passed: " + why
		}
	}
	if verdict != "candidate" {
		_ = d.recordDiff(DiffRecord{Kind: "time-based", Method: method, URL: pt.rec.URL, Param: pt.param, Verdict: "none", Timing: st, Detail: detail})
		return st, "none", reflected, nil
	}
	return st, "candidate", reflected, nil
}

// probeXSS runs the reflected-XSS arm for one point: reflect a
// benign marker, classify the sink, fire the sink-tailored
// payload, and judge the landing. A landing confirms only with
// the two-signal rule (reflection + render).
func (d *Detector) probeXSS(pt injectionPoint, method string) {
	markerRes := d.send(pt, CanaryMarker, method, d.probeApproved(method))
	if markerRes == nil {
		return
	}
	off := strings.Index(markerRes.Body, CanaryMarker)
	if off < 0 {
		return // no reflection: nothing to classify
	}
	sink := ClassifySink(markerRes.Body, off)
	payload, ok := PayloadForSink(sink, CanaryMarker)
	if !ok {
		_ = d.recordDiff(DiffRecord{Kind: "reflected-xss", Method: method, URL: pt.rec.URL, Param: pt.param, Verdict: "none", Detail: fmt.Sprintf("reflected-xss: marker reflected in sink %s, no tailored payload — no probe fired", sink)})
		return
	}
	mut := d.send(pt, payload, method, d.probeApproved(method))
	if mut == nil {
		return
	}
	if rendered, rsink := RendersOnRender(mut.Body, payload); rendered {
		detail := fmt.Sprintf("reflected-xss: payload landed in %s sink (%s)", sink, rsink)
		conf := d.confirm([]Signal{SignalReflection, SignalRender}, []string{"diffs.jsonl", "diffs.jsonl"})
		id := d.recordDiff(DiffRecord{Kind: "reflected-xss", Method: method, URL: pt.rec.URL, Param: pt.param, Verdict: conf.Verdict, Signals: signalNames(conf.Signals), Evidence: conf.EvidenceRefs, Detail: detail + " | " + conf.Reason})
		if conf.Verdict == "confirmed" {
			d.addCandidate(Candidate{ID: id, Kind: "reflected-xss", Method: method, URL: pt.rec.URL, Param: pt.param, Signals: signalNames(conf.Signals), Evidence: conf.EvidenceRefs, Detail: detail})
		} else {
			d.addNeedsReview(Candidate{ID: id, Kind: "reflected-xss", Method: method, URL: pt.rec.URL, Param: pt.param, Signals: signalNames(conf.Signals), Evidence: conf.EvidenceRefs, Detail: detail + " | " + conf.Reason})
		}
		return
	}
	_ = d.recordDiff(DiffRecord{Kind: "reflected-xss", Method: method, URL: pt.rec.URL, Param: pt.param, Verdict: "needs-review", Detail: "reflected-xss: payload reflected but never rendered — needs-review, never a finding"})
	d.addNeedsReview(Candidate{Kind: "reflected-xss", Method: method, URL: pt.rec.URL, Param: pt.param, Detail: "reflected-xss: payload reflected but never rendered — needs-review, never a finding"})
}

// probeOAST runs the blind OAST arm for one point (gated +
// configured only), wave4 orchestration: a per-point opaque
// token recorded in the correlation store BEFORE sending, an
// immediate poll over every observable channel (managed-client
// log / interactions JSONL / twin /oast-check — the managed
// interactsh payload URL has no /oast-check, which is why the
// old Check-only poll could never hit), then the post-probe
// cooldown + next-run late-poll for delayed callbacks. A
// callback alone is one signal; it confirms only with a second.
func (d *Detector) probeOAST(pt injectionPoint, method string) {
	oastURL, _ := core.ResolveOASTURL(d.opts.Scope.OASTURL)
	if oastURL == "" {
		return
	}
	if err := oast.Valid(oastURL, d.opts.Scope.Target); err != nil {
		d.skipped = append(d.skipped, "oast arm: oast_url invalid: "+err.Error())
		return
	}
	d.oastSeq++
	tok := oast.PointToken(fmt.Sprintf("s%d", d.oastSeq))
	markerURL := oast.MarkerURL(oastURL, tok)
	rec := oast.Record{Token: tok, Class: "blind-oast", Hunter: "detect-oast",
		Method: method, Endpoint: pt.rec.URL, Param: pt.param,
		MarkerHost: oastHost(oastURL)}
	_ = oast.AppendRecord(d.opts.Scope.OASTHome, rec)
	mut := d.send(pt, markerURL, method, d.probeApproved(method))
	if mut == nil {
		return
	}
	pend := pendingOAST{rec: rec, method: method, url: pt.rec.URL, param: pt.param,
		kind: "blind-oast", reflected: strings.Contains(mut.Body, tok)}
	if hit, _ := oast.WaitForHit(oastURL, tok, d.opts.Scope.OASTLogPaths, 3*time.Second); hit != nil {
		d.oastHit(pend, hit)
		return
	}
	d.oastPending = append(d.oastPending, pend)
}

func oastHost(raw string) string {
	if u, err := url.Parse(raw); err == nil {
		return u.Host
	}
	return ""
}

// oastHit emits the candidate/needs-review row for one observed
// callback, with rung + interaction evidence + FP tag. A
// self/unfurler/scanner-tagged hit is never confirmed.
func (d *Detector) oastHit(pend pendingOAST, hit *oast.Interaction) {
	d.oastHits++
	_ = oast.MarkHit(d.opts.Scope.OASTHome, pend.rec, hit, false)
	rung := oast.RungFor(hit.Protocol, pend.rec.Class)
	fp := oast.FPTag(hit.UserAgent)
	detail := fmt.Sprintf("%s: callback observed rung=%s token=%s | %s", pend.kind, rung, pend.rec.Token, hit.Evidence())
	if fp != "" {
		detail += " | fp-tag=" + fp + " (never confirmed on this hit alone)"
	}
	signals := []Signal{SignalOASTCallback}
	refs := []string{"oast:" + pend.rec.Token}
	if pend.reflected && fp == "" {
		signals = append(signals, SignalReflection)
		refs = append(refs, "diffs.jsonl")
	}
	conf := d.confirm(signals, refs)
	id := d.recordDiff(DiffRecord{Kind: pend.kind, Method: pend.method, URL: pend.url, Param: pend.param, Verdict: conf.Verdict, Signals: signalNames(conf.Signals), Evidence: conf.EvidenceRefs, Detail: detail + " | " + conf.Reason})
	if conf.Verdict == "confirmed" {
		d.addCandidate(Candidate{ID: id, Kind: pend.kind, Method: pend.method, URL: pend.url, Param: pend.param, Signals: signalNames(conf.Signals), Evidence: conf.EvidenceRefs, Detail: detail})
	} else {
		d.addNeedsReview(Candidate{ID: id, Kind: pend.kind, Method: pend.method, URL: pend.url, Param: pend.param, Signals: signalNames(conf.Signals), Evidence: conf.EvidenceRefs, Detail: detail + " | " + conf.Reason})
	}
}

// probeOASTXXE is the blind-XXE arm (wave4; BC45 stays
// internal-entity only by design, this is the --approve-gated
// external-entity detection probe): one XML POST per distinct
// recorded endpoint, external + parameter entity pointing at a
// per-endpoint token marker. Detection only: the entity target
// is our own collaborator, no file/data exfiltration payload.
func (d *Detector) probeOASTXXE(recs []intercept.RecordedRequest) {
	oastURL, _ := core.ResolveOASTURL(d.opts.Scope.OASTURL)
	if oastURL == "" || oast.Valid(oastURL, d.opts.Scope.Target) != nil {
		return
	}
	// Prioritise XML-shaped endpoints (xml/soap/upload/api in
	// path, recorded POST first): XXE needs an XML parser, and
	// spraying every endpoint with XML POSTs is impolite.
	ordered := append([]intercept.RecordedRequest(nil), recs...)
	sort.SliceStable(ordered, func(i, j int) bool {
		score := func(r intercept.RecordedRequest) int {
			n := 0
			lp := strings.ToLower(r.Path)
			for _, hint := range []string{"xml", "soap", "upload", "import", "api"} {
				if strings.Contains(lp, hint) {
					n += 2
				}
			}
			if r.Method == "POST" {
				n++
			}
			return n
		}
		return score(ordered[i]) > score(ordered[j])
	})
	seen := map[string]bool{}
	sent := 0
	for _, rec := range ordered {
		endpoint := stripQuery(rec.URL)
		if seen[endpoint] || sent >= 5 {
			continue
		}
		seen[endpoint] = true
		if ok, _ := d.scopeOK(endpoint, "POST"); !ok {
			continue
		}
		d.oastSeq++
		tok := oast.PointToken(fmt.Sprintf("x%d", d.oastSeq))
		marker := oast.MarkerURL(oastURL, tok)
		orec := oast.Record{Token: tok, Class: "xxe", Hunter: "detect-xxe",
			Method: "POST", Endpoint: endpoint, Param: "(xml-body)", MarkerHost: oastHost(oastURL)}
		_ = oast.AppendRecord(d.opts.Scope.OASTHome, orec)
		body := `<?xml version="1.0"?><!DOCTYPE r [ <!ENTITY % pe SYSTEM "` + marker + `"> %pe; <!ENTITY xxe SYSTEM "` + marker + `"> ]><r>&xxe;</r>`
		d.think()
		res, err := d.opts.Client.DoRaw("POST", endpoint, nil, []byte(body), "application/xml", true)
		if err != nil || res == nil {
			continue
		}
		sent++
		pend := pendingOAST{rec: orec, method: "POST", url: endpoint, param: "(xml-body)", kind: "blind-xxe"}
		if hit, _ := oast.WaitForHit(oastURL, tok, d.opts.Scope.OASTLogPaths, 3*time.Second); hit != nil {
			d.oastHit(pend, hit)
		} else {
			d.oastPending = append(d.oastPending, pend)
		}
	}
}

// cooldownOAST polls pending tokens for the post-probe window
// (default 60s, --oast-wait/$SHIKARI_OAST_WAIT): synchronous
// SSRF/XXE land in seconds, queued/analytics fetches need the
// window. Still-pending tokens stay in the correlation store
// for the next run's late-poll — honestly bounded, never
// silently dropped.
func (d *Detector) cooldownOAST() {
	if len(d.oastPending) == 0 {
		return
	}
	oastURL, _ := core.ResolveOASTURL(d.opts.Scope.OASTURL)
	window := oast.WaitWindow(d.opts.OASTWaitSeconds, 60*time.Second)
	deadline := time.Now().Add(window)
	pending := d.oastPending
	d.oastPending = nil
	for len(pending) > 0 {
		var still []pendingOAST
		for _, pend := range pending {
			if hit := oast.FindInLogs(d.opts.Scope.OASTLogPaths, pend.rec.Token); hit != nil {
				d.oastHit(pend, hit)
				continue
			}
			if oastURL != "" && !oast.IsInteractshPayloadURL(oastURL) {
				if ok, err := oast.Check(oastURL, pend.rec.Token); err == nil && ok {
					d.oastHit(pend, &oast.Interaction{Protocol: "http", FirstLine: "callback observed via /oast-check (cooldown)"})
					continue
				}
			}
			still = append(still, pend)
		}
		pending = still
		if len(pending) == 0 || !time.Now().Before(deadline) {
			break
		}
		wait := time.Second
		if rem := time.Until(deadline); rem < wait {
			wait = rem
		}
		time.Sleep(wait)
	}
	for _, pend := range pending {
		_ = d.recordDiff(DiffRecord{Kind: pend.kind, Method: pend.method, URL: pend.url, Param: pend.param, Verdict: "none",
			Detail: fmt.Sprintf("%s: no callback within cooldown for token %s - record stays pending, late callback resolves on next run", pend.kind, pend.rec.Token)})
	}
	d.oastPending = pending
}

// probeStored runs the stored-XSS arm for one point (gated):
// plant a canary-marked payload through the point, then revisit
// the recorded inventory and judge ON RENDER.
func (d *Detector) probeStored(pt injectionPoint, method string, revisitURLs []string) {
	canary := CanaryMarker + "-" + randomHex(4)
	payload := "<svg/onload=" + canary + ">"
	plant := StoredPlant{
		ID:       fmt.Sprintf("stored-%s-%d", d.runID, d.storedN+1),
		Param:    pt.param,
		Endpoint: pt.rec.URL,
		Payload:  payload,
		Canary:   canary,
	}
	planted := d.send(pt, payload, method, d.probeApproved(method))
	if planted == nil {
		d.skipped = append(d.skipped, fmt.Sprintf("stored plant %s: plant send failed", plant.ID))
		return
	}
	d.storedN++
	var bodies []string
	for _, u := range revisitURLs {
		if ok, _ := d.scopeOK(u, "GET"); !ok {
			continue
		}
		d.think()
		if res, err := d.opts.Client.DoRaw("GET", u, nil, nil, "", false); err == nil && res != nil {
			bodies = append(bodies, res.Body)
		}
	}
	status, reason := EvaluateStored(plant, bodies)
	line, _ := json.Marshal(StoredRecord{PlantID: plant.ID, Param: plant.Param, Endpoint: plant.Endpoint, Canary: plant.Canary, Status: status, Detail: reason})
	if d.storedW != nil {
		_, _ = d.storedW.Write(line)
		_ = d.storedW.WriteByte('\n')
		_ = d.storedW.Flush() // per-write: force-kill keeps findings (wave3c)
	}
	if status == StoredConfirmedOnRender {
		conf := d.confirm([]Signal{SignalReflection, SignalRender}, []string{"stored-xss.jsonl", "stored-xss.jsonl"})
		id := d.recordDiff(DiffRecord{Kind: "stored-xss", Method: method, URL: pt.rec.URL, Param: pt.param, Verdict: conf.Verdict, Signals: signalNames(conf.Signals), Evidence: conf.EvidenceRefs, Detail: reason + " | " + conf.Reason})
		if conf.Verdict == "confirmed" {
			d.addCandidate(Candidate{ID: id, Kind: "stored-xss", Method: method, URL: pt.rec.URL, Param: pt.param, Signals: signalNames(conf.Signals), Evidence: conf.EvidenceRefs, Detail: reason})
		} else {
			d.addNeedsReview(Candidate{ID: id, Kind: "stored-xss", Method: method, URL: pt.rec.URL, Param: pt.param, Signals: signalNames(conf.Signals), Evidence: conf.EvidenceRefs, Detail: reason + " | " + conf.Reason})
		}
		return
	}
	_ = d.recordDiff(DiffRecord{Kind: "stored-xss", Method: method, URL: pt.rec.URL, Param: pt.param, Verdict: status, Detail: reason})
	d.addNeedsReview(Candidate{Kind: "stored-xss", Method: method, URL: pt.rec.URL, Param: pt.param, Detail: reason})
}

// probeParamMine runs the hidden-param/header arm for one
// endpoint (gated): one candidate per request, baseline vs
// mutant diff. A behaviour change is a LEAD, confirmed by manual
// replay — never a finding on its own.
func (d *Detector) probeParamMine(endpointURL string) {
	base := d.sendRaw("GET", endpointURL)
	if base == nil {
		return
	}
	for _, name := range HiddenParamWordlist {
		mutURL := endpointURL
		if strings.Contains(mutURL, "?") {
			mutURL += "&"
		} else {
			mutURL += "?"
		}
		mutURL += url.QueryEscape(name) + "=" + url.QueryEscape(CanaryMarker)
		mut := d.sendRaw("GET", mutURL)
		if mut == nil {
			continue
		}
		lead, reason := EvaluateHiddenParam(base, mut)
		status := "no-lead"
		if lead {
			status = "lead-unconfirmed"
			d.hiddenLeads++
		}
		line, _ := json.Marshal(HiddenParamRecord{Endpoint: endpointURL, Name: name, Kind: "param", Lead: lead, Status: status, Detail: reason})
		if d.paramsW != nil {
			_, _ = d.paramsW.Write(line)
			_ = d.paramsW.WriteByte('\n')
			_ = d.paramsW.Flush() // per-write: force-kill keeps findings (wave3c)
		}
	}
	for _, h := range HiddenHeaderList {
		mut := d.sendRawHeaders("GET", endpointURL, map[string]string{h: CanaryMarker})
		if mut == nil {
			continue
		}
		lead, reason := EvaluateHiddenParam(base, mut)
		status := "no-lead"
		if lead {
			status = "lead-unconfirmed"
			d.hiddenLeads++
		}
		line, _ := json.Marshal(HiddenParamRecord{Endpoint: endpointURL, Name: h, Kind: "header", Lead: lead, Status: status, Detail: reason})
		if d.paramsW != nil {
			_, _ = d.paramsW.Write(line)
			_ = d.paramsW.WriteByte('\n')
			_ = d.paramsW.Flush() // per-write: force-kill keeps findings (wave3c)
		}
	}
}

// sendRaw is a scope-guarded GET for the param-mine /
// cache-poison arms (plain URL, no point rebuild).
func (d *Detector) sendRaw(method, rawURL string) *core.Result {
	return d.sendRawHeaders(method, rawURL, nil)
}

func (d *Detector) sendRawHeaders(method, rawURL string, headers map[string]string) *core.Result {
	if ok, reason := d.scopeOK(rawURL, method); !ok {
		d.skipped = append(d.skipped, fmt.Sprintf("param-mine %s: %s", rawURL, reason))
		return nil
	}
	d.think()
	res, err := d.opts.Client.DoRaw(method, rawURL, headers, nil, "", false)
	if err != nil || res == nil {
		return nil
	}
	return res
}

// probeCachePoison runs the cache-poisoning oracle for one point
// (gated): the poison probe carries a cache-buster and the
// payload; the clean follow-up re-requests the SAME cache-busted
// URL without the payload. Reflection alone is NOT poisoning.
func (d *Detector) probeCachePoison(pt injectionPoint, method string) {
	busted, err := buildURL(pt.rec, pt.param, CanaryMarker)
	if err != nil {
		return
	}
	busted = WithCacheBuster(busted)
	base := d.sendRaw(method, busted)
	if base == nil {
		return
	}
	// The poison probe: same cache-buster, payload as the value.
	poisonURL, err := buildURL(pt.rec, pt.param, "<svg/onload="+CanaryMarker+">")
	if err != nil {
		return
	}
	// Keep the same cb= value as the baseline URL so the
	// poison and the follow-up share one cache key.
	poisonURL = keepCacheBuster(busted, poisonURL)
	poisoned := d.sendRaw(method, poisonURL)
	if poisoned == nil {
		return
	}
	clean := d.sendRaw(method, busted)
	if clean == nil {
		return
	}
	payload := "<svg/onload=" + CanaryMarker + ">"
	poisonedOK, reason := EvaluateCachePoison(base, poisoned, clean, payload)
	verdict := "none"
	if poisonedOK {
		conf := d.confirm([]Signal{SignalReflection, SignalCachePersistence}, []string{"diffs.jsonl", "diffs.jsonl"})
		verdict = conf.Verdict
		id := d.recordDiff(DiffRecord{Kind: "cache-poisoning", Method: method, URL: pt.rec.URL, Param: pt.param, Verdict: verdict, Signals: signalNames(conf.Signals), Evidence: conf.EvidenceRefs, Detail: reason + " | " + conf.Reason})
		if conf.Verdict == "confirmed" {
			d.addCandidate(Candidate{ID: id, Kind: "cache-poisoning", Method: method, URL: pt.rec.URL, Param: pt.param, Signals: signalNames(conf.Signals), Evidence: conf.EvidenceRefs, Detail: reason})
		} else {
			d.addNeedsReview(Candidate{ID: id, Kind: "cache-poisoning", Method: method, URL: pt.rec.URL, Param: pt.param, Signals: signalNames(conf.Signals), Evidence: conf.EvidenceRefs, Detail: reason + " | " + conf.Reason})
		}
		return
	}
	_ = d.recordDiff(DiffRecord{Kind: "cache-poisoning", Method: method, URL: pt.rec.URL, Param: pt.param, Verdict: verdict, Detail: reason})
}

// keepCacheBuster copies the cb= value from src into dst (both
// already have a cb= parameter; dst's is replaced).
func keepCacheBuster(src, dst string) string {
	su, err1 := url.Parse(src)
	du, err2 := url.Parse(dst)
	if err1 != nil || err2 != nil {
		return dst
	}
	cb := su.Query().Get("cb")
	if cb == "" {
		return dst
	}
	q := du.Query()
	q.Set("cb", cb)
	du.RawQuery = q.Encode()
	return du.String()
}

func randomHex(n int) string {
	b := make([]byte, n)
	if _, err := rand.Read(b); err != nil {
		return "fallback"
	}
	return hex.EncodeToString(b)
}

// openOutputs opens the §6.4 writers under outDir.
func (d *Detector) openOutputs() error {
	outDir := d.opts.OutDir
	if outDir == "" {
		outDir = d.opts.RunDir
	}
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return fmt.Errorf("detect: create out dir: %w", err)
	}
	var err error
	d.diffsFile, err = os.OpenFile(filepath.Join(outDir, "diffs.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	d.storedFile, err = os.OpenFile(filepath.Join(outDir, "stored-xss.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	d.paramsFile, err = os.OpenFile(filepath.Join(outDir, "hidden-params.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	d.diffsW = bufio.NewWriter(d.diffsFile)
	d.storedW = bufio.NewWriter(d.storedFile)
	d.paramsW = bufio.NewWriter(d.paramsFile)
	return nil
}

func (d *Detector) closeOutputs() {
	for _, w := range []*bufio.Writer{d.diffsW, d.storedW, d.paramsW} {
		if w != nil {
			_ = w.Flush()
		}
	}
	for _, f := range []*os.File{d.diffsFile, d.storedFile, d.paramsFile} {
		if f != nil {
			_ = f.Close()
		}
	}
}

// Run executes the differential engine over the recorded run.
// It always writes summary.json/summary.md (even on a dry run or
// an empty run), and returns the summary.
func (d *Detector) Run() (*Summary, error) {
	if d.opts.RunDir == "" {
		return nil, fmt.Errorf("detect: --run-dir is required (an R1 proxy run dir)")
	}
	if d.opts.Scope == nil || d.opts.Client == nil {
		return nil, fmt.Errorf("detect: scope and client are required")
	}
	outDir := d.opts.OutDir
	if outDir == "" {
		outDir = d.opts.RunDir
	}
	recs, bad, err := LoadRecordedRequests(d.opts.RunDir)
	if err != nil {
		return nil, err
	}
	if bad > 0 {
		d.skipped = append(d.skipped, fmt.Sprintf("%d corrupt requests.jsonl line(s) skipped", bad))
	}
	points := collectPoints(recs)
	if d.opts.Limit > 0 && len(points) > d.opts.Limit {
		d.skipped = append(d.skipped, fmt.Sprintf("--limit %d: %d point(s) not probed", d.opts.Limit, len(points)-d.opts.Limit))
		points = points[:d.opts.Limit]
	}
	oastURL, _ := core.ResolveOASTURL(d.opts.Scope.OASTURL)
	oastNote := "OAST not configured (D4 — no collaborator URL; blind findings stay needs-review, SSRF ceiling Medium)"
	if oastURL != "" {
		oastNote = "OAST configured (collaborator URL present; never printed)"
	}

	// --dry-run: print the normalisation list + the plan, send
	// nothing, write a dry-run summary.
	if d.opts.DryRun {
		sum := &Summary{
			RunID: d.runID, DryRun: true, Requests: len(recs), Points: len(points),
			OASTConfigured: oastURL != "", OASTNote: oastNote, Skipped: d.skipped,
			Dedup: summaryDedup(),
		}
		if err := writeSummary(outDir, sum, d.candidates, d.needsReview); err != nil {
			return sum, err
		}
		return sum, nil
	}

	// Gate notes: gated arms without --approve run zero sends.
	if d.opts.Stored && !d.opts.Approved {
		d.skipped = append(d.skipped, "stored-XSS arm refused: needs --approve per run (writes a payload into the test account)")
	}
	if d.opts.ParamMine && !d.opts.Approved {
		d.skipped = append(d.skipped, "hidden-param arm refused: needs --approve per run (volumetric guessing)")
	}
	if d.opts.CachePoison && !d.opts.Approved {
		d.skipped = append(d.skipped, "cache-poisoning arm refused: needs --approve per run")
	}
	if d.opts.OAST && !d.opts.Approved {
		d.skipped = append(d.skipped, "OAST arm refused: needs --approve per run (out-of-band traffic)")
	}
	if d.opts.OAST && oastURL == "" {
		d.skipped = append(d.skipped, "OAST arm skipped: not configured (D4 — no collaborator URL; blind findings stay needs-review)")
	}

	if err := d.openOutputs(); err != nil {
		return nil, err
	}
	defer d.closeOutputs()

	// Revisit inventory for the stored arm: distinct recorded
	// GET URLs, same-host-agnostic (scopeOK filters per URL).
	var revisitURLs []string
	seenURL := map[string]bool{}
	for _, rec := range recs {
		if rec.Method == "GET" && !seenURL[rec.URL] {
			seenURL[rec.URL] = true
			revisitURLs = append(revisitURLs, rec.URL)
		}
	}
	if len(revisitURLs) > StoredRevisitMax {
		revisitURLs = revisitURLs[:StoredRevisitMax]
	}

	// Per-point arms: boolean, timing, reflected XSS, OAST.
	// POST points probe only under --approve (state-changing).
	// Confirmation assembly lives here, not in the arms: an arm
	// returns its signal, and this loop pairs it with a second
	// independent signal before anything is a candidate.
	// Valid pairs (§6.3.4 + the independence rule): boolean-pair
	// + error-oracle, boolean-pair + timing (content contrast
	// vs time contrast — different observables), reflection +
	// timing, any signal + OAST callback.
	for _, pt := range points {
		method := "GET"
		if pt.loc != "query" {
			if !d.opts.Approved {
				d.skipped = append(d.skipped, fmt.Sprintf("point %s %s param=%s: POST point skipped without --approve (state-changing)", pt.rec.Method, pt.rec.Path, pt.param))
				continue
			}
			method = pt.rec.Method
			if method == "" {
				method = "POST"
			}
		}
		d.points++
		boolHit, errHit, boolDetail := d.probeBoolean(pt, method)
		if boolHit {
			signals := []Signal{SignalBooleanPair}
			refs := []string{"diffs.jsonl"}
			detail := boolDetail
			var tstat *TimingStats
			if errHit {
				signals = append(signals, SignalErrorOracle)
				refs = append(refs, "diffs.jsonl")
			} else if st, tverdict, reflected, terr := d.probeTiming(pt, method); terr == nil && tverdict == "candidate" {
				signals = append(signals, SignalTiming)
				refs = append(refs, "diffs.jsonl")
				tstat = st
				detail += " | " + TimingVerdictReason(st)
				_ = reflected
			}
			conf := d.confirm(signals, refs)
			id := d.recordDiff(DiffRecord{Kind: "boolean-blind", Method: method, URL: pt.rec.URL, Param: pt.param, Verdict: conf.Verdict, Signals: signalNames(conf.Signals), Evidence: conf.EvidenceRefs, Timing: tstat, Detail: detail + " | " + conf.Reason})
			if conf.Verdict == "confirmed" {
				d.addCandidate(Candidate{ID: id, Kind: "boolean-blind", Method: method, URL: pt.rec.URL, Param: pt.param, Signals: signalNames(conf.Signals), Evidence: conf.EvidenceRefs, Detail: detail})
			} else {
				d.addNeedsReview(Candidate{ID: id, Kind: "boolean-blind", Method: method, URL: pt.rec.URL, Param: pt.param, Signals: signalNames(conf.Signals), Evidence: conf.EvidenceRefs, Detail: detail + " | " + conf.Reason})
			}
		} else if st, tverdict, reflected, terr := d.probeTiming(pt, method); terr != nil {
			d.skipped = append(d.skipped, fmt.Sprintf("point %s %s param=%s: timing refused (%v)", pt.rec.Method, pt.rec.Path, pt.param, terr))
		} else if tverdict == "candidate" {
			// Standalone timing candidate: the second signal
			// is reflection of the sleep payload ("reflection
			// + timing", §6.3.4). Without it, needs-review.
			signals := []Signal{SignalTiming}
			refs := []string{"diffs.jsonl"}
			if reflected {
				signals = append(signals, SignalReflection)
				refs = append(refs, "diffs.jsonl")
			}
			conf := d.confirm(signals, refs)
			id := d.recordDiff(DiffRecord{Kind: "time-based", Method: method, URL: pt.rec.URL, Param: pt.param, Verdict: conf.Verdict, Signals: signalNames(conf.Signals), Evidence: conf.EvidenceRefs, Timing: st, Detail: TimingVerdictReason(st) + " | " + conf.Reason})
			if conf.Verdict == "confirmed" {
				d.addCandidate(Candidate{ID: id, Kind: "time-based", Method: method, URL: pt.rec.URL, Param: pt.param, Signals: signalNames(conf.Signals), Evidence: conf.EvidenceRefs, Detail: TimingVerdictReason(st)})
			} else {
				d.addNeedsReview(Candidate{ID: id, Kind: "time-based", Method: method, URL: pt.rec.URL, Param: pt.param, Signals: signalNames(conf.Signals), Evidence: conf.EvidenceRefs, Detail: TimingVerdictReason(st) + " | " + conf.Reason})
			}
		}
		d.probeXSS(pt, method)
		if d.opts.OAST && d.opts.Approved && oastURL != "" {
			d.probeOAST(pt, method)
		}
		if d.opts.Stored && d.opts.Approved {
			d.probeStored(pt, method, revisitURLs)
		}
		if d.opts.CachePoison && d.opts.Approved && pt.loc == "query" {
			d.probeCachePoison(pt, method)
		}
	}

	// Hidden-param arm: per distinct endpoint, bounded.
	if d.opts.ParamMine && d.opts.Approved {
		endpoints := distinctEndpoints(recs)
		if len(endpoints) > ParamMineMaxEndpoints {
			d.skipped = append(d.skipped, fmt.Sprintf("param-mine: %d endpoint(s) beyond the %d-per-run bound not guessed", len(endpoints)-ParamMineMaxEndpoints, ParamMineMaxEndpoints))
			endpoints = endpoints[:ParamMineMaxEndpoints]
		}
		for _, ep := range endpoints {
			parts := strings.SplitN(ep, " ", 2)
			if len(parts) != 2 {
				continue
			}
			// Rebuild the endpoint URL from a recorded
			// request on it (first match, GET only in v1).
			for _, rec := range recs {
				if rec.Method+" "+rec.Path == ep && rec.Method == "GET" {
					d.probeParamMine(stripQuery(rec.URL))
					break
				}
			}
		}
	}

	if d.opts.OAST && d.opts.Approved && oastURL != "" {
		d.probeOASTXXE(recs)
	}
	d.cooldownOAST()

	byKind := map[string]int{}
	for _, c := range d.candidates {
		byKind[c.Kind]++
	}
	sum := &Summary{
		RunID: d.runID, Requests: len(recs), Points: d.points, Tests: d.tests,
		Candidates: len(d.candidates), NeedsReview: len(d.needsReview),
		ByKind: byKind, StoredPlants: d.storedN, HiddenLeads: d.hiddenLeads,
		OASTConfigured: oastURL != "", OASTNote: oastNote, Skipped: d.skipped,
		OASTHits: d.oastHits, OASTPending: len(d.oastPending),
		Dedup: summaryDedup(),
	}
	// LooksLikeSecret gate over the outputs (excluding session
	// files, which live outside this run dir's outputs).
	sum.SecretHits = d.secretSweep(outDir)
	if err := writeSummary(outDir, sum, d.candidates, d.needsReview); err != nil {
		return sum, err
	}
	verdictCounts := map[string]int{"same": 0, "differs": 0, "error": 0, "inconclusive": 0}
	for v, n := range d.verdictCounts {
		switch v {
		case "confirmed", "candidate":
			verdictCounts["differs"] += n
		case "none", "needs-review":
			verdictCounts["inconclusive"] += n
		case "error":
			verdictCounts["error"] += n
		default:
			verdictCounts["inconclusive"] += n
		}
	}
	d.emit(events.ReplayDone("diff-"+d.runID, verdictCounts, "done"))
	return sum, nil
}

// stripQuery drops the query string from a URL.
func stripQuery(rawURL string) string {
	if i := strings.Index(rawURL, "?"); i >= 0 {
		return rawURL[:i]
	}
	return rawURL
}

// secretSweep greps the run-dir outputs for secret-looking
// content (DESIGN §2.4). Returns the hit count; a hit fails the
// gate (the caller records it in the summary).
func (d *Detector) secretSweep(outDir string) int {
	hits := 0
	for _, name := range []string{"diffs.jsonl", "stored-xss.jsonl", "hidden-params.jsonl", "diff-candidates.md", "summary.json", "summary.md"} {
		data, err := os.ReadFile(filepath.Join(outDir, name))
		if err != nil {
			continue
		}
		for _, line := range strings.Split(string(data), "\n") {
			if core.LooksLikeSecret(line) {
				hits++
			}
		}
	}
	return hits
}

func summaryDedup() string {
	return "distinct points = distinct (method, url, param) triples; distinct candidates = distinct (kind, url, param) triples; distinct tests = rows in diffs.jsonl; distinct needs-review = rows that never reached two signals."
}

// writeSummary writes summary.json, summary.md and
// diff-candidates.md (§6.4).
func writeSummary(outDir string, sum *Summary, candidates, needsReview []Candidate) error {
	if err := os.MkdirAll(outDir, 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(sum, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(outDir, "summary.json"), data, 0o600); err != nil {
		return err
	}
	var md strings.Builder
	md.WriteString("# R4 differential run — summary\n\n")
	fmt.Fprintf(&md, "Run: %s (dry-run: %v)\n\n", sum.RunID, sum.DryRun)
	fmt.Fprintf(&md, "- Requests read (distinct recorded requests): %d\n", sum.Requests)
	fmt.Fprintf(&md, "- Injection points tested (distinct (method, url, param)): %d\n", sum.Points)
	fmt.Fprintf(&md, "- Differential tests (rows in diffs.jsonl): %d\n", sum.Tests)
	fmt.Fprintf(&md, "- Confirmed candidates (two signals, distinct (kind, url, param)): %d\n", sum.Candidates)
	fmt.Fprintf(&md, "- Needs-review rows (never reached two signals): %d\n", sum.NeedsReview)
	fmt.Fprintf(&md, "- Stored plants: %d; hidden-param leads: %d\n", sum.StoredPlants, sum.HiddenLeads)
	fmt.Fprintf(&md, "- OAST configured: %v (%s)\n", sum.OASTConfigured, sum.OASTNote)
	fmt.Fprintf(&md, "- LooksLikeSecret hits over outputs: %d (must be 0)\n", sum.SecretHits)
	fmt.Fprintf(&md, "\nDedup: %s\n", sum.Dedup)
	if len(sum.ByKind) > 0 {
		md.WriteString("\nConfirmed by kind:\n")
		keys := make([]string, 0, len(sum.ByKind))
		for k := range sum.ByKind {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			fmt.Fprintf(&md, "- %s: %d\n", k, sum.ByKind[k])
		}
	}
	if len(sum.Skipped) > 0 {
		md.WriteString("\nSkipped / notes:\n")
		for _, s := range sum.Skipped {
			fmt.Fprintf(&md, "- %s\n", s)
		}
	}
	if err := os.WriteFile(filepath.Join(outDir, "summary.md"), []byte(md.String()), 0o600); err != nil {
		return err
	}
	var cand strings.Builder
	cand.WriteString("# R4 differential candidates (two signals each)\n\n")
	if len(candidates) == 0 {
		cand.WriteString("No confirmed candidates.\n")
	}
	for _, c := range candidates {
		fmt.Fprintf(&cand, "## %s — %s %s (param %s)\n\n", c.ID, c.Method, c.URL, c.Param)
		fmt.Fprintf(&cand, "- Kind: %s\n- Signals: %s\n- Evidence: %s\n- Detail: %s\n\n",
			c.Kind, strings.Join(c.Signals, " + "), strings.Join(c.Evidence, ", "), c.Detail)
	}
	if len(needsReview) > 0 {
		cand.WriteString("## Needs-review (never a finding)\n\n")
		for _, c := range needsReview {
			fmt.Fprintf(&cand, "- %s %s (param %s): %s\n", c.Kind, c.URL, c.Param, c.Detail)
		}
	}
	if err := os.WriteFile(filepath.Join(outDir, "diff-candidates.md"), []byte(cand.String()), 0o600); err != nil {
		return err
	}
	return nil
}

// DryRunPlan prints the --dry-run output: the fixed
// normalisation list plus the planned probe counts. It sends
// nothing.
func DryRunPlan(points int, endpoints []string) string {
	var b strings.Builder
	b.WriteString("R4 --dry-run: no traffic sent.\n\nNormalisation (§6.3.1, fixed list — stripped before any comparison):\n")
	for _, line := range NormalisationList() {
		b.WriteString("- " + line + "\n")
	}
	fmt.Fprintf(&b, "\nInjection points to probe: %d (distinct (method, url, param) triples)\n", points)
	b.WriteString("Endpoints for the hidden-param arm (operator confirms this list first; --param-mine needs --approve):\n")
	for _, ep := range endpoints {
		b.WriteString("- " + ep + "\n")
	}
	b.WriteString("\nGates (§6.5): diffing / boolean pairs / timing probes need no --approve. Stored-XSS plants, hidden-param guessing, OAST callbacks and cache-poisoning confirmation each need --approve per run.\n")
	return b.String()
}
