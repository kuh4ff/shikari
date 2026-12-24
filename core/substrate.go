package core

// Backend substrate projections (remaining-D, backend-gaps design
// 17 Dec 2026 sections 2-4): waterfall timing split, test-a/test-b
// pair diff, and coverage accounting. All three read/write only
// through the capture substrate (capture.go): timing and pair
// fields ride the exchange record, coverage appends its own
// hash-chained coverage.jsonl. Nothing here mints a verdict: the
// pair diff reports signals, the validator alone confirms.

import (
	"crypto/tls"
	"encoding/json"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// ---------- Waterfall timing split (design section 4) ----------

// TimingSplit is the per-exchange waterfall. ReusedConn=true means
// DNS/connect/TLS did not happen for this request -- renderers must
// label those bars "reused", never 0 ms. Source is "httptrace" for
// a measured split, "unavailable" when no trace exists (cached
// exchange, subprocess-internal HTTP) with Reason saying why.
// Degraded marks a split that failed sanity (negative/overflow):
// render total only.
type TimingSplit struct {
	DNSMs      int64  `json:"dns_ms,omitempty"`
	ConnectMs  int64  `json:"connect_ms,omitempty"`
	TLSMs      int64  `json:"tls_ms,omitempty"`
	TTFBMs     int64  `json:"ttfb_ms,omitempty"`
	BodyMs     int64  `json:"body_ms,omitempty"`
	TotalMs    int64  `json:"total_ms,omitempty"`
	ReusedConn bool   `json:"reused_conn,omitempty"`
	Redirects  int    `json:"redirects,omitempty"`
	Source     string `json:"source"` // httptrace | unavailable
	Reason     string `json:"reason,omitempty"`
	Degraded   bool   `json:"degraded,omitempty"`
}

// timingTrace collects httptrace hooks for one doLimit send. Hooks
// fire on transport goroutines; all state is mutex-guarded. On a
// redirect chain the same trace sees every hop: DNS/connect/TLS
// accumulate across hops, TTFB is measured to the FIRST response
// byte of the final hop's request write, Redirects counts extra
// connections obtained beyond the first.
type timingTrace struct {
	mu        sync.Mutex
	start     time.Time
	dnsStart  time.Time
	connectAt time.Time
	tlsStart  time.Time
	wroteAt   time.Time
	firstByte time.Time
	dns       time.Duration
	connect   time.Duration
	tls       time.Duration
	reused    bool
	conns     int
	sawFirst  bool
}

func newTimingTrace(start time.Time) (*timingTrace, *httptrace.ClientTrace) {
	t := &timingTrace{start: start}
	ct := &httptrace.ClientTrace{
		DNSStart: func(httptrace.DNSStartInfo) {
			t.mu.Lock()
			t.dnsStart = time.Now()
			t.mu.Unlock()
		},
		DNSDone: func(httptrace.DNSDoneInfo) {
			t.mu.Lock()
			if !t.dnsStart.IsZero() {
				t.dns += time.Since(t.dnsStart)
				t.dnsStart = time.Time{}
			}
			t.mu.Unlock()
		},
		ConnectStart: func(_, _ string) {
			t.mu.Lock()
			t.connectAt = time.Now()
			t.mu.Unlock()
		},
		ConnectDone: func(_, _ string, _ error) {
			t.mu.Lock()
			if !t.connectAt.IsZero() {
				t.connect += time.Since(t.connectAt)
				t.connectAt = time.Time{}
			}
			t.mu.Unlock()
		},
		TLSHandshakeStart: func() {
			t.mu.Lock()
			t.tlsStart = time.Now()
			t.mu.Unlock()
		},
		TLSHandshakeDone: func(_ tls.ConnectionState, _ error) {
			t.mu.Lock()
			if !t.tlsStart.IsZero() {
				t.tls += time.Since(t.tlsStart)
				t.tlsStart = time.Time{}
			}
			t.mu.Unlock()
		},
		GotConn: func(info httptrace.GotConnInfo) {
			t.mu.Lock()
			t.conns++
			if info.Reused {
				t.reused = true
			}
			t.mu.Unlock()
		},
		WroteRequest: func(httptrace.WroteRequestInfo) {
			t.mu.Lock()
			t.wroteAt = time.Now()
			t.sawFirst = false // TTFB belongs to the final hop
			t.mu.Unlock()
		},
		GotFirstResponseByte: func() {
			t.mu.Lock()
			if !t.sawFirst {
				t.firstByte = time.Now()
				t.sawFirst = true
			}
			t.mu.Unlock()
		},
	}
	return t, ct
}

// finish builds the split at body-read completion (or send error).
func (t *timingTrace) finish(end time.Time) *TimingSplit {
	t.mu.Lock()
	defer t.mu.Unlock()
	total := end.Sub(t.start)
	ts := &TimingSplit{
		DNSMs:      t.dns.Milliseconds(),
		ConnectMs:  t.connect.Milliseconds(),
		TLSMs:      t.tls.Milliseconds(),
		TotalMs:    total.Milliseconds(),
		ReusedConn: t.reused && t.dns == 0 && t.connect == 0 && t.tls == 0,
		Source:     "httptrace",
	}
	if t.conns > 1 {
		ts.Redirects = t.conns - 1
	}
	if !t.firstByte.IsZero() {
		base := t.wroteAt
		if base.IsZero() {
			base = t.start
		}
		ts.TTFBMs = t.firstByte.Sub(base).Milliseconds()
		ts.BodyMs = end.Sub(t.firstByte).Milliseconds()
	}
	if ts.DNSMs < 0 || ts.ConnectMs < 0 || ts.TLSMs < 0 || ts.TTFBMs < 0 || ts.BodyMs < 0 || ts.TotalMs < 0 {
		ts.Degraded = true
		ts.Reason = "negative timing component; total only"
		ts.DNSMs, ts.ConnectMs, ts.TLSMs, ts.TTFBMs, ts.BodyMs = 0, 0, 0, 0, 0
	}
	return ts
}

// UnavailableTiming is the honest split for an exchange with no
// trace (dedup-cache hit, subprocess-internal HTTP).
func UnavailableTiming(reason string) *TimingSplit {
	return &TimingSplit{Source: "unavailable", Reason: reason}
}

// ---------- Pair-id diff, test-a vs test-b (design section 3) ----------

// FieldDiff is one differing field between the paired exchanges.
// Values are the already-redacted capture values, re-redacted here
// so a diff built from in-memory exchanges is equally safe.
type FieldDiff struct {
	Path  string `json:"path"`
	A     string `json:"a,omitempty"`
	B     string `json:"b,omitempty"`
	Class string `json:"class"` // private-data | metadata | volatile | unknown
}

// SwapPair is the deterministic diff of a baseline-a / swapped-b
// pair plus its control. Assessment is a SIGNAL summary, never a
// verdict: Verdict stays empty here and only the validator writes
// candidate|confirmed|fp|needs-proof (no-FP lane rule).
type SwapPair struct {
	PairID     string      `json:"pair_id"`
	Endpoint   string      `json:"endpoint_template"`
	Method     string      `json:"method"`
	Valid      bool        `json:"valid"`
	InvalidWhy string      `json:"invalid_why,omitempty"`
	StatusA    int         `json:"status_a"`
	StatusB    int         `json:"status_b"`
	StatusCtl  int         `json:"status_control,omitempty"`
	FieldDiff  []FieldDiff `json:"field_diff,omitempty"`
	// Signals: private-read (b read a's private field) and
	// control-denied (anon/other could not). Two signals is the
	// confirmation bar; one is candidate 1/2.
	SignalPrivateRead   bool   `json:"signal_private_read"`
	SignalControlDenied bool   `json:"signal_control_denied"`
	Assessment          string `json:"assessment"`        // invalid|no-meaningful-diff|candidate-1of2|two-signal|public-data
	Verdict             string `json:"verdict,omitempty"` // validator-only; always "" from the diff engine
}

var volatileHeader = map[string]bool{
	"date": true, "set-cookie": true, "expires": true, "age": true,
	"x-request-id": true, "request-id": true, "cf-ray": true,
	"x-amz-request-id": true, "x-amz-id-2": true, "x-trace-id": true,
	"traceparent": true, "x-correlation-id": true, "etag": true,
}

var (
	privateFieldRe  = regexp.MustCompile(`(?i)(email|phone|mobile|address|balance|account|iban|ssn|pan|aadhaar|dob|birth|salary|income|name|owner|user_?id|customer|wallet|card|passport)`)
	volatileFieldRe = regexp.MustCompile(`(?i)(csrf|nonce|token|timestamp|request_?id|trace|session|expires?_?at|issued_?at|iat|exp)`)
	metadataFieldRe = regexp.MustCompile(`(?i)^(id|type|status|state|created|updated|version|kind|role|plan|tier|count|total|page|limit)$`)
	uuidSegRe       = regexp.MustCompile(`(?i)^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$`)
	numSegRe        = regexp.MustCompile(`^\d+$`)
)

// EndpointTemplate normalises a URL to host+path with numeric/uuid
// segments templated, query dropped: the pair-identity key.
func EndpointTemplate(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	segs := strings.Split(u.Path, "/")
	for i, sgm := range segs {
		if numSegRe.MatchString(sgm) || uuidSegRe.MatchString(sgm) {
			segs[i] = "{id}"
		}
	}
	return u.Host + strings.Join(segs, "/")
}

func classifyField(path string) string {
	leaf := path
	if i := strings.LastIndex(path, "."); i >= 0 {
		leaf = path[i+1:]
	}
	switch {
	case volatileFieldRe.MatchString(leaf):
		return "volatile"
	case privateFieldRe.MatchString(leaf):
		return "private-data"
	case metadataFieldRe.MatchString(leaf):
		return "metadata"
	default:
		return "unknown" // never counted as private
	}
}

// flattenJSON flattens a JSON body to path->scalar-string. Non-JSON
// bodies yield nil (diff then rests on status/headers/length).
func flattenJSON(body string) map[string]string {
	var v any
	if json.Unmarshal([]byte(body), &v) != nil {
		return nil
	}
	out := map[string]string{}
	var walk func(prefix string, val any)
	walk = func(prefix string, val any) {
		switch tv := val.(type) {
		case map[string]any:
			keys := make([]string, 0, len(tv))
			for k := range tv {
				keys = append(keys, k)
			}
			sort.Strings(keys)
			for _, k := range keys {
				p := k
				if prefix != "" {
					p = prefix + "." + k
				}
				walk(p, tv[k])
			}
		case []any:
			for i, e := range tv {
				walk(prefix+"["+strconv.Itoa(i)+"]", e)
			}
		case nil:
			out[prefix] = "null"
		case string:
			out[prefix] = tv
		case float64:
			out[prefix] = strconv.FormatFloat(tv, 'g', -1, 64)
		case bool:
			out[prefix] = strconv.FormatBool(tv)
		}
	}
	walk("", v)
	return out
}

func usablePrivate(v string) bool {
	return v != "" && v != "null" && !strings.Contains(v, "[REDACTED]") && !strings.Contains(v, "-REDACTED]")
}

// DiffSwapPair diffs baseline a, swapped b and an optional control
// (anon/other). distinctProof is the session-health proof ref
// showing a and b are different principals; without it, or with
// the same principal on both sides, the pair is INVALID and no
// diff is rendered (same-account pair = hard FAIL, design 3).
// Pairs only ever cover own objects: ObjectRef must match and be
// present; neighbour-id enumeration has no representation here.
func DiffSwapPair(a, b, control *Exchange, distinctProof string) SwapPair {
	out := SwapPair{Assessment: "invalid"}
	invalid := func(why string) SwapPair {
		out.InvalidWhy = why
		return out
	}
	if a == nil || b == nil {
		return invalid("missing baseline or swapped exchange")
	}
	out.PairID, out.Method = a.PairID, a.Method
	out.StatusA, out.StatusB = a.Status, b.Status
	if control != nil {
		out.StatusCtl = control.Status
	}
	out.Endpoint = EndpointTemplate(a.URL)
	switch {
	case a.PairID == "" || a.PairID != b.PairID:
		return invalid("pair_id missing or mismatched")
	case a.PairRole != "baseline-a" || b.PairRole != "swapped-b":
		return invalid("pair roles must be baseline-a and swapped-b")
	case a.PrincipalID == "" || b.PrincipalID == "" || a.PrincipalID == b.PrincipalID:
		return invalid("same or unknown principal on both sides")
	case distinctProof == "":
		return invalid("no distinct-principal health proof")
	case a.Method != b.Method || EndpointTemplate(a.URL) != EndpointTemplate(b.URL):
		return invalid("method or endpoint template differs")
	case a.ObjectRef == "" || a.ObjectRef != b.ObjectRef:
		return invalid("object_ref missing or mismatched (own-object pairs only)")
	case control != nil && control.PairID != a.PairID:
		return invalid("control exchange belongs to a different pair")
	}
	out.Valid = true

	fa, fb := flattenJSON(a.RespBody), flattenJSON(b.RespBody)
	var fc map[string]string
	if control != nil {
		fc = flattenJSON(control.RespBody)
	}
	paths := map[string]bool{}
	for p := range fa {
		paths[p] = true
	}
	for p := range fb {
		paths[p] = true
	}
	sorted := make([]string, 0, len(paths))
	for p := range paths {
		sorted = append(sorted, p)
	}
	sort.Strings(sorted)
	privateShared := []string{} // private fields b read identically to a
	for _, p := range sorted {
		va, vb := fa[p], fb[p]
		class := classifyField(p)
		if va == vb {
			if class == "private-data" && usablePrivate(va) {
				privateShared = append(privateShared, p)
			}
			continue
		}
		out.FieldDiff = append(out.FieldDiff, FieldDiff{
			Path: p, A: RedactCaptureText(va), B: RedactCaptureText(vb), Class: class,
		})
	}
	// Header diff, volatile set excluded.
	hkeys := map[string]bool{}
	for k := range a.RespHeaders {
		hkeys[k] = true
	}
	for k := range b.RespHeaders {
		hkeys[k] = true
	}
	hsorted := make([]string, 0, len(hkeys))
	for k := range hkeys {
		hsorted = append(hsorted, k)
	}
	sort.Strings(hsorted)
	for _, k := range hsorted {
		if volatileHeader[strings.ToLower(k)] {
			continue
		}
		if a.RespHeaders[k] != b.RespHeaders[k] {
			out.FieldDiff = append(out.FieldDiff, FieldDiff{
				Path:  "header." + strings.ToLower(k),
				A:     RedactCaptureText(a.RespHeaders[k]),
				B:     RedactCaptureText(b.RespHeaders[k]),
				Class: "metadata",
			})
		}
	}

	bOK := b.Status >= 200 && b.Status < 300
	out.SignalPrivateRead = bOK && len(privateShared) > 0
	if control != nil && out.SignalPrivateRead {
		ctlReads := false
		if control.Status >= 200 && control.Status < 300 {
			for _, p := range privateShared {
				if fc != nil && fc[p] == fa[p] && usablePrivate(fc[p]) {
					ctlReads = true
				}
			}
		}
		if ctlReads {
			out.Assessment = "public-data" // control reads it too: not private
			return out
		}
		out.SignalControlDenied = control.Status == 401 || control.Status == 403 ||
			control.Status == 404 || fc == nil || func() bool {
			for _, p := range privateShared {
				if fc[p] == fa[p] && usablePrivate(fc[p]) {
					return false
				}
			}
			return true
		}()
	}
	meaningful := false
	for _, d := range out.FieldDiff {
		if d.Class != "volatile" {
			meaningful = true
		}
	}
	switch {
	case out.SignalPrivateRead && out.SignalControlDenied:
		out.Assessment = "two-signal"
	case out.SignalPrivateRead:
		out.Assessment = "candidate-1of2"
	case !meaningful && a.Status == b.Status:
		out.Assessment = "no-meaningful-diff"
	default:
		out.Assessment = "candidate-1of2"
		if !meaningful {
			out.Assessment = "no-meaningful-diff"
		}
	}
	return out
}

// ---------- Coverage accounting (design section 2) ----------

// CoverageRecord is one hunter-run outcome appended to
// coverage.jsonl by the orchestrator/hunt loop when a hunter
// finishes. Coverage fills ONLY from these records: a host seen in
// crawl is not tested. HuntersTotal is the family denominator
// snapshot at record time, frozen into the fold so a later
// registry change never rewrites an old run's coverage.
type CoverageRecord struct {
	ID             string `json:"id"`
	Seq            int64  `json:"seq,omitempty"`
	RunID          string `json:"run_id,omitempty"`
	TargetID       string `json:"target_id,omitempty"`
	TS             string `json:"ts"`
	Stage          string `json:"stage,omitempty"` // recon|crawl|hunt|validate|chain|report; "" = legacy hunt
	Host           string `json:"host"`
	Family         string `json:"family"`
	Hunter         string `json:"hunter"`
	Outcome        string `json:"outcome"`          // ran|blocked|skipped|degraded|oos|policy-excluded
	Reason         string `json:"reason,omitempty"` // mandatory unless ran: scope|tool-missing|key-missing|session-missing|budget|approve-denied|timeout|policy-excluded|environment-missing|...
	HuntersTotal   int    `json:"hunters_total"`
	ExchangeCount  int    `json:"exchange_count,omitempty"`
	CandidateCount int    `json:"candidate_count,omitempty"`
	ConfirmedCount int    `json:"confirmed_count,omitempty"` // validator-confirmed only
	PrevHash       string `json:"prev_hash,omitempty"`
	RecordHash     string `json:"record_hash,omitempty"`
}

// CoverageCell is the folded host x family accounting cell.
// State tested requires every applicable hunter ran; partial is
// never rendered as tested; the denominator includes tool-missing
// hunters (shrinking it to inflate coverage is forbidden).
type CoverageCell struct {
	Stage          string   `json:"stage"`
	Host           string   `json:"host"`
	Family         string   `json:"family"`
	State          string   `json:"state"` // tested|partial|not-tested|blocked|degraded|oos
	Reasons        []string `json:"reasons,omitempty"`
	HuntersRun     []string `json:"hunters_run,omitempty"`
	HuntersTotal   int      `json:"hunters_total"`
	ExchangeCount  int      `json:"exchange_count"`
	CandidateCount int      `json:"candidate_count"`
	ConfirmedCount int      `json:"confirmed_count"`
	FirstSeq       int64    `json:"first_seq,omitempty"`
	LastSeq        int64    `json:"last_seq,omitempty"`
}

var coverageOutcomes = map[string]bool{
	"ran": true, "blocked": true, "skipped": true,
	"degraded": true, "oos": true, "policy-excluded": true,
}

// RecordCoverage appends one coverage record (hash-chained) to
// the open capture sink. Returns false when capture is off or
// the record is invalid (see ValidCoverageRecord: unknown
// stage/outcome, a non-ran outcome without a reason, or a
// non-positive denominator -- an unexplained gap must never
// enter the accounting). Stages that run outside capture
// (discover/validate/report invocations) use
// AppendCoverageRecords against the same ledger file.
func RecordCoverage(rec CoverageRecord) bool {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	if capture.covF == nil {
		return false
	}
	return recordCoverageLocked(rec)
}

// FoldCoverage folds records into sorted stage x host x family
// cells. The denominator is the FIRST positive snapshot seen per
// cell (frozen); later records with a different HuntersTotal do
// not move it. Per hunter the LATEST record wins: a hunter
// blocked on an early run and ran on a later one counts as ran
// (its stale block reason leaves the cell), and a hunter that
// ran then degraded counts as degraded -- history must neither
// permanently poison a cell nor permanently bless it. Counts
// (candidates/confirmed/exchanges) likewise sum the latest
// record per hunter, so re-running a hunter never double-counts.
func FoldCoverage(records []CoverageRecord) []CoverageCell {
	type acc struct {
		cell   CoverageCell
		latest map[string]CoverageRecord
	}
	cells := map[string]*acc{}
	var order []string
	for _, r := range records {
		stage := NormalizeCoverageStage(r.Stage)
		if stage == "" {
			continue // unfileable accounting never folds as tested
		}
		key := stage + "\x00" + r.Host + "\x00" + r.Family
		a, ok := cells[key]
		if !ok {
			a = &acc{latest: map[string]CoverageRecord{}}
			a.cell.Stage, a.cell.Host, a.cell.Family = stage, r.Host, r.Family
			a.cell.FirstSeq = r.Seq
			cells[key] = a
			order = append(order, key)
		}
		if a.cell.HuntersTotal == 0 && r.HuntersTotal > 0 {
			a.cell.HuntersTotal = r.HuntersTotal // frozen snapshot
		}
		a.cell.LastSeq = r.Seq
		a.latest[r.Hunter] = r
	}
	sort.Strings(order)
	out := make([]CoverageCell, 0, len(order))
	for _, key := range order {
		a := cells[key]
		reasons := map[string]bool{}
		blocked, degraded, oos, policy, skipped, anyRan := false, false, false, false, false, false
		for hunter, r := range a.latest {
			a.cell.ExchangeCount += r.ExchangeCount
			a.cell.CandidateCount += r.CandidateCount
			a.cell.ConfirmedCount += r.ConfirmedCount
			switch r.Outcome {
			case "ran":
				a.cell.HuntersRun = append(a.cell.HuntersRun, hunter)
				anyRan = true
			case "blocked":
				blocked = true
				reasons[r.Reason] = true
			case "degraded":
				degraded = true
				reasons[r.Reason] = true
			case "oos":
				oos = true
				reasons[r.Reason] = true
			case "policy-excluded":
				policy = true
				reasons[r.Reason] = true
			default: // skipped
				skipped = true
				reasons[r.Reason] = true
			}
		}
		sort.Strings(a.cell.HuntersRun)
		for rsn := range reasons {
			if rsn != "" {
				a.cell.Reasons = append(a.cell.Reasons, rsn)
			}
		}
		sort.Strings(a.cell.Reasons)
		anyGap := blocked || degraded || oos || policy || skipped
		switch {
		case oos && !anyRan:
			a.cell.State = "oos"
		case policy && !anyRan:
			a.cell.State = "not-tested" // policy-excluded: never tested
		case a.cell.HuntersTotal > 0 && len(a.cell.HuntersRun) >= a.cell.HuntersTotal && !anyGap:
			a.cell.State = "tested"
		case anyRan:
			a.cell.State = "partial"
		case blocked:
			a.cell.State = "blocked"
		case degraded:
			a.cell.State = "degraded"
		default:
			a.cell.State = "not-tested"
		}
		out = append(out, a.cell)
	}
	return out
}

// SeedCoverageCells builds the honest empty-run matrix: every
// host x family cell not-tested with the registry denominator.
// An empty run must show zero tested cells (fake-zero inverted is
// still a lie).
func SeedCoverageCells(hosts []string, familyTotals map[string]int) []CoverageCell {
	return SeedCoverageCellsForStage(StageHunt, hosts, familyTotals)
}

// SeedCoverageCellsForStage is SeedCoverageCells for one stage.
func SeedCoverageCellsForStage(stage string, hosts []string, familyTotals map[string]int) []CoverageCell {
	stage = NormalizeCoverageStage(stage)
	if stage == "" {
		stage = StageHunt
	}
	fams := make([]string, 0, len(familyTotals))
	for f := range familyTotals {
		fams = append(fams, f)
	}
	sort.Strings(fams)
	hs := append([]string{}, hosts...)
	sort.Strings(hs)
	var out []CoverageCell
	for _, h := range hs {
		for _, f := range fams {
			out = append(out, CoverageCell{
				Stage: stage, Host: h, Family: f, State: "not-tested",
				HuntersTotal: familyTotals[f],
			})
		}
	}
	return out
}
