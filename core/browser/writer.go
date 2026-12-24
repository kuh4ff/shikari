package browser

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"

	"shikari/core/intercept"
)

// RunWriter is the R6 run-dir writer (DESIGN.md §10.4). It owns
// the four R6 outputs in one run dir:
//
//   - requests.jsonl — R1-format RecordedRequest rows, appended
//     (source: browser — the rows carry SessionID
//     "browser-<run-id>" so the split "N recorded, of which M
//     from proxy, K from browser" is a count by session, distinct
//     rows by ID).
//   - responses.jsonl — paired response summaries (status only:
//     the browser observed the status, not a body to store).
//   - sinks.jsonl — source→sink pairs.
//   - js-endpoints.jsonl — candidate endpoints (confidence
//     "candidate", never confirmed).
//   - summary.json / summary.md — counts with the dedup rule
//     stated for every count.
//
// Files are created 0600 (they hold redacted records only, but
// defence in depth — the same posture as R1's recorder). The
// writer is safe for concurrent use: the crawl driver records
// from its drain goroutine while the main goroutine writes the
// summary at the end.
type RunWriter struct {
	mu           sync.Mutex
	outDir       string
	runID        string
	sessionID    string
	reqFile      *os.File
	reqBuf       *bufio.Writer
	respFile     *os.File
	respBuf      *bufio.Writer
	sinkFile     *os.File
	sinkBuf      *bufio.Writer
	jsFile       *os.File
	jsBuf        *bufio.Writer
	nextID       int
	issued       map[string]bool // row IDs this writer issued (response pairing only ever pairs these)
	rows         int
	responses    int
	sinks        int
	staticSinks  int // distinct static-content sink pairs (leads, not findings)
	jsTotal      int
	skipped      int // out-of-scope / unparseable events not recorded
	streamCut    bool
	capped       bool            // a page or request cap was hit (fix-all gap 6)
	routes       map[string]bool // distinct rendered routes: host + path
	xhr          map[string]bool // distinct XHR/fetch endpoints: method + host + path
	sinkKeys     map[string]bool // distinct sinks: source + sink + page URL
	jsKeys       map[string]bool // distinct JS candidates: method + URL
	bases        []string
	depth        int
	freshProfile bool
}

// NewRunWriter opens the four JSONL files in outDir (created
// 0700) and returns a writer for runID. sessionID is
// "browser-<run-id>" (set by the caller, never guessed here).
func NewRunWriter(outDir, runID, sessionID string, bases []string, depth int, freshProfile bool) (*RunWriter, error) {
	if err := os.MkdirAll(outDir, 0o700); err != nil {
		return nil, fmt.Errorf("browser writer: mkdir %s: %w", outDir, err)
	}
	open := func(name string) (*os.File, *bufio.Writer, error) {
		f, err := os.OpenFile(filepath.Join(outDir, name), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
		if err != nil {
			return nil, nil, fmt.Errorf("browser writer: open %s: %w", name, err)
		}
		return f, bufio.NewWriter(f), nil
	}
	reqFile, reqBuf, err := open("requests.jsonl")
	if err != nil {
		return nil, err
	}
	respFile, respBuf, err := open("responses.jsonl")
	if err != nil {
		_ = reqFile.Close()
		return nil, err
	}
	sinkFile, sinkBuf, err := open("sinks.jsonl")
	if err != nil {
		_ = reqFile.Close()
		_ = respFile.Close()
		return nil, err
	}
	jsFile, jsBuf, err := open("js-endpoints.jsonl")
	if err != nil {
		_ = reqFile.Close()
		_ = respFile.Close()
		_ = sinkFile.Close()
		return nil, err
	}
	return &RunWriter{
		outDir:       outDir,
		runID:        runID,
		sessionID:    sessionID,
		reqFile:      reqFile,
		reqBuf:       reqBuf,
		respFile:     respFile,
		respBuf:      respBuf,
		sinkFile:     sinkFile,
		sinkBuf:      sinkBuf,
		jsFile:       jsFile,
		jsBuf:        jsBuf,
		nextID:       0,
		issued:       map[string]bool{},
		routes:       map[string]bool{},
		xhr:          map[string]bool{},
		sinkKeys:     map[string]bool{},
		jsKeys:       map[string]bool{},
		bases:        bases,
		depth:        depth,
		freshProfile: freshProfile,
	}, nil
}

// RecordRequest appends one RecordedRequest row (already built by
// intercept.Classify in crawl.go) and assigns it its ID
// ("req-<run-id>-<seq>", monotonic per run, distinct) and
// SessionID. It returns the assigned ID. The row is written
// exactly as given — the writer never re-redacts and never
// invents fields.
func (w *RunWriter) RecordRequest(rec *intercept.RecordedRequest) string {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.nextID++
	rec.ID = fmt.Sprintf("req-%s-%06d", w.runID, w.nextID)
	rec.Ts = time.Now()
	rec.SessionID = w.sessionID
	w.issued[rec.ID] = true
	line, _ := json.Marshal(rec)
	_, _ = w.reqBuf.Write(append(line, '\n'))
	_ = w.reqBuf.Flush() // per-record: force-kill keeps the capture (wave3c)
	w.rows++
	return rec.ID
}

// RecordXHR marks one (method, host, path) as a distinct XHR /
// fetch endpoint (called by the crawl driver for events whose
// CDP resource type is xhr/fetch, including GETs — a GET fetch
// is an endpoint even though it is also a route-shaped URL).
func (w *RunWriter) RecordXHR(method, host, path string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.xhr[method+"\x00"+host+"\x00"+path] = true
}

// RecordRoute marks one (host, path) as a distinct rendered route
// (called for navigation events).
func (w *RunWriter) RecordRoute(host, path string) {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.routes[host+"\x00"+path] = true
}

// RecordResponse appends a paired response summary for a recorded
// row: status only (the browser observed the status; no body is
// stored). Unknown request IDs are ignored, never invented.
func (w *RunWriter) RecordResponse(requestID string, status int) {
	w.mu.Lock()
	defer w.mu.Unlock()
	if !w.issued[requestID] {
		return
	}
	sum := intercept.ResponseSummary{
		RequestID: requestID,
		Status:    status,
	}
	line, _ := json.Marshal(sum)
	_, _ = w.respBuf.Write(append(line, '\n'))
	_ = w.respBuf.Flush()
	w.responses++
}

// RecordSink appends one source→sink pair. Duplicates (same
// source, sink, page URL) are written once — the tracker already
// dedups, this is the second gate for callers that bypass it.
// The pair is sanitized again here (fragment dropped, preview
// re-redacted — idempotent over a tracker-built pair) so the
// file invariant holds even for callers that bypass the tracker.
func (w *RunWriter) RecordSink(p SourceSinkPair) {
	p = sanitizeSinkPair(p)
	w.mu.Lock()
	defer w.mu.Unlock()
	key := p.Source + "\x00" + p.Sink + "\x00" + p.PageURL
	if w.sinkKeys[key] {
		return
	}
	w.sinkKeys[key] = true
	line, _ := json.Marshal(p)
	_, _ = w.sinkBuf.Write(append(line, '\n'))
	_ = w.sinkBuf.Flush()
	w.sinks++
	if p.StaticContent {
		w.staticSinks++
	}
}

// RecordJSEndpoint appends one candidate endpoint. Duplicates
// (same method + URL) are written once.
func (w *RunWriter) RecordJSEndpoint(ep CandidateEndpoint) {
	w.mu.Lock()
	defer w.mu.Unlock()
	key := ep.Method + "\x00" + ep.URL
	if w.jsKeys[key] {
		return
	}
	w.jsKeys[key] = true
	line, _ := json.Marshal(ep)
	_, _ = w.jsBuf.Write(append(line, '\n'))
	_ = w.jsBuf.Flush()
	w.jsTotal++
}

// CountSkipped records one event that was seen but NOT recorded
// (out-of-scope, unparseable, or otherwise dropped). Only the
// count is kept — no host, no URL.
func (w *RunWriter) CountSkipped() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.skipped++
}

// SetStreamCut records that the CDP event stream ended before
// the crawl finished (browser died / driver closed): the run
// ends with what was captured, and the summary says so.
func (w *RunWriter) SetStreamCut() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.streamCut = true
}

// SetCapped records that a page or request cap was hit
// (fix-all 2026-12-03 gap 6): the run ends with what was
// captured, and the summary says so.
func (w *RunWriter) SetCapped() {
	w.mu.Lock()
	defer w.mu.Unlock()
	w.capped = true
}

// Capped reports whether a cap was hit.
func (w *RunWriter) Capped() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.capped
}

// Count returns the number of recorded browser rows.
func (w *RunWriter) Count() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.rows
}

// Skipped returns the number of events seen but not recorded.
func (w *RunWriter) Skipped() int {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.skipped
}

// StreamCut reports whether the event stream ended early.
func (w *RunWriter) StreamCut() bool {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.streamCut
}

// Summary is the writer's count snapshot for summary.json.
type Summary struct {
	RunID                string   `json:"run_id"`
	SessionID            string   `json:"session_id"`
	Bases                []string `json:"bases"`
	Depth                int      `json:"depth"`
	FreshProfile         bool     `json:"fresh_profile"`
	RequestsRecorded     int      `json:"requests_recorded"`
	ProxyRecorded        int      `json:"proxy_recorded"`
	BrowserRecorded      int      `json:"browser_recorded"`
	ResponsesPaired      int      `json:"responses_paired"`
	DistinctRoutes       int      `json:"distinct_routes"`
	DistinctXHREndpoints int      `json:"distinct_xhr_endpoints"`
	DistinctSinks        int      `json:"distinct_sinks"`
	StaticSinks          int      `json:"static_sinks"`
	DistinctJSCandidates int      `json:"distinct_js_candidates"`
	SkippedOutOfScope    int      `json:"skipped_out_of_scope"`
	StreamCut            bool     `json:"stream_cut"`
	Capped               bool     `json:"capped"`
	Dedup                string   `json:"dedup"`
}

// Snapshot returns the current counts. ProxyRecorded is 0 in a
// browse-only run dir: the split "N recorded, of which M from
// proxy, K from browser" is stated with M = 0 here, and a run
// dir that later merges proxy + browser traffic counts each
// side from its own session tag.
func (w *RunWriter) Snapshot() Summary {
	w.mu.Lock()
	defer w.mu.Unlock()
	return Summary{
		RunID:                w.runID,
		SessionID:            w.sessionID,
		Bases:                append([]string(nil), w.bases...),
		Depth:                w.depth,
		FreshProfile:         w.freshProfile,
		RequestsRecorded:     w.rows,
		ProxyRecorded:        0,
		BrowserRecorded:      w.rows,
		ResponsesPaired:      w.responses,
		DistinctRoutes:       len(w.routes),
		DistinctXHREndpoints: len(w.xhr),
		DistinctSinks:        len(w.sinkKeys),
		StaticSinks:          w.staticSinks,
		DistinctJSCandidates: len(w.jsKeys),
		SkippedOutOfScope:    w.skipped,
		StreamCut:            w.streamCut,
		Capped:               w.capped,
		Dedup: "distinct rows by ID (req-<run-id>-<seq>); distinct routes by (host, path); " +
			"distinct XHR endpoints by (method, host, path); distinct sinks by (source, sink, page URL); " +
			"distinct JS candidates by (method, URL)",
	}
}

// WriteSummary flushes the JSONL writers and writes
// summary.json + summary.md (same counts, dedup rule stated in
// both). It does not close the writer — Close does that.
func (w *RunWriter) WriteSummary() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	if err := w.flushLocked(); err != nil {
		return err
	}
	sum := w.snapshotLocked()
	data, err := json.MarshalIndent(sum, "", "  ")
	if err != nil {
		return err
	}
	if err := os.WriteFile(filepath.Join(w.outDir, "summary.json"), append(data, '\n'), 0o600); err != nil {
		return fmt.Errorf("browser writer: summary.json: %w", err)
	}
	var b strings.Builder
	b.WriteString("# shikari browse — summary\n\n")
	fmt.Fprintf(&b, "run: %s (session %s)\n\n", sum.RunID, sum.SessionID)
	fmt.Fprintf(&b, "bases: %s; depth %d; fresh profile: %v\n\n", strings.Join(sum.Bases, ", "), sum.Depth, sum.FreshProfile)
	fmt.Fprintf(&b, "requests recorded: %d (of which %d from proxy, %d from browser)\n\n", sum.RequestsRecorded, sum.ProxyRecorded, sum.BrowserRecorded)
	fmt.Fprintf(&b, "- distinct rendered routes: %d\n", sum.DistinctRoutes)
	fmt.Fprintf(&b, "- distinct XHR/fetch endpoints: %d\n", sum.DistinctXHREndpoints)
	fmt.Fprintf(&b, "- distinct DOM sinks: %d (%d static-content leads, not findings)\n", sum.DistinctSinks, sum.StaticSinks)
	fmt.Fprintf(&b, "- distinct JS-bundle candidates: %d (confidence candidate — leads for R1 replay, not confirmed endpoints)\n", sum.DistinctJSCandidates)
	fmt.Fprintf(&b, "- responses paired: %d\n", sum.ResponsesPaired)
	fmt.Fprintf(&b, "- skipped (out of scope / unparseable): %d\n", sum.SkippedOutOfScope)
	if sum.StreamCut {
		b.WriteString("- CDP event stream ended early: the run ends with what was captured, no rows invented.\n")
	}
	if sum.Capped {
		b.WriteString("- crawl capped: a page or request cap was hit — the run ends with what was captured, no rows invented.\n")
	}
	b.WriteString("\nDedup: " + sum.Dedup + ".\n")
	if err := os.WriteFile(filepath.Join(w.outDir, "summary.md"), []byte(b.String()), 0o600); err != nil {
		return fmt.Errorf("browser writer: summary.md: %w", err)
	}
	return nil
}

func (w *RunWriter) snapshotLocked() Summary {
	return Summary{
		RunID:                w.runID,
		SessionID:            w.sessionID,
		Bases:                append([]string(nil), w.bases...),
		Depth:                w.depth,
		FreshProfile:         w.freshProfile,
		RequestsRecorded:     w.rows,
		ProxyRecorded:        0,
		BrowserRecorded:      w.rows,
		ResponsesPaired:      w.responses,
		DistinctRoutes:       len(w.routes),
		DistinctXHREndpoints: len(w.xhr),
		DistinctSinks:        len(w.sinkKeys),
		StaticSinks:          w.staticSinks,
		DistinctJSCandidates: len(w.jsKeys),
		SkippedOutOfScope:    w.skipped,
		StreamCut:            w.streamCut,
		Capped:               w.capped,
		Dedup: "distinct rows by ID (req-<run-id>-<seq>); distinct routes by (host, path); " +
			"distinct XHR endpoints by (method, host, path); distinct sinks by (source, sink, page URL); " +
			"distinct JS candidates by (method, URL)",
	}
}

func (w *RunWriter) flushLocked() error {
	for _, b := range []*bufio.Writer{w.reqBuf, w.respBuf, w.sinkBuf, w.jsBuf} {
		if err := b.Flush(); err != nil {
			return err
		}
	}
	return nil
}

// Flush flushes the JSONL writers (fsync on close only).
func (w *RunWriter) Flush() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	return w.flushLocked()
}

// Close flushes, fsyncs, and closes all four JSONL files.
func (w *RunWriter) Close() error {
	w.mu.Lock()
	defer w.mu.Unlock()
	var firstErr error
	fail := func(err error) {
		if err != nil && firstErr == nil {
			firstErr = err
		}
	}
	fail(w.flushLocked())
	for _, f := range []*os.File{w.reqFile, w.respFile, w.sinkFile, w.jsFile} {
		if f == nil {
			continue
		}
		fail(f.Sync())
		fail(f.Close())
	}
	return firstErr
}

// SortedKeys is a test helper: the sorted distinct keys of one
// dedup set ("routes", "xhr", "sinks", "js").
func (w *RunWriter) SortedKeys(set string) []string {
	w.mu.Lock()
	defer w.mu.Unlock()
	var m map[string]bool
	switch set {
	case "routes":
		m = w.routes
	case "xhr":
		m = w.xhr
	case "sinks":
		m = w.sinkKeys
	case "js":
		m = w.jsKeys
	default:
		return nil
	}
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, strings.ReplaceAll(k, "\x00", "|"))
	}
	sort.Strings(out)
	return out
}
