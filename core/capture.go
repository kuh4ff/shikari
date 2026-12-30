package core

// Session-book capture layer (16 Dec 2026 design, build after
// new127). ONE capture point: core.Client.doLimit records every
// exchange, subprocess runners record tool runs via RecordToolRun.
// Redaction happens HERE, at capture, never at render: the JSONL
// files in the run dir (exchanges.jsonl / toolruns.jsonl) are
// already safe to share. Capture is fail-open for the hunt (a
// recorder error never fails a request) and fail-closed for book
// completeness (the builder marks missing capture honestly).
//
// Archive policy (design section 4, sampled default): metadata for
// EVERY exchange; body excerpts capped at 4 KiB; Retained=true for
// errors, status >= 400, and every 100th exchange (sampled
// baseline) -- those get full evidence files in the book. The
// policy + counts are printed on the book cover, never hidden.

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Exchange is one captured HTTP request/response pair, redacted.
// Substrate fields (remaining-D, backend-gaps design section 0/3/4):
// Seq/RunID/TargetID/Module on every record, pair-id fields for
// test-a/test-b diff, Timing split, and a hash chain (PrevHash ->
// RecordHash) making the JSONL tamper-evident. All additive: old
// readers ignore them, old files verify as a legacy prefix.
type Exchange struct {
	ID          string            `json:"id"`
	Seq         int64             `json:"seq,omitempty"`
	RunID       string            `json:"run_id,omitempty"`
	TargetID    string            `json:"target_id,omitempty"` // owning target tab (multi-target); "" = legacy single-target
	TS          string            `json:"ts"`
	Label       string            `json:"label,omitempty"`  // hunter/tool that sent it, "" = unattributed
	Module      string            `json:"module,omitempty"` // == Label, or "unattributed" (never guessed)
	Method      string            `json:"method"`
	URL         string            `json:"url"`
	FinalURL    string            `json:"final_url,omitempty"`
	Status      int               `json:"status"`
	DurationMS  int64             `json:"duration_ms"`
	Timing      *TimingSplit      `json:"timing,omitempty"`
	PairID      string            `json:"pair_id,omitempty"`
	PairRole    string            `json:"pair_role,omitempty"`    // baseline-a | swapped-b | control-anon | control-own
	PrincipalID string            `json:"principal_id,omitempty"` // test-a|test-b|test-c|anon label, never a cookie/token
	ObjectRef   string            `json:"object_ref,omitempty"`   // sha256 of own-object ref, never the raw id
	ReqHeaders  map[string]string `json:"req_headers,omitempty"`
	ReqBody     string            `json:"req_body,omitempty"`
	RespHeaders map[string]string `json:"resp_headers,omitempty"`
	RespBody    string            `json:"resp_body,omitempty"`
	BodyBytes   int               `json:"body_bytes,omitempty"`
	Truncated   bool              `json:"truncated,omitempty"`
	Retained    bool              `json:"retained,omitempty"`
	Verdict     string            `json:"verdict,omitempty"` // no-signal | error | cached
	Error       string            `json:"error,omitempty"`
	PrevHash    string            `json:"prev_hash,omitempty"`
	RecordHash  string            `json:"record_hash,omitempty"`
}

// ToolRun statuses (run-journal truth, 18 Dec root-cause lane A):
// every tool invocation -- including one that never started -- is
// exactly one journal record with one of these statuses. A silent
// success (exit 0, zero findings) is StatusDone and MUST appear in
// the report; a tool that did not run is skipped/blocked/
// not-applicable WITH the exact reason, never absent.
const (
	ToolStatusDone = "done"
	// ToolStatusDegradedEmpty: exit 0 with 0 stdout bytes. It RAN,
	// but empty output is not proof of a clean scan (lane B
	// DEGRADED-EMPTY). Distinct from done and from failed so the
	// scorecard/registry never read it as either.
	ToolStatusDegradedEmpty = "degraded-empty"
	ToolStatusFailed        = "failed"
	ToolStatusTimeout       = "timeout"
	ToolStatusSkipped       = "skipped"
	ToolStatusBlocked       = "blocked"
	ToolStatusNotApplicable = "not-applicable"
)

// ToolRun is one captured subprocess tool execution, redacted.
// It is the run-journal record for external tools: the report
// bundle is generated from these records (plus hunter/checkpoint
// journal records), so if it happened it is in the report, and if
// it is in the report a journal record exists. Full stdout/stderr
// beyond the excerpt cap are written as artifact files under
// <runDir>/artifacts/toolruns/ and referenced + hashed here --
// evidence is never truncated away, only excerpted for display.
type ToolRun struct {
	ID            string   `json:"id"`
	Seq           int64    `json:"seq,omitempty"`
	RunID         string   `json:"run_id,omitempty"`
	TargetID      string   `json:"target_id,omitempty"` // owning target tab (multi-target)
	TS            string   `json:"ts"`                  // start time (RFC3339)
	EndTS         string   `json:"end_ts,omitempty"`
	Tool          string   `json:"tool"`
	Module        string   `json:"module,omitempty"`
	Status        string   `json:"status,omitempty"` // done|failed|timeout|skipped|blocked|not-applicable
	Reason        string   `json:"reason,omitempty"` // exact skip/block/fail reason
	Argv          []string `json:"argv"`
	ExitCode      int      `json:"exit_code"`
	DurationMS    int64    `json:"duration_ms"`
	StdoutExcerpt string   `json:"stdout_excerpt,omitempty"`
	StderrExcerpt string   `json:"stderr_excerpt,omitempty"`
	StdoutBytes   int      `json:"stdout_bytes,omitempty"`
	StderrBytes   int      `json:"stderr_bytes,omitempty"`
	StdoutSHA256  string   `json:"stdout_sha256,omitempty"` // hash of full redacted stdout
	StderrSHA256  string   `json:"stderr_sha256,omitempty"`
	// Artifact refs are run-dir-relative paths to the FULL
	// redacted stream, set when it exceeded the excerpt cap.
	StdoutArtifact string `json:"stdout_artifact,omitempty"`
	StderrArtifact string `json:"stderr_artifact,omitempty"`
	// ParsedCount is how many output records the runner parsed
	// (-1/omitted = runner did not report a parse count; 0 is a
	// real, reportable "ran clean, nothing parsed").
	ParsedCount *int `json:"parsed_count,omitempty"`
	// Flow routing (Phase 0-1, additive): which per-tool flow
	// selected this invocation and why. Empty on legacy runs.
	FlowID         string `json:"flow_id,omitempty"`
	DecisionReason string `json:"decision_reason,omitempty"`
	// NoFlowStamp suppresses legacy stamp consumption for
	// version/help probe rows: a probe is not a flow execution
	// and must not steal a selected flow stamp. Never
	// serialised.
	NoFlowStamp      bool   `json:"-"`
	AssetsProduced   int    `json:"assets_produced,omitempty"`
	FindingsProduced int    `json:"findings_produced,omitempty"`
	ScopeContext     string `json:"scope_context,omitempty"` // e.g. target host / rate cap in force
	Truncated        bool   `json:"truncated,omitempty"`     // excerpt truncated; full stream in artifact
	// OutputSuppressed: secret-bearing tool (lane B). Excerpts are
	// suppression markers only; no stream hash/artifact is written
	// for them, byte counts stay true.
	OutputSuppressed bool   `json:"output_suppressed,omitempty"`
	Error            string `json:"error,omitempty"`
	PrevHash         string `json:"prev_hash,omitempty"`
	RecordHash       string `json:"record_hash,omitempty"`
}

const (
	captureExcerptCap  = 4 * 1024
	captureToolCap     = 32 * 1024
	captureSampleEvery = 100
)

type captureState struct {
	mu       sync.Mutex
	dir      string
	runID    string
	targetID string
	exSeq    int
	toolSeq  int
	covSeq   int
	exPrev   string
	toolPrev string
	covPrev  string
	label    string
	exFile   *os.File
	toolF    *os.File
	covF     *os.File
	// skipSeen dedups decide-not-to-run records (integration):
	// the same skip is often journalled at the runner choke point
	// AND again by the summary writer; one decision = one record.
	skipSeen map[string]bool
	// flowStamps queues selected per-tool flow decisions
	// (SHIKARI_ROUTING=flows, lane B Phase 2) per tool, in
	// score order. One stamp is consumed by the tool's next
	// real execution row; skip rows never consume one.
	flowStamps map[string][]FlowStamp
}

var capture captureState

// StartCapture begins recording into runDir/exchanges.jsonl and
// runDir/toolruns.jsonl (append; sequence continues from any
// existing lines so resume never reuses an id). Calling it again
// with a new dir switches the sink. Errors are returned for the
// caller to log; hunt callers treat capture as best-effort.
func StartCapture(runDir string) error {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	if capture.dir == runDir && capture.exFile != nil {
		return nil
	}
	stopCaptureLocked()
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return err
	}
	ex, err := os.OpenFile(filepath.Join(runDir, "exchanges.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return err
	}
	tf, err := os.OpenFile(filepath.Join(runDir, "toolruns.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		_ = ex.Close()
		return err
	}
	cf, err := os.OpenFile(filepath.Join(runDir, "coverage.jsonl"), os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		_ = ex.Close()
		_ = tf.Close()
		return err
	}
	capture.dir = runDir
	if capture.runID == "" {
		capture.runID = filepath.Base(runDir)
	}
	capture.exFile = ex
	capture.toolF = tf
	capture.covF = cf
	capture.exSeq = countLines(filepath.Join(runDir, "exchanges.jsonl"))
	capture.toolSeq = countLines(filepath.Join(runDir, "toolruns.jsonl"))
	capture.covSeq = countLines(filepath.Join(runDir, "coverage.jsonl"))
	// Resume the hash chains from the last record of each file so
	// a resumed run extends the same chain, never restarts it.
	capture.exPrev = lastChainHash(filepath.Join(runDir, "exchanges.jsonl"))
	capture.toolPrev = lastChainHash(filepath.Join(runDir, "toolruns.jsonl"))
	capture.covPrev = lastChainHash(filepath.Join(runDir, "coverage.jsonl"))
	capture.skipSeen = map[string]bool{}
	capture.flowStamps = nil
	return nil
}

// SetCaptureIdentity stamps run/target identity on every record
// written after the call (design section 0: target_id mandatory).
// Call before or after StartCapture; empty values keep the current
// identity (run defaults to the run-dir base name).
func SetCaptureIdentity(runID, targetID string) {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	if runID != "" {
		capture.runID = runID
	}
	if targetID != "" {
		capture.targetID = targetID
	}
}

// lastChainHash returns the chain anchor for appending to a JSONL
// file: the last record's record_hash, or -- for a legacy file
// written before hash-chaining -- "legacy:<sha256 of last line>",
// which VerifyJSONLChain accepts as the anchor after the legacy
// prefix. "" for a missing/empty file (genesis).
// NEXT128: reads only the file TAIL (expanding window until the
// last line is whole), never the whole file -- a resumed run
// dir's exchanges.jsonl was 162MB in the NEXT122 lab and
// StartCapture paid a full read + split for one hash.
func lastChainHash(path string) string {
	f, err := os.Open(path)
	if err != nil {
		return ""
	}
	defer f.Close()
	fi, err := f.Stat()
	if err != nil || fi.Size() == 0 {
		return ""
	}
	size := fi.Size()
	window := int64(64 * 1024)
	for {
		if window > size {
			window = size
		}
		buf := make([]byte, window)
		if _, err := f.ReadAt(buf, size-window); err != nil {
			return ""
		}
		trimmed := bytes.TrimRight(buf, "\n")
		if len(trimmed) == 0 {
			return ""
		}
		if i := bytes.LastIndexByte(trimmed, '\n'); i >= 0 || window == size {
			line := strings.TrimSpace(string(trimmed[i+1:]))
			if line == "" {
				return ""
			}
			var rec struct {
				RecordHash string `json:"record_hash"`
			}
			if json.Unmarshal([]byte(line), &rec) == nil && rec.RecordHash != "" {
				return rec.RecordHash
			}
			sum := sha256.Sum256([]byte(line))
			return "legacy:" + hex.EncodeToString(sum[:])
		}
		window *= 4 // last line longer than the window: expand
	}
}

// chainHash is the record hash: sha256(prev + "\n" + canonical),
// canonical being the marshalled record WITHOUT record_hash
// (prev_hash included when present).
func chainHash(prev string, canonical []byte) string {
	sum := sha256.Sum256(append([]byte(prev+"\n"), canonical...))
	return hex.EncodeToString(sum[:])
}

// writeChained marshals v (whose RecordHash must still be empty so
// omitempty drops it), computes the chain hash over those exact
// bytes, and appends the line with record_hash inserted as the
// last field. Returns the new chain head. VerifyJSONLChain strips
// that last field and recomputes over the remaining bytes, so any
// edit to any earlier byte breaks the chain.
func writeChained(f *os.File, v any, prev string) string {
	data, err := json.Marshal(v)
	if err != nil || len(data) < 2 {
		return prev
	}
	h := chainHash(prev, data)
	line := make([]byte, 0, len(data)+80)
	line = append(line, data[:len(data)-1]...)
	line = append(line, []byte(`,"record_hash":"`+h+`"}`+"\n")...)
	if _, err := f.Write(line); err != nil {
		return prev
	}
	return h
}

// WriteChainedJSONL is writeChained for per-target capture stores
// (core/targetctx.go): same hash chain, caller owns the prev head
// (seed it with LastChainHash on open/resume).
func WriteChainedJSONL(f *os.File, v any, prev string) string {
	return writeChained(f, v, prev)
}

// LastChainHash exposes the resume anchor for per-target stores.
func LastChainHash(path string) string { return lastChainHash(path) }

// ChainVerify is the result of VerifyJSONLChain.
type ChainVerify struct {
	Records   int // total non-empty lines
	Chained   int // records carrying a verified record_hash
	Legacy    int // pre-chain prefix records (no record_hash)
	OK        bool
	BrokenSeq int // 1-based line of first break, 0 when OK
	Reason    string
}

// VerifyJSONLChain re-walks a capture JSONL file: every chained
// record's prev_hash must equal the previous record_hash (or the
// legacy anchor after a pre-chain prefix) and its record_hash must
// recompute over the line bytes without the record_hash field.
func VerifyJSONLChain(path string) (ChainVerify, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return ChainVerify{}, err
	}
	return VerifyJSONLChainBytes(data, ""), nil
}

// VerifyJSONLChainBytes is VerifyJSONLChain over in-memory
// bytes (NEXT139). anchorPrev is the prev_hash the first
// chained record must carry: "" for a whole file (genesis),
// or the epoch-slice anchor when verifying a sliced copy
// whose earlier lines stayed in the run dir. A legacy
// (unchained) prefix is only legal before any chained
// record and only from genesis.
func VerifyJSONLChainBytes(data []byte, anchorPrev string) ChainVerify {
	var out ChainVerify
	prev := anchorPrev
	seenChained := anchorPrev != ""
	for _, raw := range strings.Split(string(data), "\n") {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		out.Records++
		var rec struct {
			PrevHash   string `json:"prev_hash"`
			RecordHash string `json:"record_hash"`
		}
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			out.BrokenSeq, out.Reason = out.Records, "unparseable JSON line"
			return out
		}
		if rec.RecordHash == "" {
			if seenChained {
				out.BrokenSeq, out.Reason = out.Records, "unchained record after chained records"
				return out
			}
			out.Legacy++
			sum := sha256.Sum256([]byte(line))
			prev = "legacy:" + hex.EncodeToString(sum[:])
			continue
		}
		seenChained = true
		if rec.PrevHash != prev {
			out.BrokenSeq, out.Reason = out.Records, "prev_hash does not match previous record_hash"
			return out
		}
		stripped := strings.Replace(line, `,"record_hash":"`+rec.RecordHash+`"`, "", 1)
		if stripped == line {
			out.BrokenSeq, out.Reason = out.Records, "record_hash is not the last field"
			return out
		}
		if chainHash(prev, []byte(stripped)) != rec.RecordHash {
			out.BrokenSeq, out.Reason = out.Records, "record_hash mismatch (record edited after capture)"
			return out
		}
		out.Chained++
		prev = rec.RecordHash
	}
	out.OK = true
	return out
}

// resyncSeq returns max(local, lines on disk) so two capture
// writers (discover process + hunt process, global + target
// ctx) seeded from the same line count never mint duplicate
// IDs (Lane A: 63 toolruns, 60 distinct IDs). Disk count is
// the floor; local seq only moves forward.
//
// NEXT128: the disk count is amortized O(1) per record. The
// old countLines re-read the WHOLE file on every record
// (O(n^2) total; NEXT122 validate throughput halved as
// exchanges.jsonl grew to 162MB). Now a per-path tracker
// remembers (size, newline count, partial-tail flag): an
// unchanged file costs one stat, a grown file costs reading
// only the appended tail (own last line + any external
// writer's lines -- duplicate-ID protection unchanged), and
// only a shrunk/replaced file pays a full streaming recount.
func resyncSeq(dir, name string, local int) int {
	if dir == "" {
		return local
	}
	if n := countLines(filepath.Join(dir, name)); n > local {
		return n
	}
	return local
}

type seqFileTrack struct {
	size     int64
	mtime    int64 // unix nano
	newlines int
	partial  bool // non-empty tail without trailing newline = +1 line
}

var (
	seqTrackMu sync.Mutex
	seqTracks  = map[string]*seqFileTrack{}
)

func (t *seqFileTrack) lines() int {
	n := t.newlines
	if t.partial {
		n++
	}
	return n
}

// countLines is the tracked line count for a capture JSONL
// path (see resyncSeq). Semantics identical to the old full
// read: newline count, +1 for a partial last line, 0 for a
// missing/empty file.
func countLines(path string) int {
	seqTrackMu.Lock()
	defer seqTrackMu.Unlock()
	fi, err := os.Stat(path)
	if err != nil || fi.Size() == 0 {
		delete(seqTracks, path)
		return 0
	}
	tr := seqTracks[path]
	if tr != nil && tr.size == fi.Size() && tr.mtime == fi.ModTime().UnixNano() {
		return tr.lines() // unchanged: one stat, zero reads
	}
	if tr != nil && fi.Size() > tr.size {
		// Grew: count only the appended tail. The previous
		// partial tail (if any) is now completed by these
		// bytes, so its +1 folds into the newline count
		// exactly when the tail carries the newline.
		if tail, terr := readFileRange(path, tr.size, fi.Size()-tr.size); terr == nil {
			tr.newlines += bytes.Count(tail, []byte("\n"))
			tr.partial = len(tail) > 0 && tail[len(tail)-1] != '\n'
			tr.size = fi.Size()
			tr.mtime = fi.ModTime().UnixNano()
			return tr.lines()
		}
	}
	// First sight, shrunk, or same-size replaced: one full
	// STREAMING count (64KiB chunks, never whole-file in RAM),
	// then the tracker makes every later call O(tail).
	nl, partial, ok := streamCountLines(path)
	if !ok {
		delete(seqTracks, path)
		return 0
	}
	seqTracks[path] = &seqFileTrack{
		size: fi.Size(), mtime: fi.ModTime().UnixNano(),
		newlines: nl, partial: partial,
	}
	return seqTracks[path].lines()
}

func readFileRange(path string, off, n int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	buf := make([]byte, n)
	_, err = f.ReadAt(buf, off)
	return buf, err
}

func streamCountLines(path string) (newlines int, partial bool, ok bool) {
	f, err := os.Open(path)
	if err != nil {
		return 0, false, false
	}
	defer f.Close()
	buf := make([]byte, 64*1024)
	var last byte
	var total int64
	for {
		n, rerr := f.Read(buf)
		if n > 0 {
			newlines += bytes.Count(buf[:n], []byte("\n"))
			last = buf[n-1]
			total += int64(n)
		}
		if rerr != nil {
			break
		}
	}
	return newlines, total > 0 && last != '\n', true
}

// CaptureExchangeCount is the exchanges recorded so far in
// this capture sink (seq of the last record; 0 when capture
// is off). Validate progress/heartbeat uses it as the
// request counter -- named captured requests, not a guess.
func CaptureExchangeCount() int {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	if capture.exFile == nil {
		return 0
	}
	return capture.exSeq
}

// StopCapture flushes and closes the capture sink. Safe to call
// when capture never started.
func StopCapture() {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	stopCaptureLocked()
}

func stopCaptureLocked() {
	if capture.exFile != nil {
		_ = capture.exFile.Close()
		capture.exFile = nil
	}
	if capture.toolF != nil {
		_ = capture.toolF.Close()
		capture.toolF = nil
	}
	if capture.covF != nil {
		_ = capture.covF.Close()
		capture.covF = nil
	}
	capture.dir = ""
	capture.runID = ""
	capture.targetID = ""
	capture.label = ""
	capture.exPrev, capture.toolPrev, capture.covPrev = "", "", ""
	capture.flowStamps = nil
	// Flow execution plan dies with the hunt that installed it:
	// a stale plan must never gate the next command in this
	// process. Lock order is capture.mu -> flowExec.mu; the
	// gate path takes flowExec.mu only, never capture.mu.
	ClearFlowExecutionPlan()
}

// CaptureActive reports whether a capture sink is open.
func CaptureActive() bool {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	return capture.exFile != nil
}

// CaptureDir returns the active capture run dir, or "" when
// capture is off. The flow-routing hook uses it to prove its
// installed context belongs to this run before stamping rows.
func CaptureDir() string {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	return capture.dir
}

// SetCaptureLabel attributes subsequent exchanges to a hunter/tool
// until changed. The hunt loop sets it per module; unattributed
// exchanges keep Label "" and the book says so honestly.
func SetCaptureLabel(label string) {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	capture.label = label
}

// CaptureLabel returns the current attribution label.
func CaptureLabel() string {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	return capture.label
}

// FlowStamp is one selected per-tool flow decision waiting to
// be stamped onto the tool's next real execution journal row
// as flow_id + decision_reason. It is queued by the hunt
// flow-routing selection (SHIKARI_ROUTING=flows only) and
// consumed exactly once; a selected flow whose tool never
// executes leaves no execution row and no stamp behind.
type FlowStamp struct {
	FlowID         string
	DecisionReason string
}

// QueueFlowStamps appends selected-flow stamps for a tool, in
// the caller's (score) order. Empty flow ids are ignored.
func QueueFlowStamps(tool string, stamps []FlowStamp) {
	key := strings.ToLower(strings.TrimSpace(tool))
	if key == "" || len(stamps) == 0 {
		return
	}
	capture.mu.Lock()
	defer capture.mu.Unlock()
	if capture.flowStamps == nil {
		capture.flowStamps = map[string][]FlowStamp{}
	}
	for _, s := range stamps {
		if strings.TrimSpace(s.FlowID) == "" {
			continue
		}
		capture.flowStamps[key] = append(capture.flowStamps[key], s)
	}
}

// ConsumeFlowStamp removes one queued stamp for tool+flowID.
// The journal hook stamps the row itself (argv contract + parse
// truth); without this the legacy stamp queue would stamp the
// same flow onto a later execution row a second time.
func ConsumeFlowStamp(tool, flowID string) {
	key := strings.ToLower(strings.TrimSpace(tool))
	if key == "" || flowID == "" {
		return
	}
	capture.mu.Lock()
	defer capture.mu.Unlock()
	q := capture.flowStamps[key]
	for i, st := range q {
		if st.FlowID == flowID {
			capture.flowStamps[key] = append(q[:i], q[i+1:]...)
			return
		}
	}
}

var (
	jwtRe          = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{4,}\.[A-Za-z0-9_-]{4,}\b`)
	secretAssignRe = regexp.MustCompile(`(?i)(api[_-]?key|secret|password|passwd|authorization|cookie|session[_-]?token|access[_-]?token|refresh[_-]?token|token)(["']?\s*[:=]\s*["']?)[^\s"'&;,}]+`)
	querySecretRe  = regexp.MustCompile(`(?i)([?&](?:token|api[_-]?key|secret|password|session|auth|access_token|refresh_token|code)=)[^&\s"']+`)
	knownKeyRe     = regexp.MustCompile(`\b(?:AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{20,}|sk-[A-Za-z0-9_-]{16,}|xox[baprs]-[A-Za-z0-9-]{10,})\b`)
)

// RedactCaptureText is the capture-time redactor: core.Redact plus
// JWT shapes, known key prefixes, secret assignments and secret
// query params. Applied to every captured string before disk.
func RedactCaptureText(s string) string {
	s = jwtRe.ReplaceAllString(s, "[JWT-REDACTED]")
	s = knownKeyRe.ReplaceAllString(s, "[KEY-REDACTED]")
	s = querySecretRe.ReplaceAllString(s, "${1}[REDACTED]")
	s = secretAssignRe.ReplaceAllString(s, "${1}${2}[REDACTED]")
	return Redact(s)
}

var sensitiveHeader = map[string]bool{
	"authorization": true, "cookie": true, "set-cookie": true,
	"x-api-key": true, "proxy-authorization": true, "x-auth-token": true,
	"x-session-token": true, "x-csrf-token": true, "x-xsrf-token": true,
}

func redactHeaders(h http.Header) map[string]string {
	if len(h) == 0 {
		return nil
	}
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	out := map[string]string{}
	for _, k := range keys {
		lk := strings.ToLower(k)
		if sensitiveHeader[lk] || strings.Contains(lk, "token") || strings.Contains(lk, "secret") || strings.Contains(lk, "session") {
			out[k] = "[REDACTED]"
			continue
		}
		out[k] = RedactCaptureText(strings.Join(h[k], ", "))
	}
	return out
}

func excerpt(s string, cap int) (string, bool) {
	if len(s) <= cap {
		return s, false
	}
	return s[:cap], true
}

// RecordExchange appends one redacted exchange. No-op when capture
// is off. Never returns an error into the hunt path.
func RecordExchange(ex Exchange) {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	if capture.exFile == nil {
		return
	}
	capture.exSeq = resyncSeq(capture.dir, "exchanges.jsonl", capture.exSeq) + 1
	ex.ID = "ex-" + pad6(capture.exSeq)
	ex.Seq = int64(capture.exSeq)
	ex.RunID = capture.runID
	if ex.TargetID == "" {
		ex.TargetID = capture.targetID
	}
	if ex.TS == "" {
		ex.TS = time.Now().Format(time.RFC3339)
	}
	if ex.Label == "" {
		ex.Label = capture.label
	}
	ex.Module = ex.Label
	if ex.Module == "" {
		ex.Module = "unattributed"
	}
	// ObjectRef is stored only as a hash: a raw own-object id
	// never lands in the shareable JSONL.
	if ex.ObjectRef != "" && !strings.HasPrefix(ex.ObjectRef, "sha256:") {
		sum := sha256.Sum256([]byte(ex.ObjectRef))
		ex.ObjectRef = "sha256:" + hex.EncodeToString(sum[:])
	}
	ex.PrevHash, ex.RecordHash = capture.exPrev, ""
	ex.URL = RedactCaptureText(ex.URL)
	ex.FinalURL = RedactCaptureText(ex.FinalURL)
	ex.ReqBody, _ = excerpt(RedactCaptureText(ex.ReqBody), captureExcerptCap)
	var trunc bool
	ex.RespBody, trunc = excerpt(RedactCaptureText(ex.RespBody), captureExcerptCap)
	ex.Truncated = ex.Truncated || trunc
	ex.Error = RedactCaptureText(ex.Error)
	if ex.Error != "" || ex.Status >= 400 || capture.exSeq%captureSampleEvery == 0 {
		ex.Retained = true
	}
	if ex.Verdict == "" {
		if ex.Error != "" {
			ex.Verdict = "error"
		} else {
			ex.Verdict = "no-signal"
		}
	}
	capture.exPrev = writeChained(capture.exFile, ex, capture.exPrev)
}

// RecordToolRun appends one redacted tool run. No-op when off.
// Status is inferred when the caller did not set it (timeout /
// failed / done) so a runner that only knows exit+error still
// produces a truthful journal row. Full streams beyond the
// excerpt cap go to artifact files; the record carries their
// path + SHA-256, so the report can link evidence instead of
// truncating it away.
func RecordToolRun(tr ToolRun) {
	capture.mu.Lock()
	defer capture.mu.Unlock()
	if capture.toolF == nil {
		return
	}
	capture.toolSeq = resyncSeq(capture.dir, "toolruns.jsonl", capture.toolSeq) + 1
	tr.ID = "tool-" + pad6(capture.toolSeq)
	tr.Seq = int64(capture.toolSeq)
	tr.RunID = capture.runID
	if tr.TargetID == "" {
		tr.TargetID = capture.targetID
	}
	if tr.Module == "" {
		tr.Module = tr.Tool
	}
	// ts = START, end_ts = completion. Pehle ts=completion tha aur
	// end_ts=ts+duration, har interval 2x ginna padta tha
	// (nuclei 845s wall 1682s dikha).
	if tr.TS == "" && tr.DurationMS > 0 {
		end := time.Now()
		tr.EndTS = end.Format(time.RFC3339)
		tr.TS = end.Add(-time.Duration(tr.DurationMS) * time.Millisecond).Format(time.RFC3339)
	} else if tr.TS == "" {
		tr.TS = time.Now().Format(time.RFC3339)
	}
	if tr.EndTS == "" && tr.DurationMS > 0 {
		if start, err := time.Parse(time.RFC3339, tr.TS); err == nil {
			tr.EndTS = start.Add(time.Duration(tr.DurationMS) * time.Millisecond).Format(time.RFC3339)
		}
	}
	tr.Argv = redactArgv(tr.Argv)
	tr.Error = RedactCaptureText(tr.Error)
	tr.Reason = RedactCaptureText(tr.Reason)
	tr.ScopeContext = RedactCaptureText(tr.ScopeContext)
	tr.FlowID = RedactCaptureText(tr.FlowID)
	tr.DecisionReason = RedactCaptureText(tr.DecisionReason)
	if tr.Status == "" {
		tr.Status = inferToolStatus(tr.ExitCode, tr.Error)
	}
	if tr.FlowID == "" && !tr.NoFlowStamp && tr.Status != ToolStatusSkipped &&
		tr.Status != ToolStatusBlocked && tr.Status != ToolStatusNotApplicable {
		key := strings.ToLower(strings.TrimSpace(tr.Tool))
		if q := capture.flowStamps[key]; len(q) > 0 {
			tr.FlowID = q[0].FlowID
			tr.DecisionReason = q[0].DecisionReason
			capture.flowStamps[key] = q[1:]
		}
	}
	if tr.Reason == "" && tr.Status != ToolStatusDone {
		tr.Reason = tr.Error
	}
	// Skip dedup: one decide-not-to-run decision, one journal
	// record, however many layers report it (choke point +
	// summary writer). Distinct reasons stay distinct records.
	if tr.Status == ToolStatusSkipped || tr.Status == ToolStatusBlocked || tr.Status == ToolStatusNotApplicable {
		// Status excluded from the key: layers classify the
		// same decision differently (skipped vs blocked); the
		// first record wins. "skipped:" prefix normalized away
		// (choke point adds it, summary writer does not).
		normReason := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(tr.Reason)), "skipped:")
		key := strings.ToLower(tr.Tool) + "|" + strings.TrimSpace(normReason)
		if capture.skipSeen == nil {
			capture.skipSeen = map[string]bool{}
		}
		if capture.skipSeen[key] {
			return
		}
		capture.skipSeen[key] = true
	}
	// Full redacted streams: hash always, artifact when the
	// excerpt cap would drop bytes. StdoutBytes is the caller's
	// true byte count when it differs from the excerpt handed in
	// (already-truncated upstream stays honestly Truncated).
	fullOut := RedactCaptureText(tr.StdoutExcerpt)
	fullErr := RedactCaptureText(tr.StderrExcerpt)
	if tr.OutputSuppressed {
		// Excerpts are suppression markers, not evidence: hashing
		// or artifacting them would mint a fake evidence ref.
		fullOut, fullErr = tr.StdoutExcerpt, tr.StderrExcerpt
	} else if fullOut != "" {
		sum := sha256.Sum256([]byte(fullOut))
		tr.StdoutSHA256 = hex.EncodeToString(sum[:])
		if tr.StdoutBytes == 0 {
			tr.StdoutBytes = len(fullOut)
		}
	}
	if !tr.OutputSuppressed && fullErr != "" {
		sum := sha256.Sum256([]byte(fullErr))
		tr.StderrSHA256 = hex.EncodeToString(sum[:])
		if tr.StderrBytes == 0 {
			tr.StderrBytes = len(fullErr)
		}
	}
	if !tr.OutputSuppressed && len(fullOut) > captureToolCap {
		if rel, ok := writeToolArtifact(capture.dir, tr.ID+".stdout.txt", fullOut); ok {
			tr.StdoutArtifact = rel
		}
	}
	if !tr.OutputSuppressed && len(fullErr) > captureToolCap {
		if rel, ok := writeToolArtifact(capture.dir, tr.ID+".stderr.txt", fullErr); ok {
			tr.StderrArtifact = rel
		}
	}
	tr.PrevHash, tr.RecordHash = capture.toolPrev, ""
	var t1, t2 bool
	tr.StdoutExcerpt, t1 = excerpt(fullOut, captureToolCap)
	tr.StderrExcerpt, t2 = excerpt(fullErr, captureToolCap)
	tr.Truncated = tr.Truncated || t1 || t2
	capture.toolPrev = writeChained(capture.toolF, tr, capture.toolPrev)
}

// inferToolStatus maps exit/error to a journal status. A timeout
// kill (context deadline, exit -1) is timeout, never "done".
func inferToolStatus(exit int, errStr string) string {
	low := strings.ToLower(errStr)
	// Integration (lane A x B): lane B journals skips and
	// degraded-empty runs through the error string. Reading them
	// as "failed" (the old exit!=0 || err!="" rule) made every
	// missing-binary skip a failure and every empty-output run a
	// failure in the registry accounting.
	if strings.Contains(low, "degraded-empty") {
		return ToolStatusDegradedEmpty
	}
	if strings.HasPrefix(low, "skipped:") || strings.Contains(low, " skipped:") {
		return ToolStatusSkipped
	}
	if strings.Contains(low, "not-applicable:") || strings.Contains(low, "linux-only") {
		return ToolStatusNotApplicable
	}
	if strings.Contains(low, "blocked:") || strings.Contains(low, "not installed") {
		return ToolStatusBlocked
	}
	if strings.Contains(low, "timeout") || strings.Contains(low, "timed out") ||
		strings.Contains(low, "deadline exceeded") || strings.Contains(low, "context deadline") {
		return ToolStatusTimeout
	}
	if exit != 0 || errStr != "" {
		return ToolStatusFailed
	}
	return ToolStatusDone
}

// writeToolArtifact writes one full redacted stream under
// <runDir>/artifacts/toolruns/ and returns the run-dir-relative
// path. Best-effort: a failed artifact write leaves the excerpt
// + hash + Truncated flag, never fails the hunt.
func writeToolArtifact(runDir, name, content string) (string, bool) {
	if runDir == "" {
		return "", false
	}
	dir := filepath.Join(runDir, "artifacts", "toolruns")
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", false
	}
	if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
		return "", false
	}
	return "artifacts/toolruns/" + name, true
}

// RecordToolSkip journals a tool/hunter that did NOT run, with
// the exact reason (skipped / blocked / not-applicable). This is
// the missing half of report truth: before this, a skipped tool
// left no capture record at all and the report showed it as
// no-signal or not at all. Lane B/C call sites: wherever a runner
// decides not to execute (missing binary, tech-irrelevant,
// approval/scope gate), call this instead of only logging.
// RecordHunterRan (Lane Q, 22 Dec 2026): local-cli hunters
// (validate/report/discover/truth owned) hunt me other-command
// skipped journal hote the, par pipeline me woh command asal
// chalta hai - phir bhi registry skipped dikhata tha (10 hunter
// jhootha not-covered). Owning command ke end par ran record;
// registry rank ran>skipped use supersede karta hai. H03 burp
// sach me other-command rehta hai (burp pipeline me nahi chalta).
func RecordHunterRan(id, module, note string) {
	RecordToolRun(ToolRun{
		Tool: id, Module: module, Status: ToolStatusDone,
		Reason: note, Argv: []string{"shikari", module}, ExitCode: 0,
		StdoutBytes: len(note), StdoutExcerpt: note,
	})
}

func RecordToolSkip(tool, module, status, reason string) {
	if status != ToolStatusSkipped && status != ToolStatusBlocked && status != ToolStatusNotApplicable {
		status = ToolStatusSkipped
	}
	RecordToolRun(ToolRun{
		Tool: tool, Module: module, Status: status, Reason: reason,
		Argv: []string{tool}, ExitCode: -1,
	})
}

// redactArgv redacts tool argv for capture. Beyond the text
// redactor it handles header-shaped arguments whole: a nuclei /
// dalfox "-H" value like "Authorization: Bearer <token>" or
// "Cookie: session=<v>" keeps only the header name -- the value
// (which the assignment regex would only partially eat) never
// reaches disk.
func redactArgv(argv []string) []string {
	out := make([]string, len(argv))
	for i, a := range argv {
		if name, _, ok := strings.Cut(a, ":"); ok {
			ln := strings.ToLower(strings.TrimSpace(name))
			if sensitiveHeader[ln] || strings.Contains(ln, "token") || strings.Contains(ln, "secret") || strings.Contains(ln, "session") || strings.Contains(ln, "api-key") || strings.Contains(ln, "apikey") {
				out[i] = strings.TrimSpace(name) + ": [REDACTED]"
				continue
			}
		}
		out[i] = RedactCaptureText(a)
	}
	return out
}

func pad6(n int) string {
	s := strconv.Itoa(n)
	for len(s) < 6 {
		s = "0" + s
	}
	return s
}

func writeJSONL(f *os.File, v any) {
	data, err := json.Marshal(v)
	if err != nil {
		return
	}
	_, _ = f.Write(append(data, '\n'))
}

// CaptureHeaders is the exported header redactor for the HTTP
// client hook (request headers snapshot before send).
func CaptureHeaders(h http.Header) map[string]string { return redactHeaders(h) }

// RedactURLQuery redacts secret query params in a URL string for
// book rendering of inventory URLs.
func RedactURLQuery(raw string) string {
	if u, err := url.Parse(raw); err == nil && u.RawQuery != "" {
		q := u.Query()
		changed := false
		for k := range q {
			lk := strings.ToLower(k)
			if strings.Contains(lk, "token") || strings.Contains(lk, "secret") ||
				strings.Contains(lk, "password") || strings.Contains(lk, "session") ||
				strings.Contains(lk, "api") && strings.Contains(lk, "key") || lk == "auth" || lk == "code" {
				q.Set(k, "[REDACTED]")
				changed = true
			}
		}
		if changed {
			u.RawQuery = q.Encode()
			return RedactCaptureText(u.String())
		}
	}
	return RedactCaptureText(raw)
}
