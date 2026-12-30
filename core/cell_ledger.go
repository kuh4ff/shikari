package core

// Cell-level negative ledger (NEXT124, advanced-approach
// design 9, 28 Dec 2026).
//
// Before this lane a deep runner's negative result evaporated:
// stats said "points N, probes M, candidates 0" and the journal
// said the runner ran, but no record proved WHICH endpoint x
// class x method cell was tested with a benign control and came
// back clean. "Nahi mila" and "test hi nahi hua" were
// indistinguishable in the report -- exactly the hisaab the
// operator keeps demanding be separated.
//
// Now every wired deep runner emits one CellRecord per
// endpoint x param x class x method cell it owns, with exactly
// four honest verdicts:
//
//   - candidate:    a signal fired; Signal names it. A
//     candidate is not a confirmed bug and never renders as one.
//   - proven-clean: the method actually ran (Probes > 0), the
//     benign control actually answered (ControlOK), and no
//     signal fired. Without control + probes this verdict is
//     refused entry -- degraded-empty can never dress up as
//     clean.
//   - not-tested:   the cell was owned but never probed;
//     Reason is mandatory (budget-cap, approve-gate, session,
//     surface, cancelled...).
//   - degraded:     probing was attempted but the evidence is
//     unusable (baseline/control failed, transport died);
//     Reason is mandatory. Degraded is never proven-clean.
//
// Records append hash-chained to runDir/cells.jsonl (same chain
// machinery as coverage.jsonl). The fold is distinct-cell
// accounting with latest-verdict-wins, so re-running a point
// updates its cell instead of double-counting it, and the
// summary sum must judna exactly:
// total = candidate + proven-clean + not-tested + degraded,
// with zero empty reasons. AssertCellAccounting is the
// fail-closed gate report generation runs before printing the
// headline (NEXT122 assertion style).

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"sync"
	"time"
)

// Cell verdicts. These four are the only truths a cell may hold.
const (
	CellCandidate   = "candidate"
	CellProvenClean = "proven-clean"
	CellNotTested   = "not-tested"
	CellDegraded    = "degraded"
)

var cellVerdicts = map[string]bool{
	CellCandidate: true, CellProvenClean: true,
	CellNotTested: true, CellDegraded: true,
}

// CellRecord is one endpoint x param x class x method cell.
// Endpoint is the stripped target URL (no probe payload, no
// secret values); Param is "" only for endpoint-level methods.
// Signal records what the method saw (or, for proven-clean,
// what it looked for and did not see); Reason records why a
// cell was not tested or degraded. One of the two is always
// present -- a cell with neither is khaali wajah and refused.
type CellRecord struct {
	ID            string `json:"id"`
	Seq           int64  `json:"seq,omitempty"`
	RunID         string `json:"run_id,omitempty"`
	TS            string `json:"ts"`
	Endpoint      string `json:"endpoint"`
	Param         string `json:"param,omitempty"`
	ParamKind     string `json:"param_kind,omitempty"` // query|post-form|post-json|header|cookie|path
	Class         string `json:"class"`                // bug class: sqli|xss|ssi|...
	Method        string `json:"method"`               // confirmation method within the class
	Runner        string `json:"runner"`               // emitting runner, e.g. ssi-deep
	Verdict       string `json:"verdict"`              // candidate|proven-clean|not-tested|degraded
	Probes        int    `json:"probes"`               // probe requests sent for this cell (control excluded)
	ControlOK     bool   `json:"control_ok"`           // benign control answered
	ControlStatus int    `json:"control_status,omitempty"`
	Signal        string `json:"signal,omitempty"` // what fired, or what was looked for and absent
	Reason        string `json:"reason,omitempty"` // mandatory for not-tested/degraded
	PrevHash      string `json:"prev_hash,omitempty"`
	RecordHash    string `json:"record_hash,omitempty"`
}

// CellKey is the distinct-cell identity: endpoint x param x
// class x method. ParamKind rides along as evidence but is not
// identity -- the same param tested as query and as POST form
// is the same claim about the same surface point... except the
// transport differs, so kind IS part of identity when present:
// a clean GET cell must never bless an untested POST cell.
func (r CellRecord) CellKey() string {
	return strings.Join([]string{r.Endpoint, r.ParamKind, r.Param, r.Class, r.Method}, "\x00")
}

// ValidCellRecord reports whether a record may enter the
// ledger, and why not. The rules are the honesty contract:
// proven-clean needs a control that answered and probes that
// were sent; candidate needs a named signal; not-tested and
// degraded need a named reason; every cell needs its identity.
func ValidCellRecord(rec CellRecord) (bool, string) {
	if strings.TrimSpace(rec.Endpoint) == "" || strings.TrimSpace(rec.Class) == "" ||
		strings.TrimSpace(rec.Method) == "" || strings.TrimSpace(rec.Runner) == "" {
		return false, "endpoint, class, method and runner are mandatory"
	}
	if !cellVerdicts[rec.Verdict] {
		return false, "unknown verdict " + rec.Verdict
	}
	if rec.Probes < 0 {
		return false, "negative probes"
	}
	switch rec.Verdict {
	case CellProvenClean:
		if !rec.ControlOK {
			return false, "proven-clean without a benign control that answered (degraded-empty is not clean)"
		}
		if rec.Probes <= 0 {
			return false, "proven-clean with zero probes sent (not-tested is not clean)"
		}
		if strings.TrimSpace(rec.Signal) == "" {
			return false, "proven-clean must name what was looked for and not seen"
		}
	case CellCandidate:
		if strings.TrimSpace(rec.Signal) == "" {
			return false, "candidate without a named signal"
		}
		if rec.Probes <= 0 {
			return false, "candidate with zero probes sent"
		}
	case CellNotTested, CellDegraded:
		if strings.TrimSpace(rec.Reason) == "" {
			return false, rec.Verdict + " without reason (khaali wajah)"
		}
	}
	return true, ""
}

// AppendCellRecords appends validated records to
// runDir/cells.jsonl, continuing the sequence and hash chain
// from the last record. Invalid records are refused and
// counted in the error, never silently filed. Returns how
// many records landed. Safe for concurrent callers only via
// the caller's own mutex (the hunt sink holds one); the file
// itself is append-only.
func AppendCellRecords(runDir string, recs []CellRecord) (int, error) {
	if strings.TrimSpace(runDir) == "" {
		return 0, fmt.Errorf("cell ledger: empty run dir")
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return 0, err
	}
	path := filepath.Join(runDir, "cells.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	seq := countLines(path)
	prev := lastChainHash(path)
	n := 0
	for _, rec := range recs {
		if ok, _ := ValidCellRecord(rec); !ok {
			continue
		}
		seq++
		rec.ID = "cell-" + pad6(seq)
		rec.Seq = int64(seq)
		if rec.RunID == "" {
			rec.RunID = filepath.Base(runDir)
		}
		if rec.TS == "" {
			rec.TS = time.Now().Format(time.RFC3339)
		}
		rec.PrevHash, rec.RecordHash = prev, ""
		prev = writeChained(f, rec, prev)
		n++
	}
	if n != len(recs) {
		return n, fmt.Errorf("cell ledger: %d of %d records invalid, refused", len(recs)-n, len(recs))
	}
	return n, nil
}

// ReadCellLedger parses runDir/cells.jsonl and verifies its
// hash chain. A missing file is (nil, OK verify, nil): the
// caller renders the named not-tested gap. Corrupt lines are
// counted and skipped, never folded as cells.
func ReadCellLedger(runDir string) (records []CellRecord, verify ChainVerify, corrupt int, err error) {
	path := filepath.Join(runDir, "cells.jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ChainVerify{OK: true}, 0, nil
		}
		return nil, ChainVerify{}, 0, err
	}
	records, verify, corrupt = ReadCellLedgerBytes(data)
	return records, verify, corrupt, nil
}

// ReadCellLedgerBytes is ReadCellLedger over in-memory bytes
// (NEXT139 epoch slice / bundle regen). Chain verify is
// genesis-anchored; slice-anchor verify caller alag karta hai.
func ReadCellLedgerBytes(data []byte) (records []CellRecord, verify ChainVerify, corrupt int) {
	verify = VerifyJSONLChainBytes(data, "")
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec CellRecord
		if json.Unmarshal([]byte(line), &rec) != nil || !cellVerdicts[rec.Verdict] {
			corrupt++
			continue
		}
		records = append(records, rec)
	}
	return records, verify, corrupt
}

// FoldCells folds records into distinct cells, latest verdict
// per cell winning: a cell not-tested on an early pass and
// proven-clean later counts clean (its stale reason leaves),
// and a cell clean then degraded counts degraded -- history
// neither permanently poisons nor permanently blesses. Output
// is sorted by cell identity, never map order.
func FoldCells(records []CellRecord) []CellRecord {
	latest := map[string]CellRecord{}
	for _, r := range records {
		if !cellVerdicts[r.Verdict] {
			continue
		}
		latest[r.CellKey()] = r
	}
	// A placeholder-method cell (none-attempted /
	// none-completed: cap, cancel or transport death before a
	// method closed) is superseded by any real-method cell for
	// the same endpoint x param x class, whenever it ran: the
	// point WAS tested, and counting both would double-count
	// one surface point in the headline.
	realBase := map[string]bool{}
	for _, r := range latest {
		if !strings.HasPrefix(r.Method, "none-") {
			realBase[strings.Join([]string{r.Endpoint, r.ParamKind, r.Param, r.Class}, "\x00")] = true
		}
	}
	for key, r := range latest {
		if strings.HasPrefix(r.Method, "none-") &&
			realBase[strings.Join([]string{r.Endpoint, r.ParamKind, r.Param, r.Class}, "\x00")] {
			delete(latest, key)
		}
	}
	out := make([]CellRecord, 0, len(latest))
	for _, r := range latest {
		out = append(out, r)
	}
	sort.Slice(out, func(i, j int) bool { return out[i].CellKey() < out[j].CellKey() })
	return out
}

// CellSummary is the distinct-cell headline accounting. Total
// must equal Candidate+ProvenClean+NotTested+Degraded and
// EmptyReason must be zero; anything else is a broken ledger,
// not a rounding choice.
type CellSummary struct {
	Total       int            `json:"total"`
	Candidate   int            `json:"candidate"`
	ProvenClean int            `json:"proven_clean"`
	NotTested   int            `json:"not_tested"`
	Degraded    int            `json:"degraded"`
	EmptyReason int            `json:"empty_reason"` // not-tested/degraded cells with no reason: must be 0
	Probes      int            `json:"probes"`       // probe requests behind the folded cells
	ByClass     map[string]int `json:"by_class,omitempty"`
	Reasons     []string       `json:"reasons,omitempty"` // distinct not-tested/degraded reasons, sorted
}

// SummarizeCells folds records and counts distinct cells by
// verdict. Counts are distinct cells, never record totals --
// re-runs do not inflate the headline.
func SummarizeCells(records []CellRecord) CellSummary {
	sum := CellSummary{ByClass: map[string]int{}}
	reasons := map[string]bool{}
	for _, c := range FoldCells(records) {
		sum.Total++
		sum.Probes += c.Probes
		sum.ByClass[c.Class]++
		switch c.Verdict {
		case CellCandidate:
			sum.Candidate++
		case CellProvenClean:
			sum.ProvenClean++
		case CellNotTested:
			sum.NotTested++
		case CellDegraded:
			sum.Degraded++
		}
		if c.Verdict == CellNotTested || c.Verdict == CellDegraded {
			if strings.TrimSpace(c.Reason) == "" {
				sum.EmptyReason++
			} else {
				reasons[c.Reason] = true
			}
		}
	}
	for r := range reasons {
		sum.Reasons = append(sum.Reasons, r)
	}
	sort.Strings(sum.Reasons)
	if len(sum.ByClass) == 0 {
		sum.ByClass = nil
	}
	return sum
}

// AssertCellAccounting is the fail-closed gate: every folded
// cell must be a valid record (control-backed clean, signalled
// candidate, reasoned gap) and the summary sum must judna. A
// ledger that smuggles an unexplained cell fails here, before
// any headline prints it.
func AssertCellAccounting(records []CellRecord) error {
	for _, c := range FoldCells(records) {
		if ok, why := ValidCellRecord(c); !ok {
			return fmt.Errorf("cell ledger: cell %s %s/%s invalid: %s", c.Endpoint, c.Class, c.Method, why)
		}
	}
	sum := SummarizeCells(records)
	if sum.Total != sum.Candidate+sum.ProvenClean+sum.NotTested+sum.Degraded {
		return fmt.Errorf("cell ledger: sum nahi judta: total %d != %d+%d+%d+%d",
			sum.Total, sum.Candidate, sum.ProvenClean, sum.NotTested, sum.Degraded)
	}
	if sum.EmptyReason != 0 {
		return fmt.Errorf("cell ledger: %d cells with empty reason", sum.EmptyReason)
	}
	return nil
}

// CellLedgerLines renders the ledger as honest operator lines:
// the distinct-cell headline first, then every candidate and
// every not-tested/degraded reason named. An empty ledger
// renders the named not-tested gap -- absence of cell proof is
// itself stated, never implied clean. This is the single
// rendering hunt output, report bundle and session book share.
func CellLedgerLines(records []CellRecord) []string {
	if len(records) == 0 {
		return []string{"cells: not-tested - no cell ledger records (cells.jsonl absent or empty); per-cell negative proof not recorded for this run"}
	}
	sum := SummarizeCells(records)
	lines := []string{fmt.Sprintf(
		"cells: %d distinct endpoint x class x method cells - %d proven-clean (control-backed), %d candidate, %d not-tested, %d degraded; %d probes behind folded cells; empty-reason %d",
		sum.Total, sum.ProvenClean, sum.Candidate, sum.NotTested, sum.Degraded, sum.Probes, sum.EmptyReason)}
	classes := make([]string, 0, len(sum.ByClass))
	for cl := range sum.ByClass {
		classes = append(classes, cl)
	}
	sort.Strings(classes)
	for _, cl := range classes {
		lines = append(lines, fmt.Sprintf("cells[%s]: %d distinct cells", cl, sum.ByClass[cl]))
	}
	for _, c := range FoldCells(records) {
		switch c.Verdict {
		case CellCandidate:
			lines = append(lines, fmt.Sprintf("cell candidate %s param=%s %s/%s: %s (probes %d, control %v)",
				c.Endpoint, c.Param, c.Class, c.Method, c.Signal, c.Probes, c.ControlOK))
		case CellNotTested, CellDegraded:
			lines = append(lines, fmt.Sprintf("cell %s %s param=%s %s/%s: %s",
				c.Verdict, c.Endpoint, c.Param, c.Class, c.Method, c.Reason))
		}
	}
	return lines
}

// CellFileSink is the hunt's live cell sink: mutex-guarded,
// appends each closed cell to runDir/cells.jsonl the moment a
// runner emits it (hash-chained, sequence continued from any
// prior hunt in the same run dir), so a watchdog-killed
// runner's closed cells survive like its candidates do.
// Invalid records are refused and counted, never filed.
type CellFileSink struct {
	mu      sync.Mutex
	f       *os.File
	seq     int
	prev    string
	runDir  string
	Emitted int
	Refused int
}

// OpenCellFileSink opens (creating if needed) the run dir's
// cells.jsonl for appending, continuing seq + chain.
func OpenCellFileSink(runDir string) (*CellFileSink, error) {
	if strings.TrimSpace(runDir) == "" {
		return nil, fmt.Errorf("cell ledger: empty run dir")
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(runDir, "cells.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &CellFileSink{
		f: f, seq: countLines(path), prev: lastChainHash(path), runDir: runDir,
	}, nil
}

// Emit files one cell. Safe from runner goroutines after the
// watchdog fired; never blocks beyond the file append.
func (s *CellFileSink) Emit(rec CellRecord) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ok, _ := ValidCellRecord(rec); !ok {
		s.Refused++
		return
	}
	s.seq++
	rec.ID = "cell-" + pad6(s.seq)
	rec.Seq = int64(s.seq)
	if rec.RunID == "" {
		rec.RunID = filepath.Base(s.runDir)
	}
	if rec.TS == "" {
		rec.TS = time.Now().Format(time.RFC3339)
	}
	rec.PrevHash, rec.RecordHash = s.prev, ""
	s.prev = writeChained(s.f, rec, s.prev)
	s.Emitted++
}

// Close releases the file. Counts stay readable afterwards.
func (s *CellFileSink) Close() {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.f != nil {
		_ = s.f.Close()
		s.f = nil
	}
}
