package core

// Coverage ledger, all stages (next-wave A, 18 Dec 2026).
//
// Before this lane coverage.jsonl only ever received hunt-stage
// records (bugclasses / modules / nuclei / dalfox from cmdHunt):
// recon, crawl, validate and report left no accounting, so every
// projection (TUI, session book, report bundle) could only say
// "unknown" -- or worse, imply tested. Now every stage appends
// typed records to the SAME hash-chained ledger and every reader
// folds the same file. A stage with no records is a named gap
// ("not-tested: no coverage records"), never a silent zero and
// never tested.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// Canonical coverage stages, in flow order.
const (
	StageRecon    = "recon"
	StageCrawl    = "crawl"
	StageHunt     = "hunt"
	StageValidate = "validate"
	StageChain    = "chain"
	StageReport   = "report"
)

// CoverageStages is the flow order every summary renders. Chain
// sits between validate and report; it is included only when it
// has records or when a caller asks for the full matrix, so the
// five operator stages always render and chain never invents a
// gap for runs that never chained.
var CoverageStages = []string{StageRecon, StageCrawl, StageHunt, StageValidate, StageReport}

var coverageStageAliases = map[string]string{
	"":          StageHunt, // legacy records predate the stage field; all were hunt
	"discover":  StageRecon,
	"discovery": StageRecon,
	"enum":      StageRecon,
	"external":  StageHunt,
	"tools":     StageHunt,
	"valid":     StageValidate,
	"reporting": StageReport,
}

// NormalizeCoverageStage maps a stage label to its canonical
// stage. Unknown labels return "" so validation can refuse them
// instead of filing accounting under a stage no reader renders.
func NormalizeCoverageStage(stage string) string {
	s := strings.ToLower(strings.TrimSpace(stage))
	if a, ok := coverageStageAliases[s]; ok {
		return a
	}
	switch s {
	case StageRecon, StageCrawl, StageHunt, StageValidate, StageChain, StageReport:
		return s
	}
	return ""
}

// ValidCoverageRecord reports whether a record may enter the
// ledger, and why not. An unexplained gap must never enter the
// accounting: non-ran outcomes need a reason, the stage must be
// a real stage, and the denominator must be positive (a zero
// denominator would let FoldCoverage call a cell tested on the
// strength of one hunter out of an unknown total).
func ValidCoverageRecord(rec CoverageRecord) (bool, string) {
	if NormalizeCoverageStage(rec.Stage) == "" {
		return false, "unknown stage " + rec.Stage
	}
	if !coverageOutcomes[rec.Outcome] {
		return false, "unknown outcome " + rec.Outcome
	}
	if strings.TrimSpace(rec.Host) == "" || strings.TrimSpace(rec.Family) == "" || strings.TrimSpace(rec.Hunter) == "" {
		return false, "host, family and hunter are mandatory"
	}
	if rec.Outcome != "ran" && strings.TrimSpace(rec.Reason) == "" {
		return false, "non-ran outcome without reason"
	}
	if rec.HuntersTotal <= 0 {
		return false, "hunters_total must be positive (denominator is never shrunk or unknown)"
	}
	if rec.CandidateCount < 0 || rec.ConfirmedCount < 0 || rec.ExchangeCount < 0 {
		return false, "negative counts"
	}
	return true, ""
}

// recordCoverageLocked appends one validated record to the open
// capture sink. Caller holds capture.mu and capture.covF != nil.
func recordCoverageLocked(rec CoverageRecord) bool {
	if ok, _ := ValidCoverageRecord(rec); !ok {
		return false
	}
	rec.Stage = NormalizeCoverageStage(rec.Stage)
	capture.covSeq++
	rec.ID = "cov-" + pad6(capture.covSeq)
	rec.Seq = int64(capture.covSeq)
	rec.RunID, rec.TargetID = capture.runID, capture.targetID
	if rec.TS == "" {
		rec.TS = time.Now().Format(time.RFC3339)
	}
	rec.PrevHash, rec.RecordHash = capture.covPrev, ""
	capture.covPrev = writeChained(capture.covF, rec, capture.covPrev)
	return true
}

// AppendCoverageRecords appends records to runDir/coverage.jsonl
// whether or not capture is running in this process (discover /
// validate / report are separate invocations from hunt). When
// capture IS open on the same dir it goes through the live sink;
// otherwise it opens the file, continues the sequence and hash
// chain from the last record, and appends. Invalid records are
// refused and counted in the error, never silently filed.
// Returns how many records landed.
func AppendCoverageRecords(runDir string, recs []CoverageRecord) (int, error) {
	if strings.TrimSpace(runDir) == "" {
		return 0, fmt.Errorf("coverage ledger: empty run dir")
	}
	capture.mu.Lock()
	defer capture.mu.Unlock()
	if capture.covF != nil && capture.dir == runDir {
		n := 0
		for _, rec := range recs {
			if recordCoverageLocked(rec) {
				n++
			}
		}
		if n != len(recs) {
			return n, fmt.Errorf("coverage ledger: %d of %d records invalid, refused", len(recs)-n, len(recs))
		}
		return n, nil
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return 0, err
	}
	path := filepath.Join(runDir, "coverage.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return 0, err
	}
	defer f.Close()
	seq := countLines(path)
	prev := lastChainHash(path)
	n := 0
	for _, rec := range recs {
		if ok, _ := ValidCoverageRecord(rec); !ok {
			continue
		}
		rec.Stage = NormalizeCoverageStage(rec.Stage)
		seq++
		rec.ID = "cov-" + pad6(seq)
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
		return n, fmt.Errorf("coverage ledger: %d of %d records invalid, refused", len(recs)-n, len(recs))
	}
	return n, nil
}

// ReadCoverageLedger parses runDir/coverage.jsonl and verifies
// its hash chain. A missing file is (nil, zero verify, nil): the
// caller renders every stage as a named gap. Corrupt lines are
// counted and skipped, never folded as if they were records.
func ReadCoverageLedger(runDir string) (records []CoverageRecord, verify ChainVerify, corrupt int, err error) {
	path := filepath.Join(runDir, "coverage.jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ChainVerify{OK: true}, 0, nil
		}
		return nil, ChainVerify{}, 0, err
	}
	verify, _ = VerifyJSONLChain(path)
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec CoverageRecord
		if json.Unmarshal([]byte(line), &rec) != nil {
			corrupt++
			continue
		}
		rec.Stage = NormalizeCoverageStage(rec.Stage)
		if rec.Stage == "" {
			corrupt++
			continue
		}
		records = append(records, rec)
	}
	return records, verify, corrupt, nil
}

// CoverageStageSummary is one stage's folded accounting: distinct
// cells by state, distinct hunters run against the frozen
// denominators, and the reasons anything did not run.
type CoverageStageSummary struct {
	Stage          string   `json:"stage"`
	State          string   `json:"state"` // tested|partial|blocked|degraded|not-tested|oos
	Cells          int      `json:"cells"`
	TestedCells    int      `json:"tested_cells"`
	PartialCells   int      `json:"partial_cells"`
	BlockedCells   int      `json:"blocked_cells"`
	HuntersRun     int      `json:"hunters_run"`   // distinct hunter names whose latest outcome is ran
	HuntersTotal   int      `json:"hunters_total"` // sum of frozen cell denominators
	Records        int      `json:"records"`
	CandidateCount int      `json:"candidate_count"`
	ConfirmedCount int      `json:"confirmed_count"`
	Reasons        []string `json:"reasons,omitempty"`
	Gap            string   `json:"gap,omitempty"` // named honest gap, "" only when fully tested
}

// SummarizeCoverage folds records into one summary per canonical
// stage (chain included only when it has records). Stages with
// no records summarise as not-tested with a named gap: absence
// of accounting is itself the gap, stated out loud.
func SummarizeCoverage(records []CoverageRecord) []CoverageStageSummary {
	cells := FoldCoverage(records)
	byStage := map[string][]CoverageCell{}
	recCount := map[string]int{}
	for _, r := range records {
		recCount[NormalizeCoverageStage(r.Stage)]++
	}
	for _, c := range cells {
		byStage[c.Stage] = append(byStage[c.Stage], c)
	}
	stages := append([]string{}, CoverageStages...)
	if recCount[StageChain] > 0 {
		// keep flow order: chain before report
		stages = []string{StageRecon, StageCrawl, StageHunt, StageValidate, StageChain, StageReport}
	}
	out := make([]CoverageStageSummary, 0, len(stages))
	for _, stage := range stages {
		sum := CoverageStageSummary{Stage: stage, Records: recCount[stage]}
		sc := byStage[stage]
		sum.Cells = len(sc)
		reasons := map[string]bool{}
		ranNames := map[string]bool{}
		anyBlocked, anyDegraded, anyOOS := false, false, false
		for _, c := range sc {
			sum.HuntersTotal += c.HuntersTotal
			sum.CandidateCount += c.CandidateCount
			sum.ConfirmedCount += c.ConfirmedCount
			for _, h := range c.HuntersRun {
				ranNames[h] = true
			}
			for _, r := range c.Reasons {
				reasons[r] = true
			}
			switch c.State {
			case "tested":
				sum.TestedCells++
			case "partial":
				sum.PartialCells++
			case "blocked":
				sum.BlockedCells++
				anyBlocked = true
			case "degraded":
				anyDegraded = true
			case "oos":
				anyOOS = true
			}
		}
		sum.HuntersRun = len(ranNames)
		for r := range reasons {
			sum.Reasons = append(sum.Reasons, r)
		}
		sort.Strings(sum.Reasons)
		switch {
		case sum.Records == 0:
			sum.State = "not-tested"
			sum.Gap = "no coverage records for stage " + stage + " - not tested, or ran before the ledger covered this stage"
		case sum.TestedCells == sum.Cells && sum.Cells > 0:
			sum.State = "tested"
		case sum.TestedCells > 0 || sum.PartialCells > 0 || sum.HuntersRun > 0:
			sum.State = "partial"
			sum.Gap = fmt.Sprintf("%d of %d cells tested; the rest are partial/blocked/not-tested (reasons: %s)",
				sum.TestedCells, sum.Cells, strings.Join(sum.Reasons, ", "))
		case anyBlocked:
			sum.State = "blocked"
			sum.Gap = "every cell blocked (reasons: " + strings.Join(sum.Reasons, ", ") + ")"
		case anyDegraded:
			sum.State = "degraded"
			sum.Gap = "every cell degraded (reasons: " + strings.Join(sum.Reasons, ", ") + ")"
		case anyOOS:
			sum.State = "oos"
			sum.Gap = "all recorded cells out of scope"
		default:
			sum.State = "not-tested"
			sum.Gap = "records exist but nothing ran (reasons: " + strings.Join(sum.Reasons, ", ") + ")"
		}
		out = append(out, sum)
	}
	return out
}

// CoverageLedgerLines renders the ledger as honest operator
// lines: one per stage, then every non-tested cell named with
// its reasons. This is the single rendering TUI, report and
// session book share, so the three can never disagree.
func CoverageLedgerLines(records []CoverageRecord) []string {
	var lines []string
	for _, s := range SummarizeCoverage(records) {
		line := fmt.Sprintf("coverage[%s]: %s - %d/%d cells tested, hunters %d/%d, candidates %d, confirmed %d",
			s.Stage, s.State, s.TestedCells, s.Cells, s.HuntersRun, s.HuntersTotal,
			s.CandidateCount, s.ConfirmedCount)
		if s.Gap != "" {
			line += "; gap: " + s.Gap
		}
		lines = append(lines, line)
	}
	for _, c := range FoldCoverage(records) {
		if c.State == "tested" {
			continue
		}
		lines = append(lines, fmt.Sprintf("coverage gap[%s] %s/%s: %s, hunters %d/%d, reasons: %s",
			c.Stage, c.Host, c.Family, c.State, len(c.HuntersRun), c.HuntersTotal,
			strings.Join(c.Reasons, ", ")))
	}
	return lines
}
