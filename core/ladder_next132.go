package core

// Adaptive ladder journal + profile observation (NEXT132,
// advanced-approach design 2 charan B + design 3, 29 Dec 2026).
//
// LadderRecord is one rung of one adaptive ladder: signal-in ->
// variant-ref (hash only, payload text kabhi nahi) -> wajah
// (kis signal se chuna) -> natija. Khaali wajah row refused --
// "chaal badli par wajah nahi" journal me ghus hi nahi sakta.
// Records append hash-chained to runDir/ladder.jsonl (cell
// ledger wala pattern), taaki filtered-vs-unfiltered kram ka
// farak report bundle gin sake aur triager wahi kram replay
// kar sake (deterministic queue).
//
// ProfileObservation is the transient in-memory signal a deep
// runner already produced (baseline/probe response) handed to
// the hunt for endpoint-profile live enrichment. Body/Server
// values are memory-only (json:"-"): enrichment stores shape
// fingerprint + hint naam hi, observed value/cookie/header
// value kabhi disk par nahi. Profile ke liye alag request
// kabhi nahi -- observation maujooda probe ka by-product hai.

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

// ProfileRoleFor maps an own-session role name to the
// profile-observation role (NEXT141): test-a is the owner,
// test-b/test-admin are peers, anything else is unknown —
// never an owner claim. Role is actor identity, not arm name:
// a reverse-pair baseline by test-b stays peer. One helper
// for pack/main/a01; three copies mana.
func ProfileRoleFor(sessionRole string) string {
	switch strings.TrimSpace(sessionRole) {
	case "test-a":
		return "owner"
	case "test-b", "test-admin":
		return "peer"
	default:
		return "unknown"
	}
}

// ProfileObservation is one already-sent probe's signal.
// Role: anon|owner|peer|unknown (apne account hi; dusre ka
// object kabhi nahi). Kind: baseline|control|probe.
type ProfileObservation struct {
	Target            string   `json:"target"` // stripped URL, payload value nahi
	Method            string   `json:"method,omitempty"`
	Param             string   `json:"param,omitempty"`
	ParamKind         string   `json:"param_kind,omitempty"`
	Role              string   `json:"role,omitempty"`
	Kind              string   `json:"kind,omitempty"`
	Status            int      `json:"status"`
	ContentType       string   `json:"content_type,omitempty"`
	HeaderNames       []string `json:"header_names,omitempty"` // maujoodgi hi, value nahi
	ReflectionContext string   `json:"reflection_context,omitempty"`
	StrippedChars     string   `json:"stripped_chars,omitempty"`
	WAFSignal         string   `json:"waf_signal,omitempty"`
	// Memory-only transient fields: enrichment inhe padh kar
	// fingerprint/hint banata hai, store kabhi nahi karta.
	Body      string `json:"-"`
	Server    string `json:"-"`
	PoweredBy string `json:"-"`
}

// LadderRecord is one adaptive-ladder rung.
type LadderRecord struct {
	ID         string `json:"id"`
	Seq        int64  `json:"seq,omitempty"`
	RunID      string `json:"run_id,omitempty"`
	TS         string `json:"ts"`
	Endpoint   string `json:"endpoint"`
	Param      string `json:"param,omitempty"`
	ParamKind  string `json:"param_kind,omitempty"`
	Class      string `json:"class"`
	Runner     string `json:"runner"`
	Rung       int    `json:"rung"`
	SignalIn   string `json:"signal_in"`
	VariantRef string `json:"variant_ref"` // sha256 ref, payload text nahi
	Family     string `json:"family,omitempty"`
	Reason     string `json:"reason"`  // kis signal se chuna -- mandatory
	Outcome    string `json:"outcome"` // clean|signal|candidate|blocked-*|waf-block|transport
	SignalOut  string `json:"signal_out,omitempty"`
	PrevHash   string `json:"prev_hash,omitempty"`
	RecordHash string `json:"record_hash,omitempty"`
}

var ladderOutcomes = map[string]bool{
	"clean": true, "signal": true, "candidate": true,
	"waf-block": true, "transport": true,
	"blocked-challenge": true, "blocked-rate-limit": true,
	"blocked-ip-reputation": true,
}

// ValidLadderRecord is the journal honesty contract.
func ValidLadderRecord(rec LadderRecord) (bool, string) {
	if strings.TrimSpace(rec.Endpoint) == "" || strings.TrimSpace(rec.Class) == "" ||
		strings.TrimSpace(rec.Runner) == "" || strings.TrimSpace(rec.VariantRef) == "" {
		return false, "endpoint, class, runner and variant_ref are mandatory"
	}
	if strings.TrimSpace(rec.Reason) == "" {
		return false, "ladder wajah (reason) mandatory -- bina wajah chaal journal me nahi"
	}
	if strings.TrimSpace(rec.SignalIn) == "" {
		return false, "signal_in mandatory"
	}
	if rec.Rung < 1 {
		return false, "rung must be >= 1"
	}
	if !ladderOutcomes[rec.Outcome] {
		return false, "unknown outcome " + rec.Outcome
	}
	return true, ""
}

// LadderFileSink appends rungs hash-chained to ladder.jsonl.
type LadderFileSink struct {
	mu      sync.Mutex
	f       *os.File
	seq     int
	prev    string
	runDir  string
	Emitted int
	Refused int
}

// OpenLadderFileSink opens runDir/ladder.jsonl for appending.
func OpenLadderFileSink(runDir string) (*LadderFileSink, error) {
	if strings.TrimSpace(runDir) == "" {
		return nil, fmt.Errorf("ladder journal: empty run dir")
	}
	if err := os.MkdirAll(runDir, 0o700); err != nil {
		return nil, err
	}
	path := filepath.Join(runDir, "ladder.jsonl")
	f, err := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err != nil {
		return nil, err
	}
	return &LadderFileSink{f: f, seq: countLines(path), prev: lastChainHash(path), runDir: runDir}, nil
}

// Emit files one rung. Invalid rows refused + counted.
func (s *LadderFileSink) Emit(rec LadderRecord) {
	if s == nil {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if ok, _ := ValidLadderRecord(rec); !ok {
		s.Refused++
		return
	}
	s.seq++
	rec.ID = "ladder-" + pad6(s.seq)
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

// Close releases the file.
func (s *LadderFileSink) Close() {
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

// ReadLadderJournal parses ladder.jsonl + chain verify.
// Missing file = named gap, error nahi.
func ReadLadderJournal(runDir string) (records []LadderRecord, verify ChainVerify, corrupt int, err error) {
	path := filepath.Join(runDir, "ladder.jsonl")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ChainVerify{OK: true}, 0, nil
		}
		return nil, ChainVerify{}, 0, err
	}
	records, verify, corrupt = ReadLadderJournalBytes(data)
	return records, verify, corrupt, nil
}

// ReadLadderJournalBytes is ReadLadderJournal over bytes
// (NEXT139 epoch slice / bundle regen).
func ReadLadderJournalBytes(data []byte) (records []LadderRecord, verify ChainVerify, corrupt int) {
	verify = VerifyJSONLChainBytes(data, "")
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var rec LadderRecord
		if json.Unmarshal([]byte(line), &rec) != nil || rec.Endpoint == "" {
			corrupt++
			continue
		}
		records = append(records, rec)
	}
	return records, verify, corrupt
}

// LadderSummary is the distinct-point ladder hisaab.
type LadderSummary struct {
	Rungs        int
	Points       int // distinct endpoint x param x class
	ByClass      map[string]int
	ByOutcome    map[string]int
	EmptyReason  int
	StoppedBlock int // challenge/rate-limit/ip-reputation stops
}

// SummarizeLadder folds the journal hisaab.
func SummarizeLadder(records []LadderRecord) LadderSummary {
	sum := LadderSummary{ByClass: map[string]int{}, ByOutcome: map[string]int{}}
	points := map[string]bool{}
	for _, r := range records {
		sum.Rungs++
		points[r.Endpoint+"\x00"+r.ParamKind+"\x00"+r.Param+"\x00"+r.Class] = true
		sum.ByClass[r.Class]++
		sum.ByOutcome[r.Outcome]++
		if strings.TrimSpace(r.Reason) == "" {
			sum.EmptyReason++
		}
		if strings.HasPrefix(r.Outcome, "blocked-") {
			sum.StoppedBlock++
		}
	}
	sum.Points = len(points)
	return sum
}

// LadderLines renders the hunt-end headline hisaab.
func LadderLines(records []LadderRecord) []string {
	if len(records) == 0 {
		return []string{"ladder: not-tested - no ladder rungs this hunt (adaptive deep runners did not run or owned no points)"}
	}
	sum := SummarizeLadder(records)
	classes := make([]string, 0, len(sum.ByClass))
	for c := range sum.ByClass {
		classes = append(classes, c)
	}
	sort.Strings(classes)
	var parts []string
	for _, c := range classes {
		parts = append(parts, fmt.Sprintf("%s=%d", c, sum.ByClass[c]))
	}
	return []string{fmt.Sprintf("ladder: %d rung(s) on %d distinct point(s) [%s], outcomes %v, empty-reason %d, blocked-stop %d (signal-ranked queue, wajah har row me; volume cap waisa hi)",
		sum.Rungs, sum.Points, strings.Join(parts, " "), sum.ByOutcome, sum.EmptyReason, sum.StoppedBlock)}
}
