// plan.go — plan.json schema, the finding ledger, and
// summary writers (DESIGN.md §9.4).
//
// plan.json holds the ranked hypothesis list + per-hypothesis
// status + the engine/memory DISAGREEMENT LOG. The
// disagreement-log schema was NOT pinned by DESIGN (gap #8 in
// r3-r8-blueprints.md) — it is defined here and recorded in
// the R7 REPORT:
//
//	Disagreement {
//	  hypothesis_id       — the hypothesis the planner and the engine disagreed over
//	  planner_decision    — what the planner decided (order / claim), e.g. "rank 1: test authz first"
//	  engine_strategy_key — the engine's strategy_key (StrategyHash of its variants, or the tool name when no variants)
//	  engine_decision     — what the engine decided (e.g. "strategy demoted by history: run injection variants first")
//	  reason              — why they disagree
//	  timestamp           — RFC3339 UTC, when the disagreement was recorded
//	}
//
// Rule (DESIGN §9.3.2): the engine wins on HOW, the planner
// wins on WHAT — the disagreement is recorded, not resolved
// silently.
//
// plan.json is written with Go encoding/json (which emits
// "\n" natively — no CRLF issue in Go code; plan.json is
// never written from Python).
package planner

import (
	"bufio"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// PlanVersion is the plan.json schema tag.
const PlanVersion = "shikari-plan/1"

// Plan is the plan.json document: the ranked hypothesis list
// + per-hypothesis status + the disagreement log.
type Plan struct {
	Version       string         `json:"version"`
	Target        string         `json:"target,omitempty"`
	TargetType    string         `json:"target_type,omitempty"`
	GeneratedAt   string         `json:"generated_at"` // RFC3339 UTC
	Hypotheses    []Hypothesis   `json:"hypotheses"`
	Disagreements []Disagreement `json:"disagreements,omitempty"`
	MemoryNote    string         `json:"memory_note,omitempty"`
}

// Disagreement is one planner/engine disagreement (schema
// pinned here — DESIGN gap #8). The planner decides WHAT
// and in what order; the engine decides HOW. When they
// disagree, both decisions are recorded with the reason.
type Disagreement struct {
	HypothesisID      string `json:"hypothesis_id"`
	PlannerDecision   string `json:"planner_decision"`
	EngineStrategyKey string `json:"engine_strategy_key"`
	EngineDecision    string `json:"engine_decision"`
	Reason            string `json:"reason"`
	Timestamp         string `json:"timestamp"` // RFC3339 UTC
}

// NewPlan builds a Plan from a ranked hypothesis list.
func NewPlan(target, targetType string, hyps []Hypothesis, memoryNote string) *Plan {
	return &Plan{
		Version:     PlanVersion,
		Target:      target,
		TargetType:  targetType,
		GeneratedAt: time.Now().UTC().Format(time.RFC3339),
		Hypotheses:  hyps,
		MemoryNote:  memoryNote,
	}
}

// RecordDisagreement appends a disagreement to the plan
// with the timestamp filled in.
func (p *Plan) RecordDisagreement(d Disagreement) {
	if d.Timestamp == "" {
		d.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	p.Disagreements = append(p.Disagreements, d)
}

// WritePlan writes plan.json (Go encoding/json — LF
// natively).
func WritePlan(path string, p *Plan) error {
	data, err := json.MarshalIndent(p, "", "  ")
	if err != nil {
		return fmt.Errorf("planner: write plan: %w", err)
	}
	data = append(data, '\n')
	if err := os.WriteFile(path, data, 0o644); err != nil {
		return fmt.Errorf("planner: write plan %s: %w", path, err)
	}
	return nil
}

// LoadPlan reads and validates a plan.json. A plan with an
// unknown version or no hypotheses is refused — a hunt must
// never consume a plan it cannot understand.
func LoadPlan(path string) (*Plan, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, fmt.Errorf("planner: load plan %s: %w", path, err)
	}
	var p Plan
	if err := json.Unmarshal(data, &p); err != nil {
		return nil, fmt.Errorf("planner: load plan %s: %w", path, err)
	}
	if p.Version != PlanVersion {
		return nil, fmt.Errorf("planner: plan %s has version %q, want %q", path, p.Version, PlanVersion)
	}
	if len(p.Hypotheses) == 0 {
		return nil, fmt.Errorf("planner: plan %s has no hypotheses", path)
	}
	return &p, nil
}

// EngineOrder returns the engine run order implied by the
// ranked hypotheses: first occurrence of each engine, in
// rank order. This is the order `shikari hunt --plan`
// consumes.
func EngineOrder(p *Plan) []string {
	seen := map[string]bool{}
	var order []string
	for _, h := range p.Hypotheses {
		if !seen[h.Engine] {
			seen[h.Engine] = true
			order = append(order, h.Engine)
		}
	}
	return order
}

// EngineModules maps a planner engine to the hunt modules it
// governs (the modules whose hunter_start order a plan
// reorders). Grounded in the tree: a01 is the R2 authz/IDOR
// replay module, h05 the R3 flow module (modules/h05_flow),
// h08 the R5 race module (modules/h08_race), h06 the R8
// GraphQL/API module (modules/h06_graphql). R4 has NO hunt
// module — it wraps existing runners — so an r4 hypothesis
// never reorders a module; that is recorded, not silently
// mapped.
var EngineModules = map[string][]string{
	EngineR2: {"a01"},
	EngineR3: {"h05"},
	EngineR4: {},
	EngineR5: {"h08"},
	EngineR8: {"h06"},
}

// PlanModuleOrder reorders a hunt module list by a plan's
// engine order: modules governed by earlier plan engines
// run first (each engine's modules in listed order);
// modules no plan engine governs keep their original
// relative order afterwards. Without a plan the caller
// passes the fixed order unchanged — this function is only
// called when --plan is given.
func PlanModuleOrder(mods []string, p *Plan) []string {
	order := EngineOrder(p)
	rank := map[string]int{}
	for i, engine := range order {
		for _, mod := range EngineModules[engine] {
			rank[mod] = i
		}
	}
	var governed, rest []string
	seen := map[string]bool{}
	for _, mod := range mods {
		m := strings.TrimSpace(mod)
		if m == "" || seen[m] {
			continue
		}
		seen[m] = true
		if _, ok := rank[m]; ok {
			governed = append(governed, m)
		} else {
			rest = append(rest, m)
		}
	}
	sort.SliceStable(governed, func(i, j int) bool { return rank[governed[i]] < rank[governed[j]] })
	return append(governed, rest...)
}

// HypothesisModuleOrder is the NEXT166 default-run driver
// bridge: the ranked hypotheses a default hunt already
// generates (NEXT124 inventory hypotheses + NEXT143 memory
// re-rank) now also drive the governed-module execution
// order, not only the deep-runner budget order (NEXT146).
// Before this, PlanModuleOrder ran only for an explicit
// --plan file, so a default hunt ranked hypotheses and then
// ran a01/h05/h06/h08 in fixed DefaultModules order anyway
// (planner half-driver).
//
// Semantics differ from PlanModuleOrder on purpose and are
// named: this is SLOT-PRESERVING. Governed modules permute
// only among the slots they already occupy; ungoverned
// modules (a05, h02, burp-otp, pack-*, ...) keep their exact
// positions, so phase dependencies the fixed order encodes
// are not silently broken by a rank change. A governed
// module whose engine has no hypothesis keeps its relative
// order after the ranked ones. No hypotheses, or no
// governed module present, returns the list unchanged
// byte-for-byte. Order is never approval: each module's own
// approve gate still decides whether it runs.
func HypothesisModuleOrder(mods []string, hyps []Hypothesis) []string {
	out := append([]string{}, mods...)
	if len(hyps) == 0 {
		return out
	}
	engineRank := map[string]int{}
	for _, h := range hyps {
		if _, ok := engineRank[h.Engine]; !ok {
			engineRank[h.Engine] = len(engineRank)
		}
	}
	modEngine := map[string]string{}
	for engine, governed := range EngineModules {
		for _, mod := range governed {
			modEngine[mod] = engine
		}
	}
	var slots []int
	var governed []string
	for i, mod := range out {
		if _, ok := modEngine[strings.TrimSpace(mod)]; ok {
			slots = append(slots, i)
			governed = append(governed, mod)
		}
	}
	if len(governed) < 2 {
		return out
	}
	rankOf := func(mod string) int {
		if r, ok := engineRank[modEngine[strings.TrimSpace(mod)]]; ok {
			return r
		}
		return len(engineRank) // unranked engine: after ranked, stable
	}
	sort.SliceStable(governed, func(i, j int) bool { return rankOf(governed[i]) < rankOf(governed[j]) })
	for i, slot := range slots {
		out[slot] = governed[i]
	}
	return out
}

// LedgerRow is one row of the finding ledger
// (runs/<run-id>/ledger.jsonl): one candidate with BOTH
// confirming signals named (DESIGN §9.4). The ledger is the
// planner's own output from previous hunts — Memory reads it
// for the deferral decision.
type LedgerRow struct {
	HypothesisID string   `json:"hypothesis_id"`
	Engine       string   `json:"engine,omitempty"`
	CandidateID  string   `json:"candidate_id,omitempty"`
	Signals      []string `json:"signals"`
	EvidenceRefs []string `json:"evidence_refs,omitempty"`
	Verdict      string   `json:"verdict"`   // "confirmed" | "refused"
	Timestamp    string   `json:"timestamp"` // RFC3339 UTC
}

// AppendLedger appends one row to dir/ledger.jsonl (one JSON
// object per line, LF). The directory must exist.
func AppendLedger(dir string, row LedgerRow) error {
	if row.Timestamp == "" {
		row.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	data, err := json.Marshal(row)
	if err != nil {
		return fmt.Errorf("planner: ledger row: %w", err)
	}
	f, err := os.OpenFile(filepath.Join(dir, "ledger.jsonl"), os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if err != nil {
		return fmt.Errorf("planner: ledger %s: %w", dir, err)
	}
	defer f.Close()
	if _, err := f.Write(append(data, '\n')); err != nil {
		return fmt.Errorf("planner: ledger %s: %w", dir, err)
	}
	return nil
}

// ReadLedger reads a ledger.jsonl file (missing file = no
// rows, no error — the first hunt has no ledger).
func ReadLedger(path string) ([]LedgerRow, error) {
	f, err := os.Open(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, fmt.Errorf("planner: read ledger %s: %w", path, err)
	}
	defer f.Close()
	var rows []LedgerRow
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		var row LedgerRow
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			return nil, fmt.Errorf("planner: read ledger %s: %w", path, err)
		}
		rows = append(rows, row)
	}
	if err := sc.Err(); err != nil {
		return nil, fmt.Errorf("planner: read ledger %s: %w", path, err)
	}
	return rows, nil
}

// SummaryStats are the distinct counts for summary.json/md.
// Dedup rule: counts are DISTINCT hypotheses / chains by id;
// the same hypothesis generated from two recorded requests
// (same endpoint+class+param) counts once, because
// Generate dedups by hypothesis id.
type SummaryStats struct {
	Generated int    `json:"hypotheses_generated"`
	Confirmed int    `json:"hypotheses_confirmed"`
	Falsified int    `json:"hypotheses_falsified"`
	Deferred  int    `json:"hypotheses_deferred_by_memory"`
	Open      int    `json:"hypotheses_open"`
	Chains    int    `json:"chains"`
	DedupRule string `json:"dedup_rule"`
}

// Summarise counts distinct hypotheses by status and the
// distinct chains.
func Summarise(hyps []Hypothesis, chains []Chain) SummaryStats {
	s := SummaryStats{
		DedupRule: "distinct hypotheses by id (same endpoint+class+param counts once); distinct chains by step-id set",
	}
	seen := map[string]bool{}
	for _, h := range hyps {
		if seen[h.ID] {
			continue
		}
		seen[h.ID] = true
		s.Generated++
		switch h.Status {
		case StatusConfirmed:
			s.Confirmed++
		case StatusFalsified:
			s.Falsified++
		case StatusDeferredByMemory:
			s.Deferred++
		case StatusOpen:
			s.Open++
		}
	}
	s.Chains = len(chains)
	return s
}

// WriteSummary writes summary.json and summary.md into dir
// with the distinct counts and the dedup rule stated.
func WriteSummary(dir string, s SummaryStats) error {
	data, err := json.MarshalIndent(s, "", "  ")
	if err != nil {
		return fmt.Errorf("planner: summary: %w", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "summary.json"), append(data, '\n'), 0o644); err != nil {
		return fmt.Errorf("planner: summary %s: %w", dir, err)
	}
	md := fmt.Sprintf("# Planner summary\n\n- Hypotheses generated (distinct): %d\n- Confirmed (distinct): %d\n- Falsified (distinct): %d\n- Deferred by memory (distinct): %d\n- Open (distinct): %d\n- Chains (distinct): %d\n\nDedup rule: %s\n", s.Generated, s.Confirmed, s.Falsified, s.Deferred, s.Open, s.Chains, s.DedupRule)
	if err := os.WriteFile(filepath.Join(dir, "summary.md"), []byte(md), 0o644); err != nil {
		return fmt.Errorf("planner: summary %s: %w", dir, err)
	}
	return nil
}
