// Audit trail for the Brain v2 strategy engine (DESIGN.md §5.4).
//
// Every strategy choice is written to strategy.json in the run
// dir (one entry per invocation, same rule as targettype-plan.json:
// always written). The file is a JSON array; WriteStrategyRecord
// appends one entry, creating the file when it is missing. A
// malformed existing file is an error — an audit trail is never
// silently overwritten.
//
// The outcome is filled in by the caller AFTER the invocation
// (confirmed / rejected / skipped / empty / error — the same
// closed set as store.ValidStrategyOutcomes).
package strategy

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"shikari/core/store"
)

// strategyAuditRecord is one strategy.json entry (DESIGN.md §5.4).
type strategyAuditRecord struct {
	Tool       string   `json:"tool"`
	Phase      string   `json:"phase"`
	Target     string   `json:"target"`
	TargetType string   `json:"target_type"`
	Index      int      `json:"index"`
	Variants   []string `json:"variants"`
	Argv       []string `json:"argv"`

	// ExecutedArgv is the argv the runner actually executed for
	// this selection (absolute, resolved paths). Argv above is
	// the engine's schematic rendering; ExecutedArgv is what ran.
	// Empty for baseline runs and selections that never ran.
	ExecutedArgv []string `json:"executed_argv,omitempty"`
	Seed         string   `json:"seed"`
	Reason       string   `json:"reason"`
	HistoryUsed  bool     `json:"history_used"`
	Outcome      string   `json:"outcome"`
	RecordedUTC  string   `json:"recorded_utc"`
	// StrategyKey is the Strategy.Key() hash — the identity
	// UpdateStrategyOutcome matches on (§6.3). omitempty keeps
	// pre-Phase-C records readable (they have no key).
	StrategyKey string `json:"strategy_key,omitempty"`
	// WAFSignal + BypassAttempts (Resilience Phase B): the
	// WAF classification that triggered this invocation's
	// bypass and how many bypass attempts the run had spent
	// when it was recorded. Empty/0 when no WAF signal is
	// involved (all pre-Phase-B records).
	WAFSignal      string `json:"waf_signal,omitempty"`
	BypassAttempts int    `json:"bypass_attempts,omitempty"`
	// Feedback fields (Phase C §6.3). history_source is
	// "exact" / "same-type" / "cross-type" / "none" — which
	// lookup rule (§5.1) supplied the history the engine used.
	// history_age_days is the age of that row in days, 1
	// decimal, -1 when no history. history_aged_out is true
	// when the tool has rows but all are older than the
	// window. demoted lists the strategy keys demoted during
	// this Select, in order. promoted_from is the key of the
	// strategy promoted ("" when none). validate_outcome is
	// "" while unvalidated, then "confirmed" / "rejected"
	// (set by cmdValidate via UpdateStrategyOutcome).
	// budget_used is ctx.Index + 1; budget is the engine's
	// Budget for this hunt.
	// PointKey (Resilience Phase C §3.2) is the injectable
	// point the bypass was tried on (WAF records only — the
	// engine leaves it empty). It is how the audit ties a
	// selection to its point, and how
	// UpdateStrategyRecordOutcome matches the pending record
	// (strategy_key alone collides across points that try the
	// same variant).
	// OutcomeReason (Lane A) is WHY the outcome happened: the
	// skip taxonomy code, failure line or degraded note from
	// the runner's ToolStatus.Note, redacted + capped by the
	// caller. Distinct from Reason above, which is the
	// SELECTION reason. omitempty keeps old records readable.
	OutcomeReason   string   `json:"outcome_reason,omitempty"`
	HistorySource   string   `json:"history_source,omitempty"`
	HistoryAgeDays  float64  `json:"history_age_days,omitempty"`
	HistoryAgedOut  bool     `json:"history_aged_out,omitempty"`
	Demoted         []string `json:"demoted,omitempty"`
	PromotedFrom    string   `json:"promoted_from,omitempty"`
	ValidateOutcome string   `json:"validate_outcome,omitempty"`
	BudgetUsed      int      `json:"budget_used,omitempty"`
	Budget          int      `json:"budget,omitempty"`
	PointKey        string   `json:"point_key,omitempty"`
}

// Selection is one strategy selection with its context and
// outcome, carried through the DAG (Phase B): the DAG collects
// selections in StepOutput and State, and WriteArtifacts writes
// them to strategy.json via WriteSelections. Outcome is one of
// store.ValidStrategyOutcomes; it is "" while the invocation has
// not run yet (a selection with no outcome yet is an audit entry
// for a choice, not a result).
type Selection struct {
	Strategy Strategy
	Context  InvocationContext
	Outcome  string
	// OutcomeReason (Lane A): why Outcome happened (skip
	// taxonomy / error / degraded detail), redacted by caller.
	OutcomeReason string
}

// selectionRecord converts a Selection to the flat audit record
// (the same shape WriteStrategyRecord writes, so strategy.json
// has one shape whatever phase wrote it).
func selectionRecord(sel Selection) strategyAuditRecord {
	rec := strategyAuditRecord{
		Tool: sel.Strategy.Tool, Phase: sel.Context.Phase,
		Target: sel.Context.Target, TargetType: sel.Context.TargetType,
		Index:        sel.Context.Index,
		Variants:     append([]string{}, sel.Strategy.Variants...),
		Argv:         append([]string{}, sel.Strategy.Argv...),
		ExecutedArgv: append([]string{}, sel.Strategy.ExecutedArgv...),
		Seed:         sel.Strategy.Seed, Reason: sel.Strategy.Reason,
		HistoryUsed: sel.Strategy.HistoryUsed,
		Outcome:     sel.Outcome, OutcomeReason: sel.OutcomeReason,
		RecordedUTC: time.Now().UTC().Format(time.RFC3339),
		StrategyKey: sel.Strategy.Key(),
		WAFSignal:   sel.Context.WAFSignal, BypassAttempts: sel.Context.BypassAttempts,
		HistorySource: sel.Strategy.HistorySource, HistoryAgeDays: sel.Strategy.HistoryAgeDays,
		HistoryAgedOut: sel.Strategy.HistoryAgedOut, Demoted: append([]string{}, sel.Strategy.Demoted...),
		BudgetUsed: sel.Context.Index + 1, Budget: sel.Context.Budget,
		PointKey: sel.Strategy.PointKey,
	}
	// promoted_from is the key of the promoted strategy (""
	// when none): a history-promoted selection's own key IS the
	// promoted key (the engine rebuilt it from the recorded
	// variants); a fresh or demoted-retry selection promotes
	// nothing.
	if sel.Strategy.HistoryUsed {
		rec.PromotedFrom = sel.Strategy.Key()
	}
	// history_age_days -1 means "no history" (§6.3) and is
	// non-zero, so omitempty keeps it. An age of exactly 0 (a
	// row recorded just now) is omitted by omitempty — the
	// reader disambiguates via history_used (true = a row was
	// used, age ~0).
	return rec
}

// WriteSelections appends the DAG's strategy selections to
// <dir>/strategy.json (one entry per selection, same flat shape
// as WriteStrategyRecord). An empty list writes nothing. A
// selection with an empty Outcome is written as outcome ""
// (the choice was made, the invocation has not run yet) — the
// caller fills the outcome before writing when it can. The file
// is append-only: the hunt phase's WriteStrategyRecord appends
// to the same file, so one strategy.json holds every selection
// in the run (DAG + hunt).
func WriteSelections(dir string, sels []Selection) error {
	if dir == "" {
		return fmt.Errorf("strategy: audit dir is empty")
	}
	if len(sels) == 0 {
		return nil
	}
	recs := make([]strategyAuditRecord, 0, len(sels))
	for _, sel := range sels {
		if sel.Outcome != "" && !store.ValidStrategyOutcomes[sel.Outcome] {
			return fmt.Errorf("strategy: unknown outcome %q", sel.Outcome)
		}
		recs = append(recs, selectionRecord(sel))
	}
	return appendStrategyRecords(dir, recs)
}

// appendStrategyRecords reads the existing <dir>/strategy.json
// (an empty array when missing), appends recs, and writes it
// back. A malformed existing file is an error — an audit trail
// is never silently overwritten.
func appendStrategyRecords(dir string, recs []strategyAuditRecord) error {
	if err := os.MkdirAll(dir, 0o755); err != nil {
		return err
	}
	path := filepath.Join(dir, "strategy.json")
	records := []strategyAuditRecord{}
	if data, err := os.ReadFile(path); err == nil {
		if err := json.Unmarshal(data, &records); err != nil {
			return fmt.Errorf("strategy: existing %s is not a strategy record array: %w", path, err)
		}
	} else if !os.IsNotExist(err) {
		return err
	}
	records = append(records, recs...)
	data, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(data, '\n'), 0o644)
}

// WriteStrategyRecord appends one strategy choice to
// <dir>/strategy.json. outcome must be a known strategy outcome;
// dir is created when missing.
func WriteStrategyRecord(dir string, s Strategy, ctx InvocationContext, outcome string) error {
	return WriteStrategyRecordWithReason(dir, s, ctx, outcome, "")
}

// WriteStrategyRecordWithReason is WriteStrategyRecord with
// the outcome reason (Lane A) recorded as outcome_reason.
func WriteStrategyRecordWithReason(dir string, s Strategy, ctx InvocationContext, outcome, outcomeReason string) error {
	if dir == "" {
		return fmt.Errorf("strategy: audit dir is empty")
	}
	if !store.ValidStrategyOutcomes[outcome] {
		return fmt.Errorf("strategy: unknown outcome %q", outcome)
	}
	rec := strategyAuditRecord{
		Tool: s.Tool, Phase: ctx.Phase, Target: ctx.Target,
		TargetType: ctx.TargetType, Index: ctx.Index,
		Variants:     append([]string{}, s.Variants...),
		Argv:         append([]string{}, s.Argv...),
		ExecutedArgv: append([]string{}, s.ExecutedArgv...),
		Seed:         s.Seed, Reason: s.Reason, HistoryUsed: s.HistoryUsed,
		Outcome: outcome, OutcomeReason: outcomeReason,
		RecordedUTC: time.Now().UTC().Format(time.RFC3339),
		StrategyKey: s.Key(),
		WAFSignal:   ctx.WAFSignal, BypassAttempts: ctx.BypassAttempts,
		HistorySource: s.HistorySource, HistoryAgeDays: s.HistoryAgeDays,
		HistoryAgedOut: s.HistoryAgedOut, Demoted: append([]string{}, s.Demoted...),
		BudgetUsed: ctx.Index + 1, Budget: ctx.Budget,
		PointKey: s.PointKey,
	}
	if s.HistoryUsed {
		rec.PromotedFrom = s.Key()
	}
	return appendStrategyRecords(dir, []strategyAuditRecord{rec})
}

// UpdateStrategyRecordOutcome sets outcome on the most
// recent PENDING strategy.json entry matching (tool,
// strategyKey, pointKey) (Resilience Phase C §3.4 — the WAF
// Session's Report updates the selection record Next wrote).
// It returns updated=false (nil error) when no pending entry
// matches — the caller then writes a full record instead
// (a direct Report with no preceding Next). The match is on
// tool + key + point_key because strategy_key alone collides
// across points that try the same variant (browser-ua,
// get-method, retry-same are shared across tools). Only a
// pending entry (outcome "") is updated — an entry that
// already has an outcome belongs to a finished attempt, and
// updating it would overwrite that attempt's result. outcome
// must be a known strategy outcome. Append-safe
// read-modify-write, the same pattern as
// appendStrategyRecords: a malformed existing file is an
// error, a missing file is an error (the selection record
// must exist before it can be updated — a missing file means
// Next never wrote one, which the caller treats as "no
// pending record", not as a failure; the os.IsNotExist case
// therefore returns updated=false, nil).
//
// This is NOT UpdateStrategyOutcome: that one sets
// validate_outcome (confirmed/rejected only) for cmdValidate.
// This one sets outcome (confirmed/empty/...) for the WAF
// Session. WriteStrategyRecord cannot write the pending
// record (it rejects ""), and UpdateStrategyOutcome cannot
// set outcome — hence this function, same pattern as both.
func UpdateStrategyRecordOutcome(dir, tool, strategyKey, pointKey, outcome string, reason ...string) (bool, error) {
	if dir == "" {
		return false, fmt.Errorf("strategy: audit dir is empty")
	}
	if !store.ValidStrategyOutcomes[outcome] {
		return false, fmt.Errorf("strategy: unknown outcome %q", outcome)
	}
	if strategyKey == "" {
		return false, fmt.Errorf("strategy: strategy key is empty")
	}
	path := filepath.Join(dir, "strategy.json")
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return false, nil
		}
		return false, err
	}
	records := []strategyAuditRecord{}
	if err := json.Unmarshal(data, &records); err != nil {
		return false, fmt.Errorf("strategy: existing %s is not a strategy record array: %w", path, err)
	}
	updated := false
	for i := len(records) - 1; i >= 0; i-- {
		if records[i].StrategyKey == strategyKey && records[i].Tool == tool &&
			records[i].PointKey == pointKey && records[i].Outcome == "" {
			records[i].Outcome = outcome
			if len(reason) > 0 {
				records[i].OutcomeReason = reason[0]
			}
			updated = true
			break
		}
	}
	if !updated {
		return false, nil
	}
	out, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return false, err
	}
	if err := os.WriteFile(path, append(out, '\n'), 0o644); err != nil {
		return false, err
	}
	return true, nil
}

// UpdateStrategyOutcome sets validate_outcome on the most recent
// strategy.json entry whose strategy_key matches strategyKey
// (Phase C §6.3 — called by cmdValidate after it emits a
// verdict for a tagged candidate). The entry is identified by
// strategy_key = Strategy.Key() hash. Append-safe
// read-modify-write, the same pattern as
// appendStrategyRecords: a malformed existing file is an error,
// a missing file is an error (validate runs in a run dir that
// already holds strategy.json — there is nothing to update
// otherwise). outcome must be "confirmed" or "rejected". When
// no entry matches, the call is a no-op returning nil (the
// strategy may have been a baseline run with no audit entry —
// validate must never fail on that).
func UpdateStrategyOutcome(dir, strategyKey, outcome string) error {
	if dir == "" {
		return fmt.Errorf("strategy: audit dir is empty")
	}
	if outcome != store.StrategyConfirmed && outcome != store.StrategyRejected {
		return fmt.Errorf("strategy: unknown validate outcome %q", outcome)
	}
	if strategyKey == "" {
		return fmt.Errorf("strategy: strategy key is empty")
	}
	path := filepath.Join(dir, "strategy.json")
	data, err := os.ReadFile(path)
	if err != nil {
		return err
	}
	records := []strategyAuditRecord{}
	if err := json.Unmarshal(data, &records); err != nil {
		return fmt.Errorf("strategy: existing %s is not a strategy record array: %w", path, err)
	}
	updated := false
	for i := len(records) - 1; i >= 0; i-- {
		if records[i].StrategyKey == strategyKey {
			records[i].ValidateOutcome = outcome
			updated = true
			break
		}
	}
	if !updated {
		return nil
	}
	out, err := json.MarshalIndent(records, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(path, append(out, '\n'), 0o644)
}
