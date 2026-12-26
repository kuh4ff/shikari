// Strategy history for the Brain v2 strategy engine (DESIGN.md §6).
//
// Two tables answer two different questions — do not confuse them:
//   - selfsolve_history (history.go): "this FAILED — how do I fix
//     it?" (reactive failure recovery; unchanged by Brain v2).
//   - strategy_history (this file): "which STRATEGY do I try for
//     this tool + target-type?" (proactive selection, consulted
//     BEFORE the tool runs).
//
// A row is one strategy tried, not one run: the same (tool,
// target-type, strategy) can have several rows over time (first
// empty, later confirmed, later still rejected at validate).
// Lookup prefers the MOST RECENT row for the exact (tool,
// target-type, strategy), whatever its outcome (Phase C §5.1
// rule 1: recency wins within the exact match — a newer validate
// "rejected" row demotes a strategy an older tool-time
// "confirmed" row promoted; the old order, exact-confirmed
// before exact-rejected, was wrong once validate rows existed),
// then the most recent "confirmed" row for the same (tool,
// target-type) with any strategy, then the most recent
// "confirmed" row for the tool across all target types
// (LookupConfirmedTool — the engine calls it only when the
// same-type lookup finds nothing). "skipped"/"error" rows are
// never returned: a skip (port closed, binary missing, gate not
// granted) or an error (exit non-zero, timeout) is not the
// strategy's fault, so it must not promote or demote anything.
//
// Aging (Phase C §5.2): LookupStrategyAged takes a maxAge; rows
// with recorded_at older than now-maxAge are ignored as if they
// do not exist (a recorded_at >= ? predicate — RecordedAt is
// RFC3339 UTC text, so lexicographic order is chronological
// order). maxAge <= 0 means no aging. LookupStrategy is the
// un-aged wrapper (maxAge = 0) for the Phase A tests.
//
// The strategy key is the stable hash of the sorted variant list
// (StrategyHash): the same variant set always hashes the same way,
// so a later run can look an earlier strategy up exactly.
//
// All free text is redacted before storage (store.RedactText):
// variants/argv never contain secrets (passwords travel via env,
// never argv — B8 weevely pattern), and the note is redacted too.
package store

import (
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strings"
	"time"
)

// CollectionStrategy is the meta-table collection name for
// strategy history rows (last-write provenance).
const CollectionStrategy = "strategy"

// Strategy outcome values recorded per strategy tried.
const (
	// StrategyConfirmed: the strategy produced >= 1 confirmed candidate.
	StrategyConfirmed = "confirmed"
	// StrategyRejected: candidates came back but validation rejected them.
	StrategyRejected = "rejected"
	// StrategySkipped: the tool was skipped (port closed, binary
	// missing, gate not granted) — not the strategy's fault.
	StrategySkipped = "skipped"
	// StrategyEmpty: the tool ran and produced 0 candidates.
	StrategyEmpty = "empty"
	// StrategyError: the tool errored (exit non-zero / timeout).
	StrategyError = "error"
	// StrategyProductive (Lane A, 19 Dec 2026): a discovery/DAG
	// tool ran and produced surface (parsed records or new
	// inventory items > 0). It is NOT a confirmed candidate --
	// confirmation stays the validate phase's signal -- but it
	// is the discovery equivalent of success, so learning
	// promotes it like confirmed. Before this, every
	// ToolStatus-only discovery runner recorded "empty" even
	// with 527KB of crawl output (katana, live run 19 Dec),
	// poisoning history against the best tools.
	StrategyProductive = "productive"
	// StrategyDegraded (Lane A): the tool ran, exit 0, but its
	// declared output channel delivered 0 bytes and 0 parsed
	// records (DEGRADED-EMPTY). Learning-neutral: empty output
	// does not prove the strategy was bad (missing input, WAF
	// silence and channel bugs all look like this), so it must
	// neither promote, demote nor veto -- same rule as
	// skipped/error.
	StrategyDegraded = "degraded"
)

// PoisonEmptyCutoff (Lane A): strategy_history "empty" rows
// recorded before this instant are unreliable and learning
// ignores them. Until the 19 Dec 2026 fix, toolStatusOutcome
// recorded "empty" for every discovery tool that ran --
// productive, failed and degraded alike -- so a pre-fix empty
// row carries no information about the strategy. The cutoff is
// midnight IST at the end of the poisoned live-run day
// (fixwave deploy instant 2026-12-19 21:30 IST = 2026-12-19T16:00:00Z; poison rows are pre-fix, live run ended 13:48Z); RecordedAt is
// RFC3339 UTC text, so lexicographic compare is chronological.
// strategy_history has no phase column, so the filter cannot be
// scoped to discover rows only: pre-cutoff hunt/validate empty
// rows are ignored too. That is the safe direction (an ignored
// demotion costs one retry; a poison demotion suppresses a good
// strategy for the whole aging window), and confirmed/rejected
// rows are unaffected. Post-cutoff empty rows demote as before.
const PoisonEmptyCutoff = "2026-12-19T16:00:00Z"

// poisonEmptyPred is the SQL predicate fragment excluding
// pre-cutoff empty rows; alias is the table alias ("" or "h." /
// "h2."). The cutoff is a compile-time constant, never user
// input, so inlining it is safe.
func poisonEmptyPred(alias string) string {
	return " AND NOT (" + alias + "outcome = '" + StrategyEmpty +
		"' AND " + alias + "recorded_at < '" + PoisonEmptyCutoff + "')"
}

// ValidStrategyOutcomes is the closed outcome set.
var ValidStrategyOutcomes = map[string]bool{
	StrategyConfirmed:  true,
	StrategyRejected:   true,
	StrategySkipped:    true,
	StrategyEmpty:      true,
	StrategyError:      true,
	StrategyProductive: true,
	StrategyDegraded:   true,
}

// StrategyRecord is one strategy tried for one (tool, target-type).
type StrategyRecord struct {
	ID         string   `json:"id"`
	Tool       string   `json:"tool"`        // catalog name, e.g. "nuclei"
	TargetType string   `json:"target_type"` // plan.Class, e.g. "e-commerce"
	Strategy   string   `json:"strategy"`    // StrategyHash(Variants)
	Variants   []string `json:"variants"`    // variant IDs, e.g. ["S96","S97","sev-critical","S66","S60"]
	Outcome    string   `json:"outcome"`     // confirmed | rejected | skipped | empty | error | productive | degraded
	Attempts   int      `json:"attempts"`    // attempts spent on this strategy
	Note       string   `json:"note"`        // redacted one-line outcome note
	RecordedAt string   `json:"recorded_at"`
}

const strategySchema = `
CREATE TABLE IF NOT EXISTS strategy_history (
  id            TEXT PRIMARY KEY,
  tool          TEXT NOT NULL,
  target_type   TEXT NOT NULL,
  strategy      TEXT NOT NULL,
  variants      TEXT NOT NULL,
  outcome       TEXT NOT NULL,
  attempts      INTEGER NOT NULL DEFAULT 1,
  note          TEXT NOT NULL DEFAULT '',
  recorded_at   TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_strategy_tool_type ON strategy_history(tool, target_type, recorded_at);
CREATE INDEX IF NOT EXISTS idx_strategy_strategy ON strategy_history(strategy, recorded_at);
`

// RecordWAFBypass stores one WAF-bypass attempt as a
// strategy_history row (Resilience Phase B). It is a thin
// wrapper over RecordStrategy: the tool is the pilot hunter
// ("sqli-deep" / "xss-deep"), the variants are the single
// bypass variant tried (e.g. ["double-encode"]), the outcome
// is "confirmed" (the bypass got a non-blocked response) or
// "empty" (still blocked). The note is redacted by
// RecordStrategy. An empty targetType becomes "unknown"
// (the pilot runners do not always know the target type —
// main.go has no TargetTypePlan in the payloads block).
func (s *Store) RecordWAFBypass(tool, targetType string, variants []string, outcome string, attempts int, note string) error {
	if targetType == "" {
		targetType = "unknown"
	}
	return s.RecordStrategy(StrategyRecord{
		Tool:       tool,
		TargetType: targetType,
		Variants:   variants,
		Outcome:    outcome,
		Attempts:   attempts,
		Note:       note,
	})
}

// StrategyHash is the stable key for a variant set: the variants
// sorted, joined with "+", sha256, first 16 hex chars. The same
// variant set always hashes the same way, so a later run can look
// an earlier strategy up exactly.
func StrategyHash(variants []string) string {
	sorted := make([]string, len(variants))
	copy(sorted, variants)
	sort.Strings(sorted)
	sum := sha256.Sum256([]byte(strings.Join(sorted, "+")))
	return hex.EncodeToString(sum[:])[:16]
}

// RecordStrategy stores one strategy-tried row. An empty ID is
// generated; an empty Strategy is computed from Variants; an
// empty RecordedAt becomes now (UTC); Attempts <= 0 becomes 1.
// Free text is redacted before storage.
func (s *Store) RecordStrategy(r StrategyRecord) (err error) {
	defer func() { err = wrapDiskFull("store: RecordStrategy", err) }()
	if r.Tool == "" {
		return fmt.Errorf("store: strategy record needs a tool")
	}
	if r.TargetType == "" {
		return fmt.Errorf("store: strategy record needs a target_type")
	}
	if !ValidStrategyOutcomes[r.Outcome] {
		return fmt.Errorf("store: strategy record has unknown outcome %q", r.Outcome)
	}
	if len(r.Variants) == 0 {
		return fmt.Errorf("store: strategy record needs variants")
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.ID == "" {
		r.ID = newID("strategy")
	}
	if r.Strategy == "" {
		r.Strategy = StrategyHash(r.Variants)
	}
	if r.Attempts <= 0 {
		r.Attempts = 1
	}
	if r.RecordedAt == "" {
		r.RecordedAt = time.Now().UTC().Format(time.RFC3339)
	}
	variants, err := json.Marshal(r.Variants)
	if err != nil {
		return err
	}
	var tx *sql.Tx
	tx, err = s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if _, err := tx.Exec(
		`INSERT INTO strategy_history(id, tool, target_type, strategy, variants, outcome, attempts, note, recorded_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET tool=excluded.tool, target_type=excluded.target_type,
		   strategy=excluded.strategy, variants=excluded.variants,
		   outcome=excluded.outcome, attempts=excluded.attempts, note=excluded.note,
		   recorded_at=excluded.recorded_at`,
		r.ID, r.Tool, r.TargetType, r.Strategy, string(variants), r.Outcome,
		r.Attempts, RedactText(r.Note), r.RecordedAt); err != nil {
		return err
	}
	if err := touch(tx, CollectionStrategy, "strategy"); err != nil {
		return err
	}
	return tx.Commit()
}

const strategyCols = "id, tool, target_type, strategy, variants, outcome, attempts, note, recorded_at"

func scanStrategyRecord(row *sql.Row) (StrategyRecord, error) {
	var r StrategyRecord
	var variants string
	err := row.Scan(&r.ID, &r.Tool, &r.TargetType, &r.Strategy, &variants,
		&r.Outcome, &r.Attempts, &r.Note, &r.RecordedAt)
	if err != nil {
		return StrategyRecord{}, err
	}
	if err := json.Unmarshal([]byte(variants), &r.Variants); err != nil {
		return StrategyRecord{}, fmt.Errorf("store: strategy variants unparsable: %w", err)
	}
	return r, nil
}

// LookupStrategy returns the best previously-tried strategy for a
// (tool, target-type, strategy) — preference order (Phase C
// DESIGN.md §5.1, recency wins within the exact match):
//  1. most recent row for the EXACT (tool, target-type,
//     strategy), any outcome except skipped/error — confirmed
//     promotes, rejected/empty demotes (the caller distinguishes
//     by rec.Outcome);
//  2. most recent "confirmed" row for the same (tool,
//     target-type), any strategy — try that strategy first;
//  3. (cross-type, via LookupConfirmedTool — the engine calls it
//     only when this lookup finds nothing).
//
// found is false when history holds nothing usable. "skipped"
// and "error" rows are never returned: a skip/error is not the
// strategy's fault. LookupStrategy is the un-aged wrapper
// (maxAge = 0 — no aging); the engine calls LookupStrategyAged.
func (s *Store) LookupStrategy(tool, targetType, strategyHash string) (StrategyRecord, bool, error) {
	return s.LookupStrategyAged(tool, targetType, strategyHash, 0)
}

// historyCutoff returns the RFC3339 UTC cutoff string for maxAge
// (rows with recorded_at >= cutoff are in the window), or "" when
// maxAge <= 0 (no aging — every row is in the window).
func historyCutoff(maxAge time.Duration) string {
	if maxAge <= 0 {
		return ""
	}
	return time.Now().UTC().Add(-maxAge).Format(time.RFC3339)
}

// LookupStrategyAged is LookupStrategy with aging (Phase C §5.2):
// rows older than now-maxAge are ignored (a recorded_at >= ?
// predicate). maxAge <= 0 means no aging.
func (s *Store) LookupStrategyAged(tool, targetType, strategyHash string, maxAge time.Duration) (StrategyRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := historyCutoff(maxAge)
	agePred := ""
	var ageArgs []any
	if cutoff != "" {
		agePred = " AND recorded_at >= ?"
		ageArgs = []any{cutoff}
	}
	// 1. Exact (tool, target-type, strategy), most recent, any
	// outcome except skipped/error/degraded (learning-neutral:
	// a skip, a tool failure or a degraded-empty run is not
	// the strategy's fault), and except pre-cutoff poison
	// "empty" rows (see PoisonEmptyCutoff).
	if rec, ok, err := s.lookupStrategyLocked(
		`SELECT `+strategyCols+` FROM strategy_history
		 WHERE tool = ? AND target_type = ? AND strategy = ? AND outcome NOT IN (?, ?, ?)`+poisonEmptyPred("")+agePred+`
		 ORDER BY recorded_at DESC, id DESC LIMIT 1`,
		append([]any{tool, targetType, strategyHash, StrategySkipped, StrategyError, StrategyDegraded}, ageArgs...)...); err != nil {
		return StrategyRecord{}, false, err
	} else if ok {
		return rec, true, nil
	}
	// 2. Same (tool, target-type), any strategy, confirmed.
	// Recency guard (Phase C §5.1 rule 1, applied to the
	// promoted row too): a confirmed row is usable only when
	// it is still the latest word on its strategy — a newer
	// rejected/empty row for the same strategy vetoes it.
	// Without this, a validate-rejected strategy would be
	// resurrected by its own older confirmed row the moment
	// the engine retried after demoting it (§6.2 step 5).
	if rec, ok, err := s.lookupStrategyLocked(
		`SELECT `+strategyCols+` FROM strategy_history h
		 WHERE h.tool = ? AND h.target_type = ? AND h.outcome IN (?, ?)`+agePred+`
		 AND NOT EXISTS (SELECT 1 FROM strategy_history h2
		   WHERE h2.tool = h.tool AND h2.target_type = h.target_type
		   AND h2.strategy = h.strategy AND h2.outcome IN (?, ?)`+poisonEmptyPred("h2.")+`
		   AND (h2.recorded_at > h.recorded_at
		     OR (h2.recorded_at = h.recorded_at AND h2.id > h.id)))
		 ORDER BY h.recorded_at DESC, h.id DESC LIMIT 1`,
		append([]any{tool, targetType, StrategyConfirmed, StrategyProductive}, append(ageArgs, StrategyRejected, StrategyEmpty)...)...); err != nil {
		return StrategyRecord{}, false, err
	} else if ok {
		return rec, true, nil
	}
	return StrategyRecord{}, false, nil
}

// LookupConfirmedTool returns the most recent "confirmed" row for
// a tool across ALL target types (cross-target fallback,
// DESIGN.md §6.4). The engine calls it only when the same-type
// lookup finds nothing — cross-type learning is a tie-break,
// never the first choice. Un-aged (maxAge = 0); the engine calls
// LookupConfirmedToolAged.
func (s *Store) LookupConfirmedTool(tool string) (StrategyRecord, bool, error) {
	return s.LookupConfirmedToolAged(tool, 0)
}

// LookupConfirmedToolAged is LookupConfirmedTool with aging
// (Phase C §5.2). maxAge <= 0 means no aging. The same
// recency guard as LookupStrategyAged rule 2 applies: a
// confirmed row vetoed by a newer rejected/empty row for the
// same strategy is not promoted.
func (s *Store) LookupConfirmedToolAged(tool string, maxAge time.Duration) (StrategyRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cutoff := historyCutoff(maxAge)
	query := `SELECT ` + strategyCols + ` FROM strategy_history h
		 WHERE h.tool = ? AND h.outcome IN (?, ?)`
	args := []any{tool, StrategyConfirmed, StrategyProductive}
	if cutoff != "" {
		query += ` AND h.recorded_at >= ?`
		args = append(args, cutoff)
	}
	query += ` AND NOT EXISTS (SELECT 1 FROM strategy_history h2
		   WHERE h2.tool = h.tool AND h2.strategy = h.strategy
		   AND h2.outcome IN (?, ?)` + poisonEmptyPred("h2.") + `
		   AND (h2.recorded_at > h.recorded_at
		     OR (h2.recorded_at = h.recorded_at AND h2.id > h.id)))
		 ORDER BY h.recorded_at DESC, h.id DESC LIMIT 1`
	args = append(args, StrategyRejected, StrategyEmpty)
	return s.lookupStrategyLocked(query, args...)
}

// HistoryAgedOut reports whether the tool's history has aged out
// (Phase C §5.2, for the audit's history_aged_out field): it
// returns (oldestAgeDays, agedOut, err), where oldestAgeDays is
// the age in days (1 decimal) of the tool's OLDEST row, and
// agedOut is true when the tool has rows but NO usable row
// (confirmed/rejected/empty) inside the window. maxAge <= 0
// means no aging, so agedOut is always false (oldestAgeDays is
// still reported). A tool with no rows at all returns (0,
// false, nil).
func (s *Store) HistoryAgedOut(tool string, maxAge time.Duration) (float64, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var oldest sql.NullString
	if err := s.db.QueryRow(
		`SELECT MIN(recorded_at) FROM strategy_history WHERE tool = ?`,
		tool).Scan(&oldest); err != nil {
		return 0, false, fmt.Errorf("store: history aged-out check: %w", err)
	}
	if !oldest.Valid || oldest.String == "" {
		return 0, false, nil
	}
	at, err := time.Parse(time.RFC3339, oldest.String)
	if err != nil {
		return 0, false, nil
	}
	ageDays := round1(time.Since(at).Hours() / 24)
	if maxAge <= 0 {
		return ageDays, false, nil
	}
	cutoff := historyCutoff(maxAge)
	var fresh int
	if err := s.db.QueryRow(
		`SELECT COUNT(*) FROM strategy_history
		 WHERE tool = ? AND outcome NOT IN (?, ?, ?)`+poisonEmptyPred("")+` AND recorded_at >= ?`,
		tool, StrategySkipped, StrategyError, StrategyDegraded, cutoff).Scan(&fresh); err != nil {
		return 0, false, fmt.Errorf("store: history aged-out check: %w", err)
	}
	return ageDays, fresh == 0, nil
}

// round1 rounds days to 1 decimal (the audit's history_age_days
// precision, Phase C §6.3).
func round1(days float64) float64 {
	return float64(int(days*10+0.5)) / 10
}

func (s *Store) lookupStrategyLocked(query string, args ...any) (StrategyRecord, bool, error) {
	rec, err := scanStrategyRecord(s.db.QueryRow(query, args...))
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return StrategyRecord{}, false, nil
		}
		return StrategyRecord{}, false, fmt.Errorf("store: strategy lookup: %w", err)
	}
	return rec, true, nil
}
