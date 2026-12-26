// Run-history for the self-solving engine (plan/69).
//
// Every problem the engine meets and every fix it tries is recorded
// here, in the SAME SQLite store as the rest of SHIKARI (core/store)
// — no second database. The next run on a similar target looks a
// failure up by (target-type, failure signature) and starts with the
// strategy that worked last time instead of re-discovering it.
//
// A row is one strategy tried for one failure, not one run: a run
// that tries two strategies and succeeds on the second leaves two
// rows (failed, worked). Lookup prefers the most recent "worked"
// row for the exact signature, then the most recent "worked" row
// for the same target-type + mode, then any "advised" row. Rows
// with outcome "failed" are never suggested — they are the record
// of what NOT to retry.
//
// All free text is redacted before storage (store.RedactText):
// evidence shapes survive, cookie values / keys / tokens do not.
package store

import (
	"database/sql"
	"errors"
	"fmt"
	"time"
)

// CollectionSelfSolve is the meta-table collection name for
// self-solve history rows (last-write provenance).
const CollectionSelfSolve = "selfsolve"

// SelfSolveOutcome values recorded per strategy tried.
const (
	// SelfSolveWorked: the strategy fixed the failure (run continued).
	SelfSolveWorked = "worked"
	// SelfSolveFailed: the strategy was tried and did not fix it.
	SelfSolveFailed = "failed"
	// SelfSolveAdvised: no live attempt was made; the strategy was
	// recommended (advise-only path, e.g. auto-mode failure wrap)
	// and recorded so the next run can try it first.
	SelfSolveAdvised = "advised"
	// SelfSolveEscalated: no strategy worked; the failure was
	// escalated to the user with one exact step.
	SelfSolveEscalated = "escalated"
)

// SelfSolveRecord is one problem + fix tried, per run.
type SelfSolveRecord struct {
	ID         string `json:"id"`
	Target     string `json:"target"`      // host the run was on ("" when unknown)
	TargetType string `json:"target_type"` // e.g. "spa", "nextjs", "api-only", "" when unknown
	Mode       string `json:"mode"`        // selfsolve mode, e.g. "waf-new-shape"
	Signature  string `json:"signature"`   // normalised failure signature (mode|type|status|markers)
	Strategy   string `json:"strategy"`    // strategy name tried, e.g. "slow-pacing"
	Outcome    string `json:"outcome"`     // worked | failed | advised | escalated
	Attempts   int    `json:"attempts"`    // attempts spent on this strategy
	Note       string `json:"note"`        // redacted one-line outcome note
	RecordedAt string `json:"recorded_at"`
}

const selfSolveSchema = `
CREATE TABLE IF NOT EXISTS selfsolve_history (
  id          TEXT PRIMARY KEY,
  target_id   TEXT NOT NULL DEFAULT '',
  target_type TEXT NOT NULL DEFAULT '',
  mode        TEXT NOT NULL,
  signature   TEXT NOT NULL,
  strategy    TEXT NOT NULL,
  outcome     TEXT NOT NULL,
  attempts    INTEGER NOT NULL DEFAULT 0,
  note        TEXT NOT NULL DEFAULT '',
  recorded_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_selfsolve_signature ON selfsolve_history(signature, recorded_at);
CREATE INDEX IF NOT EXISTS idx_selfsolve_mode ON selfsolve_history(target_type, mode, recorded_at);
`

// RecordSelfSolve stores one strategy-tried row. An empty ID is
// generated; an empty RecordedAt becomes now (UTC). Free text is
// redacted before storage.
func (s *Store) RecordSelfSolve(r SelfSolveRecord) (err error) {
	defer func() { err = wrapDiskFull("store: RecordSelfSolve", err) }()
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.ID == "" {
		r.ID = newID("selfsolve")
	}
	if r.RecordedAt == "" {
		r.RecordedAt = time.Now().UTC().Format(time.RFC3339)
	}
	var tx *sql.Tx
	tx, err = s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := ensureTarget(tx, r.Target, "selfsolve"); err != nil {
		return err
	}
	if _, err := tx.Exec(
		`INSERT INTO selfsolve_history(id, target_id, target_type, mode, signature, strategy, outcome, attempts, note, recorded_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET target_id=excluded.target_id, target_type=excluded.target_type,
		   mode=excluded.mode, signature=excluded.signature, strategy=excluded.strategy,
		   outcome=excluded.outcome, attempts=excluded.attempts, note=excluded.note,
		   recorded_at=excluded.recorded_at`,
		r.ID, r.Target, r.TargetType, r.Mode, r.Signature, r.Strategy, r.Outcome,
		r.Attempts, RedactText(r.Note), r.RecordedAt); err != nil {
		return err
	}
	if err := touch(tx, CollectionSelfSolve, "selfsolve"); err != nil {
		return err
	}
	return tx.Commit()
}

// LookupSelfSolve returns the best previously-working strategy for
// a failure: the most recent "worked" row for the exact signature
// first; if none, the most recent "worked" row for the same
// target-type + mode; if none, the most recent "advised" row for
// the exact signature. found is false when history holds nothing
// usable — the caller then tries strategies in their default
// order. "failed" rows are never returned.
func (s *Store) LookupSelfSolve(targetType, signature, mode string) (SelfSolveRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	// 1. Exact signature, worked.
	if rec, ok, err := s.lookupSelfSolveLocked(
		`SELECT id, target_id, target_type, mode, signature, strategy, outcome, attempts, note, recorded_at
		 FROM selfsolve_history WHERE signature = ? AND outcome = ? ORDER BY recorded_at DESC, id DESC LIMIT 1`,
		signature, SelfSolveWorked); err != nil {
		return SelfSolveRecord{}, false, err
	} else if ok {
		return rec, true, nil
	}
	// 2. Same target-type + mode, worked.
	if targetType != "" && mode != "" {
		if rec, ok, err := s.lookupSelfSolveLocked(
			`SELECT id, target_id, target_type, mode, signature, strategy, outcome, attempts, note, recorded_at
			 FROM selfsolve_history WHERE target_type = ? AND mode = ? AND outcome = ? ORDER BY recorded_at DESC, id DESC LIMIT 1`,
			targetType, mode, SelfSolveWorked); err != nil {
			return SelfSolveRecord{}, false, err
		} else if ok {
			return rec, true, nil
		}
	}
	// 3. Exact signature, advised (a previous run recommended it
	// but never got to try it live).
	if rec, ok, err := s.lookupSelfSolveLocked(
		`SELECT id, target_id, target_type, mode, signature, strategy, outcome, attempts, note, recorded_at
		 FROM selfsolve_history WHERE signature = ? AND outcome = ? ORDER BY recorded_at DESC, id DESC LIMIT 1`,
		signature, SelfSolveAdvised); err != nil {
		return SelfSolveRecord{}, false, err
	} else if ok {
		return rec, true, nil
	}
	return SelfSolveRecord{}, false, nil
}

func (s *Store) lookupSelfSolveLocked(query string, args ...any) (SelfSolveRecord, bool, error) {
	var r SelfSolveRecord
	err := s.db.QueryRow(query, args...).Scan(
		&r.ID, &r.Target, &r.TargetType, &r.Mode, &r.Signature,
		&r.Strategy, &r.Outcome, &r.Attempts, &r.Note, &r.RecordedAt)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return SelfSolveRecord{}, false, nil
		}
		return SelfSolveRecord{}, false, fmt.Errorf("store: selfsolve lookup: %w", err)
	}
	return r, true, nil
}

// SelfSolveHistory returns recorded rows for one target (target ==
// "" returns all), newest first. limit <= 0 means no limit.
func (s *Store) SelfSolveHistory(target string, limit int) ([]SelfSolveRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := `SELECT id, target_id, target_type, mode, signature, strategy, outcome, attempts, note, recorded_at
		FROM selfsolve_history`
	var args []any
	if target != "" {
		q += ` WHERE target_id = ?`
		args = append(args, target)
	}
	q += ` ORDER BY recorded_at DESC, id DESC`
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []SelfSolveRecord{}
	for rows.Next() {
		var r SelfSolveRecord
		if err := rows.Scan(&r.ID, &r.Target, &r.TargetType, &r.Mode, &r.Signature,
			&r.Strategy, &r.Outcome, &r.Attempts, &r.Note, &r.RecordedAt); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}
