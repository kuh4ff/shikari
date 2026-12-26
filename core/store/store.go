// Package store is the one persistent store for SHIKARI scan data,
// shared by the CLI, TUI, web dashboard, IDE surface and auto mode.
//
// Backend: SQLite via modernc.org/sqlite (pure Go, no cgo) in a single
// file, default <run-dir>/shikari.db. Rollback-journal (DELETE)
// mode + synchronous=FULL + mmap_size=0, so a
// committed write survives a process kill; one *sql.DB with
// MaxOpenConns(1) plus a mutex makes concurrent writers safe.
//
// NEXT22 Lane C: WAL was removed on purpose. WAL keeps its index
// in a memory-mapped -shm file; when the disk/quota filled during
// a hunt, touching that mapping died with an unrecoverable SIGBUS
// inside walIndexAppend (EXIT:2, no report) instead of returning
// SQLITE_FULL. This store is single-connection + mutex, so WAL
// reader concurrency bought nothing. DELETE journal + mmap_size=0
// means a full disk is a named error (ErrDiskFull), never a crash.
//
// The JSON files (inventory.json, candidates.json, findings.json,
// auto-summary.json, reports/) stay as the export format. The store is
// the shared source of truth; Import loads the JSON files into it
// without deleting or modifying them.
//
// No secrets are ever stored: every free-text field passes through
// RedactText (see redact.go) before it reaches the database.
package store

import (
	"crypto/rand"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"time"

	"shikari/core"
	"shikari/discovery"

	_ "modernc.org/sqlite"
)

// Backend describes the storage engine in use. It is reported verbatim
// by `shikari db status` so the backend is never misrepresented.
const Backend = "sqlite (modernc.org/sqlite v1.39.0, pure Go, no cgo)"

// DefaultFileName is the store file created inside a run directory.
const DefaultFileName = "shikari.db"

// DefaultPath returns the store path for a run directory.
func DefaultPath(dir string) string {
	return filepath.Join(dir, DefaultFileName)
}

// Collections tracked in the meta table for last-write provenance.
const (
	CollectionTargets    = "targets"
	CollectionEndpoints  = "endpoints"
	CollectionCandidates = "candidates"
	CollectionFindings   = "findings"
	CollectionRuns       = "runs"
	CollectionAIDrafts   = "ai_drafts"
)

// Evidence is the raw request/response/diff behind a confirmed finding.
// Stored only after RedactText; never contains credentials.
type Evidence struct {
	Request  string `json:"request,omitempty"`
	Response string `json:"response,omitempty"`
	Diff     string `json:"diff,omitempty"`
}

// Run is one pipeline execution (discover, hunt, validate, report, ai,
// auto, serve-triggered scan) for one target.
type Run struct {
	ID         string `json:"id"`
	Kind       string `json:"kind"` // discover | hunt | validate | report | ai | auto
	Target     string `json:"target"`
	Started    string `json:"started"`
	Finished   string `json:"finished"`
	Status     string `json:"status"` // done | failed | skipped
	Endpoints  int    `json:"endpoints"`
	Candidates int    `json:"candidates"`
	Confirmed  int    `json:"confirmed"`
	Rejected   int    `json:"rejected"`
	Note       string `json:"note,omitempty"`
	Source     string `json:"source"` // cli | tui | web | ide | auto
}

// AIDraft is one advisory AI output (ai-draft.md content, or one draft
// entry). Advisory only — severity is never set by AI.
type AIDraft struct {
	ID        string `json:"id"`
	Target    string `json:"target"`
	Model     string `json:"model"` // model name, or "rule-engine"
	Content   string `json:"content"`
	CreatedAt string `json:"created_at"`
	Source    string `json:"source"`
}

// Counts is the per-collection row count.
type Counts struct {
	Targets    int `json:"targets"`
	Endpoints  int `json:"endpoints"`
	Candidates int `json:"candidates"`
	Findings   int `json:"findings"`
	Evidence   int `json:"evidence"`
	Runs       int `json:"runs"`
	AIDrafts   int `json:"ai_drafts"`
	SelfSolve  int `json:"selfsolve"` // self-solving run-history rows (plan/69)
	Strategy   int `json:"strategy"`  // strategy history rows (Brain v2, DESIGN.md §6)
}

// LastWrite records which surface last wrote a collection, and when.
type LastWrite struct {
	Collection string `json:"collection"`
	Surface    string `json:"surface"`
	At         string `json:"at"`
}

// Status is the `shikari db status` report.
type Status struct {
	Path       string      `json:"path"`
	Backend    string      `json:"backend"`
	Exists     bool        `json:"exists"`
	Counts     Counts      `json:"counts"`
	LastWrites []LastWrite `json:"last_writes"`
}

// Store is a SQLite-backed SHIKARI store. All methods are safe for
// concurrent use.
type Store struct {
	mu   sync.Mutex
	db   *sql.DB
	path string
}

const schema = `
CREATE TABLE IF NOT EXISTS targets (
  host       TEXT PRIMARY KEY,
  source     TEXT NOT NULL DEFAULT '',
  first_seen TEXT NOT NULL,
  last_seen  TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS endpoints (
  target_id     TEXT NOT NULL,
  method        TEXT NOT NULL,
  path          TEXT NOT NULL,
  url           TEXT NOT NULL,
  params        TEXT NOT NULL DEFAULT '[]',
  auth_required INTEGER NOT NULL DEFAULT 0,
  source        TEXT NOT NULL DEFAULT '',
  first_seen    TEXT NOT NULL DEFAULT '',
  protocol      TEXT NOT NULL DEFAULT 'rest',
  PRIMARY KEY (target_id, method, path)
);
CREATE TABLE IF NOT EXISTS candidates (
  id         TEXT PRIMARY KEY,
  target_id  TEXT NOT NULL,
  module     TEXT NOT NULL,
  title      TEXT NOT NULL,
  url        TEXT NOT NULL,
  severity   TEXT NOT NULL,
  confidence TEXT NOT NULL,
  owasp      TEXT NOT NULL,
  cwe        TEXT NOT NULL,
  proof      TEXT NOT NULL,
  source     TEXT NOT NULL DEFAULT '',
  recorded_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
  id         TEXT PRIMARY KEY,
  target_id  TEXT NOT NULL,
  module     TEXT NOT NULL,
  title      TEXT NOT NULL,
  url        TEXT NOT NULL,
  severity   TEXT NOT NULL,
  confidence TEXT NOT NULL,
  owasp      TEXT NOT NULL,
  cwe        TEXT NOT NULL,
  proof      TEXT NOT NULL,
  source     TEXT NOT NULL DEFAULT '',
  recorded_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_findings_target ON findings(target_id);
CREATE INDEX IF NOT EXISTS idx_findings_severity ON findings(severity);
CREATE INDEX IF NOT EXISTS idx_candidates_target ON candidates(target_id);
CREATE TABLE IF NOT EXISTS evidence (
  finding_id  TEXT PRIMARY KEY REFERENCES findings(id) ON DELETE CASCADE,
  request     TEXT NOT NULL DEFAULT '',
  response    TEXT NOT NULL DEFAULT '',
  diff        TEXT NOT NULL DEFAULT '',
  recorded_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS runs (
  id         TEXT PRIMARY KEY,
  kind       TEXT NOT NULL,
  target_id  TEXT NOT NULL,
  started    TEXT NOT NULL,
  finished   TEXT NOT NULL,
  status     TEXT NOT NULL,
  endpoints  INTEGER NOT NULL DEFAULT 0,
  candidates INTEGER NOT NULL DEFAULT 0,
  confirmed  INTEGER NOT NULL DEFAULT 0,
  rejected   INTEGER NOT NULL DEFAULT 0,
  note       TEXT NOT NULL DEFAULT '',
  source     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_runs_target ON runs(target_id, started);
CREATE TABLE IF NOT EXISTS ai_drafts (
  id         TEXT PRIMARY KEY,
  target_id  TEXT NOT NULL,
  model      TEXT NOT NULL,
  content    TEXT NOT NULL,
  created_at TEXT NOT NULL,
  source     TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_ai_target ON ai_drafts(target_id, created_at);
CREATE TABLE IF NOT EXISTS meta (
  key        TEXT PRIMARY KEY,
  value      TEXT NOT NULL,
  updated_at TEXT NOT NULL
);
`

// dsnForPath renders the SQLite file: URI for abs. On Windows the
// path must be "/D:/..." (forward slashes, leading slash) so the
// URI is file:///D:/... — url.URL renders a bare "D:\..." path as
// the opaque form file://D:%5C..., which modernc.org/sqlite cannot
// open: the first Exec fails with "SQL logic error: out of memory
// (1)". That broke the store on every Windows run (plan/81 probe:
// prod DSN fails, file:///D:/... and file:D:/... both open fine).
// On Unix the path already starts with "/", so the URI is unchanged.
func dsnForPath(abs string) string {
	p := abs
	if runtime.GOOS == "windows" {
		p = "/" + filepath.ToSlash(abs)
	}
	return (&url.URL{
		Scheme: "file",
		Path:   p,
		RawQuery: "cache=shared&_pragma=journal_mode(DELETE)" +
			"&_pragma=synchronous(FULL)&_pragma=foreign_keys(ON)" +
			"&_pragma=mmap_size(0)&_pragma=busy_timeout(5000)",
	}).String()
}

// Open opens (creating parent dirs and the file if needed) the store at
// path and applies the schema. DELETE journal + synchronous=FULL: a
// write that has returned is durable across a process kill. A store
// file created by an older WAL build is converted on open (the
// journal_mode pragma checkpoints and drops -wal/-shm).
func Open(path string) (*Store, error) {
	if path == "" {
		return nil, fmt.Errorf("store: empty path")
	}
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		return nil, wrapDiskFull("store: create store dir", err)
	}
	abs, err := filepath.Abs(path)
	if err != nil {
		return nil, err
	}
	db, err := sql.Open("sqlite", dsnForPath(abs))
	if err != nil {
		return nil, err
	}
	db.SetMaxOpenConns(1)
	if _, err := db.Exec(schema); err != nil {
		_ = db.Close()
		return nil, wrapDiskFull("store: schema", err)
	}
	if _, err := db.Exec(selfSolveSchema); err != nil {
		_ = db.Close()
		return nil, wrapDiskFull("store: selfsolve schema", err)
	}
	if _, err := db.Exec(strategySchema); err != nil {
		_ = db.Close()
		return nil, wrapDiskFull("store: strategy schema", err)
	}
	return &Store{db: db, path: abs}, nil
}

// Path returns the absolute store path.
func (s *Store) Path() string { return s.path }

// Close closes the store. In-flight writes finish first (mutex).
func (s *Store) Close() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.db.Close()
}

func nowUTC() string { return time.Now().UTC().Format(time.RFC3339) }

func newID(prefix string) string {
	var b [8]byte
	_, _ = rand.Read(b[:])
	return prefix + "-" + time.Now().UTC().Format("20060102T150405") + "-" + hex.EncodeToString(b[:])
}

// touch records last-write provenance for a collection inside the same
// transaction as the write it describes, so the two can never diverge.
func touch(tx *sql.Tx, collection, surface string) error {
	v, _ := json.Marshal(map[string]string{"surface": surface, "at": nowUTC()})
	_, err := tx.Exec(
		`INSERT INTO meta(key, value, updated_at) VALUES(?, ?, ?)
		 ON CONFLICT(key) DO UPDATE SET value=excluded.value, updated_at=excluded.updated_at`,
		"last_write:"+collection, string(v), nowUTC())
	return err
}

func ensureTarget(tx *sql.Tx, host, source string) error {
	if host == "" {
		host = "unknown"
	}
	_, err := tx.Exec(
		`INSERT INTO targets(host, source, first_seen, last_seen) VALUES(?, ?, ?, ?)
		 ON CONFLICT(host) DO UPDATE SET last_seen=excluded.last_seen, source=excluded.source`,
		host, source, nowUTC(), nowUTC())
	return err
}

// Targets returns every target host in the store, most recently
// seen first. The dashboard uses it to find its target when
// inventory.json is absent (plan/73: /api/status and
// /api/candidates used to report 0/404 with a populated store
// just because the inventory file was hidden).
func (s *Store) Targets() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT host FROM targets ORDER BY last_seen DESC, host`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []string{}
	for rows.Next() {
		var h string
		if err := rows.Scan(&h); err != nil {
			return nil, err
		}
		out = append(out, h)
	}
	return out, rows.Err()
}

// RecordTarget upserts a target (host). Source is the writing surface:
// cli | tui | web | ide | auto.
func (s *Store) RecordTarget(host, source string) (err error) {
	defer func() { err = wrapDiskFull("store: RecordTarget", err) }()
	s.mu.Lock()
	defer s.mu.Unlock()
	var tx *sql.Tx
	tx, err = s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := ensureTarget(tx, host, source); err != nil {
		return err
	}
	if err := touch(tx, CollectionTargets, source); err != nil {
		return err
	}
	return tx.Commit()
}

// RecordEndpoints replaces the endpoint set for a target with the given
// rows (discover output) and upserts the target. Endpoints are keyed by
// (target, method, path); rows absent from this call are kept — a
// partial discover must not delete endpoints it never saw.
func (s *Store) RecordEndpoints(target string, eps []discovery.Endpoint, source string) (err error) {
	defer func() { err = wrapDiskFull("store: RecordEndpoints", err) }()
	s.mu.Lock()
	defer s.mu.Unlock()
	var tx *sql.Tx
	tx, err = s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := ensureTarget(tx, target, source); err != nil {
		return err
	}
	for _, e := range eps {
		params, _ := json.Marshal(e.Params)
		if params == nil {
			params = []byte("[]")
		}
		if _, err := tx.Exec(
			`INSERT INTO endpoints(target_id, method, path, url, params, auth_required, source, first_seen, protocol)
			 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?)
			 ON CONFLICT(target_id, method, path) DO UPDATE SET
			   url=excluded.url, params=excluded.params, auth_required=excluded.auth_required,
			   source=excluded.source, first_seen=excluded.first_seen, protocol=excluded.protocol`,
			target, e.Method, e.Path, e.URL, string(params), boolInt(e.Auth), e.Source, e.FirstSeen, e.Protocol); err != nil {
			return err
		}
	}
	if err := touch(tx, CollectionEndpoints, source); err != nil {
		return err
	}
	return tx.Commit()
}

func boolInt(b bool) int {
	if b {
		return 1
	}
	return 0
}

// RecordCandidate stores one hunt candidate (NOT a finding until
// validated). Proof is redacted before storage.
func (s *Store) RecordCandidate(target string, c core.Candidate, source string) (err error) {
	defer func() { err = wrapDiskFull("store: RecordCandidate", err) }()
	s.mu.Lock()
	defer s.mu.Unlock()
	var tx *sql.Tx
	tx, err = s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := ensureTarget(tx, target, source); err != nil {
		return err
	}
	if _, err := tx.Exec(
		`INSERT INTO candidates(id, target_id, module, title, url, severity, confidence, owasp, cwe, proof, source, recorded_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET target_id=excluded.target_id, module=excluded.module,
		   title=excluded.title, url=excluded.url, severity=excluded.severity,
		   confidence=excluded.confidence, owasp=excluded.owasp, cwe=excluded.cwe,
		   proof=excluded.proof, source=excluded.source, recorded_at=excluded.recorded_at`,
		c.ID, target, c.Module, c.Title, c.URL, c.Severity, c.Confidence, c.OWASP, c.CWE,
		RedactText(c.Proof), source, nowUTC()); err != nil {
		return err
	}
	if err := touch(tx, CollectionCandidates, source); err != nil {
		return err
	}
	return tx.Commit()
}

// RecordFinding stores one confirmed finding plus its evidence
// (request/response/diff) in a single transaction. All free text is
// redacted before storage. It REFUSES a candidate-labelled row
// (core.IsLabelledCandidate, plan/81): a "(candidate)" row is not
// a finding, and recording it would resurrect the Wave 6 H16
// false positives in every surface that reads the store.
func (s *Store) RecordFinding(target string, c core.Candidate, ev Evidence, source string) (err error) {
	defer func() { err = wrapDiskFull("store: RecordFinding", err) }()
	if core.IsLabelledCandidate(c) {
		return fmt.Errorf("store: refusing to record %s as a finding — it is labelled a candidate (%q)", c.ID, c.Title)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var tx *sql.Tx
	tx, err = s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := ensureTarget(tx, target, source); err != nil {
		return err
	}
	if _, err := tx.Exec(
		`INSERT INTO findings(id, target_id, module, title, url, severity, confidence, owasp, cwe, proof, source, recorded_at)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET target_id=excluded.target_id, module=excluded.module,
		   title=excluded.title, url=excluded.url, severity=excluded.severity,
		   confidence=excluded.confidence, owasp=excluded.owasp, cwe=excluded.cwe,
		   proof=excluded.proof, source=excluded.source, recorded_at=excluded.recorded_at`,
		c.ID, target, c.Module, c.Title, c.URL, c.Severity, c.Confidence, c.OWASP, c.CWE,
		RedactText(c.Proof), source, nowUTC()); err != nil {
		return err
	}
	if _, err := tx.Exec(
		`INSERT INTO evidence(finding_id, request, response, diff, recorded_at)
		 VALUES(?, ?, ?, ?, ?)
		 ON CONFLICT(finding_id) DO UPDATE SET request=excluded.request,
		   response=excluded.response, diff=excluded.diff, recorded_at=excluded.recorded_at`,
		c.ID, RedactText(ev.Request), RedactText(ev.Response), RedactText(ev.Diff), nowUTC()); err != nil {
		return err
	}
	if err := touch(tx, CollectionFindings, source); err != nil {
		return err
	}
	return tx.Commit()
}

// EvidenceFor returns the stored (redacted) evidence for a finding, or
// an empty Evidence when none was recorded.
func (s *Store) EvidenceFor(findingID string) (Evidence, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var ev Evidence
	err := s.db.QueryRow(
		`SELECT request, response, diff FROM evidence WHERE finding_id = ?`, findingID).
		Scan(&ev.Request, &ev.Response, &ev.Diff)
	if err == sql.ErrNoRows {
		return Evidence{}, nil
	}
	return ev, err
}

// PurgeLabelledFindings deletes findings rows (and their
// evidence) that are labelled candidates — title/proof carrying
// "(candidate)", or h16_payload reflection-only rows (see
// core.IsLabelledCandidate). One-shot cleanup for the Wave 6 H16
// false positives (EV-H16-001..014) that an older validate wrote
// into findings.json and the store before the withdrawal
// (plan/81). The rows stay in the candidates table (they were
// always candidates); only the findings/evidence rows go. It
// returns the purged IDs, in order.
func (s *Store) PurgeLabelledFindings() ([]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(`SELECT id, module, title, proof FROM findings`)
	if err != nil {
		return nil, err
	}
	var ids []string
	for rows.Next() {
		var c core.Candidate
		if err := rows.Scan(&c.ID, &c.Module, &c.Title, &c.Proof); err != nil {
			rows.Close()
			return nil, err
		}
		if core.IsLabelledCandidate(c) {
			ids = append(ids, c.ID)
		}
	}
	rows.Close()
	if err := rows.Err(); err != nil {
		return nil, err
	}
	for _, id := range ids {
		if _, err := s.db.Exec(`DELETE FROM findings WHERE id = ?`, id); err != nil {
			return ids, err
		}
		if _, err := s.db.Exec(`DELETE FROM evidence WHERE finding_id = ?`, id); err != nil {
			return ids, err
		}
	}
	return ids, nil
}

// RecordRun stores one pipeline run. An empty ID is generated.
func (s *Store) RecordRun(r Run) (err error) {
	defer func() { err = wrapDiskFull("store: RecordRun", err) }()
	s.mu.Lock()
	defer s.mu.Unlock()
	if r.ID == "" {
		r.ID = newID("run")
	}
	if r.Started == "" {
		r.Started = nowUTC()
	}
	if r.Finished == "" {
		r.Finished = nowUTC()
	}
	var tx *sql.Tx
	tx, err = s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := ensureTarget(tx, r.Target, r.Source); err != nil {
		return err
	}
	if _, err := tx.Exec(
		`INSERT INTO runs(id, kind, target_id, started, finished, status, endpoints, candidates, confirmed, rejected, note, source)
		 VALUES(?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET kind=excluded.kind, target_id=excluded.target_id,
		   started=excluded.started, finished=excluded.finished, status=excluded.status,
		   endpoints=excluded.endpoints, candidates=excluded.candidates,
		   confirmed=excluded.confirmed, rejected=excluded.rejected,
		   note=excluded.note, source=excluded.source`,
		r.ID, r.Kind, r.Target, r.Started, r.Finished, r.Status,
		r.Endpoints, r.Candidates, r.Confirmed, r.Rejected, RedactText(r.Note), r.Source); err != nil {
		return err
	}
	if err := touch(tx, CollectionRuns, r.Source); err != nil {
		return err
	}
	return tx.Commit()
}

// RecordAIDraft stores one advisory AI draft. Content is redacted
// before storage (drafts may quote tool output).
func (s *Store) RecordAIDraft(d AIDraft) (err error) {
	defer func() { err = wrapDiskFull("store: RecordAIDraft", err) }()
	s.mu.Lock()
	defer s.mu.Unlock()
	if d.ID == "" {
		d.ID = newID("aidraft")
	}
	if d.CreatedAt == "" {
		d.CreatedAt = nowUTC()
	}
	var tx *sql.Tx
	tx, err = s.db.Begin()
	if err != nil {
		return err
	}
	defer func() { _ = tx.Rollback() }()
	if err := ensureTarget(tx, d.Target, d.Source); err != nil {
		return err
	}
	if _, err := tx.Exec(
		`INSERT INTO ai_drafts(id, target_id, model, content, created_at, source)
		 VALUES(?, ?, ?, ?, ?, ?)
		 ON CONFLICT(id) DO UPDATE SET target_id=excluded.target_id, model=excluded.model,
		   content=excluded.content, created_at=excluded.created_at, source=excluded.source`,
		d.ID, d.Target, d.Model, RedactText(d.Content), d.CreatedAt, d.Source); err != nil {
		return err
	}
	if err := touch(tx, CollectionAIDrafts, d.Source); err != nil {
		return err
	}
	return tx.Commit()
}

func scanCandidate(rows *sql.Rows) (core.Candidate, error) {
	var c core.Candidate
	err := rows.Scan(&c.ID, &c.Module, &c.Title, &c.URL, &c.Severity,
		&c.Confidence, &c.OWASP, &c.CWE, &c.Proof)
	return c, err
}

const candidateCols = "id, module, title, url, severity, confidence, owasp, cwe, proof"

// FindingsByTarget returns confirmed findings for one target, newest first.
func (s *Store) FindingsByTarget(target string) ([]core.Candidate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(
		`SELECT `+candidateCols+` FROM findings WHERE target_id = ? ORDER BY recorded_at DESC, id`, target)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.Candidate{}
	for rows.Next() {
		c, err := scanCandidate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// FindingsBySeverity returns confirmed findings of one severity
// (Info, Low, Medium, High, Critical) across all targets.
func (s *Store) FindingsBySeverity(severity string) ([]core.Candidate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(
		`SELECT `+candidateCols+` FROM findings WHERE severity = ? ORDER BY recorded_at DESC, id`, severity)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.Candidate{}
	for rows.Next() {
		c, err := scanCandidate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// CandidatesByTarget returns hunt candidates for one target.
func (s *Store) CandidatesByTarget(target string) ([]core.Candidate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(
		`SELECT `+candidateCols+` FROM candidates WHERE target_id = ? ORDER BY recorded_at DESC, id`, target)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []core.Candidate{}
	for rows.Next() {
		c, err := scanCandidate(rows)
		if err != nil {
			return nil, err
		}
		out = append(out, c)
	}
	return out, rows.Err()
}

// EndpointsByTarget returns the inventoried endpoints for one target.
func (s *Store) EndpointsByTarget(target string) ([]discovery.Endpoint, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(
		`SELECT method, path, url, params, auth_required, source, first_seen, protocol
		 FROM endpoints WHERE target_id = ? ORDER BY path, method`, target)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []discovery.Endpoint{}
	for rows.Next() {
		var e discovery.Endpoint
		var params string
		var auth int
		if err := rows.Scan(&e.Method, &e.Path, &e.URL, &params, &auth,
			&e.Source, &e.FirstSeen, &e.Protocol); err != nil {
			return nil, err
		}
		_ = json.Unmarshal([]byte(params), &e.Params)
		e.Auth = auth != 0
		out = append(out, e)
	}
	return out, rows.Err()
}

// Runs returns runs for one target (target == "" returns all), newest
// first. limit <= 0 means no limit.
func (s *Store) Runs(target string, limit int) ([]Run, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	q := `SELECT id, kind, target_id, started, finished, status, endpoints,
		candidates, confirmed, rejected, note, source FROM runs`
	var args []any
	if target != "" {
		q += ` WHERE target_id = ?`
		args = append(args, target)
	}
	q += ` ORDER BY started DESC, id`
	if limit > 0 {
		q += ` LIMIT ?`
		args = append(args, limit)
	}
	rows, err := s.db.Query(q, args...)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []Run{}
	for rows.Next() {
		var r Run
		if err := rows.Scan(&r.ID, &r.Kind, &r.Target, &r.Started, &r.Finished,
			&r.Status, &r.Endpoints, &r.Candidates, &r.Confirmed, &r.Rejected,
			&r.Note, &r.Source); err != nil {
			return nil, err
		}
		out = append(out, r)
	}
	return out, rows.Err()
}

// AIDraftsByTarget returns advisory AI drafts for one target.
func (s *Store) AIDraftsByTarget(target string) ([]AIDraft, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	rows, err := s.db.Query(
		`SELECT id, target_id, model, content, created_at, source FROM ai_drafts
		 WHERE target_id = ? ORDER BY created_at DESC, id`, target)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []AIDraft{}
	for rows.Next() {
		var d AIDraft
		if err := rows.Scan(&d.ID, &d.Target, &d.Model, &d.Content, &d.CreatedAt, &d.Source); err != nil {
			return nil, err
		}
		out = append(out, d)
	}
	return out, rows.Err()
}

// Counts returns the row count per collection.
func (s *Store) Counts() (Counts, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	var c Counts
	queries := []struct {
		dst   *int
		table string
	}{
		{&c.Targets, "targets"},
		{&c.Endpoints, "endpoints"},
		{&c.Candidates, "candidates"},
		{&c.Findings, "findings"},
		{&c.Evidence, "evidence"},
		{&c.Runs, "runs"},
		{&c.AIDrafts, "ai_drafts"},
		{&c.SelfSolve, "selfsolve_history"},
		{&c.Strategy, "strategy_history"},
	}
	for _, q := range queries {
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM ` + q.table).Scan(q.dst); err != nil {
			return c, err
		}
	}
	return c, nil
}

func (s *Store) lastWritesLocked() ([]LastWrite, error) {
	rows, err := s.db.Query(
		`SELECT key, value FROM meta WHERE key LIKE 'last_write:%' ORDER BY key`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()
	out := []LastWrite{}
	for rows.Next() {
		var key, val string
		if err := rows.Scan(&key, &val); err != nil {
			return nil, err
		}
		var m map[string]string
		_ = json.Unmarshal([]byte(val), &m)
		out = append(out, LastWrite{
			Collection: strings.TrimPrefix(key, "last_write:"),
			Surface:    m["surface"],
			At:         m["at"],
		})
	}
	return out, rows.Err()
}

// Status returns the `shikari db status` report for this open store.
func (s *Store) Status() (Status, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	st := Status{Path: s.path, Backend: Backend, Exists: true}
	var err error
	// Counts without re-locking: inline the queries.
	for _, q := range []struct {
		dst   *int
		table string
	}{
		{&st.Counts.Targets, "targets"},
		{&st.Counts.Endpoints, "endpoints"},
		{&st.Counts.Candidates, "candidates"},
		{&st.Counts.Findings, "findings"},
		{&st.Counts.Evidence, "evidence"},
		{&st.Counts.Runs, "runs"},
		{&st.Counts.AIDrafts, "ai_drafts"},
		{&st.Counts.SelfSolve, "selfsolve_history"},
		{&st.Counts.Strategy, "strategy_history"},
	} {
		if err := s.db.QueryRow(`SELECT COUNT(*) FROM ` + q.table).Scan(q.dst); err != nil {
			return st, err
		}
	}
	st.LastWrites, err = s.lastWritesLocked()
	return st, err
}

// StatusFile reports on the store at path WITHOUT creating it: when the
// file is absent it returns Exists=false and zero counts.
func StatusFile(path string) (Status, error) {
	abs, err := filepath.Abs(path)
	if err != nil {
		return Status{}, err
	}
	st := Status{Path: abs, Backend: Backend, Exists: false, LastWrites: []LastWrite{}}
	if _, err := os.Stat(abs); err != nil {
		if os.IsNotExist(err) {
			return st, nil
		}
		return st, err
	}
	s, err := Open(abs)
	if err != nil {
		return st, err
	}
	defer s.Close()
	return s.Status()
}

// FormatStatus renders Status as the human-readable `db status` output.
func FormatStatus(st Status) string {
	var b strings.Builder
	fmt.Fprintf(&b, "store: %s\nbackend: %s\n", st.Path, st.Backend)
	if !st.Exists {
		b.WriteString("status: not initialized — no store file yet (run `shikari db import <dir>` to create one from JSON outputs)\n")
		return b.String()
	}
	fmt.Fprintf(&b, "counts: targets=%d endpoints=%d candidates=%d findings=%d evidence=%d runs=%d ai_drafts=%d selfsolve=%d strategy=%d\n",
		st.Counts.Targets, st.Counts.Endpoints, st.Counts.Candidates,
		st.Counts.Findings, st.Counts.Evidence, st.Counts.Runs, st.Counts.AIDrafts, st.Counts.SelfSolve, st.Counts.Strategy)
	if len(st.LastWrites) == 0 {
		b.WriteString("last writes: none recorded\n")
		return b.String()
	}
	b.WriteString("last writes:\n")
	for _, lw := range st.LastWrites {
		fmt.Fprintf(&b, "  %-11s %s at %s\n", lw.Collection, lw.Surface, lw.At)
	}
	return b.String()
}
