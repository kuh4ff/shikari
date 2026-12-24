# SHIKARI shared store — WIRING.md

## What was built (2026-11-22, VM only, laptop untouched)

New package **`core/store/`** — one persistent store for targets,
endpoints, findings, evidence, runs and AI drafts, shared by the CLI,
TUI, web dashboard, IDE extension and auto mode.

**Backend: SQLite — honestly.** `go get modernc.org/sqlite@v1.39.0`
succeeded (network fetch worked) and its tests pass, so the store is a
real SQLite file, pure Go, no cgo. Default path `<run-dir>/shikari.db`
(`store.DefaultPath(dir)`). WAL mode + `synchronous=FULL`, one
`*sql.DB` with `MaxOpenConns(1)` plus a `sync.Mutex` — concurrent
writers are safe, and a committed write survives a process kill
(proven by the SIGKILL crash test below). This is **SQLite, not
JSONL** — if the fetch had failed the fallback would have been JSONL,
but it did not fail, so there is no JSONL store.

### Files created (this task only)

| File | What it is |
|---|---|
| `core/store/store.go` | Store, schema, all record/query methods, `Status`/`FormatStatus` |
| `core/store/redact.go` | `RedactText` — secret redaction before storage |
| `core/store/import.go` | `Import` — JSON exports → store, files untouched |
| `core/store/store_test.go` | Unit / concurrency / crash / import / redaction / status tests |
| `cmd_db.go` (package main) | `shikari db status` + `shikari db import` handlers |
| `cmd_db_test.go` (package main) | End-to-end tests of the `db` handlers |
| `core/store/WIRING.md` | This file |

### Files modified

- `go.mod`, `go.sum` only — the `go get modernc.org/sqlite` addition
  (`modernc.org/sqlite v1.39.0` + its deps: `modernc.org/libc`,
  `modernc.org/memory`, `modernc.org/mathutil`, `ncruces/go-strftime`,
  `remyoudompheng/bigfft`, `google/uuid`, `dustin/go-humanize`).
- **`main.go` was NOT edited. `./shikari` was NOT rebuilt.**
  `core/env/` was not touched. No other package was touched.

## Store API (`core/store`)

```go
s, err := store.Open(path)          // creates parent dirs + file, applies schema
defer s.Close()
store.DefaultPath(dir)              // <dir>/shikari.db
s.RecordTarget(host, source)        // source: "cli" | "tui" | "web" | "ide" | "auto"
s.RecordEndpoints(target, []discovery.Endpoint, source)
s.RecordCandidate(target, core.Candidate, source)
s.RecordFinding(target, core.Candidate, store.Evidence{Request, Response, Diff}, source)
s.RecordRun(store.Run{Kind, Target, Started, Finished, Status,
    Endpoints, Candidates, Confirmed, Rejected, Note, Source})
s.RecordAIDraft(store.AIDraft{Target, Model, Content, Source})
s.FindingsByTarget(target) ([]core.Candidate, error)
s.FindingsBySeverity(severity)     // Info | Low | Medium | High | Critical
s.CandidatesByTarget(target)
s.EndpointsByTarget(target)
s.EvidenceFor(findingID) (store.Evidence, error)
s.Runs(target, limit)               // target "" = all targets, newest first
s.AIDraftsByTarget(target)
s.Counts() (store.Counts, error)    // Targets/Endpoints/Candidates/Findings/Evidence/Runs/AIDrafts
s.Status() (store.Status, error)    // path, backend, counts, last-write per collection
store.StatusFile(path) (store.Status, error) // no creation when the file is absent
store.FormatStatus(st) string       // human-readable `db status` output
res, err := s.Import(dir, source)   // see below
```

Tables: `targets`, `endpoints` (PK target+method+path),
`candidates`, `findings`, `evidence` (1:1 with findings),
`runs`, `ai_drafts`, `meta` (last-write provenance:
`last_write:<collection>` → `{"surface": ..., "at": ...}`, written in
the same transaction as the data write, so the two can never diverge).
All record calls are upserts — re-running a phase or re-importing
never duplicates rows.

### Redaction — no secrets in the store

Every free-text field passes through `RedactText` before storage:
`core.Redact` (email, bearer, api-key, cookie, phone) plus, for HTTP
evidence, any `Authorization:` header line (any scheme), `x-api-key:`
lines, named credential fields (`token`, `access_token`, `secret`,
`password`, `session_id`, `csrf_token`, `private_key`, … — quoted JSON
keys included, e.g. `"password": "..."`), and JWT-shaped values.
Field names are kept, values become `[REDACTED]`. A test
(`TestRedaction`) proves a Bearer token, an `x-api-key` header, a
cookie, a JSON `token`/`password`, and a JWT do not survive storage.
Note: today's hunters only write redacted `evidence/<id>/notes.md`
(proof summaries) — there are no raw request/response files yet, so
`Evidence.Request`/`Response` will usually be empty until a hunter
starts recording raw HTTP traces; see the validate call point below.

### Import (migration from JSON)

`Store.Import(dir, source)` reads, never modifies or deletes:

- `inventory.json` → target + endpoints (`discovery.Inventory`)
- `candidates.json` → candidates (target from inventory, else the
  candidate URL's host)
- `findings.json` → findings (evidence empty — see above)
- `auto-summary.json` → one `Run{Kind:"auto"}` per target row
  (counts + `Note: "ai: <mode>"`)

Missing files are listed in `ImportResult.Missing`, not an error.
Idempotent (upserts). Verified against the real repo root:
36 endpoints, 8 candidates, 0 findings imported; `auto-summary.json`
correctly reported missing (it lives in `auto-out/`, not the root).
The JSON files stay as the export format; the store becomes the
shared source of truth.

## CLI wiring — `shikari db` (needs ONE main.go edit)

`cmd_db.go` is written and tested, but it is **not live yet**:
`main.go` dispatches on a plain `switch` — there is no command map
and no `init()` hook, so `init()` registration from `cmd_db.go` is
impossible. Verified live: the current binary answers
`unknown command "db"` for `shikari db …`.

Apply this exact snippet to `main.go` (3 spots, nothing else):

**1. Dispatch — in `main()`, after the `case "auto":` block
(~line 110–115), before `case "tui":`:**

```go
	case "db":
		err = cmdDB(args)
```

**2. Global usage — in `usage()`, after the `auto …` block
(~line 180–186), before the `validate` line:**

```
  db        status [--dir <run-dir>] [--db <path>] | import <dir> [--db <path>] [--source <surface>]
            shared SQLite store (core/store): status shows path,
            backend, counts and last writer per collection;
            import loads a run dir's JSON exports into <dir>/shikari.db
```

**3. Per-command help — in the `commandHelp` map, next to the
`"validate"` entry (~line 249):**

```go
	"db": `Usage: shikari db status [--dir <run-dir>] [--db <path>]
       shikari db import <dir> [--db <path>] [--source <surface>]

status  shows the store path, backend, row counts per collection and
        which surface last wrote each collection (and when). Never
        creates the store file.
import  loads a run directory's JSON exports (inventory.json,
        candidates.json, findings.json, auto-summary.json) into the
        store (default <dir>/shikari.db). The JSON files are only
        read, never modified or deleted.
`,
```

After that edit, `shikari db status` / `shikari db import <dir>`
work. The handlers themselves are already proven by
`TestCmdDBStatusNotInitialized`, `TestCmdDBImportAndStatus` and
`TestCmdDBUnknown` in `cmd_db_test.go` (package main, run with
`go test -run TestCmdDB -count=1 .`).

## Wiring plan for the integration step (exact call points)

Rule for every call point: open the store **once per command run**
at `<out>/shikari.db` (discover's `--out`, otherwise the working
directory — `store.DefaultPath(out)`), pass the writing surface as
`source` (`"cli"` for plain CLI, `"tui"` when `--tui`, `"auto"` from
auto mode, `"web"` for dashboard-triggered scans), record **after**
the JSON write succeeds (JSON stays the export format; a store error
must be printed as a warning, never fail a scan that already wrote
its JSON), and close with `defer s.Close()`. Do not change any
existing JSON write.

### 1. discover — `cmdDiscover` in `main.go` (~line 499)

After `discovery.WriteInventory(out, inv)` (the `--deep` re-write
after `RunDeepPages` is the final one — record after that, not the
first write) and after `graph.json`/`coverage.json` are written:

```go
st, _ := store.Open(store.DefaultPath(out))
if st != nil {
    defer st.Close()
    _ = st.RecordTarget(inv.Target, source)               // source "cli"
    _ = st.RecordEndpoints(inv.Target, inv.Endpoints, source)
    _ = st.RecordRun(store.Run{Kind: "discover", Target: inv.Target,
        Status: "done", Endpoints: len(inv.Endpoints), Source: source})
}
```

### 2. hunt — `cmdHunt` in `main.go` (~line 669)

After `writeJSON("candidates.json", cands)` (~line 903), in the same
loop that writes `evidence/<id>/notes.md` (~line 906–919):

```go
for _, cd := range cands {
    _ = st.RecordCandidate(s.Target, cd, source) // source "cli" or "tui"
}
_ = st.RecordRun(store.Run{Kind: "hunt", Target: s.Target, Status: "done",
    Candidates: len(cands), Source: source})
```

`s` is the loaded scope (`loadScope`); its `Target` is the host.
`cmdHuntTUI` (`cmd_tui.go:117`) calls `cmdHunt` itself, so the
source must be derived inside `cmdHunt` — e.g. a package-level
`huntSource` set by `cmdHuntTUI`, or pass it through: simplest is
for `cmdHuntTUI` to set a variable before calling `cmdHunt`.
`cmdResume` reuses `cmdHunt` — same call point covers it.

### 3. validate — `cmdValidate` in `main.go` (~line 1170)

After `writeJSON("findings.json", findings)` (~line 1352):

```go
for _, fd := range findings {
    ev := store.Evidence{}
    if notes, err := os.ReadFile(filepath.Join("evidence", fd.ID, "notes.md")); err == nil {
        ev.Diff = string(notes) // redacted proof summary; raw request/response do not exist yet
    }
    _ = st.RecordFinding(s.Target, fd, ev, source)
}
_ = st.RecordRun(store.Run{Kind: "validate", Target: s.Target, Status: "done",
    Candidates: len(cands), Confirmed: len(findings),
    Rejected: len(rejects), Source: source})
```

Do **not** put raw HTTP request/response into `Evidence` until a
hunter writes them — `notes.md` is the only evidence file today.

### 4. report — `cmdReport` in `main.go` (~line 1363)

At the end, after all formats are written (it already reads
`findings.json` + `candidates.json` + inventory into memory):

```go
_ = st.RecordRun(store.Run{Kind: "report", Target: inv.Target, Status: "done",
    Endpoints: len(inv.Endpoints), Candidates: len(cands),
    Confirmed: len(findings), Source: source})
```

Reports themselves (`reports/report.md/.html/.sarif`) stay files;
they are not stored in the DB.

### 5. ai — `cmdAI` in `main.go` (~line 1602)

After `ai.Run(".")` / `ai.RunWithProvider(".", prov)` succeeds
(`core/ai/dag.go:329` writes `ai-draft.md`):

```go
if draft, err := os.ReadFile("ai-draft.md"); err == nil {
    model := "rule-engine"
    if present { model = "<provider model, e.g. gpt-6.1-sol>" } // from the provider, never hardcoded
    _ = st.RecordAIDraft(store.AIDraft{Target: <scope target>, Model: model,
        Content: string(draft), Source: source})
    _ = st.RecordRun(store.Run{Kind: "ai", Target: <scope target>, Status: "done",
        Note: "model: " + model, Source: source})
}
```

Read the scope target the same way `cmdAI` already loads config
(or reuse the inventory target). Advisory only — severity is never
set by AI, and that does not change.

### 6. auto — `cmdAuto` / `runAutoTarget` in `auto.go`

`runAutoTarget` already computes everything in its `autoResult`
(`res`: Endpoints, Candidates, Confirmed, Rejected, AI, Status,
Started, Finished). In `cmdAuto`, after each `runAutoTarget` returns
(~line 230), with one store opened at `store.DefaultPath(outAbs)`:

```go
_ = st.RecordRun(store.Run{Kind: "auto", Target: res.Target, Started: res.Started,
    Finished: res.Finished, Status: res.Status, Endpoints: res.Endpoints,
    Candidates: res.Candidates, Confirmed: res.Confirmed, Rejected: res.Rejected,
    Note: "ai: " + res.AI + "; reason: " + res.Reason, Source: "auto"})
// Plus the per-target JSONs, so the top-level store holds everything:
// per-target dir is filepath.Join(outAbs, res.Slug)
_, _ = st.Import(filepath.Join(outAbs, res.Slug), "auto")
```

`--resume` reuses the same path (skipped targets already have their
rows from the earlier run; `Import` is idempotent). Do not open a
second store per target — one store for the whole auto run.

### 7. serve / dashboard — `serve.go` + `dashboard/index.html`

`newDashServer(dir, runScan)` (~line 44): add a `store *store.Store`
field, opened lazily from `store.DefaultPath(dir)` when the file
exists (dashboard must keep working on dirs that only have JSON —
**fallback to the JSON files when there is no store**).

- `handleStatus` (~line 88): counts from `store.Counts()` +
  `FindingsByTarget(inv.Target)` when the store exists; else the
  current JSON reads. Keep the exact JSON shape (target,
  has_inventory, endpoints, candidates, confirmed, coverage,
  graph_nodes, graph_edges, has_graph, hunter_status).
- `handleFile("inventory.json"|"findings.json"|"candidates.json")`:
  serve the store query result as JSON when the store exists
  (inventory → `EndpointsByTarget`; findings/candidates →
  `FindingsByTarget`/`CandidatesByTarget`); else the current file
  read. `coverage.json`, `graph.json`, `rejected.json` and
  `ai-draft.md` have no store collection — keep serving them from
  files unchanged.
- `defaultRunScan` / `handleScan`: the scan itself writes to the
  store via the discover/hunt call points above with source `"web"`;
  no extra serve-side write is needed. Add a `source` note to
  `scanJob` only if useful.
- `dashboard/index.html` needs **no change**: it only calls the
  existing `/api/*` endpoints.

### 8. TUI + IDE (read side)

- `tui/summary.go` `LoadSummary(dir)` (~line 61): when
  `<dir>/shikari.db` exists, build the summary from
  `store.Status()` / `FindingsByTarget` / `CandidatesByTarget`
  instead of reading the JSON files; else keep the current JSON
  path. `cmdHuntTUI`/`cmdAutoTUI` (`cmd_tui.go`) write via the
  hunt/auto call points above with source `"tui"` / `"auto"`.
- IDE (`ide/vscode-shikari/extension.js`): it shells out to the CLI
  (e.g. runs `hunt … --safe`), so it gets store writes for free
  once the CLI call points land. If it later reads results, it
  should call `shikari db status` / the dashboard `/api/*`
  endpoints rather than parsing JSON files directly. No IDE code
  change is required in this step.

## Test results (all passing, 2026-11-22)

```
go test ./core/store/... -count=1        → ok (0.296s)
go test -run TestCmdDB -count=1 .        → ok (0.018s)
go vet ./core/store/...                  → clean
gofmt -l core/store/ cmd_db.go cmd_db_test.go → clean
```

`core/store` tests (7):

- `TestOpenRecordQueryCounts` — record target/endpoints/candidate/
  finding+evidence/run/AI draft; `Counts`, `FindingsByTarget`,
  `FindingsBySeverity`, `CandidatesByTarget`, `EndpointsByTarget`,
  `EvidenceFor`, `Runs`, `AIDraftsByTarget`; counts identical after
  close + reopen.
- `TestConcurrentWrites` — 8 goroutines × 25 candidates + 25
  findings; counts exact (200/200), no errors.
- `TestCrashSafety` (+ `TestCrashSafetyChild`) — child process
  writes a finding + run, then kills itself with SIGKILL without
  `Close`; parent reopens and finds both rows intact.
- `TestImportFixture` — fixture dir (inventory 2 endpoints,
  candidates 2, findings 1, auto-summary 1 target); counts correct,
  source JSON files byte-identical after import (sha256 before/after),
  second import changes nothing.
- `TestImportMissingFiles` — empty dir: 4 files listed missing, no
  error, nothing stored.
- `TestRedaction` — Bearer token, `x-api-key` header, cookie, JSON
  `token`/`password`, and a JWT do not survive in stored evidence or
  proof; `[REDACTED]` markers present; benign text untouched.
  (This test caught a real gap during development: quoted JSON keys
  like `"password": "..."` were not matched until the regex allowed
  the closing quote — fixed in `redact.go`.)
- `TestStatusOutput` — `StatusFile` on a missing path reports
  `Exists=false` + "not initialized" without creating a file; after
  writes, `FormatStatus` shows the sqlite backend, counts and the
  last-writer surface + timestamp per collection.

Extra checks (not in the test files):

- `go build -o /tmp/shikari-dbcheck .` (binary to /tmp, never
  `./shikari`) compiled cleanly — proves `cmd_db.go` compiles
  against current `main.go` helpers.
- Real-data import via a throwaway program in `/tmp/storecheck`:
  repo root imported → 36 endpoints, 8 candidates, 0 findings,
  `auto-summary.json` correctly missing.
- Live `shikari db` on that build returns `unknown command "db"` —
  expected until the one-line main.go wiring above lands.

## What integration still must do (not done here)

1. Apply the 3-spot `main.go` snippet above (dispatch + usage +
   `commandHelp`) and rebuild `./shikari`.
2. Add the 7 write call points (discover / hunt / validate / report /
   ai / auto / serve-read) listed above. Store errors are warnings,
   never fatal to a scan.
3. Add the TUI `LoadSummary` store-read fallback.
4. Decide the per-run-dir vs single-store question for
   multi-target auto runs: recommended is one store per `--out` dir
   (top-level `auto-out/shikari.db` via `Import` per target, §6) —
   per-target `shikari.db` files would fragment queries.
5. `db status` on a store whose file exists but whose schema is
   older: no migration story yet — schema uses `CREATE TABLE IF NOT
   EXISTS` only. If the schema changes, add a `PRAGMA user_version`
   + migration step then.
6. Backups: nothing backs up `shikari.db` today. A `shikari db
   backup <path>` (SQLite online backup or file copy after
   checkpoint) is a sensible follow-up, not done here.
