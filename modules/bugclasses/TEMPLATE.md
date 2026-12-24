# Bug-class hunter template (plan/38)

Every class in `modules/bugclasses/<slug>/` follows this exactly.
Read `modules/bugclasses/spec/spec.go` first — it is the whole
contract. Do NOT edit spec.go, registry.go, main.go, twin/, serve.go,
truth.go, or any plan file except your own notes (none needed).

## Files per slug

```
modules/bugclasses/<slug>/
  <slug>.go        // package <slug> — Hunter impl + pure detectors
  <slug>_test.go   // table tests for detectors + one httptest Run test
```

Package name: the slug with hyphens replaced by nothing meaningful —
use the slug's short form, e.g. `package xxe` for `xxe-injection`.
Directory name stays the kebab slug.

## The Hunter (copy this shape)

```go
package xxe

import (
    "strings"
    "shikari/core"
    "shikari/discovery"
    "shikari/modules/bugclasses/spec"
)

type Hunter struct{}

func (Hunter) Meta() spec.Entry {
    return spec.Entry{
        ID: "BC45", Slug: "xxe-injection", Name: "XXE Injection",
        CWE: "CWE-611", Ceiling: "High", Mode: "probe",
        Summary: "Inert-entity probe; marker reflected means the XML parser processed entities.",
    }
}
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) { ... }
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) { ... }
```

- Module name in candidates: `"bc_" + slug`, e.g. `"bc_xxe-injection"`.
- Candidate IDs: `spec.IDFor("BC45", n)` — n counts from 1 per Run.
- Severity: never above the ceiling in plan/38. Confidence: Low
  unless the proof is a reproduced diff (then Medium); High only
  when two independent signals agree (e.g. error signature + diff).
- Mode=identify hunters: severity MUST be Info, and Reconfirm
  returns (false, "identification only — no re-probe") — validate
  skips Info candidates by design, so they can never become
  findings. That is the honest status.
- Reconfirm for probe hunters: re-send the EXACT probe the
  candidate was built from (rebuild it from cd.URL — the probe
  value must be IN the candidate URL, or in the Proof as
  `probe: <exact value>`), re-run the same detector, return
  (true, "reproduced: ...") or (false, "no ... on re-probe").

## Safety (non-negotiable)

- Only `c.Get`, `c.GetFull`, `c.GetWithHeaders`, `c.GetNoRedirect`,
  `c.GetNoRedirectWithHeaders` for GET; `c.PostJSON(url, body, true)`
  ONLY for mass-assignment and ONLY on own test-account endpoints
  with the approval flag already passed by hunt (check
  `scope.MethodAllowed("POST")` first — if false, skip with a note).
- Never send a request to a host outside scope — the client enforces
  it, but do not try to work around it.
- Never write secrets, full tokens, or full key material into a
  candidate Proof — pattern + location + first/last 4 chars only.
- Never load a command-injection payload list; never execute a
  command; never flood; never upload a crafted file without the
  approval path (upload/zip-slip are identify-only).
- Pure detectors (functions over bodies/headers) must be unit
  testable without network. Every module needs: table tests for the
  detector (hit + miss + baseline-contains-signal cases) and one
  httptest Run test (fake server returning a seeded hit AND a clean
  route — assert hit found, clean route not flagged). For the
  httptest client pattern, see `modules/pack/pack_test.go` (scope
  target = test server host, `core.NewClient(scope)`).

## Build check (run before you finish)

```
export PATH=$PATH:~/workspace/go/bin
gofmt -l modules/bugclasses/<slug>/
go vet ./modules/bugclasses/<slug>/...
go test ./modules/bugclasses/<slug>/...
```

Do NOT run `go build ./...` from the repo root while the auto-mode
agent is working — build only your own packages. Do NOT touch
registry.go (the coordinator fills it at wiring time).
