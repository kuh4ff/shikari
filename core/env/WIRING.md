# core/env — wiring & integration notes

## What was built (2026-11-22, VM only, laptop untouched)

New package `core/env/` — auto environment setup for SHIKARI.
No existing file was edited: `main.go` untouched, `./shikari` never
rebuilt, `core/store/` untouched, `hunt`/`auto` untouched.

| File | What it is |
|---|---|
| `core/env/env.go` | `Requirement` / `EnvSpec` types + the spec tables: all **46 BC classes** (slugs/names/CWEs/modes copied from each hunter's `Meta()` in `modules/bugclasses/registry.go`), all **60 H hunters** (canonical names from `plan/04-TEST-ENGINE.md` §2), plus the five A05 injection classes (`sqli`/`ssti`/`ldap`/`nosql`/`ssi` — plan/47) — **111 specs**. `ByKey` (slug, BC id, or H id), `ValidateSpecs()` (now also rejects an unknown payload loader key), twin-route table (26 routes from `twin/twin.go`). |
| `core/env/provision.go` | `Provisioner` + `Readiness()` + `SkipError` + twin seeding. Scope guard first (scope loaded, `destructive_tests` OFF, rate ≤ 5/sec), then per-requirement provisioning in spec order. |
| `core/env/env_test.go` | 10 unit tests (see below). |
| `cmd_env.go` (repo root, package main) | `shikari env list` / `shikari env setup <class>` handlers (`cmdEnv`). Defines only `cmdEnv`; it does **not** wire itself into `main.go`. |

### Requirement kinds

`payload-set` (vendored PayloadsAllTheThings, safe-only via
`core/payloads`), `twin-route` (seeded only when the target IS the
twin), `session` (role in `config/sessions.json`, 0600, twin aliases
`test-a`↔`usera` / `test-b`↔`userb`), `external-tool` (binary on
`PATH`), `config-file` (e.g. `sbom.json`, `config/race-targets.json`),
`oast` (user's OWN collaborator), `approval` (hunt-time flag —
recorded, never blocks readiness), `identification-only`.

### Explicitly covered (per task)

- **SSRF (H07):** `oast` requirement only. Marker goes to the user's
  own collaborator (`SHIKARI_OAST_URL` or `config/oast.yaml`);
  loopback / RFC-1918 / `169.254.169.254` / `metadata.google.internal`
  are refused. No payload set (SSRF is an excluded category).
- **GraphQL (H06):** introspection probe, `approval("graphql")` —
  no schema fetched without `--approve graphql`.
- **WebSockets (H11):** identification-only, detection-only
  handshake (plan/25: one close frame after a 101, token param only).
- **Race (H08):** `config/race-targets.json` + session `usera` +
  `approval("race")`; timing harness, fixed small burst, test
  accounts only.
- **Upload (BC40):** identification-only + file-type matrix from
  inventory/config; **no file is ever uploaded**.
- **JWT (H09):** session `usera`; alg-confusion safe probes only
  (decode read-only, `alg=none` flagged not proved, no forged-token
  submission, no weak-secret brute force).
- **OAuth/SAML (H15/BC36):** redirect/PKCE/code-reuse surface from
  flow endpoints; SAML is config checks only, no crafted assertions,
  no live IdP traffic.
- **CVE (BC07/H18):** `sbom.json` fingerprint only, embedded curated
  CVE table; no exploit code (CVE Exploits is an excluded category).
- **Command Injection (BC09):** identification + safe probe ONLY —
  no command execution, no command-injection payload lists (banned;
  `ValidateSpecs` + the provisioner both refuse an excluded payload
  set even if a spec ever named one).
- **DoS (BC13):** identification-only, config/headers only — never
  flood, never volume, never timing.

### Skip semantics

`Provision` returns `(*ProvisionResult, error)`. When the environment
cannot be set up, the error is a `*SkipError` whose message is
exactly `skipped — environment missing: <reason> (class <key>)`, and
the result carries `Skipped=true, Ready=false, Reason=<reason>`.
Never silently skipped, never faked as ready. `Readiness(key)` is the
side-effect-free version (no payload loaded, no route seeded, nothing
written) returning `ready | needs session | needs tool | needs config
| needs payloads | identification-only | unknown class` + reason.

### Twin seeding

On a twin target (`scope.Target == 127.0.0.1`), a missing twin route
is appended to the run dir's `inventory.json` (GET, `127.0.0.1:port`,
`Source: "twin"`); an already-present route is left alone (no
duplicates — tested). On a live target the route is recorded as
"not applicable — hunter probes the real inventory" and nothing is
seeded. A twin run dir without `inventory.json` is a skip
("twin inventory missing — run `shikari twin setup` first").

## Test results

```
$ go build ./core/env/...        # ok
$ go vet ./core/env/...          # ok
$ go test ./core/env/... -count=1 -v
  TestTableCompleteness               PASS (46 BC + 60 H + 5 injection = 111; every registered bugclasses hunter has a spec by slug and BC id)
  TestEverySpecHasRequirements        PASS
  TestBannedClassesNeverCarryPayloadSets PASS (BC09/BC13 carry no payload set; H07 is OAST-gated, no payload set)
  TestReadinessStates                 PASS (ready / needs session / needs tool / identification-only / needs config / needs payloads / unknown)
  TestProvisionerSkipReasons          PASS (no scope, destructive scope, rate > 5/sec, missing session, missing vendor, unknown class, SSRF without collaborator, SSRF with internal collaborator — all structured SkipErrors)
  TestProvisionLoadsPayloads          PASS (H16 loads via the real loader; counts only, no payload text recorded)
  TestTwinSeeding                     PASS (route appended loopback-only; second provision adds no duplicate; live target seeds nothing; twin without inventory skips)
  TestCannotSetUpSkippedWithReason    PASS (readiness reason == provision skip reason; result JSON carries no session material)
  TestReadinessAllCoversEverySpec     PASS
  TestIsInternalHost                  PASS
  ok shikari/core/env 0.142s — 10/10 pass
```

Note: one `go vet` run during the build transiently failed on
`modules/bugclasses/http-parameter-pollution` (parallel agent
mid-save, `strings` import momentarily absent); re-run passed —
that file is not owned by this task and was not touched.

## main.go wiring — exact snippet for the integration step

`main.go` has **no** command-dispatch map and no `init()` hook: it
is a plain `switch cmd` in `main()` plus the `usage()` text and the
`commandHelp` map. So `cmd_env.go` cannot self-register; apply these
three edits (all in `main.go`):

**1. Dispatch — in `main()`, after the `case "auto":` block:**

```go
	case "env":
		err = cmdEnv(args)
```

**2. Help — in `usage()`, after the `auto` command paragraph:**

```
  env       list | setup <class>
            environment setup for hunters (core/env): list shows
            per-class readiness; setup provisions one class
            (payload set, twin route, session/tool/config checks)
            and reports "skipped — environment missing: <reason>"
            when it cannot be set up
```

**3. Per-command help — add one entry to the `commandHelp` map:**

```go
	"env": `Usage: shikari env list | shikari env setup <class>

Environment setup for hunters (core/env).
  env list            readiness for every class (46 bug classes +
                      60 hunters + sqli/ssti).
  env setup <class>   provision one class (BC slug, BC id, H id,
                      or sqli/ssti): loads its payload set, seeds
                      its twin route (twin only), checks its session
                      / tool / config file. Prints what was loaded /
                      seeded / checked; reports "skipped —
                      environment missing: <reason>" when it cannot
                      be set up.
Scope guard respected; twin routes are seeded only on 127.0.0.1.
`,
```

`cmd_env.go` was syntax-checked with `gofmt -e` only — the main
package was deliberately **not** compiled here (another agent owns
`main.go` / the `./shikari` rebuild). The integration step must run
`go build ./...` (or at least `go vet .`) after applying the snippet
and confirm `shikari env list` and `shikari env setup H07` behave.

## Hook hunt/auto into auto-provisioning — patch description

Do **not** edit `hunt`/`auto` files in this task (parallel agent owns
nearby code). The integration step should apply this patch:

**Single hook point: `cmdHunt` in `main.go`** (covers `hunt`,
`resume`, and `auto`, since `auto`'s phase 4 calls `cmdHunt`).
Inside the `for _, m := range mods` loop, before the `switch mod`
dispatch, insert:

```go
		// env auto-provisioning (core/env): a module whose
		// environment cannot be set up is skipped with its
		// reason — never run, never faked.
		prov := env.NewProvisioner(".", payloads.DefaultVendorRoot, s, s.Target == "127.0.0.1", 0)
		if _, err := prov.Provision(moduleEnvKey(mod)); err != nil {
			fmt.Printf("hunt: %s skipped — environment missing: %s\n", mod, err)
			_ = ckpt.Skipped("hunt", mod, err.Error())
			continue
		}
```

with a small `moduleEnvKey(mod string) (string, bool)` helper mapping
hunt module names to env keys, returning `false` for modules with no
env dependency (those run exactly as before): `"a01"`→`"H01"`,
`"h06"`→`"H06"`, `"h08"`→`"H08"`, `"h02"`→`"H02"`,
`"h05"`→`"H05"`, `"h16_clientside"`→`"H16"`, a single BC slug →
itself, `"bugclasses"`→ provision **each** BC slug and run only the
ready ones. `a05`, `pack-live`, `pack-inventory`, `ai-pack` have no
env dependency and are exempt (no provisioning call).

**Mapping rule for the integrator:** only modules with a real env
dependency get provisioned. Purely passive modules (`a05` header
check, `h02` without katana, `pack-*`, `ai-pack`) should map to
their identification-only spec or be exempted — provisioning them
must never newly skip a module that used to run. The safe default:
provision `a01` (H01, needs 2 sessions — already the existing
behaviour: replay is skipped without sessions), `h06` (H06,
approval is recorded, never blocks), `h08` (H08, needs
`config/race-targets.json` + session — already the existing skip
conditions), `bugclasses` (per-slug), and payload mode (the payload
sets — vendor presence is already checked by `RunPayloadProbe`).
Everything else stays as-is.

**On skip:** print the `SkipError`, record
`ckpt.Skipped("hunt", mod, reason)` (skipped ≠ done, so a later
`--resume` re-evaluates it — same semantics as the existing
approval/input skips), and `continue` to the next module. The hunt
must still write `candidates.json` (possibly empty) and report the
skip count. `auto` needs no separate change: it calls `cmdHunt`,
so per-target skips surface in the auto run exactly like the
existing "h06 introspection skipped" lines; the integrator may
additionally copy each skip reason into `autoResult.Reason` when a
whole target's hunt provisions nothing — optional, not required.

**What the integration step still must do:**

1. Apply the 3 main.go edits above; `go build ./...`; verify
   `shikari env list`, `shikari env setup cors-misconfiguration`
   (twin dir), `shikari env setup H07` (skip without collaborator).
2. Apply the `cmdHunt` hook patch (mapping rule above); verify a
   hunt with no sessions still skips `a01` replay exactly as before
   (now via env, same message shape) and that no previously-running
   passive module newly skips.
3. Decide the `bugclasses` fan-out: provision per slug and run only
   ready slugs (recommended), or provision the whole `bugclasses`
   module as one unit (simpler; a single missing session would skip
   all 46 — not recommended).
4. Nothing in `core/env` needs changing for any of the above.

## Safety (non-negotiable, enforced in code)

- Scope guard, `--safe`, 5 req/sec, destructive OFF — enforced in
  `Provisioner.checkScope` before any provisioning.
- Safe-only payloads: only loader-mapped sets are loaded, through
  `core/payloads` (name + content denylist); payload text is never
  written to disk, logs, or reports (counts + set names only).
- Banned, structurally: command-injection payload lists, DoS
  flooding, SSRF to internal/metadata hosts, uploads, excluded
  payload categories (`ValidateSpecs` + provisioner refusal).
- No secrets: sessions are read via `core.LoadSessions` (0600) and
  never logged; the OAST URL is recorded as host only.
