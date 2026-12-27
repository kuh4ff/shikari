# Changelog

All notable changes to SHIKARI are recorded here. Versions are semantic
(`MAJOR.MINOR.PATCH`); the minor number tracks the internal build number
(build new117 ships as 0.117.0). Entries state what was verified, and say so
when something is not yet proven.

## [0.162.30] - 2026-12-27

NEXT33, cumulative on v0.162.29 (nothing dropped; every earlier
fix carries forward). Lease honesty hardened again: new
fake-cover trap family closed (rate/delay/multiplier suffixes,
negation and speed synonyms, pacing-parallelism round 5,
code-load concat/camel/digit forms, daemon/watch/loop forms,
host-widening bare values, abbreviation round 4, colon/plus
pins, count synonyms, env code-load, and host-list truncation
refused on 500+ host overflow); uncovered stays honest 40/443,
honest cover 0, no gate unlocked. Tools: specific-signal
applicability stays 128/152, generic-only 24 census-pinned
(no title-guess moves); one correctness fix - cloudlist.f1
lost a wrong own-account auth gate that made the flow
unselectable even with a provider key; keys gate stays sacred
(test-pinned). Hunt: 204/empty-body IDOR verdict honesty -
empty baseline now uses cross+guest differential, cross empty
success is named uncertain-empty-body with reason (status alone
is never a leak, never a candidate), marker oracle stays
inside the two-signal gate, uncertain rows are named with
reasons in the report. Lab-seeded: approve-on leaked 1
distinct, uncertain 3 distinct method+URL, write without
approve ran 0, literal {id} probes 0. Registry 274 (122
hunters + 152 tools), flows 443, approve 135 / manual 38,
external ran 28/152 in lab hunt (not inflated). Exploit and
share-write without approval ran 0 (tested). Real-target auth,
whole-catalog one-hunt, Windows fresh-machine proof still
unproven. Payable 0.

## [0.162.29] - 2026-12-27

NEXT32 + Human16228 fix wave, cumulative on v0.162.28 (nothing
dropped; every earlier fix carries forward). Human real test of
v0.162.28 found 16 distinct fails; all 16 fixed with regression
tests: authenticated-proxy downloads (ALL_PROXY/NO_PROXY/CA
aliases, 407 named, credentials redacted), pip installs show
stage/heartbeat/named failure instead of a blank screen, core-six
per-tool registration + install-state persistence + partial
resume, install.sh/install.ps1 fail fast on unresolvable version
(no garbage URL), doctor/dashboard disk truth on fresh HOME,
--help encoding fixed, GitHub 403 rate-limit named as rate-limit
(not offline), Chrome auto-detect incl. Playwright/Puppeteer
caches, palette [settings] chip keyboard-reachable, typed target
kept on confirm-No, core-six install progress panel visible from
first frame, live-screen q detach immediate, invalid keys named
on picker screens, welcome checking frame immediate, IDOR
identity-death hash-domain root fix (captured-arm candidates now
confirm with live identity + guest-denied), explicit http/https
scheme preserved end to end. NEXT32: lease fake-cover trap family
closed (uncovered stays honest 40/443), specific-signal tool
applicability 125 -> 128/152 (generic-only 27 -> 24), IDOR POST
templates gated behind --approve idor-write (DELETE refused by
design), share-link cookie/query replay + edit/settings surface.
Registry 274 (122 hunters + 152 tools), flows 443, approve 135 /
manual 38. Exploit/share-write without approval ran 0 (tested).
Lab-seeded proof only; real-target auth, whole-catalog one-hunt,
Windows fresh-machine proof still unproven. Payable 0.

Note: entries for 0.126.0-0.162.28 were not recorded here at the
time (record lived in per-wave NEXT reports); backfilled summary:
0.162.7-0.162.16 install/PATH/consent/OAST/auth foundations,
0.162.19-0.162.21 TUI consent + stale-state fixes, 0.162.23
NEXT8-17 merge (human input 172/172), 0.162.24 NEXT18-22
(403/403 human checks, OAST/CA/auth proof), 0.162.25 self-update
+ doctor honesty, 0.162.26 update popup (Update now/Later/Skip,
checksum + rollback), 0.162.28 NEXT27+29+30+31 (NOT PROBED
preflight, IDOR own-id harvest, share-link hunter 122nd hunter,
applicability 77 -> 125/152). Versions 0.162.17/18/20/22/27 were
never published; their work shipped inside the next release.

## [0.125.0] - 2026-12-16

Wave9 Phase 1: external tools feed bug-finding, proven by funnel
counts. Typed asset store (assets.json/funnel.json) with per-tool
provenance and distinct counts; union enum (subfinder+amass+
assetfinder) and union crawl/archive (katana+gau+waybackurls, DAG
+ discover); live in-scope subdomains (wildcard scope) become
crawl bases/hunt surface; host-aware inventory dedup; graveyard
wiring (uncover/asnmap/cloudlist/mapcidr/tlsx/unfurl/s3scanner/
dirsearch/gf/qsreplace outputs parsed, merged, routed; public S3
bucket and TLS cert issue become candidates; dangling CNAME from
dnsx becomes takeover candidate); httpx tech/title and dnsx CNAME
preserved and routed to hunter queues; nmap -sV -oX service
product/version/CPE; subprocess rate budgets capped to scope
(naabu -rate, katana/httpx/dnsx -rl, ffuf -rate, dirsearch
--max-rate); ffuf in discover-deep; nuclei targets roots plus
discovered endpoints; dalfox validates on verified/h16
cross-confirm, reflection alone still rejects; TUI/CLI funnel
in->parsed->deduped->in-scope->routed->hunted with orphan rate,
dead-end tools labelled WARN/manual, never green. Lab loopback
proof: planted bug on tool-discovered surface only, 0 FP controls.
Live real-bug acceptance remains unproven.

## [0.124.0] - 2026-12-16

Wave8: IDOR sessions leave setup (8 gates, no sessions step) and
move to the target flow - after a target is picked, test-a then
test-b (required, distinct accounts) then optional test-c /
test-admin are offered by name; skipping states the consequence
and never blocks. Sessions are keyed by (target, role), seeded
per target from a durable vault, written through, and identical
cookies across roles are a hard FAIL. P0 fixes: report bundle
redaction scan no longer flags its own placeholders and bundle
failure exits nonzero; --approve payloads now confirms payloads
capability gate cards non-interactively, so deep SSRF probes run
in scripted hunts (without it the gate still fail-closed denies).
External-tool tail: single-module hunts skip it unless --external,
with heartbeat, deadline, checkpoints and incremental
candidates.json merges. Validate: target-unreachable /
baseline-fetch failures are needs-review, not rejected. Frontend:
COLUMNS/LINES frame sizing, no line overflow, NO_COLOR means no
ANSI at all, hunter matrix distinct counts with showing-range,
tui results command exists. Graph never falls back to a stale
home graph; report --dir keeps its bundle under the run dir
unless Downloads is explicit; tools status is read-only by
default (--repair explicit) with consistent count labels.
Lab proof (loopback planted fixture): 7 distinct candidates,
7/7 confirmed including SSRF and IDOR test-a/test-b, safe
controls 0, canaries 0, bundle hashes verified.

## [0.123.0] - 2026-12-15

Shipped to the local dist (SHA-256
3D1106B73159241351834D56C4BD911DC3E3FDD03E05DAEBC4E3E7C530E2ACA3,
31,692,800 bytes, file version 0.123.0.0). Animated TUI + setup
wizard screen, findings detail/timeline/hunter matrix/theme
switcher, rules-compliant IP resolver (DoH, wildcard-DNS filter,
IP pinning). Full suite 112 ok / 0 FAIL.

## [0.122.0] - 2026-12-15

Shipped to the local dist (SHA-256 FAB89A06AD5C90AB8E8D2B52D734DA99922168C154FC949293A07CC0B2917BDC, 30,595,584 bytes, file version 0.122.0.0; new121 kept as shikari.exe.bak-new121). Readiness dashboard + global per-host rate limiter (429 backoff/breaker, jitter-smoothed cap, cache/budget opt-in) + TUI colours/human stream + 14 brainstorm lanes. Full suite: 112 ok / 0 FAIL / 3 no-test (1222s), vet clean.

## [0.121.0] - 2026-12-15

Shipped to the local dist (SHA-256
`558120AB3FD84B66499B2DF7DE3D979395B8A0A5639694AADBE889B92C633BE4`,
30,356,992 bytes, file version 0.121.0.0; new120 kept as
`shikari.exe.bak-new120`). Report bundle wave. Full suite on the
shipped tree: 112 packages ok / 0 fail / 3 no-test-files (976s).

### Added
- Report bundle: every hunt/report saves
  `Downloads/SHIKARI/<target>-<runid>-<timestamp>/` with
  main-report.pdf, logs.pdf, how-it-worked.pdf (hunter scorecard,
  skipped/blocked reason + fix), self-contained index.html,
  findings.json, findings.sarif, manifest.json and SHA256SUMS.
  One redacted deterministic model feeds every renderer; counts
  are asserted across formats; secret canary scan gates the
  bundle; AI narrative is labelled and verification-gated, AI OFF
  is a complete deterministic report. `shikari report --dir <run>`
  regenerates; bundle failure is a WARN, never a hunt failure.
  PDF is a stdlib writer behind a Renderer interface (maroto v2
  deferred until its dependency/licence audit can run online).
- TUI `:report` opens the latest bundle folder.

## [0.120.0] - 2026-12-15

Shipped to the local dist (SHA-256
`2AAE5AF4023C3C230D5F52E2C6E06764DA20C6E865FC9DAE393F68900502115D`,
27,372,032 bytes, file version 0.120.0.0; new119 kept as
`shikari.exe.bak-new119`). Wave4 integration: OAST auto-restart +
correlation pipeline, AI plan-diff queue, TUI redesign, IDOR
multi-account swap engine, keys panel. Full suite: 112 ok / 0
fail / 3 no-test-files (916s) after fixing nested-help scope and
the bxss unchecked-channel wait. Managed OAST auto-restart was
proved live on the operator laptop (kill managed client, bare
`shikari` revives it with a new URL, doctor callback PASS).

## [0.119.0] - 2026-12-15

Shipped to the local dist (SHA-256
`E0CE62973010A02B136B0EF3F81D4F11D20BCA812F16B15FFBFA54F8E8805A87`,
27,171,328 bytes, file version 0.119.0.0; new118 kept as
`shikari.exe.bak-new118`). Setup wizard + CA lifecycle + doctor
live signals on top of new118, integrated and verified as one
tree. Full suite on the shipped tree (`go test -timeout 60m ./...`):
112 packages ok / 0 fail / 3 no-test-files (891s; root package
775.407s). Hunters: 121 (60 H + 46 BC + 15 PSW). Catalog: 253
tools (119 windows-capable + 134 linux-only). Commands: 36
top-level.

### Added
- `shikari setup`: guided wizard (target/scope, Chrome, CA trust,
  sessions, OAST, keys, AI, WSL, tools), each step skippable with
  the consequence stated, each ending PASS/WARN/FAIL with the exact
  issue + fix; state persists in `config/setup-state.json`.
- `shikari ca status|install|remove`: intercept CA trust lifecycle
  in CurrentUser Root (explicit confirm, subject/thumbprint shown,
  undo documented; session-0/SSH install refuses honestly).
- Doctor `--probe` is wizard-parity: Chrome local browse, proxy
  MITM live test, OAST callback observed in the interactions log
  (PASS only on an observed callback; unobservable is WARN, never
  a false FAIL).

### Fixed
- External tool runners are pipe-bounded (`cmd.WaitDelay`): a
  grandchild holding stdout can no longer hang a runner past its
  timeout. MSF summaries are written on every skip path; Shodan /
  Censys key gates run before DNS.
- Proxy/browser/detect recording flushes per record, so a killed
  proxy no longer loses captured rows; proxy summary snapshots
  refresh while running.
- Root test package is hermetic by default (TestMain tool
  isolation + fake gf): full hunts in tests no longer run the
  operator's real afrog/nuclei/dalfox, which had pushed the
  package past the 60m suite timeout.

### Known honest limits
- Luna AI is OFF (gateway DNS dead) until a fresh relay URL is
  configured; deterministic fallback runs. Doctor reports this as
  its single FAIL on this machine.
- CA is not yet trusted in CurrentUser Root; `shikari ca install`
  in an interactive terminal is the operator's click. The local
  CA has no CRL/OCSP endpoint, so curl.exe/schannel may report an
  untrusted root even with `--cacert`; verify with
  `--ssl-revoke-best-effort`.

## [0.118.0] - 2026-12-15

Shipped to the local dist (SHA-256
`29FCD089C64ABC5528EDC27C98FA68504894FD47945544406D57C4E3663AFF36`,
26,926,592 bytes, file version 0.118.0.0; new117 kept as backup).
Professional sweep on top of new117 (TUI/first-run/doctor, hunt
pipeline quality, catalog/ACL, robustness/docs/install), integrated
and verified as one tree. Full suite on the shipped tree:
112 packages ok / 0 fail / 3 no-test-files. Hunters: 121
(60 H + 46 BC + 15 PSW). Catalog: 253 tools (119 windows-capable +
134 linux-only). Commands: 35 top-level.

### Added
- `shikari doctor [--probe]`: one honest health screen (version,
  home + where it resolved from, scope parse, keys count only,
  tools present/missing/linux-only, WSL, AI, disk, PATH). WARNs
  carry the exact fix; FAIL (exit 1) only for broken config,
  unwritable home or corrupt keys. Changes nothing; no network
  unless `--probe`.
- `shikari setup [--target <your-host>]`: guided, skippable,
  idempotent first run. Creates the home layout, writes scope only
  when none exists, never overwrites.
- Data-home resolution: `--home` > `$SHIKARI_HOME` (respected even
  when empty/fresh) > existing detected home > OS config dir for
  home-oriented commands. A fresh empty home no longer falls
  through to another install's sessions or AI config.
- Concurrent hunts in one run directory are refused via an OS file
  lock instead of interleaving writes; a crashed hunt leaves no
  stale lock.

### Fixed
- AI OFF line no longer leaks the raw gateway/tunnel hostname or
  DNS error; transport failures are classified (DNS / refused /
  timeout / TLS / HTTP status).
- No personal defaults ship: `init` requires your own `--target`,
  no default HackerOne username is written or assumed, report
  metadata carries no personal site, TUI own-sites come from env.
- Hunt pipeline: twin seeding no longer pollutes a loopback
  target's inventory from a foreign local port; candidates and
  findings are deduplicated (distinct counts, not row counts);
  a candidate about an out-of-scope host can never confirm and is
  recorded scope-blocked naming the host; public-endpoint IDOR
  false positives are rejected by guest control; payload stats
  count deep probes; external tools respect the 5 req/sec scope
  cap (nuclei rate limit; dalfox 1 worker + 200 ms delay, stopping
  at the first finding per URL so the cap cannot time the scan out
  and lose it).
- Report format: distinct counts with the dedup rule stated,
  finding IDs as headings, evidence paths, honest steps, internal
  labels stripped, HTML fully escaped with URL/severity/evidence.
- Catalog corrected (253 = 119 windows-capable + 134 linux-only);
  a stale loose catalog copy now warns instead of silently
  disagreeing with the embedded one. Installer recipes fixed
  (github-release archives, pip launcher, go binary rename,
  repair/manifest honesty); missing-tool guidance names the exact
  install command.
- Windows ACLs: CA private key, sessions and scope/AI config are
  owner-only instead of broad-inherited (Unix modes do not apply
  on Windows).
- TUI: a phase no longer shows done merely for starting; a running
  session cannot be deleted and delete failures are shown; `?`
  help overlay; resize windowing.
- `candidates.json` writes are atomic (temp + sync + rename), so a
  reader or a Ctrl+C never sees a torn file. WSL probes are
  time-bounded. `install.ps1` uninstall validates its guard before
  touching PATH and rolls back on a failed proof.
- Professional docs and distribution files at the repo root
  (README, this changelog, SECURITY, install scripts, GoReleaser
  config, winget/scoop/homebrew manifests). Nothing published yet:
  repository, license and signing decisions are still the owner's.

## [0.117.0] - 2026-12-15

Shipped to the local dist (SHA-256
`FB4B34AF9DADC1A0A2C164B4F6559252B924627062DCC5673A4F72E60655581F`,
26,835,968 bytes, file version 0.117.0.0; new116 kept as backup).
Wave-2 hardening on top of new116. Full suite on the shipped tree:
111 packages ok / 0 fail / 2 no-test-files. Hunters: 121
(60 H + 46 BC + 15 PSW). Catalog: 253 tools. Commands: 33 top-level.
Bare `shikari` (no command) opens the TUI session screen, and the
dist directory is on the user PATH, so `shikari` works from any
terminal. Home resolution finds the install home from an unrelated
working directory.

### Fixed
- Nested `--help` no longer executes the operation. Previously forms such as
  `db purge-labelled --help`, `tools repair --help`, `twin serve --help`,
  `auth test --help` and `keys fix-perms --help` ran the command instead of
  printing help. Help is now intercepted at dispatch for every group command
  (54 help forms covered, 23 non-help forms proven preserved, including
  `--help` used as a flag value), with a binary side-effect proof (42/42).
- `keys.yaml` is now really owner-only on Windows. The permission fix was
  previously a no-op on Windows while claiming success, and the store
  inherited a broad ACL. Saving now protects the file before it lands,
  loading warns when permissions are broad, and `keys fix-perms` applies and
  verifies an owner-only ACL. Applied to the live store and verified.
- `truth` no longer hangs when run from the install/home directory (it walked
  binaries, sessions and runs; now source trees only: >120 s -> ~1 s), and it
  now exits nonzero when its checks fail instead of always exiting 0.
  Detector false positives from Windows path separators are fixed. Note:
  five real payload-provenance references remain flagged by design pending a
  policy decision, so `truth` in the source tree currently exits 1 honestly,
  and `update` self-verify will refuse/roll back until that is resolved.
- `ai --off` now reports the real config state instead of claiming
  `enabled: false` whenever a config file exists; the AI plan gate parses
  the same real state.
- Help honesty: previously hidden subcommands (`auth identify`,
  `tools repair`, `tools pipelines`, `db purge-labelled`, `ai status`,
  `ai correlate`, `tui new`) are listed in global help; bare group commands
  uniformly print help and exit 0; `help <unknown>` and `<unknown> --help`
  now say "unknown command" and exit 2.

### Added
- Bare `shikari` opens the TUI session screen (previously usage +
  exit 2), with home resolution so config, keys and scope are found
  from any working directory; a working directory that already has
  its own `config/scope.yaml` is always respected.
- Real version stamping. Release builds stamp version, commit and build date
  via linker flags and carry a matching Windows file version (0.117.0.0);
  `shikari version` prints all three plus the hunter census. The user-agent
  string is single-sourced from the stamped version. Unstamped source builds
  still honestly identify as development builds. `update` rebuilds now stamp
  the new binary the same way.

### Known limitations (unchanged, stated plainly)
- Live-target acceptance (real bugs on an authorised live target with two
  test-account sessions) is not yet proven; local-lab and loopback proofs
  pass. This is an evidence gap, not a claim.
- The optional AI relay endpoint is offline; AI reports OFF and the
  deterministic fallback runs. Reviving it needs a live relay URL.
- On Windows without a WSL distro, the 137 linux-only catalog tools cannot
  run (127 of them have no native Windows binary on PATH); SHIKARI warns per
  tool with the fix. The WSL platform itself is intact; reinstalling a
  distro is the owner's decision.

## [new116] - 2026-12-15

Shipped to the local dist (SHA-256
`34D0BD4336B645C88113221B573450DD2B4867918A160917EE7E453D12F6BC00`,
36,456,448 bytes; previous build kept as backup). Hunters: 121
(60 H + 46 BC + 15 PSW). Catalog: 253 tools.

### Fixed
- Tool installer: pip console-script entry points now win over
  `python -m` and file-mode launchers (declared `entry_points.txt` parsed
  safely, identifier-whitelisted); per-method install timeouts (Go installs
  get 15 minutes instead of a blanket 180 s); install output captured via
  file so a grandchild holding the pipe cannot hang the installer.
- `tools status` probe: a timed-out probe gets one longer retry and is
  reported as "may be slow", never pruned as broken on a timeout alone.
  First live status run merged jaeles/jsluice/jsleak/ghauri into the
  manifest (58 -> 61 distinct) and correctly pruned one genuinely broken
  tool; catalog totals verified: 253 = 51 installed + 64 missing +
  1 broken + 137 linux-only.
- Race hunter test fixture synchronisation (full-suite-only flake) and TUI
  golden-test normalisation (temp-path width/wrap); a production clock bug
  where key expiry ignored the injected time. Golden file itself unchanged.
- afrog runner: an exit-0 run with no report file now synthesises an empty
  result instead of failing, and a stale report can no longer be counted as
  fresh findings.
- Repair budget raised so a cold Go install inside status/repair is not
  strangled (6 -> 20 minutes, per-tool caps respected).

### Added
- jaeles, jsluice and jsleak built with CGO enabled via a portable 64-bit
  GCC (no admin, no system PATH change); jaeles database initialised;
  installer now detects and wires a verified 64-bit compiler so CGO tools do
  not regress to a 32-bit toolchain.
- Cookie-leak rig re-proven locally (loopback echo rig: 1 extracted,
  1 tested, 1 leaked; counts only).

### Verified
- Targeted suites for every touched package green; `go vet` clean; local
  browse gates green (loopback, plus read-only example.com and authorised
  target navigation, scope file byte-identical before/after).
- Full suite: 109 packages ok, 2 failures, both diagnosed test-only
  (missing WSL distro in the environment; a load-sensitive timing threshold)
  and fixed; the full suite was not re-run end-to-end after those test-only
  fixes, and that is stated rather than smoothed over.

## [new115] - 2026-12-05 (baseline for this changelog)

Previous shipped build (SHA-256
`E39B7696A6061B88F7DCE723EED6ACF9883C5509D58181E2152DD348E96651B1`),
kept as the rollback backup for new116. Hunters: 121. Catalog: 253 tools.
Known at the time: jaeles broken (CGO disabled), jsluice/jsleak missing,
installer pip-entry and timeout defects, two failing test packages, AI relay
online then (offline by 15 Dec). All addressed or honestly re-stated above.
