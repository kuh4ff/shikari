# ALLRUN next-lease lane — 25 Dec 2026

## Verdict

Lease-uncovered **84 → 82 distinct** (denominator 443 distinct seeded flows, deduped).
Sirf 2 naye cover, dono upstream-proof ke saath; baaki 82 named hi rahe —
concurrency/timeout/screenshot-delay ko rate nahi banaya, koi fake lease nahi.
Argv-defect teeno fix/named: titus f2 ab sach me validate karta hai,
jwt_tool token argv se bahar, trufflehog verify named.
Gate/approve/manual/scope bilkul untouched: approve-required 135 aur
manual 38 har scenario me pehle jitne hi. Full suite nahi chalayi
(merge lane chalegi), publish nahi, laptop untouched.

## Naye lease cover (2 distinct)

1. **graphw00f.f1-engine-fingerprint** — few-shot rate=1.
   Proof: upstream `dolevf/graphw00f` main.py/helpers.py/lib.py (25 Dec padha):
   `-d` detect bina `-f` ke fixed `possible_graphql_paths()` list (22 paths)
   par sequential loop, pehle GraphQL endpoint par exit; har check =
   POST+GET (2 request). Worst case 22×2 = **44 sequential request**,
   seeded ceiling maxRequests=50 ke andar. Derivation refuse karti hai:
   `-f/--fingerprint` (~37 engine check, count proven nahi),
   `-w/--wordlist` (operator-sized), missing `-d`, do `-t`, dusra URL token.
   Ye wafw00f/graphql-cop precedent jaisi bounded-count target-load
   accounting hai, pacing ka daava nahi — 44 request fast server par
   1 req/sec se tez ja sakte hain, ye report me saaf likha hai.
2. **xnlinkfinder.f2-auto-crawl-depth1** — asal rate flag.
   Argv pehle file-input tha (`-i staged/input.txt`), host underivable.
   Flow ka title hi "crawl depth 1" hai, isliye argv upstream shape par
   redesign: `xnLinkFinder -i {base_url} -d 1 -rl 2 -p 1 -sf {domain} -o {output_file} -ow`.
   Proof: xnLinkFinder v8.2 README usage table — `-rl/--rate-limit`
   maximum requests per second, `-sf/--scope-filter` URL input par
   mandatory, `-d` depth default 1, `-p` processes default 25 (pin 1,
   parallelism clamp me bhi add). Host asal argv URL se, `-rl` existing
   lease derivation + grant-rewrite se guzarta hai. f1 offline local-dir
   argv bilkul unchanged (alag `local` variant invocation).

## Argv-defect fix (3)

- **titus.f2-approve-validate**: pehle f1 jaisa hi argv tha, validate
  hota hi nahi tha. Ab alag validate-phase invocation:
  `titus scan {input_file} --format json --validate --validate-workers 1`.
  Proof: praetorian-inc/titus README — `--validate` detected secrets ko
  source APIs par check karta hai, workers default 4, `--validate-workers`
  se configurable (pin 1). Gate `approve:secret-validation` unchanged,
  bina approval argv build nahi hota (test). f1 offline me validation
  hard-off. **Lease named raha**: validation host third-party provider
  APIs hain, argv se underivable; workers=1 concurrency hai, rate nahi.
- **jwt_tool**: pehle positional `{input_file}` tha — upstream pehla
  argument JWT value khud hai, path string token ban ke decode hoti.
  Redesign: f1 offline audit argv `{token}` → named **secret-input gap**
  (secret env/config channel se, argv/journal me kabhi nahi; woh channel
  banne tak f1 argv build nahi karega — ye honest girawat hai, built -1).
  f2 live playbook: `jwt_tool -r {input_file} -M pb` — proof ticarpi
  README v2.3.0: `-r` request file headers/cookies/POST auto-populate
  karta hai (recommended), token staged own-account request file ke
  andar rehta hai; `-M pb` playbook scan. Gate `approve:exploit`
  unchanged, flags ab verified. **Lease named raha**: host request file
  ke andar hai, argv se underivable; upstream rate-limit feature ka
  exact flag naam proven nahi, invent nahi kiya.
- **trufflehog.verify-secret**: named hi rakha, jaisa order tha.
  Core builder pehle se sahi tha (approve:verify-secret par
  `--no-verification` omit, auto par add). Test add: verify argv me
  `--no-verification` nahi, budget offline nahi, gate unchanged,
  lease derivation refuse (third-party API host underivable).

## Census before/after (443 distinct, deduped)

| Scenario | Built pehle→ab | Lease pehle→ab | Baaki delta |
|---|---|---|---|
| auto-only linux | 211→213 | 54→52 | flags 1→0, secret-input 0→1; approve 135, manual 38, missing 4 same |
| all-approve confirmed linux allowUnverified | 312→313 | 84→82 | secret-input 1; manual 38, missing 8, platform 1 same |
| all-approve confirmed linux verified-only | 307→309 | 83→82 | flags 6→4 (nikto 4 named), secret-input 1 |
| all-approve NOT confirmed linux | 212→213 | 54→52 | approve 135 same, secret-input 1 |
| windows no-WSL | 239→240 | 57→55 | platform 108 same, secret-input 1 |
| windows WSL | 312→313 | 85→83 | secret-input 1 |

Audit dims (all-approve linux): executor-built 313, distinct argv 162
(+1), dup groups/flows 72/223 same, offline-built 72 (−1 jwt f1),
lease-covered-built 242 (+2), binary≠tool 13 (+1 xn f2 built),
builder-built distinct argv 201, dup 98/293.
Tools argv coverage: built 396→395 (core 65, pipeline 330),
verified 390→391, unverified 6→4 (nikto), gaps manual 38 /
missing-input 8 / approve-required 1 (titus f2, synthetic input me
secret-validation approval nahi) / secret-input 1 (jwt f1).
Phase-fallback built 33→31 measured.

Pins measured truth par update hue (`discovery/flowexec_lane2_test.go`,
`tools/flowargv_laneE_test.go`), har delta comment me samjhaya.

## Bache hue 82 lease-uncovered (named, wajah ke saath)

By gate: auto 55, approve:payloads 15, approve:exploit 4,
approve:bruteforce 2, approve:dns 2, approve:cloud-write 1,
approve:network-enum 1, approve:secret-validation 1 (titus f2),
approve:verify-secret 1 (trufflehog).

By tool (distinct): SubOver 2, airixss 3, cdncheck 2, cewl 1,
clairvoyance 1, cloud-enum 2, cloudlist 1, crlfuzz 2, dnsrecon 4,
getJS 2, gowitness 2, gxss 3, hakip2host 2, hakrawler 3, joomscan 4,
jsleak 5, jsubfinder 2, jwt_tool 1 (f2), kxss 3, lbd 3, nextr4y 2,
nosqli 3, s3enum 1, s3scanner 2, shortscan 3, shuffledns 3,
smuggler 1, sslyze 3, subjack 2, subzy 2, testssl 3, titus 1 (f2),
trufflehog 1, urlcrazy 2, zaproxy 5. Kul 82.

Wajah groups (Lane-2 wale hi, is lane me dobara verify):
- Concurrency-only list/stdin scanners: `-t/-c/--threads/--concurrency`
  rate nahi hai; host file/stdin list se underivable. Census stdin
  fiction se host invent karna test se refuse sabit kiya (subjack shape).
- DNS/cloud bulk: dnsrecon std/axfr/srv/brt/zonewalk (sirf
  `--threads/--lifetime` proven), shuffledns `-t` concurrent resolves,
  cloud keyword/bucket host underivable, third-party endpoints.
- Sequential unbounded single-target: joomscan/cewl/testssl/sslyze/
  shortscan/lbd (QUERIES=50×3 method = ~150 request, few-shot nahi)/
  nextr4y (JS asset count target-dependent) — koi proven delay/rate nahi.
- zaproxy 5: Network Rate Limit feature docs me hai, lekin `-config`
  argv ke exact config keys upstream se proven nahi mile; invent nahi kiye.
- Third-party validation/API: titus f2, trufflehog verify, cloudlist.

Rejected fake-flag traps (research me mile, use nahi kiye):
CeWL `--rate-limit` aur joomscan `--delay` sirf skill-marketplace/blog
claims; gowitness `--delay` screenshot delay hai request pacing nahi;
urlcrazy `-n` nocolor hai (`-r` no-resolve semantics badal deta);
sslyze `--slow_connection` numeric bound nahi; testssl env
`USLEEP_*` argv pacing nahi.

Ek implementation trap bhi mila: pipeline invocation phase sirf
discover/hunt/validate valid hai — "offline" phase daalne se poora
`LoadPipelines` fail hokar 258 flows no-builder ho gaye the (census
probe ne pakda, ship nahi hua). Per-flow differentiation variant-token
(`local`/`staged`/`audit`) + validate-phase se ki gayi hai.

## Tests (targeted, -p=2, sab PASS)

- `core`: TestNextLeaseGraphw00f (accept + 7 refuse shape + census-stdin
  fiction refuse + titus/trufflehog/jwt lease refuse + xn `-rl` accept)
- `tools`: TestNextLeaseXnlinkfinderCrawlRate, TestNextLeaseTitusValidate
  (bina approval approve-required), TestNextLeaseJwtToolRedesign
  (secret-input gap), TestNextLeaseTrufflehogVerifyNamed,
  TestFlowArgvPhaseFallbackLaneE, TestPipelinesFlagsVerifiedOrMarked
  (125 verified / 4 unverified invocations), TestSuccLane2*,
  TestFlowArgvCoverageSeed
- `discovery`: TestFlowExecClassifyCounts (6 scenario),
  TestFlowExecAuditDimensions, TestFlowExecSafetyGates

Full suite nahi chalayi — merge lane ka kaam hai, jaisa order tha.

## Changed files

- `src/core/tool_budget_nextlease.go` (naya: graphw00f few-shot)
- `src/core/tool_budget_nextlease_test.go` (naya)
- `src/core/tool_budget.go` (ek hook line)
- `src/tools/pipelines.json` (xnlinkfinder/titus/jwt_tool invocations)
- `src/tools/flowargv.go` (xnlinkfinder `-p` parallelism clamp)
- `src/tools/flowargv_nextlease_test.go` (naya)
- `src/tools/flowargv_succ_lane2_test.go` (jwt_tool named-unverified
  assertion hata, nikto raha)
- `src/tools/flowargv_laneE_test.go` (census pins measured truth)
- `src/discovery/flowexec_lane2_test.go` (census/audit pins measured truth)
- `ALLRUN-NEXT-LEASE.md` (ye report)

Tar: `allrun-next-lease-changed.tar.gz` (upar wali files, src-relative
paths + report).
