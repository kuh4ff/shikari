# Lease next3 lane (LEASE-NEXT3) — 25 Dec 2026

## Verdict

Lease-uncovered **75 → 72 distinct** (denominator 443 distinct seeded
flows, deduped). 3 naye cover, teeno argv + lab/upstream proof ke
saath; baaki 72 named hi rahe. Ek asal fake-lease trap mila aur band
kiya: generic `--delay` pacing rule gowitness ke screenshot-delay ko
bhi pacing padh kar lease bana deta tha agar argv me `--delay` aa
jaye — ab gowitness pacing derivation se explicitly bahar hai.
Census-stdin fiction se cover nahi banaya (stdin-single shapes named
rahe, wajah neeche). Gate/approve/manual/scope bilkul untouched:
approve-required 135 aur manual 38 har scenario me pehle jitne hi.
Full suite nahi chalayi (merge lane chalegi), publish nahi, laptop
untouched.

## Naye lease cover (3 distinct, rate=1 accounting)

Rate=1 target-load accounting hai, pacing ka daava nahi — bounded
sequential probe fast server par 1 req/sec se tez ja sakta hai
(graphw00f precedent).

1. **subzy.f2-verify-mode-re-check** — single-target re-check.
   Naya `verify` variant argv: `subzy run --target {host} --https
   --concurrency 1 --timeout 10 --output {output_file}`. Proof:
   local `bin/subzy run --help` — `--target` comma-separated domains,
   `--targets` file list. Lab (local HTTP server, 25 Dec):
   `--target 127.0.0.1:18099 --concurrency 1` = exactly 1 HTTP
   request, 76 fingerprints local loaded (upstream integrity check
   target ko nahi jaata). Refuse: `--targets` file, comma list,
   dusra `--target`, concurrency >1. f1 list-map shape named rahi —
   candidate list coverage wahi rakhi, sirf verify re-check single
   hua.
2. **jsubfinder.f1-js-file-subdomain-extraction** — single-URL
   extraction. Naya `js` variant argv: `jsubfinder search -u
   {base_url} -t 1 -o {output_file}`. Proof: local `bin/jsubfinder
   search --help` — `-u` Url to check, `-f` file, `-c` crawl, `-g`
   greedy, `-t` threads default 5. Lab (2 script-tag wala local
   page): exactly 1 HTTP request; bina `-c/-g` JS files fetch nahi
   hotin, extraction usi page se hai. Refuse: `-f`, `-c`, `-g`,
   `-s` secrets, dusra `-u`, threads >1. f2 url-list shape named
   rahi.
3. **gowitness.f2-single-url-evidence-shot** — single-URL screenshot.
   Naya `single` variant argv: `gowitness scan single --url
   {base_url} --screenshot-path {output_file} --threads 1`. Proof:
   upstream sensepost/gowitness README quick-start `scan single
   --url`; file/cidr/nmap/nessus list shapes alag subcommands hain.
   Ek Chrome page load hai — subresource count page-dependent hai,
   ye few-shot request count ka daava NAHI hai; rate=1 sirf lease
   accounting hai taaki parallel lanes aggregate cap ke andar rahen
   (ek human page-visit jitna load). Refuse: file/cidr shapes,
   `--port` widening (80,443 permutation), threads >1, dusra
   `--url`. `--delay` screenshot delay hai, rate kabhi nahi banaya
   (aur generic pacing trap band kiya, upar dekho). f1 file shape
   named rahi.

## Fake-lease trap fix

`pacingRateFromArgv` generic `--delay` ko har tool ke liye pacing
maanta tha. Gowitness `--delay` navigation-ke-baad screenshot delay
hai (next2 lane me named trap tha) — argv me `--delay 3 --threads 1`
aate hi fake lease derive ho jata tha (is lane ke refuse test ne
pakda, pehle pipelines argv me `--delay` tha hi nahi isliye census
par asar 0 tha). Ab `notPacingTools` me gowitness explicitly bahar
hai; regression test refuse shape me hai.

## Title-sahi argv split (lease phir bhi named)

- **joomscan.f2-component-enumeration**: naya `component` variant
  `-u {base_url} --enumerate-components` (pehle f2 bhi plain detect
  argv chalata tha — title jhootha). Proof OWASP joomscan README /
  Kali help: `--enumerate-components/-ec`, 1209 most popular
  components by default. Sequential unbounded, help me delay flag
  nahi — lease named hi raha. f1/f3/f4 default argv same.

## Census before/after (443 distinct, deduped, measured)

| Scenario | Built pehle→ab | Lease pehle→ab | Baaki |
|---|---|---|---|
| auto-only linux | 220→223 | 45→42 | approve 135, manual 38, missing 4, secret 1 same |
| all-approve confirmed linux allowUnverified | 320→323 | 75→72 | manual 38, missing 8, platform 1, secret 1 same |
| all-approve confirmed linux verified-only | 316→319 | 75→72 | flags 4 (nikto) same |
| all-approve NOT confirmed linux | 220→223 | 45→42 | approve 135 same |
| windows no-WSL | 245→248 | 50→47 | platform 108 same (teeno cover either-platform) |
| windows WSL | 320→323 | 76→73 | manual 38, missing 8, secret 1 same |

Audit dims (all-approve linux): executor-built 323, distinct argv
167→170, dup groups/flows 74/227 same, offline-built 72 same,
lease-covered-built 249→252, binary≠tool 13 same. Builder-built
distinct argv 208→212 (+4 variant splits), dup 94/282→91/275.
Pipeline invocations 138 verified / 4 unverified (+4 naye variant
invocations). Pins measured truth par update
(`discovery/flowexec_lane2_test.go`), har delta comment me samjhaya.

## Bache hue 72 lease-uncovered (named, wajah ke saath)

By gate: auto 45, approve:payloads 15, approve:exploit 4,
approve:bruteforce 2, approve:dns 2, approve:cloud-write 1,
approve:network-enum 1, approve:secret-validation 1 (titus f2),
approve:verify-secret 1 (trufflehog).

By tool (distinct): SubOver 2, airixss 3, cewl 1, clairvoyance 1,
cloud-enum 2, cloudlist 1, crlfuzz 2, dnsrecon 4, gowitness 1 (f1
file), gxss 3, hakip2host 2, hakrawler 3, joomscan 4, jsleak 5,
jsubfinder 1 (f2 list), jwt_tool 1 (f2), kxss 3, lbd 3, nextr4y 2,
nosqli 3, s3enum 1, s3scanner 2, shortscan 3, shuffledns 3,
smuggler 1, sslyze 3, subjack 1 (f1 list), subzy 1 (f1 list),
testssl 2, titus 1, trufflehog 1, urlcrazy 1 (f1 resolving),
zaproxy 5. Kul 72.

Is lane me dobara verify ki gayi wajahen (naye proof ke saath):

- **Stdin-single census fiction reject**: gxss/kxss/airixss/jsleak/
  hakrawler/hakip2host per-seed bounded hain (lab: hakrawler `-d 1`
  ek seed = 1 request, links fetch nahi hote), lekin asal stdin
  list operator-sized hai aur census template ka 1-line stdin
  fiction hai — usse cover banana fake hota (nextlease lane ka
  precedent). Argv-single shape in tools me hai hi nahi (local
  `-h` proof), isliye named.
- **nosqli 183 request/param lab-proven** (local server count,
  error+GET+boolean+timing scans) — few-shot bilkul nahi, named.
- **cewl `-d 0` reject**: lab me 1 request hai, lekin spider
  purpose hi khatm ho jata hai (flow title depth-bounded spider,
  maxRequests ceiling 3000) — function-loss cover fake hai, named.
  `-d 2` lab me seed+links fetch karta hai, count target-dependent.
- **crlfuzz `-u` single shape proven** (upstream README) lekin
  payload count upstream source se proven nahi mila, aur f1 title
  list-GET hai — count unproven par cover nahi, named.
- **zaproxy 5**: Rate Limit rule fields docs me hain lekin `-config`
  argv ke exact config keys phir nahi mile; `delayInMs` deprecated
  hai aur sirf active scan ko lagta hai, spider ko nahi — invent
  nahi kiya, named.
- **dnsrecon std**: SOA/NS/A/AAAA/MX/SRV + SRV enumeration (~65
  prefix) + axfr har NS par — fixed few-shot nahi, named. srv/brt/
  zonewalk pehle jaise named.
- **sslyze**: cipher enumeration per protocol ~80 cipher suites
  tak jaata hai (upstream/docs) — `--certinfo` set bhi few-shot
  nahi, `--slow_connection` numeric bound nahi, named.
- **joomscan**: `-ec` 1209 components; plain detect bhi sequential
  unbounded check set, help me delay flag nahi (fake `--delay=2`
  claim ek third-party page par mila, upstream/Kali help me absent
  — reject), named.
- **clairvoyance**: wordlist hazaron (google-10000 / Escape
  wordlist), `--backoff` retry-only, named. **smuggler**: mutation
  config count proven nahi, named. **nextr4y**: non-Next page lab
  me 1 request, lekin Next page par JS asset count
  target-dependent, named. **s3scanner `-bucket` single shape
  proven** (upstream) lekin bucket/provider host third-party
  underivable hai, lease host invent nahi kiya, named.
- Baaki groups next2 jaise hi: concurrency-only list scanners,
  DNS/cloud bulk (shuffledns `-t` concurrent resolves, s3enum/
  cloud-enum/cloudlist keyword host underivable), sequential
  unbounded (testssl deep/starttls, shortscan 258 proven, lbd
  ~100, hakrawler crawl), third-party validation (titus f2,
  trufflehog, jwt_tool f2 host request-file ke andar).

## Tests (targeted, -p=2, sab PASS)

- `core`: TestLeaseNext3Shapes (3 accept, 31 refuse incl
  gowitness-delay trap + stdin-fiction + named groups),
  TestLeaseNext2Shapes, TestNextLease*, pacing/budget tests
- `tools`: TestLeaseNext3ArgvRedesigns (9 exact argv + gate
  unchanged), TestLeaseNext2ArgvRedesigns (jsubfinder f1
  expectation next3 argv par), TestPipelines* (138/4),
  TestFlowArgv*, TestSuccLane2*
- `discovery`: TestFlowExecClassifyCounts (6 scenario),
  TestFlowExecAuditDimensions, TestFlowExecSafetyGates

Full suite nahi chalayi — merge lane ka kaam hai, jaisa order tha.

## Changed files

- `src/core/tool_budget_lease3.go` (naya: 3 proven shapes)
- `src/core/tool_budget_lease3_test.go` (naya)
- `src/core/tool_budget.go` (ek hook)
- `src/core/tool_budget_pacing_gaps.go` (gowitness delay trap fix)
- `src/tools/pipelines.json` (4 naye variant invocations:
  subzy verify, jsubfinder js, gowitness single, joomscan
  component)
- `src/tools/flowargv_lease3_test.go` (naya)
- `src/tools/flowargv_lease2_test.go` (jsubfinder f1 expectation)
- `src/discovery/flowexec_lane2_test.go` (census/audit pins)
- `LEASE-NEXT3.md` (ye report)

Tar: `lease-next3-changed.tar.gz` (upar wali files, src-relative
paths + report).
