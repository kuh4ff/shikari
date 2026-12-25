# Lease next-tranche lane (LEASE-NEXT2) — 25 Dec 2026

## Verdict

Lease-uncovered **82 → 75 distinct** (denominator 443 distinct seeded
flows, deduped). 7 naye cover, sab upstream/local-help proof ke saath;
baaki 75 named hi rahe — concurrency/timeout/retry-interval/
screenshot-delay ko rate nahi banaya, koi fake lease nahi.
Title-sahi argv splits 6 tools me (shuffledns/crlfuzz/hakrawler/
urlcrazy/testssl/subjack), concurrency pins jahan vendor default
unpinned tha (clairvoyance 50→1, jsubfinder 5→1, shortscan pipeline
argv runner shape par, sslyze --slow_connection).
Gate/approve/manual/scope bilkul untouched: approve-required 135 aur
manual 38 har scenario me pehle jitne hi. Full suite nahi chalayi
(merge lane chalegi), publish nahi, laptop untouched.

## Naye lease cover (7 distinct, rate=1 accounting)

Rate=1 yahan target-load accounting hai, pacing ka daava nahi —
bounded sequential probe fast server par 1 req/sec se tez ja sakta
hai (graphw00f precedent, pehle lane me saaf likha tha).

1. **getJS.f1 + f2** — single-page fetch. Argv pehle file-list tha
   (`--input staged/input.txt`), host underivable. Titles "JS
   extraction from page" / "Complete mode incl. inline/external"
   single-page hain, argv redesign: `getJS --url {base_url}
   --complete --output {output_file}`. Proof: local `bin/getJS -h`
   (25 Dec) — `--url` page, `--complete` "append the domain to the
   path" (local string completion, fetch nahi), `--resolve` "Output
   only existing files" (har JS fetch = target-dependent, refuse),
   `--input` list refuse. Upstream 003random/getJS v2 README bhi
   yahi semantics. Ek page fetch, sequential.
2. **cdncheck.f1 + f2** — single-host passive verdict. Argv pehle
   `-i staged/input.txt -t 2` list tha. Redesign: `cdncheck -i
   {host} -silent -jsonl -duc -retry 1` (`-t` hata: current upstream
   help me `-t` hai hi nahi, concurrency rate kabhi tha nahi).
   Proof: upstream projectdiscovery/cdncheck README — `-i` ip/dns
   input, `-retry` dns resolution retries, `-r` resolver list;
   provider CIDR/ASN/CNAME data compiled `sources_data.json` binary
   ke andar. Domain check = DNS resolve + local match, target ko
   HTTP 0. Refuse: file/comma list, dusra `-i`, custom resolver
   (target-side ho sakta hai), `-t >1`, `-retry >1`.
3. **urlcrazy.f2-homograph-variant-list** — local generation only.
   Naya `list` variant argv: `urlcrazy -n -r -f json {target}`.
   Proof: upstream urbanadventurer/urlcrazy README — `-r/
   --no-resolve` "Do not resolve DNS", `-p` popularity Google query
   (refuse). f1 registration-check resolving shape named rahi
   (~2000 variant DNS), title ke hisaab se alag argv.
4. **testssl.f3-header-flow** — header single-check few-shot.
   Naya `header` variant: `--jsonfile … --quiet --warnings batch
   -h {base_url}`. Proof: local system `testssl --help` — "single
   check as options", `-h/--header` HSTS/HPKP/banner/security
   headers/cookie/reverse-proxy set, baaki categories nahi chalte.
   Refuse: dusra check flag, `--file`, `--mx`, `-t/--starttls`,
   `--parallel`, `--phone-out` (external CRL/OCSP). f1 deep +
   f2 starttls named rahe; f2 argv defect named hai — starttls ko
   protocol+port input chahiye jo placeholder me nahi, invent
   nahi kiya.
5. **subjack.f2-fingerprint-targeted** — single-domain check.
   Naya `fingerprint` variant: `subjack -d {host} -ssl -t 1
   -timeout 10 -o {output_file}`. Proof: local `bin/subjack -h` —
   `-d` single domain, `-a` "Send requests to every URL, not just
   those with identified CNAMEs" (default CNAME fingerprint match
   par hi HTTP), `-srv` ~28 extra DNS queries. Ek `-d`, `-t 1`,
   extra-check flags refuse = CNAME resolve + zyada se zyada ek
   fingerprint HTTP request. f1 list-map `-w` shape named rahi.

## Mechanism: variant-token precedence

`buildPipelineArgv` pehle same-phase me hamesha default invocation
leta tha — variant add karne se bhi har flow ek hi argv chalata.
Ab flow suffix me variant naam exactly-one match kare to wahi
invocation banti hai (`f2-…-list`→list, `f3-header`→header,
`f2-fingerprint`→fingerprint, `f1-resolve`→resolve, `f2-…-post`→
post, `f2-js-…`→js, `f3-subs-…`→subs); ambiguous ya no-match par
purana default rule. Phase fallback me ek hi default invocation ho
to woh unambiguous fallback hai (testssl hunt flows warna
no-builder ho gaye the — census probe ne pakda, fix ke baad
no-builder 0). Before/after argv diff sirf intended 20 flows par
hai, collateral argv change 0 (probe diff se measured).

## Title-sahi argv splits + pins (lease phir bhi named)

- **shuffledns**: f1 resolve-mode ab `-mode resolve -list
  {input_file}` (pehle bruteforce chal raha tha — title jhootha),
  f2 brute / f3 wildcard apne variant. Proof upstream README
  modes; `-t` concurrent massdns resolves hai (RATE-LIMIT heading
  ke bawjood concurrency, req/s nahi), massdns `-i` retry interval
  hai pacing nahi — trap reject, lease named.
- **crlfuzz f2**: `-X POST` variant (upstream README method flag,
  `-c` concurrency default 25, koi delay/rate flag nahi).
- **hakrawler**: f2 `-s` source (script/href/form), f3 `-subs`
  (title subs-mode tha, flag gayab tha). Local `-h` proof.
- **clairvoyance**: `--concurrent-requests 1` pin (upstream default
  50 unpinned tha; `--backoff` retry-only hai pacing nahi).
- **jsubfinder**: `search -t 1` pin (local help default 5).
- **shortscan**: pipeline argv runner `ShortScanArgs` shape par
  (`--norecurse --isvuln --concurrency 2 --timeout 5`; pehle vendor
  default concurrency 20 chal raha tha). Live lab proof: `--isvuln`
  bhi 258 request — few-shot bilkul nahi, lease named.
- **sslyze**: `--slow_connection` add (Kali 6.3.1 help: concurrent
  connections greatly reduce; numeric bound nahi, rate nahi).

## Census before/after (443 distinct, deduped, measured)

| Scenario | Built pehle→ab | Lease pehle→ab | Baaki |
|---|---|---|---|
| auto-only linux | 213→220 | 52→45 | approve 135, manual 38, missing 4, secret 1 same |
| all-approve confirmed linux allowUnverified | 313→320 | 82→75 | manual 38, missing 8, platform 1, secret 1 same |
| all-approve confirmed linux verified-only | 309→316 | 82→75 | flags 4 (nikto) same |
| all-approve NOT confirmed linux | 213→220 | 52→45 | approve 135 same |
| windows no-WSL | 240→245 | 55→50 | platform 108 same (2 cover WSL-side) |
| windows WSL | 313→320 | 83→76 | manual 38, missing 8, secret 1 same |

Audit dims (all-approve linux): executor-built 320, distinct argv
162→167, dup groups/flows 72/223→74/227 (getJS/cdncheck dup pairs
ab built), offline-built 72 same, lease-covered-built 242→249,
binary≠tool 13 same. Builder-built distinct argv 201→208 (+7
title-variant splits), dup 98/293→94/282. Tools argv coverage
unchanged: built 395 (core 65, pipeline 330), verified 391,
unverified 4 (nikto), gaps manual 38 / missing 8 / approve 1 /
secret 1; pipeline invocations 134 verified / 4 unverified
(+9 naye variant invocations). Phase-fallback built 31 measured
same. Pins measured truth par update (`discovery/
flowexec_lane2_test.go`), har delta comment me samjhaya.

## Bache hue 75 lease-uncovered (named, wajah ke saath)

By gate: auto 48, approve:payloads 15, approve:exploit 4,
approve:bruteforce 2, approve:dns 2, approve:cloud-write 1,
approve:network-enum 1, approve:secret-validation 1 (titus f2),
approve:verify-secret 1 (trufflehog).

By tool (distinct): SubOver 2, airixss 3, cewl 1, clairvoyance 1,
cloud-enum 2, cloudlist 1, crlfuzz 2, dnsrecon 4, gowitness 2,
gxss 3, hakip2host 2, hakrawler 3, joomscan 4, jsleak 5,
jsubfinder 2, jwt_tool 1 (f2), kxss 3, lbd 3, nextr4y 2,
nosqli 3, s3enum 1, s3scanner 2, shortscan 3, shuffledns 3,
smuggler 1, sslyze 3, subjack 1 (f1 list), subzy 2, testssl 2,
titus 1, trufflehog 1, urlcrazy 1 (f1 resolving), zaproxy 5.
Kul 75.

Wajah groups (is lane me dobara verify):
- Concurrency-only list/stdin scanners (SubOver/airixss/gxss/kxss/
  crlfuzz/jsleak/jsubfinder/hakip2host/subzy/subjack-f1/gowitness):
  local `-h` / upstream flag list me koi delay/rate nahi; host
  file/stdin list se count operator-sized. kxss/jsleak ke paas
  concurrency flag bhi nahi.
- DNS/cloud bulk: dnsrecon std/axfr/srv/brt/zonewalk (Kali help:
  sirf `--threads/--lifetime`; srv fixed ~65-prefix list + prelim
  checks, lbd ~150 precedent se few-shot nahi), shuffledns `-t`
  concurrent resolves, s3enum/s3scanner/cloud-enum/cloudlist
  keyword/bucket/provider host underivable third-party.
- Sequential unbounded single-target: joomscan/cewl (local CeWL
  6.1 `--help`: depth/min-length/auth/proxy, koi delay nahi)/
  testssl deep+starttls/sslyze/shortscan (258 req proven)/lbd/
  nextr4y (JS asset count target-dependent, local scan help:
  crawl-pages/sitemap widening flags hi hain)/nosqli/clairvoyance
  (wordlist)/smuggler/hakrawler crawl.
- zaproxy 5: official Rate Limit docs (zaproxy.org, 25 Dec padha)
  rule fields dete hain (description/match/requestsPerSecond/
  groupBy/enable) lekin `-config` argv ke exact config keys docs
  me nahi mile; invent nahi kiye.
- Third-party validation/API: titus f2, trufflehog verify,
  cloudlist, jwt_tool f2 (rate-limiting feature README me hai,
  exact flag naam 27-input flag list me nahi mila; host request
  file ke andar underivable).

Rejected fake-flag traps (research me mile, use nahi kiye):
massdns `-i` interval retry timeout hai pacing nahi; shuffledns
`-t` RATE-LIMIT heading ke neeche bhi concurrent resolves hai;
clairvoyance `--backoff` retry-only; sslyze `--slow_connection`
numeric bound nahi; shortscan `--isvuln` 258 request; gowitness
`--delay` screenshot delay (purana lane); CeWL/joomscan delay
claims upstream/local help me absent.

Research gap named: ek batch web-search spool quota error se fail
hua (shortscan/smuggler/gowitness/testssl/joomscan queries) — woh
queries repeat nahi ki gayin; un tools ke liye local bin/system
`--help` + contracts/runner proof use hua. gowitness single-URL
subcommand shape isiliye proven nahi mana gaya, f2 named raha.

## Tests (targeted, -p=2, sab PASS)

- `core`: TestLeaseNext2Shapes (5 accept shape, 37 refuse shape
  incl named groups), TestNextLeaseGraphw00f, budget/pacing tests
- `tools`: TestLeaseNext2ArgvRedesigns (18 exact argv + gate
  unchanged 3), TestNextLease*, TestFlowArgvPhaseFallbackLaneE,
  TestPipelinesFlagsVerifiedOrMarked (134/4),
  TestPipelinesNext6HelpVerifiedFlips (default-invocation check),
  TestSuccLane2*, TestFlowArgvCoverageSeed
- `discovery`: TestFlowExecClassifyCounts (6 scenario),
  TestFlowExecAuditDimensions, TestFlowExecSafetyGates

Full suite nahi chalayi — merge lane ka kaam hai, jaisa order tha.

## Changed files

- `src/core/tool_budget_lease2.go` (naya: 5 proven shapes)
- `src/core/tool_budget_lease2_test.go` (naya)
- `src/core/tool_budget.go` (ek hook)
- `src/core/tool_budget_laneL.go` (cdncheck `-i` host scan)
- `src/tools/pipelines.json` (getJS/cdncheck redesign, 9 naye
  variant invocations, clairvoyance/jsubfinder/shortscan/sslyze pins)
- `src/tools/flowargv.go` (variant-token precedence + single-default
  phase fallback)
- `src/tools/flowargv_lease2_test.go` (naya)
- `src/tools/pipelines_next6_test.go` (testssl default check)
- `src/discovery/flowexec_lane2_test.go` (census/audit pins)
- `LEASE-NEXT2.md` (ye report)

Tar: `lease-next2-changed.tar.gz` (upar wali files, src-relative
paths + report).
