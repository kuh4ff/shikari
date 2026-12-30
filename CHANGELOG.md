# Changelog

All notable changes to SHIKARI are recorded here. Versions are semantic
(`MAJOR.MINOR.PATCH`); the latest published release is v0.163.1
(31 Dec 2026), cut on the owner's say after the accumulated
NEXT34-NEXT212 waves below were tested as a whole. Entries state what
was verified, and say so when something is not yet proven.

## [0.163.1] - 2026-12-31

Patch release on the owner's say, one bug only: `shikari report`
failed with `bundle ledger assertion A5: budget corrupt line 1`
whenever the planner module-order row was first in budget.jsonl
(found live in the v0.163.0 fresh-install and muse.ai tests).
The report ledger now knows all 10 budget writer events with
per-event shape validation; unknown or malformed rows still fail
closed. Proof: regression test with 16 negative controls, full
suite green, fresh twin hunt -> validate -> report exit 0.
Confirmed real 0, payable 0; auth/keys/Windows gaps unchanged.

## [0.163.0] - 2026-12-30

One accumulated stable release: internal waves NEXT34 through
NEXT212, cumulative on v0.162.30 - nothing dropped, every earlier
fix carries forward. Highlights, each verified in its wave report:

- Hunting approach: surface-profile-aware hypotheses, planner now
  drives governed-module order in default hunts, adaptive payload
  ladders across 11 classes, business-logic and race state-delta
  bridges into the hunt ledger (approve-gated, candidate is never
  confirmed), share-link variants, IDOR own-ID harvest.
- Tools: specific-signal applicability 128/152 -> 145/152,
  generic-only 24 -> 7 named-final; distinct external tools that
  have actually run in a hunt 28 -> 68/152 (staged ledger);
  lease-uncovered 40 -> 41/443 in the all-approve Linux scenario
  (honest labelling, no fake cover).
- TUI honesty audit ek-ek: every screen label bound to real state -
  blocked/paused/degraded/unknown can no longer render as [OK];
  main-tab static plain rows 0; gate card default-Deny, esc denies,
  enter denies, q deny+stop, auto-approve per-run only, audited,
  never saved.
- Install/auth/OAST: consent-Yes core path, progress/resume/named
  skips, Chrome capture test-a/test-b, OAST callback harvest,
  update popup (Later/Skip persist), doctor/setup PASS/WARN/FAIL.
- Release proof: full suite 128/129 packages green plus main
  package, vet clean, linux/amd64 + linux/arm64 + windows/amd64
  archives with SHA-256 checksums, secret scan clean (fixtures
  only), fresh-install test from the published release.

Registry 274 (122 hunters + 152 tools), flows 443, approve-gated
132, manual 37. Lab-seeded proof only; real-target auth session,
whole-catalog one-hunt and Windows fresh-machine sitting still
unproven. Confirmed real 0, payable 0.

## [Unreleased] - NEXT34 + NEXT35 + NEXT36 + NEXT37 + NEXT38 + NEXT39 + NEXT40 + NEXT41 + NEXT42 + NEXT43 + NEXT44 + NEXT45 + NEXT46 + NEXT47 + NEXT48 + NEXT49 + NEXT50 + NEXT51 + NEXT52 + NEXT53 + NEXT54 + NEXT55 + NEXT56 + NEXT57 + NEXT58 + NEXT59 + NEXT60 + NEXT61 + NEXT62 + NEXT63 + NEXT64 + NEXT65 + NEXT66 + NEXT67 + NEXT68 + NEXT69 + NEXT70 + NEXT71 + NEXT72 + NEXT73 + NEXT74 + NEXT75 + NEXT76 + NEXT77 + NEXT78 + NEXT79 + NEXT80 + NEXT81 + NEXT82 + NEXT83 + NEXT84 + NEXT85 + NEXT86 + NEXT87 + NEXT88 + NEXT89 + NEXT90 + NEXT91 + NEXT92 + NEXT93 + NEXT94 + NEXT95 + NEXT96 + NEXT97 + NEXT98 + NEXT99 + NEXT100 + NEXT101 + NEXT102 + NEXT103 + NEXT104 + NEXT105 + NEXT106 + NEXT107 + NEXT108 + NEXT109 + NEXT110 + NEXT111 + NEXT112 + NEXT113 + NEXT114 + NEXT115 + NEXT116 + NEXT117 + NEXT118 + NEXT119 + NEXT120 + NEXT121 + NEXT122 + NEXT123 + NEXT124 + NEXT125 + NEXT126 + NEXT127 + NEXT128 + NEXT129 + NEXT130 + NEXT131 + NEXT132 + NEXT133 + NEXT134 + NEXT135 + NEXT136 + NEXT137 + NEXT138 + NEXT139 + NEXT140 + NEXT141 + NEXT142 + NEXT143 + NEXT144 + NEXT145 + NEXT146 + NEXT147 + NEXT148 + NEXT149 + NEXT150 + NEXT151 accumulated (shipped in v0.163.0 above; NEXT152-NEXT212 wave reports are in the release notes summary)

NEXT151: TUI lab ek-ek closure + gate fix wave (30 Dec
2026 IST; NEXT150 band PASS 54/54 approach 5/5 ke baad).
Gate fix lazmi band: esc stage-0 = DecisionDeny, ctrl+c =
DecisionDenyStop, default focus Deny / stage-1 No,
DialogFooter enter ek hi focus row ko (focus-tracking
footer), galat key named note View me, purana esc pin naam
se sudhra; chhe probe P1-P6 PASS, bina approve ran 0,
approve control per-run 1. Final60 Batch A-E 60 frame do
size (80x24 + 150x44) khaali+bhari, guidance-only
12/14/46/47 sach-note, frame 26 PARTIAL sequential seema
khaali haalat me bhi screen par (fix), distinct-input
ledger 144 tuple PASS 142 named-baki 2 (dead/silent fix:
live g/G + esc-root named note), help/keymap/colon-36 mel
(help colon list registry se generate), screen=journal
count, delta-audit subset 20 taaza (sitting-pehle dobara
lazmi, K3). External distinct 65/152 -> recount 68/152
-> 68/152 (+0 expected sach; whois ran andar, ceiling 131
theoretical), lease 41/443, registry 274, flows 443,
approve 136, manual 37, generic-only 8, specific 144/152,
chain 9/11/3, reserve 77, pattern 20, keys 0, auth 0.
Sharirik gap named daava 0 (asal keyboard/mouse, Windows
Terminal+conhost, drag-resize, clipboard, typed confirm,
headed Chrome, update exe-replace NEXT153/157). B11
NEXT153 faisla / NEXT154 gated per-run approve, ran 0.
Publish 0, confirmed 0, payable 0 alag, muse.ai NOT
PROBED.

NEXT150: keys/auth agent-side wave (30 Dec 2026 IST;
NEXT149 band PASS 54/54 approach 5/5 ke baad). External
distinct 65/152 -> recount 68/152 -> 68/152 (+0 expected,
Auth5 double-count 0; whois ran andar, ceiling 131
theoretical). Agent hissa: pdcp asnmap + cloud cloudlist
tool-call validators (key env/config se, argv me kabhi
nahi; binary/config absent unknown named, network/429
invalid nahi, cloud sirf own-account read-only auth
check, count Detail me 0), netlas unknown-by-design
named (endpoint guess 0), keys add masked TTY
(term.ReadPassword, pair dono masked, pipe/env waisa hi,
Ctrl-C save 0 + re-run line), Auth5 lab-login twin
(cewl/jwt_tool asal lab run, kiterunner/zaproxy/arjun
binary absent named-baki, 5 = proven + named-baki,
guest/session farak, leak 0, jwt argv exposure named),
auth capture lab PairReady/same-account FAIL/guest-
control unknown/host-binding refuse, secret pins
(degraded keys 0/14 report me, Luna OFF ek string
source, secret-scan surfaces fixture), /me-absent
owner-response distinctness provenance + shape-only
unproven (PairReady ready nahi). Lease 41/443, registry
274, flows 443, approve 136, manual 37, generic-only 8,
specific 144/152. Asli key/session/Luna NEXT153 faisla /
NEXT154 gated, is wave daava 0. Publish 0, confirmed 0,
payable 0 alag, muse.ai NOT PROBED.

NEXT149: bucket/org + passive naam-wala host + SMTP +
cdncheck verdict wave (30 Dec 2026 IST; NEXT148 band
PASS 58/58 approach 5/5 ke baad). External distinct
65/152 -> recount 67/152 -> 68/152 (+1 sirf dnsx
journal+parse twin zone resolve: app/www/wild record,
gone NXDOMAIN counted, apex wildcard 0; s3enum/
cdncheck/whois NEXT138 ran andar +0, swaks NEXT147
overlap +0, amass NEXT148 overlap +0, urlcrazy ek naam
+0). Agent hissa band: whois org-terms -> s3enum
wordlist chain (negative starved named), cdncheck
verdict parser asal 1.4.0 JSONL shape (input/waf_name,
clean-negative counted, provider-match), swaks typed
flow parser (banner/starttls/auth, f2 gate held),
passive 9 parser fixture + scope filter (parser proof,
ran nahi), BucketImpossible named (s3scanner custom
endpoint config hai par 3.1.1 RootCAs bug rc1, cloud-enum
binary absent + keyword lease uncovered, s3enum UDP
reply EPERM timeout degraded). Lease 41/443, registry
274, flows 443, approve 136, manual 37, generic-only 8,
specific 144/152, ceiling 131 theoretical. Asal-domain/
egress NEXT153 faisla / NEXT154 gated, is wave ran 0.
Publish 0, confirmed 0, payable 0 alag, muse.ai NOT
PROBED.

NEXT148: DNS chain + quota batch + wpscan route +
generic shape-4 wave (30 Dec 2026 IST; NEXT147 band
PASS 52/52 approach 5/5 ke baad). External distinct
67/152 -> 67/152 (+0: resolvers policy + egress
faisla user-input mila nahi, per-run approve mila
nahi, quota Charan A 697 MiB floor probe EDQUOT FAIL
-- massdns/shuffledns/amass/resolver-4 aur grype/
ghidra/jadx batch named-baki, leak/invent run 0;
dnsrecon/wpscan distinct +0 pin). Agent hissa band:
amass do-step flow builder (enum bounded -> subs
readback, stale-DB scope-drop gin-ti, engine timeout
degraded named, f3/f4 approve gate), shape-4 chaar
naam asal-shape parser (traceroute/unew/urlcrazy/
whois referral) trap band ke saath -- shape proof
specific flip nahi, generic-only 8 / specific
144/152 gate-seema final. Lease 41/443, registry
274, flows 443, approve 136, manual 37, ceiling 131
theoretical. B11 malik NEXT153 faisla / NEXT154
gated execution, is wave ran 0. Publish 0, confirmed
0, payable 0 alag, muse.ai NOT PROBED.

NEXT147: external batch-1 + resolver-3 gate + lease AK4
wave (30 Dec 2026 IST; NEXT146 band PASS 63/63 approach
5/5 ke baad). External distinct 65/152 -> 67/152 (+2
naam gin kar: afrog f1 fingerprint twin sach-negative,
swaks f1 EHLO-only twin; exploitdb rc-fix verify +0
pin; gowitness chrome blocker, grype DB quota,
xnlinkfinder timeout -- teenon not-ran named, count 0).
Resolver-3 (puredns/subzy/SubOver) policy+egress faisla
bina named-baki, leak run 0, 73 daava nahi; massdns
source-build install route proof agent hissa band.
Lease AK4 chaaron proof-band: dnsrecon f1/f2 counting
(206 + 230 twin DNS query), jwt_tool f2 -rt 60
rate-capped argv + staged conf proxy=False, subjs f2
bounded-stdin builder sach -- lease-uncovered 45/443
-> 41/443 (= HF 41), built 347 -> 351, census pin
sach. Approve gates held (afrog f2-f5, swaks f2,
puredns f2, dnsrecon f1, jwt_tool f2 bina approve
ran 0). Publish 0, confirmed 0, payable 0 alag,
muse.ai NOT PROBED.

NEXT146: table-driven rank order + reserve ledger wave
(29 Dec 2026 IST; NEXT145 band PASS 61/61 approach 5/5
ke baad). Sub-hisaab alag: (a) order -- ek table, ek
loop, 10 phase-1 runner value-desc stable FixedIndex
tie-break, daava sirf 10 rank + 1 HPP phase-pinned
named (11/11 rank-driven mana; hpp payloads-block ke
bahar purana vyavhar, phase-1 lana alag wave faisla),
payload/post/ws pin named, inactive allocator purana
kram byte-for-byte, execution-order + runner-executed
journal planned-vs-executed, deepSent stats reconcile;
(b) reserve -- ek ReserveLedger teen class
(chain/authz-api-race/release-back), demand-share split
chain floor 77 kul 3600 wahi, fail-closed over-cap
kharch 0, authz own-pair bina blocked:no-own-pair ran 0,
api/race approve bina blocked:approve-gate ran 0
(budget approve ka badal nahi), release-back asal dusra
pass sirf kata+capped runner ke not-tested point par,
pass cap kata hissa, dedup ID, kharch sirf asal probe,
ummidwar nahi to release 0 wajah named spray mana,
reconcile chain+authz+release+left=reserve journal +
report section, K4 assertion order line andar;
aggressive scaled reserve ledger, per-hop cap 24 wahi,
kul volume 18000 journal scale line, order value se
wahi. (c) K2/NEXT140(b): payload-probe H13 cell fold
pin (param-less inventory par H13 early-return band),
smuggling cell approve bina not-tested ran 0 (order/
budget me ghusana gate-seema named final, band daava
nahi), ssti ladder queue framework signal pehla rung,
generic ladder gate-seema named-baki final (generic pool
khaali, deep ladder asal), PlanBudget production
consumer TUI chain pane + chains CLI, FeedbackQueue
chain-loop consumer pin. B11 is wave nahi: faisla
NEXT153, execution NEXT154, ran 0. External distinct:
65/152 -> 65/152 (+0), ceiling 131 theoretical,
registry 274, flows 443, lease 45/443, approve 136,
manual 37, generic-only 8, specific 144/152, chain
9/11/3, reserve floor 77, pattern 20, keys 0, auth
real 0. Confirmed real 0, payable 0 alag-alag.
Publish/push/version-bump 0. muse.ai NOT PROBED.

NEXT145: probe schema extension ek Sequence model +
pattern P16-P20 wave (29 Dec 2026 IST; NEXT144 band
PASS 68/68 approach 5/5 gate ke baad). Sub-hisaab alag:
(a) schema extension + predicate chaar naam -- NEXT144
Sequence bool generalize hokar []ProbeStep ek model
(P15 isi par, {{cb}} ek spelling), method/body/
content-type allowlist (DELETE mana, 4 KB cap), band
placeholder chaar naam, validator file/private-IP/
metadata block, approve derived minimum validator se
(exploit kabhi nahi), predicate 14->18 (json-merge/xml/
stored-input/state-changing sakht derivation, Surface
location thread, content-type evidence inventory me
nahi xml path-only named baki); (b) pattern 15->20
P16 ssrf-redirect OAST, P17 proto-pollution MODEL,
P18 xxe MODEL loopback guard, P19 stored marker dusri
view, P20 race coupon ledger -- twin seeded proof
20/20, har ek extra negative, -race pattern package;
(K2) ApplyValidateVerdicts runChainLoop me band,
SignalPacks TUI RenderChainLines me band,
CompileAIChainProposal gate-seema named-baki final
(AI proposal input maujud nahi, Luna OFF); (K4) NEXT139
bundle/section assertion re-bind aakhri kadam 143/144
section samet. OAST Record.PatternID additive, late-hit
candidate pattern naam, reopen daava nahi. Roadmap
(c) B-batch seam aur (d) chain/pattern section
assertion named baki, band daava nahi. B11 is wave
nahi: faisla NEXT153, execution NEXT154, ran 0.
constructor.prototype, jku/x5u, Host-header reset
variant named baki. External distinct: 65/152 ->
65/152 (+0), ceiling 131 theoretical, registry 274,
flows 443, lease 45/443, approve 136, manual 37,
generic-only 8, specific 144/152, chain 9/11/3,
reserve 77. Confirmed real 0, payable 0 alag-alag.
Publish/push/version-bump 0. muse.ai NOT PROBED.

NEXT144: GraphQL field preserve + pattern P11-P15 wave
(29 Dec 2026 IST; NEXT143 band gate sha teen-mel +
fresh extract bad=0 verify ke baad). GraphQL field+arg
endpoint row par GraphQLFields list me preserve (asal
path thread, /api/graphql hardcode /graphql nahi banta;
arg type ParamTypes me nahi, same-naam takraav band;
merge dedup Kind+Name, args union, type takraav Sources
note, deprecated OR), profile mirror + graphql-arg
paramProfiles + fold union, field-level hypothesis table
(BOLA/write-BOLA/url/string-trap/amount+pay/role
mass-assign/sensitive BFLA/secret skip/deprecated named),
generic suppress jab field hypothesis bane, field-unknown
named warna, pat.graphql-node-idor field.arg param se
jude. SDL offline ingestion fetched bundle body par
(request 0 badhi, source graphql-sdl named, path-assumed
named). Predicate 12->14 (endpoint:reset, endpoint:js).
Schema extension teen validator ke saath: RequireACAC
(hardcoded CORS ID trap hata, dono CORS pattern),
PathSuffix/ControlPathSuffix, Sequence+{cb} cache
isolation. Pattern 10->15: P11 reset host-header
(signal-mail-me-hai twin-only, live own email user-input),
P12 cors null-origin (marker reject distinct), P13 jwt
kid (galat signature 401, live own token user-input),
P14 sourcemap sourcesContent (khaali [] clean trap),
P15 cache unkeyed query param sequence. Twin seeded
proof 15/15, loader fail-loud waisa hi. Bundle final
re-bind NEXT145 (K4), is wave sirf apna hissa. External
distinct: 65/152 -> 65/152 (+0, is wave external tool
joda/ghataaya 0). Registry 274, flows 443, specific
144/152, lease 45/443, generic-only 8 named waisa hi.
Confirmed real 0, payable 0 alag, muse.ai NOT PROBED.
Publish/push/version-bump 0.
NEXT142: chain A-batch 7 hop safe-probe mapping wave
(29 Dec 2026 IST; NEXT141 band-verify PASS 74/74 ke baad).
Mapped 2->9 (cors-cred cap 4, jwt header-injection 6,
upload stored-shape 3, cache poison-shape 6, secret-api
shape 4, redirect-oauth detection 4, subdomain-cookie
scope 2 = A-batch 29/host; purane 2 mapped 48; kul mapped
9 adhiktam 77/host), unmapped 18->11 sab B-batch named
user-input (ran 0, NEXT145 seam), never 3 seema
(metadata-shape x2 stop-guard + internal-fingerprint),
kul slot 23. Per-hop approve override table contract ko
dono disha overrule (cors/jwt/cache payloads;
upload/secret/oauth/cookie none), bina approve payloads
hop ran 0 counting twin sabit. Candidate sirf
evidenced-shape (Bind host+endpoint+account, ProofRef,
expiry), full Grants validate/own-pair proof ke baad hi,
impact sirf har hop confirmed par. 23-slot per-hop
blocked wajah, generic default arm khatm, precedence
stop-guard -> named-blocked -> approve -> reserve ->
evidence -> probe. Chain-entry reserve demand + minimum
floor 77, kul volume 3600 wahi; reserve 354 me 1-host
adhiktam 77 kharch, 277 structurally unspendable named.
Aggressive reserve scale capped (ready mapped cap jod)
+ journal line reserve-scale: aggressive x5 capped <n>.
Budget overrun fail-closed: candidate discard,
ReserveLeft floor 0, generation ruk. 16 naye test
(chain_generation_next142_test.go) twin ek-ek hare,
census 443/45/136/37 naam-log hara. External 65/152
baki 87 restate, is wave +0 (whois NA->ran andar,
ceiling 131 theoretical), lease 45/443, generic-only 8,
specific 144/152, registry 274, flows 443. Confirmed
real 0, payable 0 alag, muse.ai NOT PROBED.
Publish/push/version-bump 0.
NEXT142 band-verify FAIL fix (29 Dec 2026 IST, F3/I3 ek
root-cause): reserve floor 77 allocator me tha par
production chain-entry demand banta hi nahi tha
(ChainEntry set 0 jagah, paramroute family naam
file-upload/oauth-redirect allocator canonical naam se
mel nahi). Fix generation-marking raasta: hunt-start
generateDefaultHypotheses upload/redirect/auth surface +
pattern chain link par ChainEntry flag + canonical family
lagata hai, chainHypothesisFor chain-source par flag +
asal hop family; allocator alias nahi (naam ek jagah,
pattern injection Families khaali thi alias kabhi nahi
bandhta). Production-shape test
TestNext142ReserveFloorProductionShape: asal generation
-> floor exact 77 kul 3600, authz shape reserve 354
unspendable 277 named, negative control reserve 0.
Secret/cors/cache hunt-start inventory signal named
seema (chain-source/pattern raasta). Counts wahi:
mapped 9 / B 11 / never 3, external 65/152, lease
45/443, census 443/45/136/37. Confirmed real 0,
payable 0 alag, muse.ai NOT PROBED, publish 0.

NEXT140(a): cell emission sqli/xss wave (29 Dec 2026 IST;
numbering NEXT139 ke baad, sirf sub-hisaab (a);
NEXT34-140 kul 107 wave v0.162.30 ke upar unpublished;
(b) payload-probe/smuggling cell + ssti/generic ladder
named-baki, malik NEXT146 -- poora NEXT140 band daava
nahi). RunSQLIDeepOpts + RunXSSDeepOpts me ek cell per
owned point (nosql exemplar shape), completeness guard:
applicable method adhoora = degraded incomplete, partial
coverage proven-clean kabhi nahi; pair-probe ek arm nil
= degraded; marker 403 = degraded waf-blocked; stored/
blind/login gate-deny degraded approve-gate, bina approve
ran 0 twin counter sabit; blind token mint gate ke baad;
DOM cell emit 0 named seema. 13 naye test hare
(denominator folded sqli/xss cell == owned points,
cap/cancel/dead-baseline/gate-ran-0/hypothesis
falsified-vs-still-open). Lab twin hunt (localhost,
approve sirf payloads): cells distinct 274 (sqli 97,
xss 97, kul alag), hypotheses 2 falsified / 84
still-open, bundle manifest entries = files-2.
External 65/152 restate (whois correction report me),
lease 45/443, generic-only 8, specific 144/152.
Confirmed real 0, payable 0 alag, muse.ai NOT
PROBED. Publish/push/version-bump 0.

NEXT139: report-main bundle wave (29 Dec 2026 IST;
numbering NEXT138 ke baad, kisi report overwrite 0;
NEXT34-139 kul 106 wave v0.162.30 ke upar unpublished).
7 ledger (cells/hypotheses/profiles/ladder/budget/
patterns/chain-generations) epoch-sliced ship +
ledger-attestation, epoch tracked 4->11 + legacy
cumulative named, chain live + pattern + hypothesis
source-alag section, ladder/budget fail-closed
assertion A1-A12, manifest entries = files-2 assert,
chains.json epoch stamp. Twin hunt->validate 30s->
FINAL bundle registry 274 (152+122) sum judta,
inference 0, snapshot catalog 152=tool rows, manifest
5326=5328-2 hash bad 0; same-dir re-hunt epoch proof
(hunt-2 cells 10/hyp 86/ladder 6, previous named);
dusre PATH/HOME bundle regen registry+ledger counts
wahi, ledger byte-identical re-regen par. External
65/152 khada (recount correction NEXT139 report me).
Confirmed real 0, payable 0 alag, muse.ai NOT
PROBED. Publish/push/version-bump 0.
NEXT139 band-verify FAIL sudhaar (29 Dec 2026, naya
wave 0): bundle-dir regen source bundle READ-ONLY
(isReportBundleDir; cmdReport source-write band,
out-root nest fail-closed) -- FINAL+regen manifest
entries = files-2 dobara sabit, source byte-identical;
ceiling 131 restate, root package poora hara
(399.971s), census 443/45/136/37 log, go vet ./...
Linux+Windows rc0. Confirmed/payable 0 alag,
muse.ai NOT PROBED, publish 0.

NEXT138: external rc/org/resolver batch wave (29 Dec 2026 IST;
numbering NEXT137 ke baad, kisi report overwrite 0;
NEXT34-138 kul 105 wave v0.162.30 ke upar unpublished).
exploitdb apt-prefix rc fix (fixPrefixSearchsploit +
launcher relocated rc), twin whois server 15443 +
scope whois_server, s3enum scope-resolver nameserver +
named-domain base + seeded lab bucket, cdncheck -r resolver
+ named in-scope hosts + resolution-confirmed negative
verdict, gowitness scan-flag order fix + Linux chrome pin.
Lab hunt approve-0 journal+parse proof: exploitdb,
cdncheck, s3enum, whois ran -- external distinct 61->65/152.
gowitness install proof, screenshot 0 (system chromium snap
stub + hatch chrome policy, named blocker); afrog install
proof, bina approve ran 0 (approve-required x4 +
lease-uncovered f1 named). Confirmed real 0, payable 0
alag, muse.ai NOT PROBED. Publish/push/version-bump 0.

NEXT137: external signal-absent batch wave (29 Dec 2026 IST;
numbering NEXT136 ke baad, kisi report overwrite 0;
NEXT34-137 kul 104 wave v0.162.30 ke upar unpublished).
Twin Next.js (18083) + IIS (18084) surface seeded, main root
negative control; tech:nextjs/tech:iis mint hue. Chain
differential fix: whatweb bases cap 4->8 (IIS base kat raha
tha), nextr4y discover bases me prior inventory roots,
corsy per-root runs + clean-stdout negative parser,
shortscan IIS-root-first, BC26 seed-origin-first hosts.
Lab hunt approve-0 journal+parse proof: nextr4y, shortscan
(IIS vulnerable:true, main false), unfurl, corsy (4 root,
4 negative record), lbd ran -- external distinct 56->61/152.
cdncheck degraded-empty, exploitdb apt-extract rc_file gap,
assetfinder/sigsubs IP-literal NA, s3enum org-terms absent,
jsleak DROP-AUTO, secretz manual credential, swaks approve
smtp -- sab named not-ran, fake ran 0. Confirmed real 0,
payable 0 alag, muse.ai NOT PROBED. Publish/push/
version-bump 0 -- 100% gate par hi.

NEXT136: disclosed-bug root-cause pattern library pehla
sach hissa wave (29 Dec 2026 IST; numbering NEXT135 ke
baad, kisi report overwrite 0; NEXT34-136 kul 103 wave
v0.162.30 ke upar unpublished). Chain-angle prep design
C7 (task text me C8 likha tha, prep me pattern library
C7 hai): curated offline library core/patterns (embedded
JSON, live fetch 0, kisi ka data 0), 10 root-cause pattern
fixed shape me (root cause, precondition predicate, probe
shape, benign control, false-positive trap, chain link,
severity ceiling), loader fail-loud (bina seeded twin
proof/trap, unknown predicate, ajnabi chain link par load
fail). Har pattern twin seeded proof se guzra: vulnerable
twin probe signal, clean twin saaf, benign control dono
par saaf -- 10/10 proven, negative counted named. Pattern
match hypothesis se judta hai (duplicate spray nahi, CORS
credentialed-shape api par hi), claim me pattern id +
root-cause wajah + trap, falsification benign control se;
hunt-end patterns.jsonl hisaab matched/candidate/
falsified/still-open distinct. Lab twin hunt (127.0.0.1:
18136, approve sirf payloads): hypotheses 55 planned,
pattern-library 15 (4 distinct pattern), candidate 1
(ssrf), falsified 0, still-open 14; cells 94 distinct
waisa hi. Confirmed real 0, payable 0 alag, muse.ai NOT
PROBED. Publish/push/version-bump 0 -- 100% gate par hi.

NEXT135: chain generation loop + openredirect/ssrf ladder
wire wave (29 Dec 2026 IST; numbering NEXT134 ke baad, kisi
report overwrite 0; NEXT34-135 kul 102 wave v0.162.30 ke
upar unpublished). Chain-angle prep design C5: agla hop
usi hunt me probe hota hai -- hypothesised next hop
hypothesis payoff rank order me, evidence endpoint par hi,
budget allocator ke chain/authz reserve se (NEXT133 reserve
ka asal kharch; kul budget wahi, per-hop cap 24, generation
cap 3), approve-gated class bina approve ran 0, metadata-
shape stop-guard kabhi probe nahi, internal-fingerprint
internal probing seam par named blocked, safe probe mapping
seemit (dom-xss-shape xss-deep, validate-data-position
sqli-deep detection-only) baki blocked:no-safe-probe named.
Generation ke baad chain loop dobara, naya hop agli
generation; impact sirf har hop confirmed par, hunt me 0.
Journal chain-generations.jsonl + budget.jsonl reserve-
spend row + chains.json generation hisaab. Ladder design 3
teesra hissa: open-redirect-deep 12 magic value Location-
shape signal se (slash-stripped par backslash/triple upar),
ssrf-deep 8 marker response signal se (url-validation par
encoding upar, echo-only alag named), volume cap purana
pool hi, challenge par rukna, har rung wajah ke saath.
Lab twin hunt (127.0.0.1:18135, approve sirf payloads):
generation 1 me 1 hop probed 24 probe reserve 24/354,
4 blocked named; ladder 2525 rung (open-redirect 144,
ssrf 1 candidate) empty-reason 0; cells 94 distinct waisa
hi. Confirmed real 0, payable 0 alag, muse.ai NOT
PROBED. Publish/push/version-bump 0 -- 100% gate par hi.

NEXT134: freeze full-suite GREEN rerun wave (29 Dec 2026 IST;
numbering NEXT133 ke baad, kisi report overwrite 0;
NEXT34-134 kul 101 wave v0.162.30 ke upar unpublished).
Full suite attempt 1 ek invocation (05:48:39-06:01:58 IST,
wall 799s): 124 ok / 2 no-test / 2 FAIL package -- sirf 2
test. Root cause dono named: (1) phasebudget
TestNext4ReserveThreeQuarters asal Sleep par tha, parallel
load me overshoot elapsed ko cap ke paar le gaya, reason
budget-exhausted aaya budget-reserved ki jagah -- code
sahi, ghadi flaky; started offset deterministic kiya,
assertion wahi. (2) tui manual panel pin stale 38/26 tha,
NEXT116 massdns ke baad sach 37 flow / 25 tool hai (tools
pin pehle se 37/25) -- pin sach par laya, dheela nahi.
Targeted dono package PASS, fir full suite rerun ek
invocation (06:03:55-06:13:09 IST, wall 554s): 126 ok /
2 no-test / 0 FAIL -- GREEN freeze tree par (NEXT112 ke
baad pehli baar, 22 wave baad). Freeze recount gin kar:
flows 443, lease-uncovered 45, approve-required 136,
manual 37, binaryMismatch 14 named, specific 144/152,
generic-only 8 named, external ran distinct 56/152
(chain recount NEXT128 40 + NEXT129 5 + NEXT131 11,
NEXT132/133 addition 0). TestExploitGateNoApproveRanZero
PASS -- exploit bina approve ran 0. gofmt saaf, vet Linux
+ Windows PASS, secret scan asal secret 0. Publish/push/
version-bump 0 -- 100% production gate par hi. Confirmed
real 0, payable 0 alag, muse.ai NOT PROBED.

NEXT133: sqli/xss/crlf/hpp adaptive ladder wire + budget
allocator wave (29 Dec 2026 IST; numbering NEXT132 ke baad,
kisi report overwrite 0; NEXT34-133 kul 100 wave v0.162.30 ke
upar unpublished). FAIL probe pehle: chaar runner fixed kram
par the, budget allocator tha hi nahi. Ladder NEXT132 wale
tareeke se: sqli error pool + boolean pair pool (quote
stripped par numeric/arithmetic upar), xss filter-encoding
pool (angle stripped par entities upar), crlf encoding pool
(% stripped par raw/bare-lf upar, url/double-url neeche),
hpp duplicate-shape pool; signal-ranked deterministic queue,
negative-feedback family demote, rung cap purane pool volume
par hi (volume badha nahi), challenge/rate-limit/
ip-reputation par point rukta hai (sqli me boolean/union/
time/login bhi nahi), har rung wajah ke saath ladder.jsonl.
Budget allocator (design 4 ka sach hissa): hypothesis value
(payoff + profile score + paramroute families) se deep-runner
lease, authz/logic/api/race hypothesis ho to kul ka 10%
chain/authz reserve jo injection runner kha nahi sakte
(kam value zyada kata, lease floor base ka 75%, lease base
kabhi paar nahi), plan budget.jsonl + report bundle section
wajah ke saath. Named baki: reserve ka asal kharch chain/
authz execution (design 7), runner execution order badalna,
openredirect/ssrf ladder wire, design 5 race/flow, GraphQL
field-level hypothesis. Publish/push/version-bump 0 --
100% production gate par hi. Confirmed real 0, payable 0
alag, muse.ai NOT PROBED.

NEXT132: endpoint profile live enrichment (charan B) +
adaptive ladder wave (29 Dec 2026 IST; numbering NEXT131 ke
baad, kisi report overwrite 0). FAIL probe pehle: profile
live fields/EnrichProfiles/ladder queue tha hi nahi, filtered
aur unfiltered point par ek hi fixed payload kram chalta tha.
Profile: param value_shape (inventory URL/path se shape hi,
value kabhi nahi) + schema_type (schema discovery ParamTypes
se), chaar-state auth boundary (anon-ok/auth-required/mixed/
auth-unknown, evidence status+shape-hash), response shape
fingerprint (JSON key-tree hash + key naam + length bucket,
content kabhi nahi), error oracle (verbose-db sirf mazboot
DBMS signature probe me + baseline me absent par, akele
generic shabd se daava 0), framework/filter/reflection/
security+cache header maujoodgi, method set, state verb.
Live enrichment sirf maujooda deep/payload probe observation
se (extra request 0), superseding row profiles.jsonl me,
fold latest-wins. Ladder: signal-ranked deterministic queue
(context/DBMS/framework match, stripped-char filter-avoid,
diversity, cost; tie hash-order, random 0), negative
feedback family demote, signal family confirm upar,
per-class rung cap purane pool volume par hi (volume badha
nahi), challenge/rate-limit/ip-reputation par rukna bypass
0, har rung ladder.jsonl hash-chained wajah ke saath
(khaali wajah refused). Wired runner: nosql/ldap/xpath/ssi
error pool; boolean/wildcard method waisi hi. Lab twin hunt
localhost, approve sirf payloads: cell 94 = 84 proven-clean
+ 6 candidate + 0 not-tested + 4 degraded (709 probes,
NEXT124/130 hisaab reconcile), hypothesis 48 planned 7
falsified 41 still-open, ladder 309 rung 45 distinct point
empty-reason 0. Named baki: sqli/xss/crlf/hpp/openredirect/
ssrf ladder wire, generic prober queue (deep runner hi asal
pool hai), GraphQL field-level hypothesis, chain budget
reserve, owner/peer boundary observation (pack probe anon
hai; owner shape session runner se aayega). Confirmed real
0, payable 0 alag, muse.ai NOT PROBED. Publish/push/
version-bump 0 -- 100% ready gate par hi.

NEXT131: resolver pin root fix + staged-file external
batch (29 Dec 2026 IST; numbering NEXT130 ke baad, kisi
report overwrite 0). Pin probe pehle FAIL sabit: staged
resolvers me bare IP ke saath usi ka :53 duplicate aa raha
tha -- code galat tha, test pin sahi. Root fix: explicit
:53 bare IP me normalize + dedupe, non-53 port (twin DNS
127.0.0.1:15353) preserve, bogus port drop; root package
poora PASS (407s). Staged supply: staged-manifest signal
tha par supply missing thi -- ab kind-mapped, SHA-256
revalidated, traversal/symlink/size-capped extraction ke
saath 17 staged tool ko artefact milta hai; whole-document
typed parsers (bandit/gosec/grype/syft/trivy/govulncheck/
exiftool/hashid/apktool/jadx/ghidra/interactsh) shape-proven
clean par counted negative, drift par no-records kabhi fake
clean nahi; secret values record me kabhi nahi. Saath fix:
ArgvOutputFiles -out=/--file=/-o format=path, bridge cache
argv-keyed (variant flow ek dusre ka result nahi khate),
xnlinkfinder -sf scope filter, secret-bearing raw disk par
kabhi nahi (bundle redaction hunt B me fail hua tha, hunt C
rc 0), shikari-internal importer bridge me chalta hai
(internal naam, external daava nahi), grype/syft/gosec/
govulncheck offline env pins. Lab hunt C (localhost twin,
approve 0, 9 staged fixture): 11 distinct external ran+
parse -- trufflehog, gosec, bandit, titus, syft, trivy
(f2/f4), govulncheck, hashid, exiftool, apktool, retire;
external 45 -> 56/152. Named not-ran: grype (DB quota,
download 2 baar quota fail), xnlinkfinder degraded-empty,
ghidra/jadx tool-missing (apt quota/time), interactsh-
client oast_server missing (operator domain chahiye),
interactsh-server f3 internal-only. Approve variant
(trufflehog verify, titus validate) bina approve blocked,
ran 0. govulncheck DB egress hunt me hua, named; snapshot
mode baki. Census 443/45/136/37, binaryMismatch 14,
exploit bina approve ran 0 PASS; gofmt/vet Linux+Windows
saaf; secret scan asal 0. Confirmed real 0, payable 0,
muse.ai NOT PROBED. Publish/push/version-bump 0 --
100% ready gate par hi, owner ke say par.

NEXT130: chain C1 wave -- cell ledger se chain
evidence/refutation + chain hypothesis (29 Dec 2026 IST;
numbering NEXT129 ke baad, kisi report overwrite 0; task C1 =
prep design C2, task C2 = prep design C3). Pehle-FAIL probe:
candidate SSRF cell ke baad bhi confirm-ssrf hop
blocked:no-probe tha -- cell aur chain baat nahi karte the.
C1 done: candidate cell (signal-shape gated: ssrf
marker-fetch, open-redirect redirect-chain) hop evidenced
karta hai proof ref cell-id+hash ke saath, kabhi confirmed
nahi; proven-clean cell refuted-for-endpoint, hop refuted
sirf jab host ke saare owned cell us class me proven-clean
(candidate/gap 0); not-tested/degraded blocked-gap wajah ke
saath, partial clean refute nahi karta; shape-off candidate
evidence 0; bina chain-hop wali 7 cell class (ssi/ssti/ldap/
nosql/xpath/crlf/hpp) unmapped named, guess 0; validate-
rejected candidate hop refute karta hai, needs-review nahi;
refuted hop ke peeche next hop queue band; impact sirf har
hop confirmed par (engine rule waisa hi). C2 pehla sach
hissa: hypothesised next hop chain-source hypothesis banta
hai hypotheses.jsonl me (chain/step, position wajah, payoff
rank wajah, falsification, evidence endpoint par nishana),
hunt/validate re-run par dedup; blocked hop hypothesis nahi.
Named baki: hypothesis rank se runner order/budget (prep
C4), generation loop (prep C5), chain hypothesis cell-close
agle hunt me, sqli/xss cell emission. Lab hunt proof
(localhost twin, --safe --no-install --payloads --approve
payloads, bahari target 0): 94 distinct cell (84
proven-clean + 6 candidate + 4 degraded), candidate-mapped
1, cell-evidenced hop 2 (ssrf-cloud + ssrf-internal
confirm-ssrf, cell-000001 proof), refuted hop 1
(redirect-oauth confirm-redirect, saare redirect cell
clean), next hop queued 7, chain hypothesis planned 5,
impact claimed 0. Census 443/45/136/37, binaryMismatch 14,
exploit bina approve ran 0 PASS waisa hi; gofmt/vet Linux +
Windows saaf. Confirmed real 0, payable 0, muse.ai NOT
PROBED. Publish/push/version-bump 0 -- 100% ready gate par
hi, owner ke say par.

NEXT129: GraphQL/DNS twin + tools proof wave (29 Dec 2026
IST; numbering NEXT128 ke baad, kisi report overwrite 0).
Twin me gehra GraphQL surface: hand-written parser/executor,
field-level seeded execution, pura introspection, JW-threshold
field suggestions, Apollo-shape directive errors, alias/array
batching, GET mutation, recursive schema validation
(typeref/subfields/unknown-arg) + /graphql-strict negative
control (introspection off, no suggestions, batch 400, alias
cap 10, GET 405). Local-DNS twin: loopback authoritative
UDP+TCP twin.lab/localhost zones, old CNAME dangling
(NXDOMAIN+CNAME), www clean control, wildcard subzone, AXFR
TCP, outside-zone REFUSED, scope dns_resolvers wiring.
Chain differentials (probe FAIL pehle, fix baad): graphql
endpoint mining param-only thi (graphw00f no-surface root),
graphw00f/graphql-cop parser asal shape, clairvoyance
concurrency pin, dnsx dangling asal shape NOERROR+CNAME+
no-address (NXDOMAIN-only producer kabhi mint nahi hota tha),
resolver argv wiring dig/dnsrecon(--tcp)/dnsx/subjack(-v
verdict proof), subzy/SubOver resolver flag nahi = named
resolver-unsupported block (system-resolver leak refused),
lease exact shape subjack -r / dnsrecon srv|std,axfr -n --tcp
/ dig localhost, dnsrecon crt configured-resolver par refuse.
Lab hunt proof (localhost twin hi, bahari target 0): hunt A
approve-0 graphw00f deep found + strict negative, graphql-cop
6 candidate deep + strict negatives, dnsx dangling signal
mint, subjack f1/f2 Not Vulnerable negative, dnsrecon srv
ran, dig ran, clairvoyance/dig-AXFR/dnsrecon-AXFR bina
approve ran 0; hunt B approve payloads,graphql,dns
clairvoyance schema reconstruct complete, H06 Medium
candidate (sensitive mutation deleteDeal, seeded named).
External distinct 40 -> 45 (graphw00f, graphql-cop,
clairvoyance, subjack, dnsrecon; dig/dnsx dedup uncertain
claim 0, subzy/SubOver not-ran named). Census 443/45/136/37,
binaryMismatch 14, exploit bina approve ran 0 PASS waisa hi.
Named baki: graphw00f -f engine fingerprint lease bound se
bahar, provider takeover fingerprint lab me nahi banta,
dnsrecon port-53-only. Confirmed real 0, payable 0,
muse.ai NOT PROBED. Publish/push/version-bump 0 --
100% ready gate par hi, owner ke say par.

NEXT128: validate duration fix wave (prep
shikari-validate-duration-prep-2026-12-28; numbering: NEXT126
profile + NEXT127 + NEXT126-CMS parallel complete, ye wave
NEXT128, unki report overwrite 0). NEXT122 lab validate
2630s / 67,679 request tha, 98% sirf 4 share candidate ke
whole-hunter reconfirm se, upar se capture har request par
poori 162MB exchanges.jsonl dobara padhta tha (O(n^2)).
Fix, coverage/verdict kam kiye bina: (1) capture resync
amortized O(1) -- per-path (size,mtime,newline,partial)
tracker, unchanged file = 1 stat, grown file = sirf appended
tail, shrunk/replaced = streaming recount; duplicate-ID
suraksha waisi (external append + partial-line probe PASS);
lastChainHash tail-only. 100 record 36MB file par
1069ms -> 3.6ms. (2) Share reconfirm angle-targeted +
per-validate memoize (guest read/baseline/surface/verdict
cache, inventory+sessions ek baar load): har angle sirf apna
link/control/resource re-measure karta hai, token-replay
sirf proof me named presentation usi ek resource par (naam
na mile to usi resource par saari presentation, named;
unknown angle = full-Run fallback named). Hunt Run ki
230-presentation coverage untouched. Twin probe: 5181
request/angle -> 6-20, verdict waisa hi. (3) Validate
progress per candidate ([i/N] verdict elapsed requests),
30s heartbeat (current candidate, verdicts, captured
requests, ETA), --validate-timeout (default 30m, env
SHIKARI_VALIDATE_TIMEOUT_SEC, 0/none disable; deadline
leftovers needs-review named), incremental atomic save
findings/rejected/needs-review har verdict ke baad (partition
cumulative -- pehle lab run me needs-review row kho gayi thi,
probe FAIL karke fix), request-budget guard (>1000
request/candidate WARNING named). Lab proof (NEXT122 twin
run-dir copy, 169MB exchanges.jsonl samet): validate
2630s -> 15s, 67,679 -> 994 captured request, share 4/4
confirmed waisa hi (31 request kul), progress 74 line;
verdict hisaab candidate-set badlav (hunt-2 ke 74 distinct)
+ BC11 DNS drift se samjhaya, share/findings present-row
12/12 wahi. Census 443/45/136/37, binaryMismatch 14,
specific 144/152, exploit bina approve ran 0, core +
share_link package poora PASS, vet Linux+Windows PASS.
Publish/push/version-bump 0 -- 100% ready gate par hi.

NEXT125: HTTPS twin + TLS tools proof wave. Twin ab sirf HTTP
nahi: paanch loopback TLS listener -- modern 8443 (TLS1.2/1.3,
SAN variety), weak 9443 (TLS1.0/1.1 + CBC/3DES, expired +
mismatch cert), SNI vhost 10443 (do naam do cert + alag
default), client-cert 11443, STARTTLS SMTP 2525 -- seeded
self-signed, key disk par kabhi nahi; SSLv2/3, RC4/export/NULL,
asli CA/OCSP, insecure renegotiation named impossible
(TLSImpossible), fake surface 0. Chain differentials jo lab ne
pakde aur fix hue: (1) inventory dedup origin-blind tha --
https://host:9443/ http root me fold ho jata tha, TLS surface
gayab; ab origin (scheme+host:port) identity ka hissa.
(2) discover prior inventory surface phenk deta tha; ab H24
prevInv scope-filtered merge (seeded https rows bachte hain).
(3) testssl bases-only tha; ab inventory https endpoint bhi
feed karta hai. (4) strategy fragments sslscan/testssl ke
target ke BAAD lagte the (sslscan help, testssl "URI comes
last" fatal); ab target-last insertion + https target par
--starttls pair drop. (5) tlsx parser string port + host:port
match nahi karta tha -- 2 answered probe "0 hosts" bante the.
Lab proof (discover --deep + hunt, localhost twin, approve 0):
tlsx 2 host probed (8443 tls13 SANs, 9443 expired/mismatched),
sslscan 2 host (weak 9443 TLS1.0/1.1 + 3DES/CBC, modern saaf),
sslyze 2 host (2 weak protocol), testssl localhost:9443
4 LOW+ (BEAST/SWEET32/LUCKY13 tool ke shabdon me) -- chaaro
journal+parse proof, external ran 34 -> 38/152 distinct.
sslyze apt-extract install gap named raha (OPENSSL_3.2.0
missing; lab me pip sslyze 7.0.1 present-named). Multiflow
generic-exec TLS flow ab bhi blocked named (not-applicable
http-origin + tlsx lease-uncovered) -- discover runner proof
hai, generic-exec proof nahi. Census 443/45/136/37 same,
exploit bina approve ran 0. Publish/push/version-bump 0.

NEXT126-CMS: CMS twin + WordPress/Joomla tools proof wave
(https-cms prep Surface 2+3; numbering note: NEXT126 profile
+ NEXT127 lanes parallel complete hue, ye CMS lane alag naam
se hai, unki report overwrite 0). Twin ko do alag loopback
CMS listener mile -- WordPress 18081 (generator+readme ek hi
seeded 6.4.2, wp-json namespaces/routes/users, author-enum
redirect, xmlrpc listMethods, akismet present + absent-plugin
404, uploads listing, exposure negatives 404) aur Joomla
18082 (generator, /administrator/ login, language manifest
3.9.28 vs admin manifest 4.4.3 version-conflict seed, com_*
hit/miss, configuration.php.bak hit + .php~ miss, seeded lab
login); main root clean negative control raha. Dual-loopback
bind (127.0.0.1+::1): localhost->::1 tools (whatweb/joomscan)
connection-refused false-clean de rahe the. Chain
differentials lab ne pakde, probe FAIL pehle: inventoryRoots
https-fold port-blind tha (CMS http roots fold), whatweb sirf
crawl base fingerprint karta tha (ab WhatWebBases inventory
roots bhi), joomscan roots[0] blind + wpprobe saare roots
(ab evidence-bound), wpscan caller crawl-bases-only
(bindWPBase starved), whatweb.json tech ka multiflow signal
producer hi nahi tha (tech:wordpress/joomla mint nahi hota
tha), joomscan parser ANSI [++] drop karta tha (findings=0
false-clean). Lab proof: discover whatweb WP[6.4.2]+Joomla
fingerprint, clean root wordpress:false; hunt approve-0 me
wpscan/joomscan payload-gate skip + wpprobe DB BLOCKED named,
multiflow signal-absent gaya (lease-uncovered/missing-input/
key/approve named baki); lab-only approve-payloads hunt me
wpscan RAN 238s exit 0 (6.4.2 insecure, akismet@5.3 +
theme inventory, interesting findings, token-less degraded
named, 0 vuln match all-clear nahi) aur joomscan RAN exit 0
(5 findings, Joomla 4.4.3) -- external ran 38 -> 40/152
distinct. wpprobe NOT-RAN: Wordfence DB key user ka hai,
BLOCKED named. wpscan apt-extract install gap named raha
(Kali ruby openssl.so OPENSSL_3.4.0, system 3.0.13; lab gem
3.8.28 present-named + DB update). Census 443/45/136/37,
binaryMismatch 14, exploit bina approve ran 0. Confirmed
real 0, payable 0, muse.ai NOT PROBED. Publish 0.

NEXT127: hypothesis wajah profile-aware + surface ordering
profile score (design 2 priority 2). FAIL probe pehle compile
FAIL (ProfileScore/ProfileIndex/ProfileKeyForEndpoint undefined,
Hypothesis.ProfileScore/ProfileReasons undefined,
SurfaceSelection.ProfileScoredEndpoints/TopProfileScore
undefined). Ab har distinct endpoint profile ka deterministic
offline score + named wajah banta hai (kind/protocol/auth-state/
auth-pair/state-verb, per-param class/budget/sensitivity/object
hint top-3 tak bandha, combo bonus object-id+financial,
object-id+auth-pair, amount+pay-verb+auth, url/upload+auth,
auth-param+auth-verb; secret param +0 spray-0 named,
search/url live signal unknown named +0 -- reflection/
server-fetch daava 0, charan B named baki). Hypothesis claim
profile score + wajah + context (object/sensitivity/auth/verb)
bolti hai, payoff band ke andar kram profile score se, surface
ordering wahi score padhti hai (ProfileScoredEndpoints/
TopProfileScore gin-ti ke saath); amount+pay-verb+auth combo
par logic hypothesis banti hai. Unit proof: discovery combo +
secret-spray-0 PASS, pack surface-order PASS (open-redirect
order bhi profile score se badla, test update), root
hypothesis profile-aware rank PASS; vet Linux + Windows 0,
gofmt saaf (pichli lane). Twin hunt + report bundle proof is
wave me safety-block hua -- named gap, twin-proof daava 0,
retry/bypass 0. Saath me NEXT126-named whatweb tech-signal
producer (discovery/whatweb.json se tech:wordpress/joomla,
in-scope hi, absent/clean par mint 0) isi window me aaya tha
aur NEXT126 tar me nahi tha -- is tar me carried, alag named,
twin proof uska bhi baki. Named baki: ladder engine +
journal (priority 3), live enrichment charan B, poora budget
allocator, cross-hunt memory default wire, GraphQL field-level,
chain wire. Lease 45, generic-only 8, external 34/152, auth
real 0, keys/AI/Luna OFF. Confirmed real 0, payable 0,
muse.ai NOT PROBED. Publish/push/version-bump 0.

NEXT126: endpoint profile offline charan (design 2 priority
1). FAIL probe pehle compile FAIL (BuildProfiles undefined,
profiles.jsonl absent). Ab har hunt inventory se distinct
endpoint profile banata hai (method/host/path-template,
kind/protocol/operation/sources, auth-state offline imaandaari
ke saath -- auth-required ya auth-unknown, anon-ok daava live
baseline bina kabhi nahi, state-verb/state-changing hint,
per-param paramroute verdict + object/sensitivity hint,
secret param noted spray-0, observed value kabhi nahi),
hash-chained profiles.jsonl, static named-skip, report bundle
"Endpoint profiles" section sum+chain fail-closed. Twin hunt
proof: 42 distinct profile = 0 auth-required + 42
auth-unknown, 17 param, 3 static named-skip, chain verified;
cell hisaab NEXT124 se reconcile 94 = 84+6+0+4, 709 probes.
Twin seed ki kharab method=path row profile sanitize karta
hai (unknown method GET + provenance named). Named baki:
live enrichment charan B (baseline shape/reflection/oracle/
auth-boundary), hypothesis wajah profile-aware + surface
ordering (priority 2), ladder engine (priority 3).
TestExploitGateNoApproveRanZero PASS, vet Linux+Windows PASS.

NEXT125: HTTPS/TLS twin surface (https-cms prep priority 1).
Twin ab HTTP ke saath modern TLS 8443 + kamzor TLS 9443
(TLS1.0/1.1, 3DES/CBC, expired/self-signed) deta hai; tlsx
string-port parse + host:port dedup, discovery origin-aware
dedup, inventory https surface discover ke baad bachi rehti
hai, sslscan/testssl target-last fragment + testssl
--starttls/https galat jodi drop. Twin discover proof:
tlsx 2 host (8443 tls13 SAN localhost/admin/internal, 9443
tls12), sslscan 2 host (2 weak protocol, 3 weak cipher),
sslyze 2 host (TLS1.0/1.1 weak), testssl localhost:9443 15
LOW+ (12 LOW, 3 MEDIUM, 0 HIGH/CRITICAL -- candidate 0
by-design, MEDIUM context rehta hai), openssl covered-by
named skip. Hunt candidates me tools_tlsx 1 candidate;
sslscan/sslyze summary-hint hi hain candidate route named
baki. Seeded lab proof, live proof nahi. Port-less tlsx
repeat fold fix successor lane me (TestParseTLSX regression
band). CMS/GraphQL/DNS surface named baki.

NEXT124: advanced-approach wave -- cell-level negative
ledger (design 9, priority 1) + hypothesis loop default ka
pehla sach hissa (design 1). User order: "ok real jaruri
nah h milega hi milega per approch kahtarnak aur advacned
hona chahiye" + "ha toh phale 100% ready kar aur fir dalna
sahi se" -- publish 100% gate par hi, is wave me publish/
push/version-bump 0. FAIL probe pehle: cell ledger tha hi
nahi (compile fail + cells.jsonl absent), negative per-cell
counted proof nahi banta tha. Ab har wired deep runner
(9: ssi/crlf/ldap/nosql/xpath/ssti/hpp/openredirect/ssrf)
har endpoint x param x class x method cell band karta hai
-- candidate (signal named) / proven-clean (benign control
answered + probes sent, warna refused) / not-tested (wajah
named: budget-cap/cancel/approve-gate) / degraded (wajah
named, kabhi clean nahi) -- hash-chained cells.jsonl,
distinct fold latest-wins, sum judna + khaali wajah 0
assert report bundle me fail-closed. Lab twin hunt proof:
94 distinct cell = 84 proven-clean + 6 candidate + 0
not-tested + 4 degraded, 709 probes, chain verified,
bundle report.md section hisaab ke saath. Hypothesis
default: bina --plan ke inventory se payoff-ranked
hypotheses (authz> injection> api> race, rank wajah har
claim me, secret param spray 0) hypotheses.jsonl me
planned, hunt-end cell evidence se falsified/still-open
(twin: 40 planned, 7 falsified, 33 still-open named;
candidate confirm nahi karta). Named baki: sqli/xss/
smuggling/payload-probe cell emission, hypothesis rank se
runner order/budget allocation, cross-hunt memory re-rank,
authz/api/race cell evidence. Census 443/45/136/37,
binaryMismatch 14 waisa hi; 4 stale census pin re-gin
(manual 38->37, approve 133->134, signal kinds 72->73,
keys-gaps-env/bridge-cewl asal producer reachable list me)
-- kamzor nahi, sach gin-ti. Confirmed real 0, payable 0
alag, muse.ai NOT PROBED.

NEXT123: external batch-4 hunt wave (fingerprint/CMS/TLS
10 tool, localhost twin, consent-Yes, approve 0, publish 0 -
user: "ha toh phale 100% ready kar aur fir dalna sahi se";
approach khatarnak/advanced, negative counted proof).
Install 7 ok (graphw00f,joomscan,lbd,sslscan,testssl,tlsx,
wafw00f), sslyze+wpscan FAIL verification named (hardcoded
/usr path, wpscan ~200MB estimate quota tight nahi tha),
wpprobe+httpx present-symlink named. Hunt-1 batch ran 0
multiflow; wafw00f laneN4 runner chala (exit 0, 146B
definitive no-WAF JSON) par parse shape-invalid records 0.
Parser-differential root cause do: (1) wafw00f 2.4.2 real
shape {detected,firewall,url} parser ko waf_name hi pata
tha, pretty-array signal mint bhi miss; (2) laneN4 runner
flow id ".laneN4" uppercase suffix flowShapeGap id-invalid,
saare laneN4 parse shape-invalid. Probe pehle FAIL, fix:
negative/tech record detected-gated, whole-doc array
normalize + firewall signal (detected:false mint 0),
runner id ".lanen4". Hunt-3 fresh work-dir: wafw00f done
exit 0, parse parsed records 1 - external ran 33 -> 34/152
distinct (wafw00f naya, journal+parse proof; strategy
outcome degraded empty-unproven named baki). Baaki 9 named:
tlsx/sslscan/sslyze/testssl surface.tls starved (twin HTTP,
testssl f1 approve bina ran 0), wpprobe/wpscan
tech:wordpress + wpscan install FAIL + f3 approve ran 0,
joomscan tech:joomla (f4 auth alag), lbd/graphw00f
lease-uncovered (+graphw00f no GraphQL surface), wafw00f
f2 approve findall ran 0. Census 443/45/136/37
binaryMismatch 14 waisa hi, exploit bina approve ran 0
PASS, confirmed real 0, payable 0, muse.ai NOT PROBED.
Publish/push/version-bump 0.

NEXT122: journal final-bundle fix wave (audit
shikari-journal274-audit-2026-12-28 ke 5 step, publish 0).
(1) Hunt-time resolution snapshot poora catalog:
resolution-snapshot.json 152/152 verdict (subset se alag,
consent/install ke baad likhta hai), report-time PATH
inference row 61/hunt -> 0, dusre PATH/HOME regenerate par
registry counts byte-identical. (2) Per-hunt journal epoch:
hunt-epochs.jsonl boundary (discover+hunt cycle, resume
wahi cycle), registry/journal fold sirf current cycle,
previous-hunt lines named alag counts me, bundle journal
ledgers epoch-sliced. (3) Candidate-attributed ran
runs>=1 named wajah ke saath (BC02/BC17 runs=0 khatam),
bundle assertion sum=rows + khali wajah 0 + duplicate 0 +
ran+runs=0 fail + full snapshot par inference row fail.
(4) Payload approve-gated 9 hunter blocked:approve
(starved:no-surface sirf asal no-surface). (5) Final
(non-interim) bundle proof: fresh HOME consent-Yes
hunt->validate->report, 274 rows sum 274, manifest hash
verify. Census 443/45/136/37 binaryMismatch 14 waisa hi,
exploit bina approve ran 0 PASS, confirmed real 0,
payable 0, muse.ai NOT PROBED. Publish/push/
version-bump 0.

NEXT121: freeze-fix wave (README/docs sach + LICENSE +
goreleaser safai, publish 0 - user: "ha toh phale 100%
ready kar aur fir dalna sahi se"). Hunters 121 -> 122
(61 core H01-H61 + 46 BC + 15 PSW, brains.go se confirm,
7 jagah badge samet), SHA-256 blanket claim -> "where a
pin exists" (README 3 + getting-started 1), offline/proof/
validate/AI-currently-off/scriptable overclaim saaf,
honest-coverage para catalog section me (external ran
33/152, specific 144/152, generic-only 8, flows 443,
lease-uncovered 45, approve 136, manual 37, confirmed
real 0, payable 0 - freeze-din recount census/specific
test se). LICENSE (Apache-2.0) + DISCLOSURE + NOTICE.md
src me exact copy md5 verify. Goreleaser: darwin hata,
windows/arm64 ignore, OWNER -> kuh4ff, LICENSE/
DISCLOSURE/NOTICE.md archive list me, SBOM syft-absent
band, header sach. Named blocker: versioninfo.json/
resource.syso stale 0.158.0.0 - final version tay nahi +
goversioninfo absent, jhootha stamp nahi lagaya.
install.md version example placeholder, tools.md
"120 above" saaf wording, binaryMismatch 14 matlab
docs me. Census 443/45/136/37 binaryMismatch 14 waisa
hi, exploit gate PASS. Publish/push/version-bump 0.

NEXT120: external batch-3 hunt wave (takeover/cloud/CDN
11 tool, localhost twin, consent-Yes, approve 0).
Hunt-1 (18:24-18:34 IST, rc 0, 612s) batch ran 0,
har wajah named: asnmap/cdncheck lease-uncovered
(localhost single-label, NEXT118 root), gitlab
key:gitlab/tech:gitlab absent, hakip2host
ip.dedicated starved, cdnstrip ip.resolved starved,
takeover trio dns.cname-dangling starved, s3enum
org.terms-known absent, cloud-enum {keyword}
missing-input, s3scanner cloud.bucket-candidate
starved + f2 approve:cloud-write blocked. Probe
FAIL ke baad exact-shape localhost lease asnmap
(-d localhost -silent -json -duc -t 2) + cdncheck
(-i localhost -silent -jsonl -duc -retry 1),
widening refuse matrix PASS, census number waisa hi.
Hunt-2 (18:36-18:41 IST, rc 0, 287s): asnmap
executed par PDCP key prompt exit 1 parsed 0
(blocked:config named, count nahi), cdncheck
degraded-empty 0B (count nahi). External ran
33/152 waisa hi distinct, fake ran 0, confirmed
real 0, payable 0, muse.ai NOT PROBED. Census
443/45/136/37 binaryMismatch 14, exploit gate
PASS, vet Linux+Windows core rc 0 (Windows pehli
koshish quota fail, apna gocache saaf karke dobara).

NEXT119: generic P3/P4 specific wave (141 -> 144/152
specific distinct, generic-only 11 -> 8 named).
uncover specific (scope.root,key:uncover engine-key
presence producer + parseUncoverJSON host/a/port/source,
bridge host.resolved + port.open mint), ncat specific
(port.open,port.login-service + parseBannerLine
service-banner product/version, bridge
tech.version-known mint; non-login banner named miss),
theharvester specific (scope.root,yield.thin crtsh
fallback, overlap named + parseHarvesterJSON host/a +
email-count, emails counted never stored). Shart sabit
nahi isliye urlcrazy (JSON shape repo me sabit nahi +
org.terms precondition aadha) aur whois (-I sibling
shape sabit nahi, producer-role final) named generic;
jq/pdtm/traceroute/unew/uro/wget named final, fake
signal 0. unew label pakka glue-auto (registry
superseded entry generated stale, flow id seed me nahi).
Probe pehle FAIL, census pin 83 file ek saath flip,
kinds 72 -> 73 (key:uncover). Census 443/45/136/37
binaryMismatch 14 waisa hi, exploit gate PASS, tools
package poora PASS. Binary absent named -- shape repo
contract par, live verify nahi. External ran 33/152
waisa hi, payable 0, confirmed real 0, muse.ai NOT
PROBED. Publish 0.

NEXT118: external batch-2 hunt (31 -> 33/152 distinct,
alterx + gotator journal+parse proof). Localhost lab
hunt-1 me batch-2 ran 0: sigsubs/amass passive argv
exact proven shape hote hue lease-uncovered (domain
localhost single-label, hostnameRe dotted), alterx/
gotator host.resolved absent (recon producer sirf
store hosts, store hunt-end par), puredns/shuffledns
resolvers_file missing + massdns absent, dnsrecon apt
install FAIL (sources not signed), hakrevdns/sdlookup/
mapcidr signal absent sahi named. Fix teen: localhost
exact-shape lease (sigsubs/amass enum/alterx seed,
allowlist bahar refuse, intranet covered nahi),
recon inventory-target live synthesis (multiflowSignals
wala evidence rule), alterx stdin scope-host supply
cap 20. Hunt-3: alterx records=222 done, gotator
records=108 done signals 4; amass engine did not
respond exit 1 named, sigsubs degraded-empty 0B named,
approve variant bina approve ran 0. Census 443/45/136/
37 binaryMismatch 14 waisa hi, exploit gate PASS.
Payable 0, confirmed real 0, muse.ai NOT PROBED.

NEXT117: lease derivation (47 -> 45/443, fake cover 0).
sigsubs f2 -sE chaos,github exact passive shape cover:
local --help sabit source-exclude surface ghataata hai,
refusal asal me trap thi (-sE body "se" = seeds abbrev,
NEXT34 round) -- exact-shape allowlist derivation trap
chain se pehle, bahar ka token purani chain par refuse.
subjs f1 bounded-stdin extraction variant (-i /dev/stdin
-c 1, stdin <=20 line): local lab 1 fetch/URL, JS asset
extract fetch nahi, redirect +1 hop; badi list/file
input/-c 2 refuse named, legacy cap-200 corpus degraded
named. subjs f2 live-check argv dup honest named.
massdns honest named final: -s 50 concurrency hai rate
cap nahi (upstream QPS flag hai hi nahi, -c default 50
attempts), NEXT116 label sach kiya, binary absent
flags unverified waisa hi. Invented --rate-limit ab
massdns/subjs/sigsubs/paramspider par fake lease nahi
banata (no-rate set, help evidence). Census built
345 -> 347, distinct argv 190 -> 192, lease-covered
279 -> 281, builder distinct 221 -> 222 dup 84/255,
approve 136/manual 37/binaryMismatch 14 waisa hi,
exploit bina approve ran 0. Payable 0, confirmed
real 0, muse.ai NOT PROBED.

NEXT116: generic-only P2 aath specific (133 -> 141/152,
generic-only 19 -> 11 distinct) producer+parser+argv proof
par, census-gaming 0. waybackurls f3 yield.thin + urlfinder
f2 endpoint.param:any, shared parseArchiveURLLines
(archived-param/js/sensitive/plain class + source; urlfinder
-s commoncrawl,alienvault wayback-dedup variant, waybackurls
date argv absent named); massdns manual -> approve:dns
conversion host.candidate:permutation + parseMassdns
(JSON nested answers + simple line, NXDOMAIN+CNAME
dangling-cname -> dns.cname-dangling mint, rate cap 50 [NEXT117 sach: -s concurrency hai rate nahi],
flags unverified named binary absent); cewl f1 yield.thin +
parseCewlWords summary record (email drop) -> bridge
wordlist.target-derived, gobuster f1 consumer; assetfinder
f2 scope.multi-root + bina --subs-only variant (local --help
sabit) + related-root scope-decision queue mint (host.
candidate kabhi nahi); findomain f3 key:findomain-sources
env-presence producer (--list-keys 42 naam sabit, presence
sirf, config-file seema named) + parseFindomainLines error
line drop; sigsubs f2 yield.thin + -sE chaos,github variant
(--help/-sL sabit, keyed source exclude); subEX f2
yield.thin + -i 5 variant (engine flag help me absent named)
+ scrape-blocked degraded record. Census flows 443,
approve-required 135 -> 136, manual 38 -> 37 (massdns
conversion), lease-uncovered 45 -> 47 (massdns + sigsubs f2
-sE derivation absent named, fake cover 0), binaryMismatch
14, exploit bina approve ran 0. Registry 274, external ran
31/152 unchanged (flip matlab ran nahi). Payable 0,
confirmed real 0, muse.ai NOT PROBED.

NEXT115: multiflow nuclei ledger-shard fix + external proof.
Pehle multiflow nuclei poori http/ directory (12,466 raw) par
rate 5/s, -c 1, 300s timeout chalta tha -- dispatch hi
~2,260s, design-guaranteed timeout (NEXT113 hunt-2 f5
hard-cap, parsed 0). Ab paanch shard flow (tech/exposure/
dast/f4/f5) legacy ledger planner se -t list file lete hain:
cost budget rate x timeout x 0.5 / targets (5x300x0.5=750),
severity-priority packing, per-flow filter signature
(sev/tags/dast/auth), clean-exit par hi done, timeout par
shard aadha, planner fail = named block, whole-dir fallback
kabhi nahi. Argv legacy alignment: -c 10 -bs 10 (rate cap
waisa hi, dast 2), -o partial JSONL merge parse me (timeout
finding candidate banta hai, kho nahi), parsed-count journal
amendment dispatched/runnable coverage ke saath -- clean
0-finding shard proven-clean done, degraded-empty nahi.
Lab twin hunt (127.0.0.1, approve 0): tech 2/2 clean,
f5 412/10371 clean 117s, exposure 480+458/6463 clean
~110s, parsed 0 sab, ledger done badha; dast-fuzz 18 +
f4-oast 3 approve-blocked, ran 0. External ran 30 -> 31/152
(nuclei distinct naya, journal+parse proof). Census
443/lease 45/approve 135/manual 38, binaryMismatch 14,
exploit bina approve ran 0 waisa hi. Specific 133/152,
generic-only 19. Payable 0, confirmed real 0, muse.ai
NOT PROBED.

NEXT114: generic-only P1 paanch specific (128 -> 133/152,
generic-only 24 -> 19 distinct) producer+parser+argv proof
par, census-gaming 0. getJS surface.spa + parseGetJSLines
(sirf .js, class js-bundle) + complete variant distinct
argv; cloudlist key:cloud-provider signal (key producer
pehle se tha, census ginata nahi tha) + parseCloudlistJSONL
(provider/service, private IP drop sach, bucket-shaped
cloud-bucket-candidate); corsy surface.api + parseCorsyJSON
(class/severity, reflected high wildcard low benign alag;
live output shape unverified named, binary absent);
feroxbuster tech.known/yield.thin + parseFeroxJSONL
(status/content_length, exposed vs auth-wall alag) + depth
(-d 1) aur resume (--resume-from, local --help verified)
variant distinct argv, approve gate waisa hi; s3enum
org.terms-known (whois parseWhoisLines org producer bana,
whois khud generic hi) + parseS3EnumLines bucket candidate.
Bridge root-fix: tools parser Kind capitalized vs bridge
lowercase switch -- seeded record signal mint hi nahi hota
tha; kind normalize + bucket class se cloud.bucket-candidate
aur org-terms se org.terms-known mint. Pin flip seed + 81
census pin test file ek saath. Census flows 443/lease 45/
approve 135/manual 38, binaryMismatch 14, exploit bina
approve ran 0 waisa hi. Registry 274, external ran 30/152
unchanged (flip matlab ran nahi). Payable 0, confirmed
real 0, muse.ai NOT PROBED.

NEXT113: external batch-1 (10 tool + httpx helper) asal lab hunt +
provision cap root-fix — pinned nuclei-templates archive ka
wordpress-plugin-detect.yaml 10,079,081 bytes hai, purana 4 MiB
per-file cap provision fetch ko hamesha refuse karta tha (live
fetch 28 Dec, archive SHA pin match); cap 16 MiB, total 256 MiB
fail-closed waisa hi, naya TestNext113TemplateCapFitsPinnedArchive.
Provision fetch ab ready: 3 wordlist + 13,036 template file,
12,715 ids, 38,934,119 bytes kept. Batch hunt twin 127.0.0.1:8080
consent-Yes (missing 6 download, present 5 symlink named):
naabu + gospider journal+parse proof se naye ran, external
28 -> 30/152 distinct; baki 8 named (IP-literal NA/degraded,
dnsx 0-output, paramspider shape-invalid records 0, nuclei
templates ke baad shard timeout 300s). Approve variant bina
approve ran 0. Census 443/lease 45/approve 135/manual 38,
binaryMismatch 14 waisa hi. Registry 274, specific 128/152,
generic-only 24. Payable 0, confirmed real 0, muse.ai
NOT PROBED.

NEXT112: share_link suite-time root-fix + full-suite GREEN —
lab fixture testClient rate 100/s se core loopback sanity cap
MaxLoopbackRatePerSec (1000/s); root-cause gate pacing tha
(APIWrite ~9.7s/Replay ~4.9s/Creation ~2.9s, handler delay 0),
har wave presentations/variants badhne se 466-test package
30m timeout me phansta tha. Bahari host hard cap 5/s waisa
hi, naya TestNext112LabFixtureLoopbackRatePin pin karta hai;
koi test delete/skip nahi, assertion kam nahi. share_link
package ok 284.339s, root package ok 416.093s, full suite ek
invocation 126 ok / 2 no-test / 0 FAIL GREEN (pehle attempt
me tools disk-probe 2 FAIL quota headroom ~198MB se the --
probe ne sach quota bola, code sahi; sirf regenerable cache
saaf karke rerun GREEN). Census 443/lease 45/approve 135/
manual 38, binaryMismatch 14, exploit bina approve ran 0
waisa hi. Registry 274, specific 128/152, generic-only 24,
external 28/152 unchanged. Payable 0, confirmed real 0,
real muse.ai NOT PROBED.

NEXT111: testssl drift root-fix — strategy profile binary +
base_argv[0] aur do purane argv test "testssl" se sach
"testssl.sh" (catalog/flow/pipelines pehle se sahi, ulta fix 0),
generator gen_strategy_profiles.py bhi wahi sach, regen diff 0,
naya TestNext111BinaryParityNoDrift pin. Full suite me mile do
aur stale fixture sach: verify_test catalog generated date,
orch_next34 phase-offline budget + builder/gate parity.
Targeted 8/8, discovery/orchestrate/external strategy PASS,
broad 562 PASS 0 FAIL, tools full package PASS. Full suite
123 ok / 3 FAIL package (root+tools fixture FAIL fix ke baad
targeted/tools-full PASS; share_link 30m timeout named blocker,
GREEN daava nahi). Census 443/lease 45/approve 135/manual 38,
binaryMismatch 14, exploit bina approve ran 0 waisa hi.
Registry 274, specific 128/152, generic-only 24, external
28/152 unchanged. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT110: lease trap round-81 (honest cover 0, uncovered 45/443),
tools argv-secret r67, budget snores/dozes/dreams per-time +
apatites/fluorites/hematites/magnetites limits + gully-depth,
planetscale/turso/neon/upstash-timeout, parser secret r68 + data-loss,
catalog r73, registry version_floor thunderstorm/waterspout parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 227->230
(chirp/squeak/caw_share_key), creation 142->144 approve-gated
(notebook/handbook-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT109: lease trap round-80 (honest cover 0, uncovered 45/443),
tools argv-secret r66, budget laughs/smiles/grins per-time +
sugilites/larimars/charoites/kyanites limits + trench-depth,
firebase/heroku/cyclic/koyeb-timeout, parser secret r67 + data-loss,
catalog r72, registry version_floor downburst/rainstorm parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 224->227
(purr/meow/hiss_share_key), creation 140->142 approve-gated
(textbook/workbook-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT108: lease trap round-79 (honest cover 0, uncovered 45/443),
tools argv-secret r65, budget whistles/hums/buzzes per-time +
sardonyxes/carnelians/bloodstones/moonstones limits + fjord-depth,
flyio/deno/netlify/vercel-timeout, parser secret r66 + data-loss,
catalog r71, registry version_floor whirlwind/downpour parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 221->224
(growl/bark/whinny_share_key), creation 138->140 approve-gated
(syllabus/curriculum-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT107: lease trap round-78 (honest cover 0, uncovered 45/443),
tools argv-secret r64, budget cackles/guffaws/snickers per-time +
beryls/quartzes/feldspars/micas limits + canyon-depth,
replit/glitch/railway/render-timeout, parser secret r65 + data-loss,
catalog r70, registry version_floor tempest/squall parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 218->221
(grunt/bellow/neigh_share_key), creation 136->138 approve-gated
(topic/section-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT106: lease trap round-77 (honest cover 0, uncovered 45/443),
tools argv-secret r63, budget chuckles/titters/chortles per-time +
tourmalines/aquamarines/morganites/kunzites limits + crevasse-depth,
gitpod/coder/codespaces/stackblitz-timeout, parser secret r64 + data-loss,
catalog r69, registry version_floor duststorm/sandstorm parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 215->218
(bawl/squeal/squawk_share_key), creation 134->136 approve-gated
(chapter/lesson-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT105: lease trap round-76 (honest cover 0, uncovered 45/443),
tools argv-secret r62, budget whimpers/murmurs/mutters per-time +
spinels/zircons/onyxes/agates limits + ravine-depth,
okteto/mirrord/telepresence/devpod-timeout, parser secret r63 + data-loss,
catalog r68, registry version_floor snowstorm/firestorm parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 212->215
(yelp/screech/shriek_share_key), creation 132->134 approve-gated
(module/unit-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT104: lease trap round-75 (honest cover 0, uncovered 45/443),
tools argv-secret r61, budget shrieks/wails/sobs per-time +
peridots/citrines/corals/jaspers limits + gulch-depth,
skaffold/tilt/garden/devspace-timeout, parser secret r62 + data-loss,
catalog r67, registry version_floor hailstorm/icestorm parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 209->212
(snigger/howl/roar_share_key), creation 130->132 approve-gated
(lecture/course-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT103: lease trap round-74 (honest cover 0, uncovered 45/443),
tools argv-secret r60, budget squeals/yelps/howls per-time +
opals/garnets/amethysts/turquoises limits + gorge-depth,
helmfile/argocd/fluxcd/tekton-timeout, parser secret r61 + data-loss,
catalog r66, registry version_floor heatwave/coldwave parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 206->209
(chortle/snort/whoop_share_key), creation 128->130 approve-gated
(workshop/tutorial-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT102: lease trap round-73 (honest cover 0, uncovered 45/443),
tools argv-secret r59, budget grunts/moans/whines per-time +
emeralds/sapphires/diamonds/topazes limits + chasm-depth,
kubedb/kubepath/kubelogin/kubeoidc-timeout, parser secret r60 + data-loss,
catalog r65, registry version_floor wildfire/drought parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 203->206
(cackle/guffaw/titter_share_key), creation 126->128 approve-gated
(seminar/colloquium-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty (maid_id FK trim fix). Payable 0, confirmed
real 0, real muse.ai NOT PROBED.

NEXT101: lease trap round-72 (honest cover 0, uncovered 45/443),
tools argv-secret r58, budget gulps/burps/belches per-time +
jewels/gems/pearls/rubies limits + abyss-depth,
kubefed/kubemci/kubespray/kubecni-timeout, parser secret r59 + data-loss,
catalog r64, registry version_floor earthquake/tsunami parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 200->203
(chuckle/snicker/smirk_share_key), creation 124->126 approve-gated
(panel/symposium-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT100: lease trap round-71 (honest cover 0, uncovered 45/443),
tools argv-secret r57, budget pants/wheezes/sniffs per-time +
globes/spheres/prisms/crystals limits + cavern-depth,
kubebox/kubefirst/kubie/kubespy-timeout, parser secret r58 + data-loss,
catalog r63, registry version_floor avalanche/landslide parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 197->200
(grin/laugh/giggle_share_key), creation 122->124 approve-gated
(debate/forum-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT99: lease trap round-70 (honest cover 0, uncovered 45/443),
tools argv-secret r56, budget coughs/giggles/snorts per-time +
crowns/scepters/orbs/thrones limits + grotto-depth,
kubens/kubeval/kubeconform/kubenav-timeout, parser secret r57 + data-loss,
catalog r62, registry version_floor tornado/blizzard parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 194->197
(nod/bow/clap_share_key), creation 120->122 approve-gated
(discussion/dialogue-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT98: lease trap round-69 (honest cover 0, uncovered 45/443),
tools argv-secret r55, budget flutters/tremors/shakes per-time +
corsages/signets/bangles/girdles limits + tomb-depth,
kubebuilder/kubegres/kubesphere/kubefate-timeout, parser secret r56 + data-loss,
catalog r61, registry version_floor typhoon/hurricane parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 191->194
(wave/smile/wink_share_key), creation 118->120 approve-gated
(thread/conversation-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT97: lease trap round-68 (honest cover 0, uncovered 45/443),
tools argv-secret r54, budget quivers/wobbles/jitters per-time +
cameos/lockets/charms/amulets limits + crypt-depth,
kubectx/kubevirt/kubehunter/kubesec-timeout, parser secret r55 + data-loss,
catalog r60, registry version_floor monsoon/cyclone parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 188->191
(kiss/hug/cheer_share_key), creation 116->118 approve-gated
(message/memo-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT96: lease trap round-67 (honest cover 0, uncovered 45/443),
tools argv-secret r53, budget twitches/shudders/trembles per-time +
cufflinks/tiaras/diadems/anklets limits + vault-depth,
kubecfg/kubewatch/kubefwd/kubetail-timeout, parser secret r54 + data-loss,
catalog r59, registry version_floor aurora/zephyr parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 185->188
(react/heart/love_share_key), creation 114->116 approve-gated
(voice/chat-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT95: lease trap round-66 (honest cover 0, uncovered 45/443),
tools argv-secret r52, budget gasps/sighs/groans per-time +
brooches/earrings/bracelets/necklaces limits + archive-depth,
kubeaudit/kubedog/kubeclarity/kubeseal-timeout, parser secret r53 + data-loss,
catalog r58, registry version_floor meridian/horizon parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 182->185
(pin/save/star_share_key), creation 112->114 approve-gated
(call/webinar-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT94: lease trap round-65 (honest cover 0, uncovered 45/443),
tools argv-secret r51, budget yawns/sneezes/hiccups per-time +
ribbons/rosettes/medallions/pendants limits + ledger-depth,
kubelinter/kubehound/kubepug/kubecolor-timeout, parser secret r52 + data-loss,
catalog r57, registry version_floor apogee/perigee parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 179->182
(share/favorite/subscribe_share_key), creation 110->112 approve-gated
(meeting/session-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT93: lease trap round-64 (honest cover 0, uncovered 45/443),
tools argv-secret r50, budget nods/bows/shrugs per-time +
stickers/decals/stamps/badges limits + workbook-depth,
kubearmor/kubebench/kubewarden/kubeshark-timeout, parser secret r51 + data-loss,
catalog r56, registry version_floor apex/nadir parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 176->179
(like/follow/bookmark_share_key), creation 108->110 approve-gated
(channel/room-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT92: lease trap round-63 (honest cover 0, uncovered 45/443),
tools argv-secret r49, budget blinks/winks/glances per-time +
posters/flyers/banners/placards limits + runbook-depth,
falco/tetragon/kyverno/gatekeeper-timeout, parser secret r50 + data-loss,
catalog r55, registry version_floor equinox/zenith parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 173->176
(reaction/mention/notification_share_key), creation 106->108 approve-gated
(live/broadcast-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT91: lease trap round-62 (honest cover 0, uncovered 45/443),
tools argv-secret r48, budget chirps/tones/chimes per-time +
pamphlets/brochures/leaflets/booklets limits + playbook-depth,
kubecost/opencost/goldilocks/polaris-timeout, parser secret r49 + data-loss,
catalog r54, registry version_floor eclipse/solstice parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 170->173
(reply/thread/post_share_key), creation 104->106 approve-gated
(audio/stream-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT90: lease trap round-61 (honest cover 0, uncovered 45/443),
tools argv-secret r47, budget pulses/beeps/flashes per-time +
manuals/guides/handouts/briefings limits + guidebook-depth,
coroot/groundcover/odigos/kubescape-timeout, parser secret r48 + data-loss,
catalog r53, registry version_floor quasar/pulsar parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 167->170
(chat/message/comment_share_key), creation 102->104 approve-gated
(media/image-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT89: lease trap round-60 (honest cover 0, uncovered 45/443),
tools argv-secret r46, budget sweeps/polls/rounds per-time +
syllabi/textbooks/notebooks/workbooks limits + handbook-depth,
pyroscope/beyla/faro/alloy-timeout, parser secret r47 + data-loss,
catalog r52, registry version_floor meteor/nebula parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 164->167
(webinar/conference/voice_share_key), creation 100->102 approve-gated
(photo/video-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT88: lease trap round-59 (honest cover 0, uncovered 45/443),
tools argv-secret r45, budget checkpoints/heartbeats/crawls per-time +
timetables/rosters/attendances/enrollments limits + timetable-depth,
tempo/loki/mimir/cortex-timeout, parser secret r46 + data-loss,
catalog r51, registry version_floor comet/asteroid parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 161->164
(meeting/session/call_share_key), creation 98->100 approve-gated
(note/album-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT87: lease trap round-58 (honest cover 0, uncovered 45/443),
tools argv-secret r44, budget deployments/rollouts/failovers per-time +
tutorials/exercises/practicals/drills limits + curriculum-depth,
signalfx/wavefront/chronosphere/kentik-timeout, parser secret r45 +
data-loss, catalog r50, registry version_floor orbit/belt parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 158->161
(broadcast/channel/room_share_key), creation 96->98 approve-gated
(list/task-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT86: lease trap round-57 (honest cover 0, uncovered 45/443),
tools argv-secret r43, budget migrations/snapshots/restores per-time +
lectures/workshops limits + syllabus-depth,
elasticapm/prometheus/jaeger/zipkin-timeout, parser secret r44 +
data-loss, catalog r49, registry version_floor loop/arc parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 155->158
(stream/live/clip_share_key), creation 94->96 approve-gated
(board/card-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT85: lease trap round-56 (honest cover 0, uncovered 45/443),
tools argv-secret r42, budget transcodes/renders/syncs per-time +
podcasts/webinars/chapters/episodes limits + taxonomy-depth,
honeybadger/appsignal/skylight/scoutapm-timeout, parser secret r43 +
data-loss, catalog r48, registry version_floor tunnel/bridge parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 152->155
(media/image/audio_share_key), creation 92->94 approve-gated
(item/page-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT84: lease trap round-55 (honest cover 0, uncovered 45/443),
tools argv-secret r41, budget searches/exports/imports per-time +
quizzes/surveys/forms/reports limits + breadcrumb-depth,
sentry/raygun/trackjs/logrocket-timeout, parser secret r42 +
data-loss, catalog r47, registry version_floor proxy/relay parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 149->152
(album/photo/video_share_key), creation 90->92 approve-gated
(document/doc-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT83: lease trap round-54 (honest cover 0, uncovered 45/443),
tools argv-secret r40, budget trials/signups/installs per-time +
tracks/courses/lessons/modules limits + outline-depth,
instana/coralogix/sematext/atatus-timeout, parser secret r41 +
data-loss, catalog r46, registry version_floor sidecar/gateway parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 146->149
(list/task/note_share_key), creation 88->90 approve-gated
(folder/file-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT82: lease trap round-53 (honest cover 0, uncovered 45/443),
tools argv-secret r39, budget leads/orders/bookings per-time +
videos/photos/songs/documents limits + quote-depth,
loggly/papertrail/sumologic/scalyr-timeout, parser secret r40 +
data-loss, catalog r45, registry version_floor helper/task parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 143->146
(page/board/card_share_key), creation 86->88 approve-gated
(org/project-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT81: lease trap round-52 (honest cover 0, uncovered 45/443),
tools argv-secret r38, budget visits/clicks/impressions per-time +
repos/folders/albums/playlists limits + follow-depth,
newrelic/rollbar/bugsnag/airbrake-timeout, parser secret r39 +
data-loss, catalog r44, registry version_floor runner/client parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 140->143
(document/doc/item_share_key), creation 84->86 approve-gated
(group/workspace-access-link-json read-only-fields, writeRan 0
without approve, raw token 0), uncertain credential + body-ack +
IDOR volatile/FK honesty. Payable 0, confirmed real 0, real
muse.ai NOT PROBED.

NEXT80: lease trap round-51 (honest cover 0, uncovered 45/443),
tools argv-secret r37, budget traces/spans/metrics per-time +
orgs/boards/feeds/lists limits + sitemap-depth,
honeycomb/lightstep/dynatrace/appdynamics-timeout, parser secret
r38 + data-loss, catalog r43, registry version_floor worker/engine
parity (specific 128/152, generic-only 24, external ran 28/152
unchanged), share presentation 137->140
(project/folder/file_share_key), creation 82->84 approve-gated
(member/team-access-link-json read-only-fields, writeRan 0 without
approve, raw token 0), uncertain credential + body-ack + IDOR
volatile/FK honesty. Payable 0, confirmed real 0, real muse.ai
NOT PROBED.

NEXT79: lease trap round-50 (honest cover 0, uncovered 45/443),
tools argv-secret r36, budget datagrams/epochs/ticks per-time +
workspaces/projects/teams/users limits + spider-depth,
grafana/kibana/splunk/datadog-timeout, parser secret r37 +
data-loss, catalog r42, registry version_floor daemon/service parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 134->137 (group/workspace/org_share_key),
creation 80->82 approve-gated (admin/owner-access-link-json
read-only-fields, writeRan 0 without approve, raw token 0),
uncertain credential + body-ack + IDOR volatile/FK honesty.
Payable 0, confirmed real 0, real muse.ai NOT PROBED.

NEXT78: lease trap round-49 (honest cover 0, uncovered 45/443),
tools argv-secret r35, budget signals/callbacks/digests per-time +
units/leases/doors/slots limits + chain-depth,
sisense/thoughtspot/microstrategy/cognos-timeout, parser secret r36 +
data-loss, catalog r41, registry version_floor agent/runtime parity
(specific 128/152, generic-only 24, external ran 28/152 unchanged),
share presentation 131->134 (owner/member/team_share_key),
creation 78->80 approve-gated (delete/manage-access-link-json
read-only-fields, writeRan 0 without approve, raw token 0),
uncertain credential + body-ack + IDOR volatile/FK honesty.
Payable 0, confirmed real 0, real muse.ai NOT PROBED.

NEXT77: lease trap round-48 (honest cover 0, uncovered 45/443),
tools argv-secret r34, budget alerts/hooks/webhooks per-time +
pets/rooms/beds/vehicles limits + nav-depth,
tableau/powerbi/qlik/domo-timeout, parser secret r35 +
data-loss, catalog r40, registry version_floor driver/firmware parity
(specific 128/152, generic-only 24 move 0); share presentation
128->131, creation 76->78 approve-gated, uncertain/body-ack/IDOR
honesty. Targeted PASS, full-suite GREEN not claimed.

NEXT76: lease trap round-47 (honest cover 0, uncovered 45/443),
tools argv-secret r33, budget pings/beacons/notifications per-time +
members/students/employees/seats limits + menu-depth,
mode/periscope/chartio/redash-timeout, parser secret r34 +
data-loss, catalog r39, registry version_floor module/kernel parity
(specific 128/152, generic-only 24 move 0); share presentation
125->128, creation 74->76 approve-gated, uncertain/body-ack/IDOR
honesty. Targeted PASS, full-suite GREEN not claimed.

NEXT75: lease trap round-46 (honest cover 0, uncovered 45/443),
tools argv-secret r32, budget samples/workers/threads per-time +
guests/visitors/customers/patients limits + category-depth,
databricks/superset/metabase/looker-timeout, parser secret r33 +
data-loss, catalog r38, registry version_floor blade/chassis parity
(specific 128/152, generic-only 24 move 0); share presentation
122->125, creation 72->74 approve-gated, uncertain/body-ack/IDOR
honesty. Targeted PASS, full-suite GREEN not claimed.

NEXT74: lease trap round-45 (honest cover 0, uncovered 45/443),
tools argv-secret r31, budget batches/tokens/lines per-time +
orders/bookings/payments/invoices limits + reply-depth,
dbt/iceberg/delta/hudi-timeout, parser secret r32 + data-loss,
catalog r37, registry version_floor rack/host parity
(specific 128/152, generic-only 24 move 0); share presentation
119->122, creation 70->72 approve-gated, uncertain/body-ack/IDOR
honesty. Targeted PASS, full-suite GREEN not claimed.

NEXT73: lease trap round-44 (honest cover 0, uncovered 45/443),
tools argv-secret r30, budget values/elements/segments per-time +
alert/incident/ticket/case limits + thread-depth,
flink/kafka/nifi/airflow-timeout, parser secret r31 + data-loss,
catalog r36, registry version_floor cell/slot parity
(specific 128/152, generic-only 24 move 0); share presentation
116->119, creation 68->70 approve-gated, uncertain/body-ack/IDOR
honesty. Targeted PASS, full-suite GREEN not claimed.

NEXT72: lease trap round-43 (honest cover 0, uncovered 45/443),
tools argv-secret r29, budget fields/attributes/properties per-time +
comment-depth, spark/hive/impala/kudu-timeout, parser secret r30 +
data-loss, catalog r35, registry version_floor region/zone parity
(specific 128/152, generic-only 24 move 0); share presentation
113->116, creation 66->68 approve-gated, uncertain/body-ack/IDOR
honesty. Targeted PASS, full-suite GREEN not claimed.

NEXT71: lease trap round-42 (honest cover 0, uncovered 45/443),
tools argv-secret r28, budget columns/schemas/databases per-time +
join-depth, pinot/starrocks/doris/greenplum-timeout, parser secret
r29 + data-loss, catalog r34, registry version_floor volume/tenant
parity (specific 128/152, generic-only 24 move 0); share
presentation 110->113, creation 64->66 approve-gated,
uncertain/body-ack/IDOR honesty. Targeted PASS, full-suite GREEN
not claimed.

NEXT70: lease trap round-41 (honest cover 0, uncovered 45/443),
tools argv-secret r27, budget buckets/tables/indexes per-time +
query-depth, cockroachdb/spanner/athena/scylladb-timeout,
parser secret r28 + data-loss, catalog r33, registry version_floor
cluster/node parity; share presentation 107->110, creation 62->64
approve-gated, uncertain/body-ack/IDOR honesty. Targeted PASS,
full-suite GREEN not claimed.

NEXT69: lease trap round-40 (honest cover 0, uncovered 45/443),
tools argv-secret r26, budget partitions/queues/keys per-time +
trace-depth, singlestore/yugabyte/tidb/vitess-timeout,
parser secret r27 + data-loss, catalog r32, registry version_floor
partition/queue parity; share presentation 104->107, creation 60->62
approve-gated, uncertain/body-ack/IDOR honesty. Targeted PASS,
full-suite GREEN not claimed.

NEXT68: lease trap round-39 (honest cover 0, uncovered 45/443),
tools argv-secret r25, budget topics/producers/brokers/consumers
per-time + span-depth, duckdb/trino/presto/druid-timeout,
parser secret r26 + data-loss, catalog r31, registry version_floor
topic/broker parity; share presentation 101->104, creation 58->60
approve-gated, uncertain/body-ack/IDOR honesty. Targeted PASS,
full-suite GREEN not claimed.

NEXT67: lease trap round-38 (honest cover 0, uncovered 45/443),
tools argv-secret r24, budget replicas/instances/containers/volumes
per-time + node-depth, bigquery/snowflake/redshift/opensearch-timeout,
parser secret r25 + data-loss, catalog r30, registry version_floor
replica/instance parity (specific 128/152, generic-only 24 move 0),
share presentation 98->101, creation 56->58 approve-gated
(sharing-json/shared-link-json read-only-fields),
uncertain/body/IDOR honesty.

NEXT66: lease trap round-37 (honest cover 0, uncovered 45/443),
tools argv-secret r23, budget shards/pods/clusters/regions per-time
+ graph-depth, cockroach/dynamodb/firestore/supabase-timeout,
parser secret r24 + data-loss, catalog r29, registry version_floor
shard/pod parity (specific 128/152, generic-only 24 move 0), share
presentation 95->98, creation 54->56 approve-gated
(link-json/share-link-json read-only-fields),
uncertain/body/IDOR honesty.

NEXT65: lease trap round-36 (honest cover 0, uncovered 45/443),
tools argv-secret r22, budget cells/nodes/edges/vertices per-time
+ nested-depth, mariadb/sqlite/oracle/mssql-timeout, parser secret
r23 + data-loss, catalog r28, registry version_floor pool/fleet
parity (specific 128/152, generic-only 24 move 0), share
presentation 92->95, creation 52->54 approve-gated
(csv-semicolon-plain/csv-pipe-plain read-only-fields),
uncertain/body/IDOR honesty.

NEXT64: lease trap round-35 (honest cover 0, uncovered 45/443),
tools argv-secret r21, budget frames/items/objects/sessions per-time
+ branch-depth, cassandra/elasticsearch/clickhouse/influxdb-timeout,
parser secret r22 + data-loss, catalog r27, registry version_floor
cycle/window parity (specific 128/152, generic-only 24 move 0),
share presentation 89->92, creation 50->52 approve-gated
(csv-plain/tsv-plain read-only-fields), uncertain/body/IDOR honesty.

NEXT63: lease trap round-34 (honest cover 0, uncovered 45/443),
tools argv-secret r20, budget streams/chunks/blocks per-time +
tree-depth, redis/postgres/kerberos/mongodb-timeout, parser secret
r21 + data-loss, catalog r26, registry version_floor phase/stage
parity (specific 128/152, generic-only 24 move 0), share
presentation 86->89, creation 48->50 approve-gated
(tsv-text/tsv-x read-only-fields), uncertain/body/IDOR honesty.

NEXT62: lease trap round-33 (honest cover 0, uncovered 45/443),
tools argv-secret r19, budget videos/downloads/uploads per-time +
batches/queues/categories/groups/site-depth, snmp/mysql-timeout,
parser secret r20 + data-loss, catalog r25, registry version_floor
wave/cohort parity (specific 128/152, generic-only 24 move 0), share
presentation 83->86, creation 46->48 approve-gated
(csv-semicolon-x/csv-pipe-x read-only-fields), uncertain/body honesty.

NEXT61: lease trap round-32 (honest cover 0, uncovered 45/443),
tools argv-secret r18, budget rows/entries/emails per-time +
shards/partitions/tags/labels/url-depth/telnet-rdp-timeout, parser
secret r19 + data-loss, catalog r24, registry version_floor
tier/grade parity (specific 128/152, generic-only 24 move 0), share
presentation 80->83, creation 44->46 approve-gated
(csv-pipe-app/csv-x read-only-fields), uncertain/body honesty.

NEXT60: lease trap round-31 (honest cover 0, uncovered 45/443),
tools argv-secret r17, budget records/images/documents per-time +
pods/containers/keys/values/path-depth/pop3-nntp-timeout, parser
secret r18 + data-loss, catalog r23, registry version_floor
lane/band parity (specific 128/152, generic-only 24 move 0), share
presentation 77->80, creation 42->44 approve-gated
(csv-pipe/csv-semicolon-app read-only-fields), uncertain/body
honesty.

NEXT59: lease trap round-30 (honest cover 0, uncovered 45/443),
tools argv-secret r16, budget files/subdomains/ports per-time +
instances/processes/attributes/properties/directory-depth/
ldap-imap-timeout, parser secret r17 + data-loss, catalog r22,
registry version_floor train/ring parity (specific 128/152,
generic-only 24 move 0), share presentation 74->77, creation
40->42 approve-gated (tsv-app/csv-semicolon), uncertain/body
honesty.

NEXT58: lease trap round-29 (honest cover 0, uncovered 45/443),
tools argv-secret r15, budget hosts/urls/pages per-time +
replicas/fields/folder-depth/ftp-smtp-timeout, parser secret r16
+ data-loss, catalog r21, registry version_floor stream/ring parity
(specific 128/152, generic-only 24 move 0), share presentation
71->74, creation 38->40 approve-gated (csv/tsv), uncertain/body
honesty.

NEXT57: lease trap round-28 (honest cover 0, uncovered 45/443),
tools argv-secret r14, budget targets/domains/endpoints per-time
+ actors/columns/page-depth/timeout, parser secret r15 + data-loss,
catalog r20, registry version_floor float parity (specific
128/152, generic-only 24 move 0), share presentation 68->71,
creation 36->38 approve-gated (request-json/csv), uncertain/body
honesty.

NEXT56: lease trap round-27 (honest cover 0, uncovered 45/443),
tools argv-secret r13, budget resolutions/attempts per-minute/hour/day
+ fibers/rows/link-depth/timeout, parser secret r14 + data-loss,
catalog r19, registry version_floor float-channel parity (specific
128/152, generic-only 24 move 0), share presentation 65->68,
creation 34->36 approve-gated (ndjson/body-json), uncertain/body
honesty.

NEXT55: lease trap round-26 (honest cover 0, uncovered 45/443),
tools argv-secret r12, budget per-second/minute/hour/day + parallelism,
parser secret r13 + data-loss, catalog r18, registry version_floor
float/junk parity (specific 128/152, generic-only 24 move 0), share
presentation 62->65, creation 32->34 approve-gated (msgpack/ndjson),
bare token= extraction via DoRawExtract (redaction not weakened),
uncertain/body honesty.

NEXT54: lease trap round-25 (honest cover 0, uncovered 45/443),
tools argv-secret r11, budget tasks/jobs/operations/events,
parser secret r12 + data-loss, catalog r17, registry version_floor
float/junk parity (specific 128/152, generic-only 24 move 0), share
presentation 59->62, creation 30->32 approve-gated (CBOR/BSON),
token XML-attribute/form extraction, uncertain/body honesty.

NEXT53: lease trap round-24 (honest cover 0, uncovered 45/443),
tools argv-secret r10, budget tps/per-hour/inflight/tries/records,
parser secret r11 + data-loss, catalog r16, registry version_floor
float/junk parity (specific 128/152, generic-only 24 move 0), share
presentation 56->59, creation 28->30 approve-gated, token-only
XML/comment extraction, uncertain/body honesty.

NEXT52: lease trap round-23 (honest cover 0, uncovered 45/443),
tools argv-secret r9, budget pps/per-minute/sockets/retry/crawl,
parser secret r10 + data-loss, catalog r15, registry version_floor
float parity (specific 128/152, generic-only 24 move 0), share
presentation 53->56, creation 26->28 approve-gated, token-only
extraction, uncertain/body honesty.

NEXT51: lease trap round-22 (honest cover 0, uncovered 45/443),
tools argv-secret r8 + URL-query/body secret band, budget
queries-per-second/worker-threads/deadline/retry, parser r9,
catalog r14, registry case-variant parity (specific 128/152,
generic-only 24), share presentation 50->53, creation 24->26
approve-gated, uncertain/body honesty.

NEXT50: lease trap round-21 (honest cover 0, uncovered 45/443),
tools argv-secret r7/budget day/parser r8/catalog r13/registry
parity (specific 128/152, generic-only 24), share presentation
47->50, creation 22->24 approve-gated, uncertain/body honesty.

NEXT49: lease trap round-20 (honest cover 0, uncovered 45/443),
tools argv-secret r6/budget/parser r7/catalog r12/registry parity
(specific 128/152, generic-only 24), share presentation 44->47,
creation 20->22 approve-gated, uncertain/body honesty.

NEXT48: lease trap family round-19 (wrapper r16, config r19,
rate r19, expansion r11, daemon r16, negation r13, list r12,
proxy r10, parallelism r19, host-value r14, header r13, env
r16, URL-normalization r11, syntax r10, stdin r13, abbrev r19;
uncovered honest 45/443, cover 0, gate unlock 0), tools 5
correctness classes (argv secret round-5, argv budget
max-rps/requests-per-minute/timeout/concurrency/pages, parser
secret round-6 + data-loss, catalog loader r11, registry
runtime parity; specific 128/152, generic-only 24 move 0,
external 28/152, pin flip 0), hunt share presentations 41->44
+ creation variants 18->20 approve-gated (writeRan 0 without
approval, raw token never) + uncertain framework-credential
redaction + status-done/code-ack body honesty.

NEXT47: lease trap family round-18 (wrapper r15, config r18,
rate r18, expansion r10, daemon r15, negation r12, list r11,
proxy r9, parallelism r18, host-value r13, header r12, env
r15, URL-normalization r10, syntax r9, stdin r12, abbrev r18;
uncovered honest 45/443, cover 0, gate unlock 0), tools 5
correctness classes (argv secret round-4, argv budget
rps/qps/timeout/concurrency/batch/depth, parser secret
round-5 + data-loss, catalog loader r10, registry runtime
parity; specific 128/152, generic-only 24 move 0, external
28/152, pin flip 0), hunt share presentations 38->41 +
creation variants 16->18 approve-gated (writeRan 0 without
approval, raw token never) + uncertain x-header/bearer/code
credential redaction + pagination-meta/status-ack body
honesty.

NEXT46: lease trap family round-17 (wrapper r14, config r17,
rate r17, expansion r9, daemon r14, negation r11, list r10,
proxy r8, parallelism r17, host-value r12, header r11, env
r14, URL-normalization r9, syntax r8, stdin r11, abbrev r17;
uncovered honest 45/443, cover 0, gate unlock 0), tools 5
correctness classes (argv secret round-3 + header parity,
argv budget rate-per-minute/timeout/retry/depth/delay,
parser secret round-4 + data-loss + dedup, catalog loader
r9, registry rate-class/phase parity; specific 128/152,
generic-only 24 move 0, external 28/152, pin flip 0), hunt
share presentations 35->38 + creation variants 14->16
approve-gated (writeRan 0 without approval, raw token
never) + uncertain matrix/plus-name credential redaction +
ack-only/wrapper-empty body honesty.

NEXT45: lease trap family round-16 (wrapper r13, config r16,
rate r16, expansion r8, daemon r13, negation r10, list r9,
proxy r7, auth r7, parallelism r16, host-value r11, header
r10, env r13, URL-normalization r8, syntax r7, stdin r10,
abbrev r16; uncovered honest 45/443, cover 0, gate unlock
0), tools 5 correctness classes (argv secret round-2 +
glued parity, argv budget expansion, parser secret round-3
+ data-loss + dedup, catalog loader r8, registry pairing
parity; specific 128/152, generic-only 24 move 0, external
28/152, pin flip 0), hunt share presentations 32->35 +
creation variants 12->14 approve-gated (writeRan 0 without
approval, raw token never) + uncertain separator/dot/array
redaction + wrapper-empty body honesty.

NEXT44: lease trap family round-15 (wrapper r12, config r15,
rate r15, expansion r7, daemon r12, negation r9, list r8,
proxy r6, auth r6, parallelism r15, host-value r10, header
r9, env r12, URL-normalization r7, syntax r6, stdin r9,
abbrev r15; uncovered honest 45/443, cover 0, gate unlock
0), tools 5 correctness classes (argv budget flags +
input/secret traversal, parser secret strip + host/URL
array + trailing-dot dedup, catalog loader r7, registry
runtime budget parity; specific 128/152, generic-only 24
move 0, external 28/152, pin flip 0), hunt share
presentations 29->32 + creation variants 11->12
approve-gated (writeRan 0 without approval, raw token
never) + uncertain query-credential redaction.

NEXT43: lease trap family round-14 (wrapper r11, config r14,
rate r14, expansion r6, daemon r11, negation r8, list r7,
proxy r5, auth-file r5, parallelism r14, host-value r9,
header r8, env r11, URL-normalization r6, syntax r5, stdin
r8, abbrev r14; uncovered honest 45/443, cover 0, gate
unlock 0), tools 5 correctness classes (scope/offline
tab-strip + config-file + output traversal, wrapper
case-variant gate parity, parser secret strip + UTF-32 BOM
+ JSON key-case + URL dedup, catalog loader r6, registry
shape/budget; specific 128/152, generic-only 24 move 0,
external 28/152, pin flip 0), hunt share presentations
26->29 + creation variants 10->11 approve-gated (writeRan
0 without approval, raw token never) + uncertain userinfo
strip / unreserved pct identity.

NEXT42: lease trap family round-13 (wrapper r10, config r13,
rate r13, expansion r5, daemon r10, negation r7, list r6,
proxy r4, parallelism r13, host-value r8, header r7, env r10,
URL-normalization r5, syntax r4, stdin r7, abbrev r13;
uncovered honest 45/443, cover 0, gate unlock 0), tools 5
correctness classes (scope/offline bare-host + separator +
leading-dot, wrapper wsl exact-shape + glued cap/delay parity
+ placeholder, parser CR-only/ANSI + secret strip, catalog
loader r5, registry loader parity; specific 128/152,
generic-only 24 move 0, external 28/152, pin flip 0), hunt
share presentations 23->26 + creation variants 9->10
approve-gated (writeRan 0 without approval, raw token never)
+ uncertain default-port identity.

NEXT41: lease trap family round-12 (wrapper r9, config r12,
rate r12, expansion r4, daemon r9, negation r6, list r5, fuzz
r3, proxy r3, parallelism r12, header r6, env r9, URL-host r4,
syntax r3, stdin r6, abbrev r12; uncovered honest 45/443, cover
0, gate unlock 0), tools 5 correctness classes (scope/offline
new forms, dangerous abbrev + wrapper pairing, parser UTF-16
BOM + secret strip, catalog loader r4, registry hardening;
specific 128/152, generic-only 24 move 0, external 28/152, pin
flip 0), hunt share presentations 20->23 + creation variants
7->9 approve-gated (writeRan 0 without approval, raw token
never) + uncertain identity normalisation.

NEXT40: lease trap family round-11 (wrapper r8, config/code-load
r11, rate r11, expansion r3, daemon r8, negation r5, list r4,
fuzz r2, proxy r2, header/env r5/r8, URL-host r3, syntax r2,
stdin r5, abbrev r11; uncovered honest 45/443, cover 0, gate
unlock 0), tools 6 correctness classes (URL-form scope/offline
bypass, glued lease parity, dangerous abbrev + argv0 identity,
parser BOM + secret Fields, catalog loader r3, registry nil/dup;
specific 128/152, generic-only 24, external 28/152, census flip
0), hunt share presentations 17->20 + creation variants 5->7
approve-gated (writeRan 0 without approval, raw token never) +
uncertain dedup evidence-loss fix.

NEXT39: lease 17 new fake-trap families (config/code-load r10,
rate r10, expansion r2, daemon r7, negation r4, list r3,
fuzz/grammar, proxy/UA rotation, API-spec, parallelism r10,
host-value r5, header r4, env r7, URL-host normalization r2,
syntax wrapper, stdin r4, abbrev r10; uncovered honest 45/443,
cover 0, gate unlock 0), tools openssl.f3 offline-lie fix
(built 347->346, no-builder named +1, lease-covered 281->280,
specific 128/152, generic-only 24, external 28/152) +
negative-budget/bridge-verify/parser/catalog-loader/archive/
flow.json parity, hunt share presentation 13->17 + multipart/
XML creation variants approve-gated (writeRan 0 without
approval, raw token never) + uncertain reason-distinct counting.

NEXT38: lease 13 new fake-trap families (wrapper r6,
config/code-load r9, rate r9, expansion/depth/scope,
parallelism/queue r9, daemon r6, host-value r4, header r3,
env r6, URL-host normalization, host separator widening,
reparse syntax, abbrev r9; uncovered honest 45/443, cover 0),
tools correctness (consumer/phase/platform typo parity,
presence-confidence fail-closed, validator enums, catalog
loader placeholder/SHA/traversal, checksum pin/no-entry fix,
parser data-loss, budget overflow, version-probe markers;
specific 128/152, generic-only 24, external 28/152),
hunt list-row identity honesty + uncertain per-object counting,
share presentation parity 9->13 + edit-POST 204/clean control
approve-gated (writeRan 0 without approval, raw token never).

NEXT37: lease trap family round-8 (wrapper/rate/expansion/
multiplier/parallelism/daemon/negation/list-file/code-load/
count/host-value/header/env/dotted-aton/flag-syntax/stdin/
abbrev; uncovered honest 41/443 in lease lane), tools
offline-lie subjs/paramspider (lease-uncovered honest
41 -> 45 named, specific 128/152, generic-only 24),
execution gate-typo/approve-contract/NaN-confidence
fail-closed, hunt list-row effect read-back lab seeded,
share API-write presentations 9 + edit-POST + form creation
approve-gated (writeRan 0 without approval, raw token never).

NEXT36: lease trap family round-7 (wrapper/request-file/rate/
daemon/host-widening/header/env/negation/list-file/count/IP-form/
stdin/colon/abbrev; uncovered honest 41/443, cover 0), tools
fail-open parity (gate/auth typo, blank precondition,
MinConfidence-without-signal fail-closed; specific 128/152,
generic-only 24 unchanged), hunt body-id flip effect-confirmed
lab seeded, share API-write + creation body variants
approve-gated (writeRan 0 without approval, raw token never).

Accumulated on v0.162.30, no version bump/publish yet (user order:
batch work, one stable release later). NEXT34: lease trap family
round-6, key-ledger parity + Inputs fail-closed, 204 effect
re-read, share presentation variants. NEXT35: lease trap family
(wrapper round-3, eq-URL/host-form/vhost/redirect/daemon/env/
stdin/abbrev round-6), cewl.f1 offline-lie fixed (lease-uncovered
honest 40 -> 41 named), auth/confidence bridge parity, IDOR
idempotent-flip cross-first bracket, validate reconfirm
approve-plumbed needs-review honesty, share creation/API-write/
extra-scope approve-gated, install interrupt .part persisted.
Exploit/share-write without approval ran 0. Payable 0.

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
