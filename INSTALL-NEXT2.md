# INSTALL-NEXT2 — dnsrecon root fix + 9-tool retry (25 Dec 2026)

## Verdict sach
**149 distinct ok / 152.** Is lane me 6 naye distinct ok pure hue
(dnsrecon, apktool, wpscan, tshark, wireshark, zaproxy), bache 3
(burpsuite, ghidra, metasploit) **home-quota EDQUOT par blocked** —
code fail sabit nahi, jagah khatm hai. df 42–43G free dikhata raha,
asal rukawat home/workspace quota thi (urandom probe: shuru me
~10MB headroom, aakhir me 0). Publish 0, laptop 0, user/project
data delete 0, gate code chhua 0, full suite 0 (targeted test hi).

## Ginati (dedup sach)
- Shuru: 143 distinct ok / 152 (ALLRUN-NEXT-INSTALL.md: 140 + 3).
- Is lane pure hue 6, sab install_rc=0 verify_rc=0: dnsrecon,
  apktool, wpscan, tshark, wireshark, zaproxy.
- **Total ab: 143 + 6 = 149 distinct ok / 152.**
- Bache 3 not-ok: burpsuite (quota par fail, neeche), ghidra +
  metasploit (is lane me attempt hi nahi hue — sequence me
  burpsuite pehle tha aur quota wahi 0 ho gaya; wajah named hai,
  bina-wajah skip nahi).

## 1) dnsrecon root fix (src, dono routes)
- `src/tools/aptpersist.go`: naya named map
  `aptClosureExtraPackages = {"dnsrecon": {"python3-pkg-resources"}}`
  + `mergeAptClosureExtras` (extra + extra ki apni closure, dedup,
  order preserved, expand-fail loud error). System route
  `aptDepClosure` = raw closure + extras merge.
- `src/tools/kali_home_apt.go`: Kali home-apt route
  `kaliDepClosure` bhi wahi merge use karta hai (raw rename
  `kaliDepClosureRaw`). Fix dono download routes me hai, jaisa
  pichli report ne named kiya tha.
- Targeted test `src/tools/aptpersist_dnsrecon_next2_test.go`
  (3 test, fake apt-cache fixture, hermetic): map exact, merge
  dedup/order/already-present/error-named, aur dono routes
  (system + kali-home) dnsrecon closure me
  python3-pkg-resources exactly-ek baar. **PASS** (go1.26.0).
  Neighbor apt/kali tests (`TestDownloadAptClosureKaliRouting`,
  closure/kali/apt pattern) bhi PASS, `go vet ./tools/` saaf,
  gofmt saaf.
- Fixed build: `allrun-next-install/shikari-next2` (55M, build
  rc0; quota ke kaaran lane ke beech /tmp me raha, report ke baad
  wapas BASE me).
- **Fresh install verify (brand-new HOME
  `home-fresh-dnsrecon`, cleanbin PATH): dnsrecon install_rc=0
  verify_rc=0, 50s**, `DNSRecon version 1.1.5`, fresh .apt-cache me
  `python3-pkg-resources_68.1.2-2ubuntu1.3_all.deb` maujood,
  direct launcher `--version` rc0. Quota dabav me proof ke baad
  fresh home ka .apt-root/.apt-cache prune kiya (launcher + logs +
  results-fresh.tsv bache hain).
- Resume home me bhi dnsrecon dobara install 0/0, 7s (cache garam,
  sirf pkg-resources naya aaya) — purana toota launcher theek.

## 2) Bache tools retry (run.sh, ek-ek)
Resume script `allrun-next-install/run.sh` (BIN ab fixed build,
`SHIKARI_BIN` override; purane logs `logs-prev/` me surakshit).
Order: dnsrecon, apktool, wpscan, tshark, wireshark, zaproxy,
burpsuite, ghidra, metasploit (cache-garam/chhote pehle, sabse
bade aakhir me). Quota ke kaaran
`SHIKARI_TOOLS_APT_CACHE_PRUNE=1` chalaya (extract ke baad .deb
installer khud delete karta hai; is test home ka repair-cache
isiliye patla hai — fresh-home dnsrecon bina prune ke proven hai).

Per-tool (install_rc / verify_rc / secs, results.tsv):
- dnsrecon 0/0/7 OK (resume home; fresh home 0/0/50 alag upar)
- apktool 0/0/31 OK — 2.7.0-dirty (pichli baar 10-min download
  cap par mara tha; cache garam tha, is baar 31s)
- wpscan 0/0/25 OK — Kali route, verify banner ok
- tshark 0/0/51 OK
- wireshark 0/0/151 OK — Wireshark 4.2.2
- zaproxy 0/0/118 OK — Kali route, Java 21 mila
- burpsuite FAIL quota — deb (346M) cache me aaya, jar extract
  374,644,736 / 383,210,951 bytes par quota se truncate; direct
  retry ka asal error: `kali home apt burpsuite: disk quota
  exceeded during download` (closure me openjdk-25 + GTK/mesa/
  llvm22 ka ~150-package Kali stack hai, sirf burp deb nahi).
  results.tsv me burp ki koi jhoothi row nahi padi.
- ghidra, metasploit — attempt nahi, quota 0 (upar).

## Quota hisaab (sach)
- Shuru me hi EDQUOT: 60M urandom probe 9.6M par mara, build
  copy fail — pichli report ka "quota blocker nahi" is lane ke
  shuru tak purana ho chuka tha (parallel lanes ne khaya).
- Sirf regenerable cache saaf kiya (precedent wala): go-build
  1.4G + npm _cacache 451M, phir go-build regrowth 360M + 262M
  dobara; apne lane ke artefacts: fresh-home extract, jadx deb,
  test-home ke baaki cache debs. Binary/cleanbin/kali-lists
  /tmp me move karke symlink chhoda (cleanbin + lists ab bhi
  symlink hain — /tmp wipe par cleanbin farm dobara banana
  padega, kali lists apt update se wapas aayengi).
- User/project dirs (wire-all-lane, shikari, android-sdk aadi)
  bilkul nahi chhue. Bade regenerable caches (ms-playwright,
  huggingface, rod, explainroo ~2.1G) bhi nahi chhue — woh
  faisla parent/user ka hai.
- Resume home ab ~2.3G (.apt-root 1.9G + burp deb cache 346M).

## Resume (quota free hone par)
Pehle home quota me kuch GB free karo (parent/user faisla), phir:
`SHIKARI_TOOLS_APT_CACHE_PRUNE=1 bash allrun-next-install/run.sh burpsuite ghidra metasploit`
(results.tsv append hoga, burp deb cache garam hai). Har bada
tool download+extract milakar ~1G ke aas-paas jagah mangega.

## Artefacts
- `allrun-next-install/run.sh`, `run-next2.log`, `results.tsv`,
  `results-fresh.tsv`, `run-fresh-dnsrecon.sh/.log`,
  `logs/<tool>.{install,verify}.log`, `logs-prev/`
- `allrun-next-install/home/` (bin: cewl, whatweb, jadx, dnsrecon,
  apktool, wpscan, tshark, wireshark, zaproxy ok)
- Changed-files tar: `install-next2-changed.tar.gz`
  (src/tools/aptpersist.go, src/tools/kali_home_apt.go,
  src/tools/aptpersist_dnsrecon_next2_test.go,
  allrun-next-install/run.sh, allrun-next-install/run-fresh-dnsrecon.sh)
