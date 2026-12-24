#!/usr/bin/env python3
"""Generate tools/flow.json + tools/LOGIC-MAP.md for SHIKARI (plan/64).

Every one of the 152 catalog tools gets one entry:
  inputs, outputs, downstream, class, bug-classes, purpose.
Classes (honest, exactly five):
  web-pipeline     - feeds the web bug-hunting DAG directly
  network          - network-layer recon/scan; no direct web-app role
  wireless         - needs a wireless adapter / monitor mode; no web role
  offline-analysis - analyses captured artifacts offline; no live role
  catalog-only     - installed, but no role in --safe web hunts
                     (manual / interactive / exploitation / needs creds
                      or hardware / transport plumbing)
Downstream names must be catalog tool names or shikari:<step>.
Run: python3 tools/gen-logic-map.py  (from ~/workspace/shikari)
"""
import json, sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
CAT = json.loads((ROOT / "tools" / "catalog.json").read_text())
NAMES = {t["name"] for t in CAT["tools"]}
CATMAP = {t["name"]: t for t in CAT["tools"]}

W, N, WL, O, C = "web-pipeline", "network", "wireless", "offline-analysis", "catalog-only"

# name -> (inputs, outputs, downstream, class, bug-classes, purpose)
# inputs/outputs are artifact names; downstream are tool names or shikari:<step>.
E = {}

def add(name, inp, out, down, cls, bugs, purpose):
    E[name] = dict(inputs=inp, outputs=out, downstream=down,
                   cls=cls, bugs=bugs, purpose=purpose)

# ---- subdomains (22) ----
add("subfinder", "target domain", "subdomains.txt", ["httpx", "dnsx", "puredns"], W,
    "subdomain-takeover,exposed-admin,exposed-api",
    "Passive subdomain enumeration from public sources; first producer in the pipeline.")
add("amass", "target domain", "subdomains.txt", ["httpx", "dnsx", "puredns"], W,
    "subdomain-takeover,exposed-admin,exposed-api",
    "Deep subdomain enumeration, Amass v5: enum (passive default, background engine + asset DB) then subs readback. Union member, never fallback-only.")
add("assetfinder", "target domain", "subdomains.txt", ["httpx", "dnsx"], W,
    "subdomain-takeover",
    "Lightweight subdomain finder; second fallback in the DAG.")
add("chaos", "target domain (+ProjectDiscovery API key)", "subdomains.txt", ["httpx", "dnsx"], W,
    "subdomain-takeover",
    "Chaos dataset subdomains; needs an API key, so only runs when configured.")
add("alterx", "subdomains.txt", "subdomains-mutated.txt", ["dnsx", "puredns", "httpx"], W,
    "subdomain-takeover",
    "Permutes known subdomains via stdin (batch06: -l broken in v0.1.0, stdin only; seed cap 200, limit 20000).")
add("gotator", "subdomains.txt", "subdomains-mutated.txt", ["dnsx", "puredns", "httpx"], W,
    "subdomain-takeover",
    "Offline permutation generator from seed file (batch06: -sub is a file, no stdin; seed cap 200, parse cap 20000).")
add("github-subdomains", "target domain (+GitHub token)", "subdomains.txt", ["httpx", "dnsx"], W,
    "subdomain-takeover,secret-exposure",
    "Subdomains mined from public GitHub code/search.")
add("gitlab-subdomains", "target domain (+GitLab token)", "subdomains.txt", ["httpx", "dnsx"], W,
    "subdomain-takeover,secret-exposure",
    "Subdomains mined from public GitLab code/search (batch06: stdout only, no -o/-k in installed build).")
add("nextr4y", "live in-scope bases", "Next.js tech + routes/URLs", ["httpx", "nuclei", "shikari:correlate"], W,
    "subdomain-takeover",
    "Next.js fingerprint: detection, versions, build ID, router, manifest routes + discovered URLs merged to inventory (NOT a subdomain enumerator; serve/MCP never auto-run)")
add("subEX", "target domain", "subdomains.txt", ["httpx", "dnsx"], W,
    "subdomain-takeover",
    "Subdomain enumeration via search-engine scraping.")
add("sigsubs", "target domain", "subdomains.txt", ["httpx", "dnsx"], W,
    "subdomain-takeover",
    "Subdomains from certificate-transparency / signature data.")
add("sdlookup", "ips.txt (dnsx A/AAAA, public only)", "subdomains.txt", ["httpx", "dnsx"], W,
    "subdomain-takeover",
    "Shodan internetdb IP->hostname enrichment (not a subdomain aggregator); hostnames scope-filtered at merge.")
add("subjack", "subdomains.txt + dns-records.json", "takeover-candidates.json", ["shikari:hunters", "shikari:validate"], W,
    "subdomain-takeover",
    "Checks enumerated subdomains for dangling DNS takeover fingerprints.")
add("subzy", "subdomains.txt + dns-records.json", "takeover-candidates.json", ["shikari:hunters", "shikari:validate"], W,
    "subdomain-takeover",
    "Subdomain takeover checker (CNAME fingerprints); feeds H-takeover validation.")
add("SubOver", "subdomains.txt + dns-records.json", "takeover-candidates.json", ["shikari:hunters", "shikari:validate"], W,
    "subdomain-takeover",
    "Subdomain takeover detection; same role as subzy, different fingerprints.")
add("findomain", "target domain", "subdomains.txt", ["httpx", "dnsx"], W,
    "subdomain-takeover",
    "Fast multi-source subdomain enumerator; cross-check for subfinder.")

# ---- dns (14) ----
add("puredns", "subdomains.txt", "dns-records.json (resolved)", ["httpx", "subjack", "subzy"], W,
    "subdomain-takeover",
    "DNS resolver via massdns (batch06: rate-limited 200/20 qps; BLOCKED when massdns/resolvers missing, never silent zero).")
add("shuffledns", "subdomains.txt (+wordlist)", "dns-records.json (resolved)", ["httpx", "subjack"], W,
    "subdomain-takeover",
    "Mass DNS brute-force/resolution with wildcard filtering.")
add("dnsx", "subdomains.txt", "dns-records.json", ["httpx", "subjack", "subzy"], W,
    "subdomain-takeover",
    "DNS toolkit: A/CNAME/TXT records for enumerated names; takeover input.")
add("hakrevdns", "IP list (from dns-records.json)", "reverse-dns.json", ["httpx", "subfinder"], W,
    "exposed-admin,subdomain-takeover",
    "Reverse DNS: IPs back to hostnames, finds sibling hosts on shared infra.")
add("massdns", "subdomains.txt", "dns-records.json (resolved)", ["puredns", "shuffledns"], W,
    "",
    "Stub resolver for very large subdomain lists; same role as puredns. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("dnsrecon", "target domain", "dns-records.json", ["subfinder", "dnsx"], N,
    "info-disclosure",
    "DNS enumeration (records, zone transfer, brute force) against the DNS server, not the web app.")

# ---- crawling (11) ----
add("katana", "live-hosts.txt", "urls.txt + js-chunks", ["gf", "jsluice", "arjun", "nuclei"], W,
    "h02,h05,h06,h08,h13,h14,h15,h16,a01",
    "Crawl every live in-scope base (fqdn scope, omit raw/body, page cap; request.endpoint JSONL)")
add("gospider", "live-hosts.txt", "urls.txt", ["gf", "jsluice", "arjun"], W,
    "h02,h05,h06,h16",
    "Fast web spider; crawl fallback when katana yields 0.")
add("hakrawler", "live-hosts.txt", "urls.txt", ["gf", "jsluice"], W,
    "h02,h05,h06,h16",
    "Simple crawler for links/JS; crawl fallback.")
add("cariddi", "live-hosts.txt", "urls.txt + endpoints.json", ["gf", "jsluice", "arjun"], W,
    "h02,h05,h06,h16",
    "Crawler that also flags endpoints and secrets in responses.")
add("gau", "target domain", "urls.txt (archived)", ["uro", "gf", "arjun", "nuclei"], W,
    "h02,h05,h06,h13,h16,a01",
    "GetAllURLs: archived URLs from AlienVault/CommonCrawl/Wayback; feeds endpoints when live crawl is thin.")
add("waybackurls", "target domain", "urls.txt (archived)", ["uro", "gf", "arjun"], W,
    "h02,h05,h06,h13,h16,a01",
    "Wayback Machine URLs; archived-endpoint source, same role as gau.")
add("subjs", "live-hosts.txt", "js-inventory.json", ["jsluice", "jsleak", "jsubfinder", "secretz"], W,
    "secret-exposure,h16",
    "Collects JS files from live hosts; input to the JS secret scanners.")
add("getJS", "live-hosts.txt", "js-inventory.json", ["jsluice", "jsubfinder"], W,
    "secret-exposure,h16",
    "Fetches JS files from a target; feeds secret scanning.")
add("sourcemapper", "js-inventory.json", "js-source-maps + endpoints", ["jsluice", "gf", "arjun"], W,
    "secret-exposure,info-disclosure,h16",
    "Downloads JS source maps; original source often leaks endpoints and secrets.")
add("page-fetch", "urls.txt", "js-inventory.json", ["jsluice", "jsleak"], W,
    "secret-exposure",
    "Fetches pages and extracts linked JS; feeds the JS inventory.")
add("urlfinder", "target domain", "urls.txt", ["uro", "gf", "arjun"], W,
    "h02,h05,h06,h16",
    "Passive URL finder (Wayback/CommonCrawl); archived-endpoint source.")

# ---- ports (7) ----
add("naabu", "live-hosts.txt", "ports.json", ["nmap", "shikari:fingerprint", "shikari:hunters"], W,
    "exposed-admin,exposed-service",
    "Fast port scanner; PRIMARY port step (only naabu/nmap output counts as real port data — plan/29).")
add("nmap", "live-hosts.txt", "ports.json", ["shikari:fingerprint", "shikari:hunters"], W,
    "exposed-admin,exposed-service",
    "Port/service fingerprinting; fallback when naabu yields 0. The only other real port source.")

# ---- nuclei (1) ----
add("nuclei", "live-hosts.txt + endpoints.txt", "candidates.json", ["shikari:validate", "shikari:report"], W,
    "h02,h05,h06,h08,h13,h14,h15,h16,a01,sqli,ssti,ssrf",
    "Template vulnerability scanner; the broad hunter — runs templates over live hosts and endpoints, feeds validate.")

# ---- fuzzing (12) ----
add("ffuf", "live-hosts.txt + wordlist", "endpoints.txt (found paths)", ["gf", "nuclei", "arjun"], W,
    "h02,h05,h06,exposed-admin,info-disclosure",
    "Fast web fuzzer: hidden paths/params; DAG endpoints fallback when crawl yields 0 (built-in common-path list).")
add("gobuster", "live-hosts.txt + wordlist", "endpoints.txt (found paths)", ["gf", "nuclei", "arjun"], W,
    "h02,h05,h06,exposed-admin,info-disclosure",
    "Directory/DNS/vhost brute-forcer; endpoints fallback after ffuf.")
add("kiterunner", "live-hosts.txt + endpoints.txt", "api-routes.json", ["arjun", "nuclei", "gf"], W,
    "a01,h02,h05,h06",
    "API route brute-forcer; discovers API paths crawlers miss.")
add("x8", "endpoints.txt", "params.json", ["arjun", "qsreplace", "gf"], W,
    "h02,h05,h06,a01",
    "Hidden-parameter discovery; params feed the injection hunters.")
add("qsreplace", "endpoints.txt", "endpoints-fuzzable.txt", ["dalfox", "sqlmap", "nuclei"], W,
    "h02,h05,h06,h16,sqli",
    "Replaces query values with payload markers; turns endpoints into fuzzable URLs.")
add("gf", "urls.txt", "urls-by-pattern.json", ["dalfox", "sqlmap", "nuclei", "jsluice"], W,
    "h02,h05,h06,h16,sqli,ssrf",
    "Pattern matcher over URLs (XSS/SQLi/SSRF/redirect patterns); routes each URL to the right hunter.")
add("wfuzz", "live-hosts.txt + wordlist", "endpoints.txt (found paths)", ["gf", "nuclei"], W,
    "h02,h05,h06",
    "Web fuzzer (paths/params/headers); same family as ffuf.")
add("feroxbuster", "live-hosts.txt + wordlist", "endpoints.txt (found paths)", ["gf", "nuclei"], W,
    "exposed-admin,info-disclosure",
    "Recursive content discovery; same role as ffuf with recursion.")
add("dirsearch", "live-hosts.txt + wordlist", "endpoints.txt (found paths)", ["gf", "nuclei"], W,
    "exposed-admin,info-disclosure",
    "Directory brute-forcer; same role as ffuf/gobuster.")
add("arjun", "endpoints.txt", "params.json", ["qsreplace", "dalfox", "sqlmap", "nuclei"], W,
    "h02,h05,h06,a01",
    "HTTP parameter discovery; found params feed injection hunters.")

# ---- xss (6) ----
add("dalfox", "endpoints.txt (params.json)", "candidates.json (xss)", ["shikari:validate"], W,
    "h16",
    "XSS scanner (reflected/stored/DOM); primary XSS hunter.")
add("kxss", "urls.txt (gf xss pattern)", "candidates.json (xss)", ["shikari:validate"], W,
    "h16",
    "Reflected-XSS checker over gf-filtered URLs; corroborates dalfox.")
add("gxss", "urls.txt (gf xss pattern)", "candidates.json (xss)", ["dalfox", "shikari:validate"], W,
    "h16",
    "Tests gf-flagged params for reflection; pre-filter before dalfox.")
add("airixss", "endpoints.txt", "candidates.json (xss)", ["shikari:validate"], W,
    "h16",
    "XSS scanner; alternate hunter, same role as dalfox.")
add("bxss", "endpoints.txt", "candidates.json (xss, blind)", ["interactsh-client", "shikari:validate"], W,
    "h16",
    "Blind-XSS hunter; needs an interactsh callback — blind XSS only.")
add("xsser", "endpoints.txt", "candidates.json (xss)", ["shikari:validate"], W,
    "h16",
    "Classic XSS detection/exploitation framework; manual follow-up, not auto-run (exploitation mode).")

# ---- secrets (6) ----
add("jsluice", "staged JS files (scope-guarded fetch first; never remote URLs as args)", "secrets.json + endpoints.json", ["shikari:validate", "gf"], W,
    "secret-exposure,h16",
    "Extracts secrets/endpoints from JS; primary JS secret hunter (needs 64-bit gcc build — see plan/60).")
add("jsleak", "js-inventory.json", "secrets.json", ["shikari:validate"], W,
    "secret-exposure",
    "JS secret scanner (0xTeles shape: -pattern/-json, stdin URLs). DROP-AUTO: same-name project collision + patterns dep; manual only until identity+fixture pinned by hunter.")
add("jsubfinder", "js-inventory.json", "subdomains.txt + secrets.json", ["dnsx", "httpx", "shikari:validate"], W,
    "secret-exposure,h16",
    "JS secrets + hidden endpoints; feeds both secrets and endpoint inventory.")
add("secretz", "Travis CI org name + API key (Vault, manual)", "fetched CI logs (offline gitleaks scan)", ["gitleaks"], W,
    "secret-exposure",
    "Travis CI org/build/log fetcher (secretz -t <org>, Travis API key in Vault). NOT a JS secret scanner; manual credential-channel only, never auto-hunt. Fetched logs go through gitleaks dir offline.")
add("trufflehog", "js-inventory.json / repo / live-hosts.txt", "secrets.json", ["shikari:validate", "gitleaks"], W,
    "secret-exposure",
    "Secret scanner over staged files; --no-verification PERMANENT, hits unverified, Raw hashed.")
add("gitleaks", ".git exposure / repo clone", "secrets.json", ["shikari:validate", "trufflehog"], W,
    "secret-exposure",
    "Git-history secret scanner; runs on an exposed .git directory or a cloned repo, never on a live site directly.")

# ---- web (20) ----
add("grype", "syft CycloneDX SBOM (source/date/sha256 recorded)", "vuln matches (candidate until reachability+backport check)", [], O,
    "",
    "Vulnerability scanner over an SBOM; offline analysis of dependency versions, no live requests. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("gosec", "Go source code", "vulns.json (static)", [], O,
    "",
    "Go static-analysis security scanner; source-code only, no live role. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("govulncheck", "Go source code / binary", "vulns.json (known CVEs)", [], O,
    "",
    "Go vulnerability checker against the Go vuln DB; offline, source/binary only. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("webanalyze", "live-hosts.txt", "fingerprint.json (tech stack)", ["wpscan", "nuclei", "shikari:correlate"], W,
    "h02,h05,h06,known-cve",
    "Tech fingerprint (technologies.json dependency; missing file = BLOCKED named skip, never 0 tech; -search=false stops scope widening)")
add("wpprobe", "live-hosts.txt + fingerprint.json (WordPress)", "wp-findings.json", ["wpscan", "nuclei"], W,
    "h02,h05,h06,known-cve",
    "WordPress plugin vuln scan (WP-signal + vulnerability DB required; missing DB = BLOCKED, scan without DB is false-clean; vendor rate 50/threads 10 pinned 5/2)")
add("shortscan", "live-hosts.txt", "IIS short-filename verdict", ["shikari:correlate"], W,
    "info-disclosure",
    "IIS 8.3 short-filename enumeration (IIS-signal only; ~258 method probes incl TRACE/DEBUG even --isvuln, concurrency 2)")
add("wafme0w", "live-hosts.txt", "fingerprint.json (waf)", ["nuclei", "dalfox", "ffuf"], W,
    "h02,h05,h06",
    "WAF fingerprint, baseline mode (1 normal request; vendor default is active XSS/XXE/LFI/SQLi/CMDi probing, rate off)")
add("afrog", "live-hosts.txt + endpoints.txt", "candidates.json", ["shikari:validate"], W,
    "h02,h05,h06,known-cve",
    "Fast vulnerability scanner; alternate hunter to nuclei.")
add("nikto", "live-hosts.txt", "candidates.json (misconfig)", ["shikari:validate", "nuclei"], W,
    "h02,h05,info-disclosure,known-cve",
    "Web-server misconfiguration scanner; old but useful for headers/server issues.")
add("wpscan", "live-hosts.txt + fingerprint.json (WordPress)", "candidates.json (wp)", ["shikari:validate", "nuclei"], W,
    "h02,h05,h06,known-cve",
    "WordPress vulnerability scanner; runs only on WordPress fingerprint, with version + plugin enumeration.")
add("whatweb", "live-hosts.txt", "fingerprint.json (tech stack)", ["webanalyze", "wpscan", "nuclei"], W,
    "known-cve",
    "Web technology identifier; fingerprint corroboration for webanalyze.")
add("joomscan", "live-hosts.txt + fingerprint.json (Joomla)", "candidates.json (joomla)", ["shikari:validate"], W,
    "h02,h05,h06,known-cve",
    "Joomla scanner; runs only on Joomla fingerprint.")
add("lbd", "live-hosts.txt", "fingerprint.json (load-balancer)", ["cdncheck"], W,
    "info-disclosure",
    "Load-balancer detector; tells whether the target hides behind LB/CDN.")
add("curl", "any URL", "raw HTTP response", ["shikari:validate"], W,
    "h02,h05,h06,h13,h14,h15,h16",
    "MANUAL:infrastructure validator transport (batch05): manual PoC replay only, native HTTP validates, never auto-run.")
add("wget", "one scope-checked URL (redirect hops checked)", "quarantined artifact (sha256, size capped)", [], C,
    "",
    "File downloader; plumbing for fetching JS/.git artifacts. Generic tool, no hunting logic of its own. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("httpie", "any URL", "raw HTTP response", ["shikari:validate"], W,
    "h02,h05,h06",
    "MANUAL:infrastructure validator transport (batch06): apt package httpie provides http/https binaries (no httpie binary); manual PoC replay only, never auto-run.")
add("bandit", "Python source code", "vulns.json (static)", [], O,
    "",
    "Python static-analysis scanner; source-code only, no live role. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("trivy", "SBOM/image/fs/IaC artefact (own/authorized)", "vuln/secret/misconfig JSON (secret matches hash-only)", [], O,
    "",
    "Vulnerability scanner for images/filesystems/SBOM; offline analysis, corroborates grype. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")

# ---- ssrf (2) ----
add("interactsh-client", "candidate payload (ssrf/xss)", "callback-evidence.json", ["shikari:validate"], W,
    "ssrf,h16",
    "Out-of-band interaction client; proves blind SSRF/XSS by receiving the callback. Evidence, not a scanner.")
add("interactsh-server", "interactsh-client config", "callback server (self-hosted)", ["interactsh-client"], C,
    "ssrf",
    "MANUAL:infrastructure self-hosted OAST server (batch05): VPS service, readiness-check only; interactsh-client is the feeding lane.")

# ---- cloud (10) ----
add("cloudlist", "target domain", "cloud-assets.json", ["s3scanner", "cloud-enum"], W,
    "secret-exposure,exposed-storage",
    "Cloud-asset enumerator (multi-cloud); finds S3/GCP/Azure assets tied to the target.")
add("s3enum", "target domain / bucket wordlist", "s3-candidates.json", ["s3scanner", "shikari:validate"], W,
    "exposed-storage",
    "S3 bucket enumerator; produces bucket names to test for public read (cf. Bybit Report F pattern).")
add("s3scanner", "s3-candidates.json", "candidates.json (s3 public-read)", ["shikari:validate"], W,
    "exposed-storage",
    "Tests S3 buckets for public read/write; the hunter for the s3enum output.")
add("cloud-enum", "target domain / keywords", "cloud-assets.json", ["s3scanner"], W,
    "exposed-storage",
    "Keyless public cloud-resource enum from keyword label (batch05 -qs -t 1, WSL lane); names feed s3scanner, never findings.")

# ---- proxy (6) ----
add("mitmproxy", "manual browsing session", "traffic-log + modified requests", [], C,
    "",
    "Interactive intercepting proxy; MANUAL tool — a human drives it. No auto pipeline role. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("zaproxy", "live-hosts.txt + endpoints.txt", "zap.json (context)", ["shikari:validate"], W,
    "h02,h05,h06,h16,sqli",
    "OWASP ZAP DAST scanner; automated web scanner, a legitimate hunter — but heavy, so opt-in, not in the default DAG.")
add("burpsuite", "manual browsing session", "traffic-log + repeater evidence", [], C,
    "",
    "Interactive web proxy (Burp); MANUAL — the human's workbench. SHIKARI never auto-runs Burp; Burp MCP on the laptop is a separate, user-driven lane. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")

# ---- sqli (6) ----
add("nosqli", "endpoints.txt (params.json)", "candidates.json (nosql)", ["shikari:validate"], W,
    "nosql-injection",
    "NoSQL injection scanner; hunter for Mongo-style params.")
add("sqlmap", "endpoints.txt (params.json)", "candidates.json (sqli)", ["shikari:validate"], W,
    "sqli",
    "SQL injection exploitation tool; used here ONLY as a detector with --safe-style flags, and its output must pass validate — never auto-exploits, never dumps.")
add("ghauri", "endpoints.txt (params.json)", "candidates.json (sqli)", ["shikari:validate"], W,
    "sqli",
    "SQLi detector (boolean/time-based); alternate hunter to sqlmap.")

# ---- osint (16) ----
add("theharvester", "target domain", "subdomains.txt + emails.txt", ["httpx", "dnsx"], W,
    "subdomain-takeover,info-disclosure",
    "crtsh-only passive subdomain source (batch05 host:ip JSON fixed); emails counted never stored.")
add("shodan", "target domain / IP", "exposed-services.json", ["nmap", "naabu"], N,
    "exposed-service,known-cve",
    "Internet-exposure search engine; external intel on open ports/services — corroborates the ports step, never replaces a live scan.")
add("censys", "target domain / IP", "exposed-services.json", ["nmap", "naabu"], N,
    "exposed-service,known-cve",
    "Internet-exposure search engine; same role as shodan.")

# ---- reporting (6) ----
add("gowitness", "live-hosts.txt", "screenshots/ + report", ["shikari:report"], W,
    "info-disclosure",
    "Web screenshots; visual evidence for the report step (what a host actually serves). [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("syft", "user-supplied image/dir/archive artefact (explicit scheme)", "sbom.cdx.json (CycloneDX, feeds grype/trivy manual)", ["grype", "trivy"], O,
    "",
    "SBOM generator; its output feeds grype/trivy — the fingerprint/SBOM step's dependency inventory. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("jq", "any .json artifact", "filtered .json artifact", [], C,
    "",
    "JSON processor; transforms artifacts between steps (filtering, reshaping). Plumbing, but it IS the glue that makes one tool's output the next tool's input. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")

# ---- exploitation-assist (34) — HONEST: almost all catalog-only ----
# These are installed for completeness / offline work. Under --safe
# SHIKARI NEVER auto-runs any of them against a live target.
add("hashcat", "staged hash copy (cap applied to copy actually cracked) + wordlist + mode", "candidate per cracked row (hash-only proof, plaintext never stored)", ["shikari:validate"], O,
    "credential-exposure",
    "Offline password-hash cracker; analyses a captured hash file on this machine. No live role, no network traffic. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("john", "staged hash copy + wordlist", "candidate per cracked row (hash-only proof, plaintext never stored)", ["shikari:validate"], O,
    "credential-exposure",
    "John the Ripper; same offline role as hashcat. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("hydra", "live-hosts.txt + credentials", "brute-force result", ["shikari:validate"], C,
    "credential-exposure",
    "Online login brute-forcer. FORBIDDEN under --safe: online brute force is out of scope for web hunts and most programs. Catalog-only, never auto-run.")
add("metasploit", "vulnerability + target", "exploitation session", [], C,
    "",
    "Exploitation framework, WSL Kali apt, DB optional -n. NEVER auto-run: approve:exploit one module + one host, Tier A aux allowlist first, Tier D exploit run never in runner.")
add("exploitdb", "service/version string", "exploit-references.json", ["shikari:correlate"], O,
    "known-cve",
    "Offline exploit database lookup (searchsploit); maps a fingerprinted version to known exploits — CORRELATION input, never an instruction to run them.")
add("ghidra", "binary file", "decompiled-source/", [], O,
    "",
    "Reverse-engineering suite; offline binary analysis. No live role. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("commix", "endpoints.txt (params.json)", "candidates.json (command-injection)", ["shikari:validate"], C,
    "h02",
    "Command-injection EXPLOITATION tool. Detection belongs to SHIKARI's own H02 hunters with validate; commix's exploitation mode is manual-only, catalog-only in the pipeline.")

# ---- wordlists (8): offline preparation of fuzzing inputs ----
add("cewl", "live-hosts.txt (crawled words)", "wordlist.txt", ["ffuf", "gobuster", "dirsearch"], O,
    "h02,h05,h06",
    "Wordlist generator spidering in-scope bases depth2 (batch05 signal, -m 5 --lowercase); content-discovery input.")

# ---- mobile (5) ----
add("apktool", "APK file (captured offline)", "decoded-apk/", ["jadx"], O,
    "",
    "Android APK decoder; offline analysis of an app the user owns. No live web role. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("jadx", "APK file (captured offline)", "java-source/", ["gitleaks"], O,
    "secret-exposure,hardcoded-credential",
    "Android decompiler; offline source recovery, feeds secret review of the app. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("adb", "physical Android device (USB)", "device shell / APK pull", ["apktool", "jadx"], C,
    "",
    "Android Debug Bridge; needs a PHYSICAL device attached. No web role; catalog-only. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")

# ---- crypto (10) ----
add("tlsx", "live-hosts.txt", "fingerprint.json (tls)", ["testssl", "shikari:correlate"], W,
    "h05,known-cve",
    "TLS fingerprint (no -rl flag exists; -san cannot combine with probes; SANs in JSON, scope-rechecked)")
add("hashid", "hash string (captured, redacted in records)", "stdout type candidates (manual, ambiguous)", [], O,
    "",
    "Hash identifier; offline hash identification. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("testssl", "live-hosts.txt", "testssl.json (context)", ["shikari:correlate", "sslyze"], W,
    "h05,known-cve",
    "TLS/SSL tester; detailed TLS findings feed fingerprint + correlation.")
add("sslscan", "live-hosts.txt", "sslscan.json (context)", ["testssl"], W,
    "h05,known-cve",
    "SSL/TLS scanner; same role as testssl, lighter.")
add("sslyze", "live-hosts.txt", "fingerprint.json (tls detail)", ["testssl"], W,
    "h05,known-cve",
    "TLS configuration analyser; same role as testssl.")
add("openssl", "certificates / keys (captured)", "cert-info.txt", ["testssl"], C,
    "h05",
    "Generic crypto CLI; plumbing (cert inspection, s_client probes). No hunting logic of its own.")
add("gpg", "files / keys (captured)", "verified/decrypted files", [], C,
    "",
    "Encryption/signing CLI; plumbing for handling captured material. No hunting logic. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")

# ---- recon (51) ----
add("uncover", "target domain (+API keys)", "live-hosts.txt", ["httpx", "naabu"], W,
    "exposed-service,subdomain-takeover",
    "Search-engine asset discovery; engines selected from configured keys (default shodan-only burned wrong quota); keys env-only")
add("asnmap", "target domain / ASN", "asnmap.json (ranges, hints only)", ["mapcidr", "httpx", "naabu"], W,
    "exposed-service,subdomain-takeover",
    "ASN/IP-range mapper (PDCP-key gated); ranges are scope-definition hints, never auto-probed.")
add("cdncheck", "live-hosts.txt", "fingerprint.json (cdn)", ["cdnstrip"], W,
    "info-disclosure",
    "CDN detector; tells whether a host hides behind a CDN (affects what a scan actually hits).")
add("mapcidr", "ip-ranges.txt", "ips.txt", ["httpx", "naabu"], W,
    "exposed-service",
    "CIDR expander; turns ranges into the IP list httpx/naabu consume.")
add("httpx", "subdomains.txt", "live-hosts.txt + fingerprint.json (headers/tech)", ["naabu", "katana", "webanalyze"], W,
    "h02,h05,h06,exposed-admin",
    "HTTP prober; PRIMARY live-hosts step — status, title, tech-detect, headers. The single most load-bearing tool in the pipeline.")
add("unfurl", "urls.txt", "urls-parsed.json (domains/paths/params)", ["gf", "arjun", "uro"], W,
    "h02,h05,h06,a01",
    "URL parser; splits URLs into components so gf/arjun can route them.")
add("uro", "urls.txt", "urls-clean.txt", [], W,
    "",
    "URL deduper/normaliser; cleans crawl+archive output before hunters see it. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("unew", "any .txt artifact", "deduped .txt artifact", [], W,
    "",
    "Dedupes lines across runs; glue between enumeration rounds. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("pdtm", "catalog.json", "installed tools (bin/)", [], C,
    "",
    "ProjectDiscovery tool manager; INSTALLS tools. Infrastructure, not a hunter — it provisions the pipeline, it never runs in it. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("favirecon", "live-hosts.txt", "fingerprint.json (favicon hash)", ["shodan", "censys"], W,
    "known-cve,info-disclosure",
    "Favicon-hash fingerprinter; identifies tech (and known CVEs) from a favicon hash.")
add("cdnstrip", "public IPs of in-scope hosts (dnsx)", "origin IPs (context only)", ["shikari:correlate"], W,
    "exposed-service",
    "CDN range check on public IPs of in-scope hosts (stdin IPs, -c 2); non-CDN origin IPs are context only, never probed")
add("ncat", "one host:port from discovery (human-chosen)", "raw socket I/O (bounded timeout)", [], N,
    "",
    "Netcat (Nmap flavour); manual network plumbing, not a scanner. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("socat", "two bi-addresses (human-chosen, scope-checked)", "relayed socket I/O (dumps redacted 0600)", [], N,
    "",
    "Socket relay; network plumbing, not a finder. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("exiftool", "file (captured offline)", "metadata.json", [], O,
    "info-disclosure",
    "Metadata reader; offline analysis of captured files/documents. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("wireshark", "allowlisted iface + BPF + duration/filesize caps", "pcapng manual sensitive 0600 (excluded from bundle)", [], N,
    "",
    "Packet analyser (GUI); needs a LOCAL capture — you cannot capture a remote web target's traffic. Network forensics, not web recon. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("tshark", "pcap/pcapng own/in-scope (offline -r) or approved capture", "field-extract counts (credential fields denied)", [], N,
    "",
    "Packet analyser (CLI); same honesty as wireshark — local captures only. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("tcpdump", "local iface + BPF filter host/port pinned + caps", "capture.pcap 0600 (hash recorded, raw excluded from bundle)", [], N,
    "",
    "Packet capturer; needs a LOCAL interface. Cannot sniff a remote target; network forensics only. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("git", "scope-checked repo URL, credential-isolated quarantine", "quarantined tree (HEAD sha recorded, secrets scan manual)", ["gitleaks", "trufflehog"], C,
    "",
    "Version control CLI; plumbing that fetches a repo (or an exposed .git) so gitleaks/trufflehog can scan it. No hunting logic of its own. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("whois", "target domain / IP", "whois.txt", ["asnmap", "theharvester"], C,
    "info-disclosure",
    "Registration lookup; context (owner, registrar, ASN) — feeds asnmap, never a finding.")
add("dig", "target domain", "dns-records.json", ["dnsx", "puredns"], N,
    "info-disclosure",
    "DNS lookup CLI; manual DNS checks, same data as dnsx but one query at a time.")
add("traceroute", "live-hosts.txt", "route.txt", [], N,
    "",
    "Network path tracer; diagnostic, no web output. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("fping", "live-hosts.txt", "live-ips.txt", [], N,
    "",
    "ICMP prober; liveness check at the network layer (many hosts block ICMP — httpx is the web liveness test). [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("p0f", "packet capture (local)", "os-fingerprint.txt", [], N,
    "",
    "Passive OS fingerprinter; needs local packet visibility, no web role. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("urlcrazy", "target domain", "typosquat-domains.txt", [], W,
    "brand-lookalike",
    "Typo-squat domain generator; lookalike domains can be in scope (or out — scope check first) and feed subdomain enumeration. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]")
add("swaks", "live-hosts.txt (SMTP)", "smtp-test.txt", ["shikari:validate"], N,
    "info-disclosure",
    "SMTP transaction tester; manual mail-server diagnostic, no web role.")
add("hakip2host", "IP list (from dns-records.json)", "hostnames.json", ["httpx", "subfinder"], W,
    "exposed-admin,subdomain-takeover",
    "IP-to-hostname mapper (reverse DNS at scale); finds sibling hosts, feeds httpx.")

# ---- laneN4 additions (synced from flow.json, delete-catalog wave) ----
add("graphw00f", "GraphQL endpoint", "engine fingerprint", ["shikari:validate"], W,
    "h06",
    "GraphQL engine fingerprint before h06 probes.")
add("corsy", "live URLs", "CORS candidates", ["shikari:validate"], W,
    "h05",
    "CORS misconfiguration audit (origin reflection + credentials).")
add("graphql-cop", "GraphQL endpoint", "misconfig checklist", ["shikari:validate"], W,
    "h06",
    "GraphQL misconfiguration audit; DoS checks gated.")
add("paramspider", "target domain", "param URLs", ["arjun", "httpx"], W,
    "h02",
    "Passive archive parameter mining.")
add("wafw00f", "live host", "WAF fingerprint", ["dalfox", "nuclei"], W,
    "h05",
    "WAF fingerprint shaping payload choice.")
add("retire", "staged JS files", "library CVE rows", ["shikari:validate"], W,
    "known-cve",
    "Known-vulnerable JS library detection, offline.")
add("xnlinkfinder", "staged JS / URL", "endpoints+params", ["httpx", "arjun"], W,
    "h02,secret-exposure",
    "JS endpoint, parameter and wordlist extraction.")
add("schemathesis", "OpenAPI/GraphQL schema", "API candidates", ["shikari:validate"], W,
    "h06,sqli",
    "Schema-driven API fuzzing, approve-gated.")
add("clairvoyance", "GraphQL endpoint", "schema.json", ["graphql-cop"], W,
    "h06",
    "GraphQL schema reconstruction via field suggestions.")
add("jwt_tool", "own test JWT", "JWT candidates", ["shikari:validate"], W,
    "h08",
    "JWT attack toolkit, own token only.")
add("crlfuzz", "URL list", "CRLF candidates", ["shikari:validate"], W,
    "h05",
    "CRLF injection detection, approve-gated.")
add("xsstrike", "URL with param", "XSS candidates", ["shikari:validate"], W,
    "h16",
    "Context-aware XSS second engine, approve-gated.")
add("titus", "staged files", "secret rows hash-only", ["shikari:validate"], W,
    "secret-exposure",
    "Secret scanning third engine, validation hard-off.")
add("smuggler", "live host", "desync candidates", ["shikari:validate"], W,
    "h05",
    "HTTP request smuggling check, sakht approve gate.")

# ---- emit ----
def main():
    missing = NAMES - set(E)
    extra = set(E) - NAMES
    if missing:
        print(f"ERROR: {len(missing)} catalog tools lack a logic entry: {sorted(missing)}")
        sys.exit(1)
    if extra:
        print(f"ERROR: {len(extra)} logic entries not in catalog: {sorted(extra)}")
        sys.exit(1)
    bad_down = set()
    for name, e in E.items():
        for d in e["downstream"]:
            if d.startswith("shikari:"):
                continue
            if d not in NAMES:
                bad_down.add((name, d))
    if bad_down:
        print(f"ERROR: downstream refs not in catalog: {sorted(bad_down)}")
        sys.exit(1)
    classes = {W, N, WL, O, C}
    bad_cls = {n for n, e in E.items() if e["cls"] not in classes}
    if bad_cls:
        print(f"ERROR: bad class: {sorted(bad_cls)}")
        sys.exit(1)

    tools_out = []
    for t in CAT["tools"]:
        e = E[t["name"]]
        tools_out.append({
            "name": t["name"], "category": t["category"], "binary": t["binary"],
            "class": e["cls"], "inputs": e["inputs"], "outputs": e["outputs"],
            "downstream": e["downstream"], "bug_classes": [b for b in e["bugs"].split(",") if b],
            "purpose": e["purpose"],
        })
    by_class = {}
    for o in tools_out:
        by_class[o["class"]] = by_class.get(o["class"], 0) + 1
    by_class.setdefault(WL, 0)  # wireless class empty since delete-catalog wave
    by_class = {k: by_class.get(k, 0) for k in (W, C, O, N, WL)}
    doc = {"version": 1, "generated": "2026-11-23", "plan": "plan/64-INFO-FLOW.md",
           "total": len(tools_out), "by_class": by_class, "tools": tools_out}
    (ROOT / "tools" / "flow.json").write_text(json.dumps(doc, indent=1) + "\n")

    lines = []
    lines.append("# SHIKARI — Per-tool logic map (plan/64)")
    lines.append("")
    lines.append(f"For EVERY one of the {len(tools_out)} catalog tools: what it consumes, what it")
    lines.append("produces, which downstream tool consumes that output, the bug class it")
    lines.append("feeds, and an HONEST classification. Tools running is not the goal —")
    lines.append("finding bugs is. A tool that cannot feed a web hunt is labelled so;")
    lines.append("it is never pretended into the web pipeline.")
    lines.append("")
    lines.append("Classes: `web-pipeline` (feeds the web DAG directly) · `network`")
    lines.append("(network-layer recon/scan; no direct web-app role) · `wireless` (needs a")
    lines.append("wireless adapter / monitor mode; no web role) · `offline-analysis`")
    lines.append("(analyses captured artifacts offline; no live role) · `catalog-only`")
    lines.append("(installed, but no role in `--safe` web hunts — manual / interactive /")
    lines.append("exploitation / needs creds or hardware / transport plumbing).")
    lines.append("")
    lines.append(f"Total: **{len(tools_out)}** tools. By class: " +
                 ", ".join(f"{k} **{v}**" for k, v in sorted(by_class.items())) + ".")
    lines.append("")
    lines.append("Machine-readable form: `tools/flow.json` (same entries, plus category/binary).")
    lines.append("Validated by `TestFlowJSONCoversCatalog` in `tools/flow_test.go`.")
    lines.append("")
    lines.append("## The web pipeline in one line")
    lines.append("")
    lines.append("```")
    lines.append("target -> subfinder/amass -> subdomains.txt -> httpx -> live-hosts.txt")
    lines.append("  -> naabu/nmap -> ports.json (advisory) ; katana/gau/waybackurls -> urls.txt")
    lines.append("  -> gf/uro -> endpoints.txt -> webanalyze/tlsx -> fingerprint.json")
    lines.append("  -> nuclei/dalfox/sqlmap/jsluice/s3scanner -> candidates.json")
    lines.append("  -> validate (3-pass) -> findings.json -> report (md/html/SARIF)")
    lines.append("```")
    lines.append("")
    lines.append("Everything else is a feeder into that line (wordlists -> ffuf, JS files ->")
    lines.append("secret scanners, fingerprints -> correlation), a corroborator (subzy,")
    lines.append("testssl, shodan), or honestly out of the web pipeline (see `catalog-only` /")
    lines.append("`network` / `wireless` / `offline-analysis` below).")
    lines.append("")
    for cls in [W, N, WL, O, C]:
        members = [o for o in tools_out if o["class"] == cls]
        lines.append(f"## {cls} ({len(members)})")
        lines.append("")
        for o in members:
            lines.append(f"### {o['name']} [{o['category']}]")
            lines.append("")
            lines.append(f"- **Inputs:** {o['inputs']}")
            lines.append(f"- **Outputs:** {o['outputs']}")
            lines.append(f"- **Downstream:** {', '.join(o['downstream'])}")
            lines.append(f"- **Bug classes:** {', '.join(o['bug_classes'])}")
            lines.append(f"- **Purpose:** {o['purpose']}")
            lines.append("")
    (ROOT / "tools" / "LOGIC-MAP.md").write_text("\n".join(lines))
    print(f"OK: {len(tools_out)} tools -> tools/flow.json + tools/LOGIC-MAP.md")
    print("by_class:", by_class)

if __name__ == "__main__":
    main()
