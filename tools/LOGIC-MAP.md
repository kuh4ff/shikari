# SHIKARI — Per-tool logic map (plan/64)

For EVERY one of the 152 catalog tools: what it consumes, what it
produces, which downstream tool consumes that output, the bug class it
feeds, and an HONEST classification. Tools running is not the goal —
finding bugs is. A tool that cannot feed a web hunt is labelled so;
it is never pretended into the web pipeline.

Classes: `web-pipeline` (feeds the web DAG directly) · `network`
(network-layer recon/scan; no direct web-app role) · `wireless` (needs a
wireless adapter / monitor mode; no web role) · `offline-analysis`
(analyses captured artifacts offline; no live role) · `catalog-only`
(installed, but no role in `--safe` web hunts — manual / interactive /
exploitation / needs creds or hardware / transport plumbing).

Total: **152** tools. By class: catalog-only **14**, network **13**, offline-analysis **15**, web-pipeline **110**, wireless **0**.

Machine-readable form: `tools/flow.json` (same entries, plus category/binary).
Validated by `TestFlowJSONCoversCatalog` in `tools/flow_test.go`.

## The web pipeline in one line

```
target -> subfinder/amass -> subdomains.txt -> httpx -> live-hosts.txt
  -> naabu/nmap -> ports.json (advisory) ; katana/gau/waybackurls -> urls.txt
  -> gf/uro -> endpoints.txt -> webanalyze/tlsx -> fingerprint.json
  -> nuclei/dalfox/sqlmap/jsluice/s3scanner -> candidates.json
  -> validate (3-pass) -> findings.json -> report (md/html/SARIF)
```

Everything else is a feeder into that line (wordlists -> ffuf, JS files ->
secret scanners, fingerprints -> correlation), a corroborator (subzy,
testssl, shodan), or honestly out of the web pipeline (see `catalog-only` /
`network` / `wireless` / `offline-analysis` below).

## web-pipeline (110)

### subfinder [subdomains]

- **Inputs:** target domain
- **Outputs:** subdomains.txt
- **Downstream:** httpx, dnsx, puredns
- **Bug classes:** subdomain-takeover, exposed-admin, exposed-api
- **Purpose:** Passive subdomain enumeration from public sources; first producer in the pipeline.

### amass [subdomains]

- **Inputs:** target domain
- **Outputs:** subdomains.txt
- **Downstream:** httpx, dnsx, puredns
- **Bug classes:** subdomain-takeover, exposed-admin, exposed-api
- **Purpose:** Deep subdomain enumeration, Amass v5: enum (passive default, background engine + asset DB) then subs readback. Union member, never fallback-only.

### assetfinder [subdomains]

- **Inputs:** target domain
- **Outputs:** subdomains.txt
- **Downstream:** httpx, dnsx
- **Bug classes:** subdomain-takeover
- **Purpose:** Lightweight subdomain finder; second fallback in the DAG.

### chaos [subdomains]

- **Inputs:** target domain (+ProjectDiscovery API key)
- **Outputs:** subdomains.txt
- **Downstream:** httpx, dnsx
- **Bug classes:** subdomain-takeover
- **Purpose:** Chaos dataset subdomains; needs an API key, so only runs when configured.

### uncover [recon]

- **Inputs:** target domain (+API keys)
- **Outputs:** live-hosts.txt
- **Downstream:** httpx, naabu
- **Bug classes:** exposed-service, subdomain-takeover
- **Purpose:** Search-engine asset discovery; engines selected from configured keys (default shodan-only burned wrong quota); keys env-only

### asnmap [recon]

- **Inputs:** target domain / ASN
- **Outputs:** asnmap.json (ranges, hints only)
- **Downstream:** mapcidr, httpx, naabu
- **Bug classes:** exposed-service, subdomain-takeover
- **Purpose:** ASN/IP-range mapper (PDCP-key gated); ranges are scope-definition hints, never auto-probed.

### alterx [subdomains]

- **Inputs:** subdomains.txt
- **Outputs:** subdomains-mutated.txt
- **Downstream:** dnsx, puredns, httpx
- **Bug classes:** subdomain-takeover
- **Purpose:** Permutes known subdomains via stdin (batch06: -l broken in v0.1.0, stdin only; seed cap 200, limit 20000).

### gotator [subdomains]

- **Inputs:** subdomains.txt
- **Outputs:** subdomains-mutated.txt
- **Downstream:** dnsx, puredns, httpx
- **Bug classes:** subdomain-takeover
- **Purpose:** Offline permutation generator from seed file (batch06: -sub is a file, no stdin; seed cap 200, parse cap 20000).

### puredns [dns]

- **Inputs:** subdomains.txt
- **Outputs:** dns-records.json (resolved)
- **Downstream:** httpx, subjack, subzy
- **Bug classes:** subdomain-takeover
- **Purpose:** DNS resolver via massdns (batch06: rate-limited 200/20 qps; BLOCKED when massdns/resolvers missing, never silent zero).

### shuffledns [dns]

- **Inputs:** subdomains.txt (+wordlist)
- **Outputs:** dns-records.json (resolved)
- **Downstream:** httpx, subjack
- **Bug classes:** subdomain-takeover
- **Purpose:** Mass DNS brute-force/resolution with wildcard filtering.

### github-subdomains [subdomains]

- **Inputs:** target domain (+GitHub token)
- **Outputs:** subdomains.txt
- **Downstream:** httpx, dnsx
- **Bug classes:** subdomain-takeover, secret-exposure
- **Purpose:** Subdomains mined from public GitHub code/search.

### gitlab-subdomains [subdomains]

- **Inputs:** target domain (+GitLab token)
- **Outputs:** subdomains.txt
- **Downstream:** httpx, dnsx
- **Bug classes:** subdomain-takeover, secret-exposure
- **Purpose:** Subdomains mined from public GitLab code/search (batch06: stdout only, no -o/-k in installed build).

### nextr4y [web]

- **Inputs:** live in-scope bases
- **Outputs:** Next.js tech + routes/URLs
- **Downstream:** httpx, nuclei, shikari:correlate
- **Bug classes:** subdomain-takeover
- **Purpose:** Next.js fingerprint: detection, versions, build ID, router, manifest routes + discovered URLs merged to inventory (NOT a subdomain enumerator; serve/MCP never auto-run)

### subEX [subdomains]

- **Inputs:** target domain
- **Outputs:** subdomains.txt
- **Downstream:** httpx, dnsx
- **Bug classes:** subdomain-takeover
- **Purpose:** Subdomain enumeration via search-engine scraping.

### sigsubs [subdomains]

- **Inputs:** target domain
- **Outputs:** subdomains.txt
- **Downstream:** httpx, dnsx
- **Bug classes:** subdomain-takeover
- **Purpose:** Subdomains from certificate-transparency / signature data.

### sdlookup [subdomains]

- **Inputs:** ips.txt (dnsx A/AAAA, public only)
- **Outputs:** subdomains.txt
- **Downstream:** httpx, dnsx
- **Bug classes:** subdomain-takeover
- **Purpose:** Shodan internetdb IP->hostname enrichment (not a subdomain aggregator); hostnames scope-filtered at merge.

### subjack [subdomains]

- **Inputs:** subdomains.txt + dns-records.json
- **Outputs:** takeover-candidates.json
- **Downstream:** shikari:hunters, shikari:validate
- **Bug classes:** subdomain-takeover
- **Purpose:** Checks enumerated subdomains for dangling DNS takeover fingerprints.

### subzy [subdomains]

- **Inputs:** subdomains.txt + dns-records.json
- **Outputs:** takeover-candidates.json
- **Downstream:** shikari:hunters, shikari:validate
- **Bug classes:** subdomain-takeover
- **Purpose:** Subdomain takeover checker (CNAME fingerprints); feeds H-takeover validation.

### SubOver [subdomains]

- **Inputs:** subdomains.txt + dns-records.json
- **Outputs:** takeover-candidates.json
- **Downstream:** shikari:hunters, shikari:validate
- **Bug classes:** subdomain-takeover
- **Purpose:** Subdomain takeover detection; same role as subzy, different fingerprints.

### dnsx [dns]

- **Inputs:** subdomains.txt
- **Outputs:** dns-records.json
- **Downstream:** httpx, subjack, subzy
- **Bug classes:** subdomain-takeover
- **Purpose:** DNS toolkit: A/CNAME/TXT records for enumerated names; takeover input.

### tlsx [crypto]

- **Inputs:** live-hosts.txt
- **Outputs:** fingerprint.json (tls)
- **Downstream:** testssl, shikari:correlate
- **Bug classes:** h05, known-cve
- **Purpose:** TLS fingerprint (no -rl flag exists; -san cannot combine with probes; SANs in JSON, scope-rechecked)

### cdncheck [recon]

- **Inputs:** live-hosts.txt
- **Outputs:** fingerprint.json (cdn)
- **Downstream:** cdnstrip
- **Bug classes:** info-disclosure
- **Purpose:** CDN detector; tells whether a host hides behind a CDN (affects what a scan actually hits).

### mapcidr [recon]

- **Inputs:** ip-ranges.txt
- **Outputs:** ips.txt
- **Downstream:** httpx, naabu
- **Bug classes:** exposed-service
- **Purpose:** CIDR expander; turns ranges into the IP list httpx/naabu consume.

### httpx [recon]

- **Inputs:** subdomains.txt
- **Outputs:** live-hosts.txt + fingerprint.json (headers/tech)
- **Downstream:** naabu, katana, webanalyze
- **Bug classes:** h02, h05, h06, exposed-admin
- **Purpose:** HTTP prober; PRIMARY live-hosts step — status, title, tech-detect, headers. The single most load-bearing tool in the pipeline.

### katana [crawling]

- **Inputs:** live-hosts.txt
- **Outputs:** urls.txt + js-chunks
- **Downstream:** gf, jsluice, arjun, nuclei
- **Bug classes:** h02, h05, h06, h08, h13, h14, h15, h16, a01
- **Purpose:** Crawl every live in-scope base (fqdn scope, omit raw/body, page cap; request.endpoint JSONL)

### gospider [crawling]

- **Inputs:** live-hosts.txt
- **Outputs:** urls.txt
- **Downstream:** gf, jsluice, arjun
- **Bug classes:** h02, h05, h06, h16
- **Purpose:** Fast web spider; crawl fallback when katana yields 0.

### hakrawler [crawling]

- **Inputs:** live-hosts.txt
- **Outputs:** urls.txt
- **Downstream:** gf, jsluice
- **Bug classes:** h02, h05, h06, h16
- **Purpose:** Simple crawler for links/JS; crawl fallback.

### cariddi [crawling]

- **Inputs:** live-hosts.txt
- **Outputs:** urls.txt + endpoints.json
- **Downstream:** gf, jsluice, arjun
- **Bug classes:** h02, h05, h06, h16
- **Purpose:** Crawler that also flags endpoints and secrets in responses.

### gau [crawling]

- **Inputs:** target domain
- **Outputs:** urls.txt (archived)
- **Downstream:** uro, gf, arjun, nuclei
- **Bug classes:** h02, h05, h06, h13, h16, a01
- **Purpose:** GetAllURLs: archived URLs from AlienVault/CommonCrawl/Wayback; feeds endpoints when live crawl is thin.

### waybackurls [crawling]

- **Inputs:** target domain
- **Outputs:** urls.txt (archived)
- **Downstream:** uro, gf, arjun
- **Bug classes:** h02, h05, h06, h13, h16, a01
- **Purpose:** Wayback Machine URLs; archived-endpoint source, same role as gau.

### subjs [crawling]

- **Inputs:** live-hosts.txt
- **Outputs:** js-inventory.json
- **Downstream:** jsluice, jsleak, jsubfinder, secretz
- **Bug classes:** secret-exposure, h16
- **Purpose:** Collects JS files from live hosts; input to the JS secret scanners.

### getJS [crawling]

- **Inputs:** live-hosts.txt
- **Outputs:** js-inventory.json
- **Downstream:** jsluice, jsubfinder
- **Bug classes:** secret-exposure, h16
- **Purpose:** Fetches JS files from a target; feeds secret scanning.

### sourcemapper [crawling]

- **Inputs:** js-inventory.json
- **Outputs:** js-source-maps + endpoints
- **Downstream:** jsluice, gf, arjun
- **Bug classes:** secret-exposure, info-disclosure, h16
- **Purpose:** Downloads JS source maps; original source often leaks endpoints and secrets.

### page-fetch [crawling]

- **Inputs:** urls.txt
- **Outputs:** js-inventory.json
- **Downstream:** jsluice, jsleak
- **Bug classes:** secret-exposure
- **Purpose:** Fetches pages and extracts linked JS; feeds the JS inventory.

### naabu [ports]

- **Inputs:** live-hosts.txt
- **Outputs:** ports.json
- **Downstream:** nmap, shikari:fingerprint, shikari:hunters
- **Bug classes:** exposed-admin, exposed-service
- **Purpose:** Fast port scanner; PRIMARY port step (only naabu/nmap output counts as real port data — plan/29).

### nuclei [nuclei]

- **Inputs:** live-hosts.txt + endpoints.txt
- **Outputs:** candidates.json
- **Downstream:** shikari:validate, shikari:report
- **Bug classes:** h02, h05, h06, h08, h13, h14, h15, h16, a01, sqli, ssti, ssrf
- **Purpose:** Template vulnerability scanner; the broad hunter — runs templates over live hosts and endpoints, feeds validate.

### ffuf [fuzzing]

- **Inputs:** live-hosts.txt + wordlist
- **Outputs:** endpoints.txt (found paths)
- **Downstream:** gf, nuclei, arjun
- **Bug classes:** h02, h05, h06, exposed-admin, info-disclosure
- **Purpose:** Fast web fuzzer: hidden paths/params; DAG endpoints fallback when crawl yields 0 (built-in common-path list).

### gobuster [fuzzing]

- **Inputs:** live-hosts.txt + wordlist
- **Outputs:** endpoints.txt (found paths)
- **Downstream:** gf, nuclei, arjun
- **Bug classes:** h02, h05, h06, exposed-admin, info-disclosure
- **Purpose:** Directory/DNS/vhost brute-forcer; endpoints fallback after ffuf.

### kiterunner [fuzzing]

- **Inputs:** live-hosts.txt + endpoints.txt
- **Outputs:** api-routes.json
- **Downstream:** arjun, nuclei, gf
- **Bug classes:** a01, h02, h05, h06
- **Purpose:** API route brute-forcer; discovers API paths crawlers miss.

### x8 [fuzzing]

- **Inputs:** endpoints.txt
- **Outputs:** params.json
- **Downstream:** arjun, qsreplace, gf
- **Bug classes:** h02, h05, h06, a01
- **Purpose:** Hidden-parameter discovery; params feed the injection hunters.

### dalfox [xss]

- **Inputs:** endpoints.txt (params.json)
- **Outputs:** candidates.json (xss)
- **Downstream:** shikari:validate
- **Bug classes:** h16
- **Purpose:** XSS scanner (reflected/stored/DOM); primary XSS hunter.

### kxss [xss]

- **Inputs:** urls.txt (gf xss pattern)
- **Outputs:** candidates.json (xss)
- **Downstream:** shikari:validate
- **Bug classes:** h16
- **Purpose:** Reflected-XSS checker over gf-filtered URLs; corroborates dalfox.

### gxss [xss]

- **Inputs:** urls.txt (gf xss pattern)
- **Outputs:** candidates.json (xss)
- **Downstream:** dalfox, shikari:validate
- **Bug classes:** h16
- **Purpose:** Tests gf-flagged params for reflection; pre-filter before dalfox.

### airixss [xss]

- **Inputs:** endpoints.txt
- **Outputs:** candidates.json (xss)
- **Downstream:** shikari:validate
- **Bug classes:** h16
- **Purpose:** XSS scanner; alternate hunter, same role as dalfox.

### bxss [xss]

- **Inputs:** endpoints.txt
- **Outputs:** candidates.json (xss, blind)
- **Downstream:** interactsh-client, shikari:validate
- **Bug classes:** h16
- **Purpose:** Blind-XSS hunter; needs an interactsh callback — blind XSS only.

### gowitness [reporting]

- **Inputs:** live-hosts.txt
- **Outputs:** screenshots/ + report
- **Downstream:** shikari:report
- **Bug classes:** info-disclosure
- **Purpose:** Web screenshots; visual evidence for the report step (what a host actually serves). [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### qsreplace [fuzzing]

- **Inputs:** endpoints.txt
- **Outputs:** endpoints-fuzzable.txt
- **Downstream:** dalfox, sqlmap, nuclei
- **Bug classes:** h02, h05, h06, h16, sqli
- **Purpose:** Replaces query values with payload markers; turns endpoints into fuzzable URLs.

### unfurl [recon]

- **Inputs:** urls.txt
- **Outputs:** urls-parsed.json (domains/paths/params)
- **Downstream:** gf, arjun, uro
- **Bug classes:** h02, h05, h06, a01
- **Purpose:** URL parser; splits URLs into components so gf/arjun can route them.

### uro [recon]

- **Inputs:** urls.txt
- **Outputs:** urls-clean.txt
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** URL deduper/normaliser; cleans crawl+archive output before hunters see it. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### unew [recon]

- **Inputs:** any .txt artifact
- **Outputs:** deduped .txt artifact
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** Dedupes lines across runs; glue between enumeration rounds. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### gf [fuzzing]

- **Inputs:** urls.txt
- **Outputs:** urls-by-pattern.json
- **Downstream:** dalfox, sqlmap, nuclei, jsluice
- **Bug classes:** h02, h05, h06, h16, sqli, ssrf
- **Purpose:** Pattern matcher over URLs (XSS/SQLi/SSRF/redirect patterns); routes each URL to the right hunter.

### hakrevdns [dns]

- **Inputs:** IP list (from dns-records.json)
- **Outputs:** reverse-dns.json
- **Downstream:** httpx, subfinder
- **Bug classes:** exposed-admin, subdomain-takeover
- **Purpose:** Reverse DNS: IPs back to hostnames, finds sibling hosts on shared infra.

### hakip2host [recon]

- **Inputs:** IP list (from dns-records.json)
- **Outputs:** hostnames.json
- **Downstream:** httpx, subfinder
- **Bug classes:** exposed-admin, subdomain-takeover
- **Purpose:** IP-to-hostname mapper (reverse DNS at scale); finds sibling hosts, feeds httpx.

### jsluice [secrets]

- **Inputs:** staged JS files (scope-guarded fetch first; never remote URLs as args)
- **Outputs:** secrets.json + endpoints.json
- **Downstream:** shikari:validate, gf
- **Bug classes:** secret-exposure, h16
- **Purpose:** Extracts secrets/endpoints from JS; primary JS secret hunter (needs 64-bit gcc build — see plan/60).

### jsleak [secrets]

- **Inputs:** js-inventory.json
- **Outputs:** secrets.json
- **Downstream:** shikari:validate
- **Bug classes:** secret-exposure
- **Purpose:** JS secret scanner (0xTeles shape: -pattern/-json, stdin URLs). DROP-AUTO: same-name project collision + patterns dep; manual only until identity+fixture pinned by hunter.

### jsubfinder [secrets]

- **Inputs:** js-inventory.json
- **Outputs:** subdomains.txt + secrets.json
- **Downstream:** dnsx, httpx, shikari:validate
- **Bug classes:** secret-exposure, h16
- **Purpose:** JS secrets + hidden endpoints; feeds both secrets and endpoint inventory.

### secretz [secrets]

- **Inputs:** Travis CI org name + API key (Vault, manual)
- **Outputs:** fetched CI logs (offline gitleaks scan)
- **Downstream:** gitleaks
- **Bug classes:** secret-exposure
- **Purpose:** Travis CI org/build/log fetcher (secretz -t <org>, Travis API key in Vault). NOT a JS secret scanner; manual credential-channel only, never auto-hunt. Fetched logs go through gitleaks dir offline.

### trufflehog [secrets]

- **Inputs:** js-inventory.json / repo / live-hosts.txt
- **Outputs:** secrets.json
- **Downstream:** shikari:validate, gitleaks
- **Bug classes:** secret-exposure
- **Purpose:** Secret scanner over staged files; --no-verification PERMANENT, hits unverified, Raw hashed.

### interactsh-client [ssrf]

- **Inputs:** candidate payload (ssrf/xss)
- **Outputs:** callback-evidence.json
- **Downstream:** shikari:validate
- **Bug classes:** ssrf, h16
- **Purpose:** Out-of-band interaction client; proves blind SSRF/XSS by receiving the callback. Evidence, not a scanner.

### urlfinder [crawling]

- **Inputs:** target domain
- **Outputs:** urls.txt
- **Downstream:** uro, gf, arjun
- **Bug classes:** h02, h05, h06, h16
- **Purpose:** Passive URL finder (Wayback/CommonCrawl); archived-endpoint source.

### cloudlist [cloud]

- **Inputs:** target domain
- **Outputs:** cloud-assets.json
- **Downstream:** s3scanner, cloud-enum
- **Bug classes:** secret-exposure, exposed-storage
- **Purpose:** Cloud-asset enumerator (multi-cloud); finds S3/GCP/Azure assets tied to the target.

### webanalyze [web]

- **Inputs:** live-hosts.txt
- **Outputs:** fingerprint.json (tech stack)
- **Downstream:** wpscan, nuclei, shikari:correlate
- **Bug classes:** h02, h05, h06, known-cve
- **Purpose:** Tech fingerprint (technologies.json dependency; missing file = BLOCKED named skip, never 0 tech; -search=false stops scope widening)

### wpprobe [web]

- **Inputs:** live-hosts.txt + fingerprint.json (WordPress)
- **Outputs:** wp-findings.json
- **Downstream:** wpscan, nuclei
- **Bug classes:** h02, h05, h06, known-cve
- **Purpose:** WordPress plugin vuln scan (WP-signal + vulnerability DB required; missing DB = BLOCKED, scan without DB is false-clean; vendor rate 50/threads 10 pinned 5/2)

### shortscan [web]

- **Inputs:** live-hosts.txt
- **Outputs:** IIS short-filename verdict
- **Downstream:** shikari:correlate
- **Bug classes:** info-disclosure
- **Purpose:** IIS 8.3 short-filename enumeration (IIS-signal only; ~258 method probes incl TRACE/DEBUG even --isvuln, concurrency 2)

### favirecon [recon]

- **Inputs:** live-hosts.txt
- **Outputs:** fingerprint.json (favicon hash)
- **Downstream:** shodan, censys
- **Bug classes:** known-cve, info-disclosure
- **Purpose:** Favicon-hash fingerprinter; identifies tech (and known CVEs) from a favicon hash.

### cdnstrip [recon]

- **Inputs:** public IPs of in-scope hosts (dnsx)
- **Outputs:** origin IPs (context only)
- **Downstream:** shikari:correlate
- **Bug classes:** exposed-service
- **Purpose:** CDN range check on public IPs of in-scope hosts (stdin IPs, -c 2); non-CDN origin IPs are context only, never probed

### s3enum [cloud]

- **Inputs:** target domain / bucket wordlist
- **Outputs:** s3-candidates.json
- **Downstream:** s3scanner, shikari:validate
- **Bug classes:** exposed-storage
- **Purpose:** S3 bucket enumerator; produces bucket names to test for public read (cf. Bybit Report F pattern).

### s3scanner [cloud]

- **Inputs:** s3-candidates.json
- **Outputs:** candidates.json (s3 public-read)
- **Downstream:** shikari:validate
- **Bug classes:** exposed-storage
- **Purpose:** Tests S3 buckets for public read/write; the hunter for the s3enum output.

### wafme0w [web]

- **Inputs:** live-hosts.txt
- **Outputs:** fingerprint.json (waf)
- **Downstream:** nuclei, dalfox, ffuf
- **Bug classes:** h02, h05, h06
- **Purpose:** WAF fingerprint, baseline mode (1 normal request; vendor default is active XSS/XXE/LFI/SQLi/CMDi probing, rate off)

### nosqli [sqli]

- **Inputs:** endpoints.txt (params.json)
- **Outputs:** candidates.json (nosql)
- **Downstream:** shikari:validate
- **Bug classes:** nosql-injection
- **Purpose:** NoSQL injection scanner; hunter for Mongo-style params.

### afrog [web]

- **Inputs:** live-hosts.txt + endpoints.txt
- **Outputs:** candidates.json
- **Downstream:** shikari:validate
- **Bug classes:** h02, h05, h06, known-cve
- **Purpose:** Fast vulnerability scanner; alternate hunter to nuclei.

### nmap [ports]

- **Inputs:** live-hosts.txt
- **Outputs:** ports.json
- **Downstream:** shikari:fingerprint, shikari:hunters
- **Bug classes:** exposed-admin, exposed-service
- **Purpose:** Port/service fingerprinting; fallback when naabu yields 0. The only other real port source.

### sqlmap [sqli]

- **Inputs:** endpoints.txt (params.json)
- **Outputs:** candidates.json (sqli)
- **Downstream:** shikari:validate
- **Bug classes:** sqli
- **Purpose:** SQL injection exploitation tool; used here ONLY as a detector with --safe-style flags, and its output must pass validate — never auto-exploits, never dumps.

### nikto [web]

- **Inputs:** live-hosts.txt
- **Outputs:** candidates.json (misconfig)
- **Downstream:** shikari:validate, nuclei
- **Bug classes:** h02, h05, info-disclosure, known-cve
- **Purpose:** Web-server misconfiguration scanner; old but useful for headers/server issues.

### wpscan [web]

- **Inputs:** live-hosts.txt + fingerprint.json (WordPress)
- **Outputs:** candidates.json (wp)
- **Downstream:** shikari:validate, nuclei
- **Bug classes:** h02, h05, h06, known-cve
- **Purpose:** WordPress vulnerability scanner; runs only on WordPress fingerprint, with version + plugin enumeration.

### whatweb [web]

- **Inputs:** live-hosts.txt
- **Outputs:** fingerprint.json (tech stack)
- **Downstream:** webanalyze, wpscan, nuclei
- **Bug classes:** known-cve
- **Purpose:** Web technology identifier; fingerprint corroboration for webanalyze.

### wfuzz [fuzzing]

- **Inputs:** live-hosts.txt + wordlist
- **Outputs:** endpoints.txt (found paths)
- **Downstream:** gf, nuclei
- **Bug classes:** h02, h05, h06
- **Purpose:** Web fuzzer (paths/params/headers); same family as ffuf.

### feroxbuster [fuzzing]

- **Inputs:** live-hosts.txt + wordlist
- **Outputs:** endpoints.txt (found paths)
- **Downstream:** gf, nuclei
- **Bug classes:** exposed-admin, info-disclosure
- **Purpose:** Recursive content discovery; same role as ffuf with recursion.

### joomscan [web]

- **Inputs:** live-hosts.txt + fingerprint.json (Joomla)
- **Outputs:** candidates.json (joomla)
- **Downstream:** shikari:validate
- **Bug classes:** h02, h05, h06, known-cve
- **Purpose:** Joomla scanner; runs only on Joomla fingerprint.

### theharvester [osint]

- **Inputs:** target domain
- **Outputs:** subdomains.txt + emails.txt
- **Downstream:** httpx, dnsx
- **Bug classes:** subdomain-takeover, info-disclosure
- **Purpose:** crtsh-only passive subdomain source (batch05 host:ip JSON fixed); emails counted never stored.

### zaproxy [proxy]

- **Inputs:** live-hosts.txt + endpoints.txt
- **Outputs:** zap.json (context)
- **Downstream:** shikari:validate
- **Bug classes:** h02, h05, h06, h16, sqli
- **Purpose:** OWASP ZAP DAST scanner; automated web scanner, a legitimate hunter — but heavy, so opt-in, not in the default DAG.

### testssl [crypto]

- **Inputs:** live-hosts.txt
- **Outputs:** testssl.json (context)
- **Downstream:** shikari:correlate, sslyze
- **Bug classes:** h05, known-cve
- **Purpose:** TLS/SSL tester; detailed TLS findings feed fingerprint + correlation.

### sslscan [crypto]

- **Inputs:** live-hosts.txt
- **Outputs:** sslscan.json (context)
- **Downstream:** testssl
- **Bug classes:** h05, known-cve
- **Purpose:** SSL/TLS scanner; same role as testssl, lighter.

### sslyze [crypto]

- **Inputs:** live-hosts.txt
- **Outputs:** fingerprint.json (tls detail)
- **Downstream:** testssl
- **Bug classes:** h05, known-cve
- **Purpose:** TLS configuration analyser; same role as testssl.

### xsser [xss]

- **Inputs:** endpoints.txt
- **Outputs:** candidates.json (xss)
- **Downstream:** shikari:validate
- **Bug classes:** h16
- **Purpose:** Classic XSS detection/exploitation framework; manual follow-up, not auto-run (exploitation mode).

### curl [web]

- **Inputs:** any URL
- **Outputs:** raw HTTP response
- **Downstream:** shikari:validate
- **Bug classes:** h02, h05, h06, h13, h14, h15, h16
- **Purpose:** MANUAL:infrastructure validator transport (batch05): manual PoC replay only, native HTTP validates, never auto-run.

### lbd [web]

- **Inputs:** live-hosts.txt
- **Outputs:** fingerprint.json (load-balancer)
- **Downstream:** cdncheck
- **Bug classes:** info-disclosure
- **Purpose:** Load-balancer detector; tells whether the target hides behind LB/CDN.

### urlcrazy [recon]

- **Inputs:** target domain
- **Outputs:** typosquat-domains.txt
- **Downstream:** 
- **Bug classes:** brand-lookalike
- **Purpose:** Typo-squat domain generator; lookalike domains can be in scope (or out — scope check first) and feed subdomain enumeration. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### httpie [web]

- **Inputs:** any URL
- **Outputs:** raw HTTP response
- **Downstream:** shikari:validate
- **Bug classes:** h02, h05, h06
- **Purpose:** MANUAL:infrastructure validator transport (batch06): apt package httpie provides http/https binaries (no httpie binary); manual PoC replay only, never auto-run.

### gitleaks [secrets]

- **Inputs:** .git exposure / repo clone
- **Outputs:** secrets.json
- **Downstream:** shikari:validate, trufflehog
- **Bug classes:** secret-exposure
- **Purpose:** Git-history secret scanner; runs on an exposed .git directory or a cloned repo, never on a live site directly.

### massdns [dns]

- **Inputs:** subdomains.txt
- **Outputs:** dns-records.json (resolved)
- **Downstream:** puredns, shuffledns
- **Bug classes:** 
- **Purpose:** Stub resolver for very large subdomain lists; same role as puredns. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### dirsearch [fuzzing]

- **Inputs:** live-hosts.txt + wordlist
- **Outputs:** endpoints.txt (found paths)
- **Downstream:** gf, nuclei
- **Bug classes:** exposed-admin, info-disclosure
- **Purpose:** Directory brute-forcer; same role as ffuf/gobuster.

### arjun [fuzzing]

- **Inputs:** endpoints.txt
- **Outputs:** params.json
- **Downstream:** qsreplace, dalfox, sqlmap, nuclei
- **Bug classes:** h02, h05, h06, a01
- **Purpose:** HTTP parameter discovery; found params feed injection hunters.

### ghauri [sqli]

- **Inputs:** endpoints.txt (params.json)
- **Outputs:** candidates.json (sqli)
- **Downstream:** shikari:validate
- **Bug classes:** sqli
- **Purpose:** SQLi detector (boolean/time-based); alternate hunter to sqlmap.

### cloud-enum [cloud]

- **Inputs:** target domain / keywords
- **Outputs:** cloud-assets.json
- **Downstream:** s3scanner
- **Bug classes:** exposed-storage
- **Purpose:** Keyless public cloud-resource enum from keyword label (batch05 -qs -t 1, WSL lane); names feed s3scanner, never findings.

### findomain [subdomains]

- **Inputs:** target domain
- **Outputs:** subdomains.txt
- **Downstream:** httpx, dnsx
- **Bug classes:** subdomain-takeover
- **Purpose:** Fast multi-source subdomain enumerator; cross-check for subfinder.

### graphw00f [web]

- **Inputs:** GraphQL endpoint
- **Outputs:** engine fingerprint
- **Downstream:** shikari:validate
- **Bug classes:** h06
- **Purpose:** GraphQL engine fingerprint before h06 probes.

### corsy [web]

- **Inputs:** live URLs
- **Outputs:** CORS candidates
- **Downstream:** shikari:validate
- **Bug classes:** h05
- **Purpose:** CORS misconfiguration audit (origin reflection + credentials).

### graphql-cop [web]

- **Inputs:** GraphQL endpoint
- **Outputs:** misconfig checklist
- **Downstream:** shikari:validate
- **Bug classes:** h06
- **Purpose:** GraphQL misconfiguration audit; DoS checks gated.

### paramspider [recon]

- **Inputs:** target domain
- **Outputs:** param URLs
- **Downstream:** arjun, httpx
- **Bug classes:** h02
- **Purpose:** Passive archive parameter mining.

### wafw00f [web]

- **Inputs:** live host
- **Outputs:** WAF fingerprint
- **Downstream:** dalfox, nuclei
- **Bug classes:** h05
- **Purpose:** WAF fingerprint shaping payload choice.

### retire [web]

- **Inputs:** staged JS files
- **Outputs:** library CVE rows
- **Downstream:** shikari:validate
- **Bug classes:** known-cve
- **Purpose:** Known-vulnerable JS library detection, offline.

### xnlinkfinder [crawling]

- **Inputs:** staged JS / URL
- **Outputs:** endpoints+params
- **Downstream:** httpx, arjun
- **Bug classes:** h02, secret-exposure
- **Purpose:** JS endpoint, parameter and wordlist extraction.

### schemathesis [fuzzing]

- **Inputs:** OpenAPI/GraphQL schema
- **Outputs:** API candidates
- **Downstream:** shikari:validate
- **Bug classes:** h06, sqli
- **Purpose:** Schema-driven API fuzzing, approve-gated.

### clairvoyance [web]

- **Inputs:** GraphQL endpoint
- **Outputs:** schema.json
- **Downstream:** graphql-cop
- **Bug classes:** h06
- **Purpose:** GraphQL schema reconstruction via field suggestions.

### jwt_tool [crypto]

- **Inputs:** own test JWT
- **Outputs:** JWT candidates
- **Downstream:** shikari:validate
- **Bug classes:** h08
- **Purpose:** JWT attack toolkit, own token only.

### crlfuzz [web]

- **Inputs:** URL list
- **Outputs:** CRLF candidates
- **Downstream:** shikari:validate
- **Bug classes:** h05
- **Purpose:** CRLF injection detection, approve-gated.

### xsstrike [xss]

- **Inputs:** URL with param
- **Outputs:** XSS candidates
- **Downstream:** shikari:validate
- **Bug classes:** h16
- **Purpose:** Context-aware XSS second engine, approve-gated.

### titus [secrets]

- **Inputs:** staged files
- **Outputs:** secret rows hash-only
- **Downstream:** shikari:validate
- **Bug classes:** secret-exposure
- **Purpose:** Secret scanning third engine, validation hard-off.

### smuggler [web]

- **Inputs:** live host
- **Outputs:** desync candidates
- **Downstream:** shikari:validate
- **Bug classes:** h05
- **Purpose:** HTTP request smuggling check, sakht approve gate.

## network (13)

### ncat [ports]

- **Inputs:** one host:port from discovery (human-chosen)
- **Outputs:** raw socket I/O (bounded timeout)
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** Netcat (Nmap flavour); manual network plumbing, not a scanner. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### socat [ports]

- **Inputs:** two bi-addresses (human-chosen, scope-checked)
- **Outputs:** relayed socket I/O (dumps redacted 0600)
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** Socket relay; network plumbing, not a finder. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### dnsrecon [dns]

- **Inputs:** target domain
- **Outputs:** dns-records.json
- **Downstream:** subfinder, dnsx
- **Bug classes:** info-disclosure
- **Purpose:** DNS enumeration (records, zone transfer, brute force) against the DNS server, not the web app.

### wireshark [ports]

- **Inputs:** allowlisted iface + BPF + duration/filesize caps
- **Outputs:** pcapng manual sensitive 0600 (excluded from bundle)
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** Packet analyser (GUI); needs a LOCAL capture — you cannot capture a remote web target's traffic. Network forensics, not web recon. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### tshark [ports]

- **Inputs:** pcap/pcapng own/in-scope (offline -r) or approved capture
- **Outputs:** field-extract counts (credential fields denied)
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** Packet analyser (CLI); same honesty as wireshark — local captures only. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### tcpdump [ports]

- **Inputs:** local iface + BPF filter host/port pinned + caps
- **Outputs:** capture.pcap 0600 (hash recorded, raw excluded from bundle)
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** Packet capturer; needs a LOCAL interface. Cannot sniff a remote target; network forensics only. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### dig [dns]

- **Inputs:** target domain
- **Outputs:** dns-records.json
- **Downstream:** dnsx, puredns
- **Bug classes:** info-disclosure
- **Purpose:** DNS lookup CLI; manual DNS checks, same data as dnsx but one query at a time.

### traceroute [recon]

- **Inputs:** live-hosts.txt
- **Outputs:** route.txt
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** Network path tracer; diagnostic, no web output. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### fping [ports]

- **Inputs:** live-hosts.txt
- **Outputs:** live-ips.txt
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** ICMP prober; liveness check at the network layer (many hosts block ICMP — httpx is the web liveness test). [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### p0f [ports]

- **Inputs:** packet capture (local)
- **Outputs:** os-fingerprint.txt
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** Passive OS fingerprinter; needs local packet visibility, no web role. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### swaks [recon]

- **Inputs:** live-hosts.txt (SMTP)
- **Outputs:** smtp-test.txt
- **Downstream:** shikari:validate
- **Bug classes:** info-disclosure
- **Purpose:** SMTP transaction tester; manual mail-server diagnostic, no web role.

### shodan [osint]

- **Inputs:** target domain / IP
- **Outputs:** exposed-services.json
- **Downstream:** nmap, naabu
- **Bug classes:** exposed-service, known-cve
- **Purpose:** Internet-exposure search engine; external intel on open ports/services — corroborates the ports step, never replaces a live scan.

### censys [osint]

- **Inputs:** target domain / IP
- **Outputs:** exposed-services.json
- **Downstream:** nmap, naabu
- **Bug classes:** exposed-service, known-cve
- **Purpose:** Internet-exposure search engine; same role as shodan.

## wireless (0)

## offline-analysis (15)

### grype [web]

- **Inputs:** syft CycloneDX SBOM (source/date/sha256 recorded)
- **Outputs:** vuln matches (candidate until reachability+backport check)
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** Vulnerability scanner over an SBOM; offline analysis of dependency versions, no live requests. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### syft [reporting]

- **Inputs:** user-supplied image/dir/archive artefact (explicit scheme)
- **Outputs:** sbom.cdx.json (CycloneDX, feeds grype/trivy manual)
- **Downstream:** grype, trivy
- **Bug classes:** 
- **Purpose:** SBOM generator; its output feeds grype/trivy — the fingerprint/SBOM step's dependency inventory. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### gosec [web]

- **Inputs:** Go source code
- **Outputs:** vulns.json (static)
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** Go static-analysis security scanner; source-code only, no live role. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### govulncheck [web]

- **Inputs:** Go source code / binary
- **Outputs:** vulns.json (known CVEs)
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** Go vulnerability checker against the Go vuln DB; offline, source/binary only. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### hashcat [exploitation-assist]

- **Inputs:** staged hash copy (cap applied to copy actually cracked) + wordlist + mode
- **Outputs:** candidate per cracked row (hash-only proof, plaintext never stored)
- **Downstream:** shikari:validate
- **Bug classes:** credential-exposure
- **Purpose:** Offline password-hash cracker; analyses a captured hash file on this machine. No live role, no network traffic. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### john [exploitation-assist]

- **Inputs:** staged hash copy + wordlist
- **Outputs:** candidate per cracked row (hash-only proof, plaintext never stored)
- **Downstream:** shikari:validate
- **Bug classes:** credential-exposure
- **Purpose:** John the Ripper; same offline role as hashcat. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### hashid [crypto]

- **Inputs:** hash string (captured, redacted in records)
- **Outputs:** stdout type candidates (manual, ambiguous)
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** Hash identifier; offline hash identification. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### cewl [wordlists]

- **Inputs:** live-hosts.txt (crawled words)
- **Outputs:** wordlist.txt
- **Downstream:** ffuf, gobuster, dirsearch
- **Bug classes:** h02, h05, h06
- **Purpose:** Wordlist generator spidering in-scope bases depth2 (batch05 signal, -m 5 --lowercase); content-discovery input.

### exploitdb [exploitation-assist]

- **Inputs:** service/version string
- **Outputs:** exploit-references.json
- **Downstream:** shikari:correlate
- **Bug classes:** known-cve
- **Purpose:** Offline exploit database lookup (searchsploit); maps a fingerprinted version to known exploits — CORRELATION input, never an instruction to run them.

### ghidra [exploitation-assist]

- **Inputs:** binary file
- **Outputs:** decompiled-source/
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** Reverse-engineering suite; offline binary analysis. No live role. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### exiftool [reporting]

- **Inputs:** file (captured offline)
- **Outputs:** metadata.json
- **Downstream:** 
- **Bug classes:** info-disclosure
- **Purpose:** Metadata reader; offline analysis of captured files/documents. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### apktool [mobile]

- **Inputs:** APK file (captured offline)
- **Outputs:** decoded-apk/
- **Downstream:** jadx
- **Bug classes:** 
- **Purpose:** Android APK decoder; offline analysis of an app the user owns. No live web role. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### jadx [mobile]

- **Inputs:** APK file (captured offline)
- **Outputs:** java-source/
- **Downstream:** gitleaks
- **Bug classes:** secret-exposure, hardcoded-credential
- **Purpose:** Android decompiler; offline source recovery, feeds secret review of the app. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### bandit [web]

- **Inputs:** Python source code
- **Outputs:** vulns.json (static)
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** Python static-analysis scanner; source-code only, no live role. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### trivy [web]

- **Inputs:** SBOM/image/fs/IaC artefact (own/authorized)
- **Outputs:** vuln/secret/misconfig JSON (secret matches hash-only)
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** Vulnerability scanner for images/filesystems/SBOM; offline analysis, corroborates grype. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

## catalog-only (14)

### interactsh-server [ssrf]

- **Inputs:** interactsh-client config
- **Outputs:** callback server (self-hosted)
- **Downstream:** interactsh-client
- **Bug classes:** ssrf
- **Purpose:** MANUAL:infrastructure self-hosted OAST server (batch05): VPS service, readiness-check only; interactsh-client is the feeding lane.

### pdtm [reporting]

- **Inputs:** catalog.json
- **Outputs:** installed tools (bin/)
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** ProjectDiscovery tool manager; INSTALLS tools. Infrastructure, not a hunter — it provisions the pipeline, it never runs in it. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### hydra [exploitation-assist]

- **Inputs:** live-hosts.txt + credentials
- **Outputs:** brute-force result
- **Downstream:** shikari:validate
- **Bug classes:** credential-exposure
- **Purpose:** Online login brute-forcer. FORBIDDEN under --safe: online brute force is out of scope for web hunts and most programs. Catalog-only, never auto-run.

### metasploit [exploitation-assist]

- **Inputs:** vulnerability + target
- **Outputs:** exploitation session
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** Exploitation framework, WSL Kali apt, DB optional -n. NEVER auto-run: approve:exploit one module + one host, Tier A aux allowlist first, Tier D exploit run never in runner.

### adb [mobile]

- **Inputs:** physical Android device (USB)
- **Outputs:** device shell / APK pull
- **Downstream:** apktool, jadx
- **Bug classes:** 
- **Purpose:** Android Debug Bridge; needs a PHYSICAL device attached. No web role; catalog-only. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### mitmproxy [proxy]

- **Inputs:** manual browsing session
- **Outputs:** traffic-log + modified requests
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** Interactive intercepting proxy; MANUAL tool — a human drives it. No auto pipeline role. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### burpsuite [proxy]

- **Inputs:** manual browsing session
- **Outputs:** traffic-log + repeater evidence
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** Interactive web proxy (Burp); MANUAL — the human's workbench. SHIKARI never auto-runs Burp; Burp MCP on the laptop is a separate, user-driven lane. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### commix [exploitation-assist]

- **Inputs:** endpoints.txt (params.json)
- **Outputs:** candidates.json (command-injection)
- **Downstream:** shikari:validate
- **Bug classes:** h02
- **Purpose:** Command-injection EXPLOITATION tool. Detection belongs to SHIKARI's own H02 hunters with validate; commix's exploitation mode is manual-only, catalog-only in the pipeline.

### wget [web]

- **Inputs:** one scope-checked URL (redirect hops checked)
- **Outputs:** quarantined artifact (sha256, size capped)
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** File downloader; plumbing for fetching JS/.git artifacts. Generic tool, no hunting logic of its own. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### jq [reporting]

- **Inputs:** any .json artifact
- **Outputs:** filtered .json artifact
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** JSON processor; transforms artifacts between steps (filtering, reshaping). Plumbing, but it IS the glue that makes one tool's output the next tool's input. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### git [recon]

- **Inputs:** scope-checked repo URL, credential-isolated quarantine
- **Outputs:** quarantined tree (HEAD sha recorded, secrets scan manual)
- **Downstream:** gitleaks, trufflehog
- **Bug classes:** 
- **Purpose:** Version control CLI; plumbing that fetches a repo (or an exposed .git) so gitleaks/trufflehog can scan it. No hunting logic of its own. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]

### whois [recon]

- **Inputs:** target domain / IP
- **Outputs:** whois.txt
- **Downstream:** asnmap, theharvester
- **Bug classes:** info-disclosure
- **Purpose:** Registration lookup; context (owner, registrar, ASN) — feeds asnmap, never a finding.

### openssl [crypto]

- **Inputs:** certificates / keys (captured)
- **Outputs:** cert-info.txt
- **Downstream:** testssl
- **Bug classes:** h05
- **Purpose:** Generic crypto CLI; plumbing (cert inspection, s_client probes). No hunting logic of its own.

### gpg [crypto]

- **Inputs:** files / keys (captured)
- **Outputs:** verified/decrypted files
- **Downstream:** 
- **Bug classes:** 
- **Purpose:** Encryption/signing CLI; plumbing for handling captured material. No hunting logic. [batch12-16 manual truth: see catalog safe_note + contract manual_note; never auto-run unless contract feeds_hunt with approve gate]
