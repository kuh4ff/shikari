package tools

// Wave9 Phase 2: output contracts for the whole 253-tool catalog.
//
// Every catalog entry gets exactly one contract, generated
// deterministically from catalog.json + flow.json plus the curated
// sets below. A contract declares what the tool consumes, what it
// produces (typed asset kinds), how its output is parsed into the
// asset store, where parsed records route, which lane it runs in
// (windows / wsl / either), how it installs on demand (official
// source, checksum policy, approval, per-user dir), its rate-flag
// discipline and its approve gate. A tool that does not feed the
// hunt MUST carry a manual justification from the closed enum —
// unlabelled manual is a contract error, never a silent pass.
//
// Honesty rules encoded here:
//   - feedsHunt=true requires a parser and at least one routing
//     consumer. The generic parser (ParseToolOutput) is the adapter
//     for tools without a dedicated runner parser; dedicated
//     parsers (Phase 1 wiring) stay primary where they exist.
//   - manual-only tools are never auto-run and never auto-installed
//     into a hunt; install stays a manual, approved action.
//   - linux-only tools run in the WSL lane with the same contract
//     and the same parser; WSL absent is BLOCKED:wsl-missing,
//     counted, never a silent skip.
//   - install is on-demand (plan/signal/manual trigger), never
//     201 tools at setup, always approval-gated, per-user, from the
//     catalog's official source, checksum-verified where upstream
//     publishes checksums (existing install.go behaviour) and
//     sha256-pinned with a warning where it does not.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"
)

// Asset kinds a contract may consume/produce. These are the typed
// records of the shared asset store (discovery/assets_wave9.go)
// plus candidate/secret/wordlist/context side records.
const (
	KindHost      = "Host"
	KindService   = "Service"
	KindEndpoint  = "Endpoint"
	KindParam     = "Param"
	KindTech      = "Tech"
	KindSecret    = "Secret"
	KindCandidate = "Candidate"
	KindWordlist  = "Wordlist"
	KindContext   = "Context"
)

var validKinds = map[string]bool{
	KindHost: true, KindService: true, KindEndpoint: true,
	KindParam: true, KindTech: true, KindSecret: true,
	KindCandidate: true, KindWordlist: true, KindContext: true,
}

// Manual justification closed enum (design §2.1).
const (
	JustOfflineAnalysis   = "offline-analysis"
	JustOSINTPerson       = "osint-person"
	JustCloudAccount      = "cloud-account"
	JustNetworkRaw        = "network-raw"
	JustADInternal        = "ad-internal"
	JustEvidenceOnly      = "evidence-only"
	JustSuperseded        = "superseded"
	JustCredentialChannel = "credential-channel"
	JustInfra             = "infrastructure"
	JustProxyManual       = "proxy-manual"
	JustCredentialAttack  = "credential-attack" // batch12-16: live login brute (sqldict/sucrack/thc-pptp), never offline/infra
)

var validJustifications = map[string]bool{
	JustOfflineAnalysis: true, JustOSINTPerson: true,
	JustCloudAccount: true, JustNetworkRaw: true,
	JustADInternal: true, JustEvidenceOnly: true,
	JustSuperseded: true, JustCredentialChannel: true,
	JustInfra: true, JustProxyManual: true, JustCredentialAttack: true,
}

// ToolContract is one catalog tool's dataflow contract.
type ToolContract struct {
	Name         string   `json:"name"`
	Category     string   `json:"category"`
	FlowClass    string   `json:"flow_class"`
	Lane         string   `json:"lane"` // windows|wsl|either
	Pack         string   `json:"pack"` // W1..W8 / L1..L7 planning pack
	Consumes     []string `json:"consumes"`
	Produces     []string `json:"produces"`
	Routing      []string `json:"routing"` // downstream consumers / queues
	RoutingField []string `json:"routing_fields"`
	Parser       string   `json:"parser"`      // fixture-tested-generic|none
	ParserKind   string   `json:"parser_kind"` // per-tool output shape, fixture-tested for every feeding tool
	RateNote     string   `json:"rate_note,omitempty"`
	FeedsHunt    bool     `json:"feeds_hunt"`
	ManualJust   string   `json:"manual_justification,omitempty"`
	ManualNote   string   `json:"manual_note,omitempty"`
	Install      string   `json:"install_method"`
	Trigger      string   `json:"install_trigger"` // on-demand|signal|manual|never-auto
	Source       string   `json:"official_source"`
	Checksum     string   `json:"checksum_policy"`
	Deps         []string `json:"deps,omitempty"`
	RateFlag     string   `json:"rate_flag,omitempty"`
	ApproveGate  string   `json:"approve_gate"` // none|payload|exploit|brute|crack|osint|cloud|network|proxy|notify|install|device|credential|zap|snmp|enum|smtp
	Granularity  string   `json:"granularity"`
}

// Label is the TUI/CLI honesty label for the contract.
func (c ToolContract) Label() string {
	if c.FeedsHunt {
		return "CONNECTED"
	}
	return "MANUAL:" + c.ManualJust
}

// manualSets: name -> justification. Everything not listed here and
// not in feedsExtra follows its flow class: web-pipeline feeds,
// other classes are manual with the class default justification.
var manualSets = map[string]string{
	// evidence-only: screenshots are report evidence, not hunt input
	"gowitness": JustEvidenceOnly,

	// superseded by native/httpx equivalents (Phase 1 labels)

	"massdns": JustInfra,
	"gxss":    JustSuperseded,
	"airixss": JustSuperseded,
	"wfuzz":   JustSuperseded,
	"jsleak":  JustOfflineAnalysis,
	"secretz": JustCredentialChannel,

	"uro":    JustSuperseded,
	"unew":   JustSuperseded,
	"unfurl": "", // wired Phase 1 (param analysis input) — feeds
	// SBOM/artefact scanners: user-supplied artefacts only
	"adb":  JustOfflineAnalysis,
	"syft": JustOfflineAnalysis, "grype": JustOfflineAnalysis,
	"trivy": JustOfflineAnalysis,
	// OSINT-person: never auto-run against target people
	"urlcrazy":     JustOSINTPerson,
	"theharvester": "", // host-producing enum source — feeds
	// cloud-account: user's own cloud credentials only
	// AD/internal engagement only
	// raw network capture / LAN position
	"wireshark": JustNetworkRaw, "tshark": JustNetworkRaw,
	"tcpdump": JustNetworkRaw,
	// infrastructure, not hunt tools
	"pdtm": JustInfra,
	// batch05: infrastructure, never auto-run per target.
	// interactsh-server is a VPS service (readiness check only,
	// never started locally); curl is the manual validator
	// transport (native HTTP validates; no runner exists).
	"interactsh-server": JustInfra, "curl": JustInfra,
	// batch06: httpie is the same manual validator transport
	// as curl (binary is `http`, not `httpie` — the catalog
	// binary name could never resolve); crobat's public API
	// (sonar.omnisint.io) was taken offline upstream, so the
	// runner only burned a 300s timeout per hunt.
	"httpie": JustInfra,
	// batch07: ksubdomain (raw-socket brute, hangs on the laptop
	// Windows build + writes a device/MAC yaml into CWD),
	// resolveDomains (no runner; dnsx/puredns supersede its
	// single-IP-per-host resolve) and subscope (no runner; a
	// whole subfinder+httpx+zone-transfer orchestrator, not the
	// scope filter its catalog purpose claimed) were labelled
	// CONNECTED feeds-hunt with no honest hunt slot.
	// batch08: cvemap v0.0.7 itself warns its API version was
	// discontinued 1 Aug 2025 and to migrate to vulnx (not in
	// the 253 catalog). Auto-running it spends PDCP quota on a
	// dead API; exploitdb + nuclei correlation cover the slot.
	// batch08: cut-cdn v1.0.31 panics in checkUpdate on every
	// run on the laptop (index out of range, live lab) and its
	// input is IPs, not the hosts the runner fed it; cdnstrip
	// covers the same origin-IP role offline.
	// proxy/manual session tools
	"mitmproxy": JustProxyManual,
	"burpsuite": JustProxyManual,
	// batch12-16 explicit manual pins: every manual scope tool named,
	// no class-default justification lies (offline/network/osint truth).

	"apktool": JustOfflineAnalysis,
	"bandit":  JustOfflineAnalysis,

	"exiftool": JustOfflineAnalysis,
	"fping":    JustNetworkRaw, "ghidra": JustOfflineAnalysis,
	"git":   JustInfra,
	"gosec": JustOfflineAnalysis, "govulncheck": JustOfflineAnalysis,
	"gpg":    JustInfra,
	"hashid": JustSuperseded,
	"jadx":   JustOfflineAnalysis, "jq": JustInfra,
	"metasploit": JustInfra,
	"ncat":       JustNetworkRaw,
	"p0f":        JustNetworkRaw,

	"socat":      JustNetworkRaw,
	"traceroute": JustNetworkRaw,

	"wget": JustInfra,
}

// feedsExtra: non-web-pipeline tools whose output genuinely routes
// into the asset store / candidate queue (service enum, DNS enum,
// candidate annotators, approve-gated brute, OAST lane, wordlist
// producer, enrichment). Each has the generic parser + routing.
var feedsExtra = map[string]bool{
	// DNS enum sources -> Host union (scope-filtered at ingest)
	"dnsrecon": true, "dig": true,
	"whois": true, "shodan": true, "censys": true,
	// service enum -> Service/Candidate, gated on service records
	"swaks": true,
	// port scan alternate -> Service (rate-capped argv asserted)
	// injection annotators -> Candidate (sqlmap/ghauri pattern)
	"commix": true,
	// approve-gated brute -> Candidate(cred), own/test accounts
	"hydra": true,
	// OAST lane + TLS probe + wordlist + version->exploit candidate
	"openssl": true, "cewl": true,
	"exploitdb": true,
	// batch12-16 crack lane: approve-crack candidate lane (runner
	// exists, staged-copy cap, hash-only proof, redacted parser).
	"john": true, "hashcat": true,
}

// signalTriggerTools: feeds-hunt tools that must never run on a
// generic hunt pass — key-gated intel (censys/shodan spend API
// quota), network-layer scans (masscan/rustscan need in-scope
// CIDR/host + raw-socket lane), active DNS enum (dnsrecon std+axfr
// touches authoritative NS). Trigger=signal, named in the row.
var signalTriggerTools = map[string]bool{
	"censys": true, "shodan": true,
	"dnsrecon": true,
	// CMS scanners run only on a CMS fingerprint (whatweb/inventory
	// paths), exploitdb only after a fingerprinted product exists:
	// none may claim plain on-demand (batch03).
	"wpscan": true, "joomscan": true, "exploitdb": true,
	// batch04: gated service enum + deep TLS audit run only on
	// their port/host signal, never plain on-demand.
	"testssl": true,
	"sslscan": true, "openssl": true, "zaproxy": true,
	// batch05: service enum only on its port signal; cloud-enum
	// keyword brute + cewl live spider never plain on-demand.
	"swaks": true, "cloud-enum": true, "cewl": true,
	// batch06: key/quota-gated code-search + dataset tools
	// spend the user's API quota; never plain on-demand.
	"chaos": true, "github-subdomains": true,
	"gitlab-subdomains": true,
	// batch07: active DNS brute (shuffledns), third-party
	// per-IP intel (sdlookup), PDCP-quota lookup (asnmap),
	// keyed passive sources (sigsubs chaos/github sources)
	// and search-engine scraping (subEX) never plain on-demand.
	"shuffledns": true, "sdlookup": true, "asnmap": true,
	"sigsubs": true, "subEX": true,
	// batch08: origin-IP context (cut-cdn/cdnstrip) only after a
	// CDN verdict; shortscan is IIS-only 8.3 probing; wpprobe
	// only on a WordPress fingerprint; uncover spends search-
	// engine API quota; nextr4y only on a Next.js signal.
	"cdnstrip": true, "shortscan": true,
	"wpprobe": true, "uncover": true, "nextr4y": true,
	// batch10: payload/OAST/template scanners + CIDR expansion
	// never plain on-demand.
	"bxss": true, "afrog": true, "mapcidr": true,
}

// contractDeps: prerequisites that must be present before the tool
// can run; a missing dep is BLOCKED:dep-missing, never green.
var contractDeps = map[string][]string{
	"puredns":    {"massdns", "resolvers.txt"},
	"shuffledns": {"massdns", "resolvers.txt", "subdomain-wordlist"},
	"massdns":    {"resolvers.txt"},
	"sdlookup":   {"in-scope public IPs from dnsx A/AAAA (private/loopback/link-local dropped; Shodan internetdb lookup per IP)"},
	"asnmap":     {"PDCP API key (env channel, never argv; ranges are scope hints, never auto-probed)"},
	"sigsubs":    {"passive sources (chaos/github sources need keys in sigsubs own config; keyless sources run without)"},
	"subEX":      {"search-engine scraping (rate/block surfaces as run error, never 0 names)"},
	"s3scanner":  {"s3enum"},
	// batch11 deps (live lab 16 Dec).
	"subjack": {"in-scope subdomains (scope-filtered input)", "embedded fingerprints (this build has no -c flag)", "-ns/-axfr/-mail/-srv/-ar arms never pinned (separate approve class)", "candidate only, manual claim proof decides"},
	"SubOver": {"dnsx", "non-empty providers.json beside binary/CWD (empty [] = silent clean-0, lab; runner validates)", "stdout-only verdict, silence is clean only with valid providers"},

	"subzy":             {"dnsx", "upstream fingerprint-integrity egress each run (76 fingerprints, lab)", "JSON rows can be fewer than targets (lab 1/2) -- incompleteness named"},
	"sslyze":            {"in-scope HTTPS hosts cap 2", "WSL/apt sslyze (not installed at lab -- BLOCKED named, never clean 0)", "explicit commands only, never --regular/--robot/--update_trust_stores", "TLS context hints only"},
	"cloudlist":         {"own cloud provider credentials (provider-config/generated -pc, 0600 temp)", "provider APIs only, never target traffic", "failure/FTL is never 0 assets (lab)", "-ep exclude-private, -duc"},
	"interactsh-client": {"own interactsh server/OAST URL (never invented)", "-auth=false pinned (default true = interactive PDCP prompt, lab help)", "callback token attribution; DNS-only hit never confirms", "session temp dir removed on close"},
	// batch10 deps (live lab 16 Dec).
	"qsreplace":    {"param-bearing inventory URLs (cap 5000 named)", "--payloads approval (output is a probe list)", "offline transform, sends no requests"},
	"jsluice":      {"staged in-scope JS files (never remote URLs as args - tool would fetch unguarded)", "secret values hashed, never stored; EXPR placeholders dropped"},
	"page-fetch":   {"in-scope HTML pages (cap 20 named)", "headless Chrome executes page JS; third-party resources fetched, scope-dropped at merge"},
	"sourcemapper": {"in-scope JS URLs (cap 10 named; -jsurl for JS, -url only for direct .map)", "reconstructed sources are secret-bearing evidence"},
	"subjs":        {"in-scope crawl bases + inventory URLs (cap 200 named)", "other-host JS orphaned at merge, never routed"},
	"trufflehog":   {"staged in-scope JS files (cap 20 named)", "--no-verification PERMANENT: never verify a found secret against a third party", "Raw hashed, never stored"},
	"bxss":         {"--approve payloads", "OAST URL configured (never invented)", "param URLs cap 5; callback is evidence, stdout is not"},
	"nuclei":       {"templates dir (1-template bundle = minimal coverage warning)", "scope-filtered targets + matched-at", "-or/-ot omit raw/template; headless/code/js/file protocols excluded"},
	"afrog":        {"--approve payloads (PoCs execute, JS PoCs enabled upstream)", "in-scope roots cap 4; brute disabled, HTML/DB off", "critical-only lab run 159s at rl5 - heavy, named"},

	"mapcidr":     {"scope CIDR entries (hostname-only scope skips by name)", "per-CIDR /16 gate + total budget 262144", "IPs are inventory context, never auto-probed"},
	"s3enum":      {"scope target base name", "DNS existence only, not public-read (s3scanner tests read)", "resolver errors can hide behind 0 found - named"},
	"wpscan":      {"wpprobe", "WordPress fingerprint (whatweb/inventory)", "wpscan API token for vuln data (degraded p,t enum without)"},
	"joomscan":    {"Joomla fingerprint (whatweb/inventory)"},
	"exploitdb":   {"whatweb.json fingerprinted products", "exploitdb database (searchsploit)"},
	"jsubfinder":  {"~/.jsf_signatures.yaml"},
	"kiterunner":  {"routes-dataset"},
	"censys":      {"censys_pat|censys_legacy API key"},
	"shodan":      {"shodan API key"},
	"feroxbuster": {"wordlist"}, "ffuf": {"wordlist"},
	// batch09 deps: named prerequisites, missing = named skip.
	"gau":         {"public target domain (loopback/private skipped by name)", "archive providers wayback/commoncrawl/otx/urlscan (passive, no target traffic)"},
	"waybackurls": {"public target domain (loopback/private skipped by name)", "Wayback Machine CDX (passive, no target traffic)"},
	"urlfinder":   {"in-scope base hosts (cap 10 named)", "keyless sources alienvault/commoncrawl/waybackarchive (urlscan/virustotal keys NOT used)"},
	"gospider":    {"in-scope crawl bases (every live in-scope subdomain base)", "--whitelist-domain per base host (other-domain links never fetched)"},
	"hakrawler":   {"in-scope crawl bases (every live in-scope subdomain base)", "depth 1 only (no whitelist flag; depth 2 fetches other-host links)"},
	"unfurl":      {"inventory URLs (offline transform, no requests)"},
	"gf":          {"pattern files ~/.config/gf/*.json or ~/.gf/*.json (missing pattern named)", "external grep NOT required (native pattern fallback, batch09)"},
	"dirsearch":   {"wordlist (built-in common paths)", "--payloads approval", "soft-404 calibration baseline"},
	"nosqli":      {"existing inj_nosql candidate (confirmer, never standalone)", "--approve payloads", "valid default value in target URL/data"},
	"x8":          {"SHIKARI_X8_WORDLIST param wordlist", "--approve payloads", "in-scope param URLs (cap 5)"},
	"arjun":       {"GET inventory endpoints (cap 10 named)", "--payloads approval", "built-in large param wordlist"},
	// batch04 deps: enum4linux-ng wraps Samba clients; openssl is
	// fallback-only; brute four need hunter-owned lists (env).
	"openssl": {"testssl AND sslscan unavailable (fallback only)"},
	"hydra":   {"SHIKARI_BRUTE_USERS + SHIKARI_BRUTE_PASSWORDS lists (caps 20/100)"},
	// batch05 deps: port signal from ports.json, keyword/base.
	"swaks":        {"open SMTP 25/587 in ports.json", "--approve smtp", "relay probe: --approve relay + own --swaks-to mailbox"},
	"cloud-enum":   {"scope target keyword (first DNS label)"},
	"cewl":         {"in-scope crawl base"},
	"theharvester": {"domain target (crtsh source, keyless)"},
	// batch06 deps: key gates + seed/IP inputs. A missing
	// key is a named skip, never a failed run claimed as 0.
	"chaos":             {"PDCP API key (keys add pdcp; env channel, never -key argv)"},
	"github-subdomains": {"GitHub PAT (keys add github; GITHUB_TOKEN env, never -t argv)"},
	"gitlab-subdomains": {"GitLab PAT (keys add gitlab; GITLAB_TOKEN env, never -t argv)"},
	"alterx":            {"seed subdomains from enum chain (offline permuter)"},
	"gotator":           {"seed subdomains from enum chain (offline permuter)"},
	"hakrevdns":         {"in-scope IPs from dnsx A/AAAA (private/loopback derived IPs dropped)"},
	"hakip2host":        {"in-scope IPs from dnsx A/AAAA (private/loopback derived IPs dropped; TLS 443 per IP)"},
	"subfinder":         {"provider-config.yaml optional (keyless sources run without; Chaos section needs PDCP key)"},
	// batch08 deps: named prerequisites, missing = named skip.
	"cdnstrip":   {"public IPs of in-scope hosts from dnsx/subdomains.json (input is IPs, not hostnames; origin IPs are context only, never probed)"},
	"shortscan":  {"IIS fingerprint signal (8.3 technique is IIS-only; --isvuln probe first)"},
	"wpprobe":    {"WordPress fingerprint (whatweb/inventory)", "wpprobe vulnerability DB (wpprobe update-db; missing DB = BLOCKED, never 0 findings)"},
	"uncover":    {"search-engine API key for a configured engine (env channel, never argv; engine list derives from configured keys)"},
	"nextr4y":    {"Next.js fingerprint signal on an in-scope base (routes merge scope-filtered)"},
	"webanalyze": {"technologies.json definitions file (webanalyze -update; missing file = named skip, never 0 tech)"},
	"tlsx":       {"in-scope HTTPS hosts (one TLS handshake per host:port)"},
	"wafme0w":    {"in-scope crawl bases (baseline mode: one normal request per base, no active probes)"},
	"favirecon":  {"in-scope crawl bases (one favicon fetch per base)"},
	"katana":     {"in-scope crawl bases (every live in-scope subdomain base; fqdn field-scope per base)"},
	// batch12-16 deps: consent/allowlist/redaction prerequisites.

	"grype":   {"syft CycloneDX SBOM", "DB auto-update off for offline, DB date recorded"},
	"hashcat": {"staged hash copy (cap on copy actually cracked, never original file)", "--approve crack + mode allowlist + wordlist validated", "cracked plaintext never logged/stored, error tails redacted"},

	"john": {"staged hash copy", "--approve crack", "cracked plaintext never in logs/error tails, pot/session 0600 shredded"},

	"socat": {"destination scope-checked", "EXEC/SYSTEM/OPEN/listen/forward explicit approve loopback/allowlist time-boxed"},
	"syft":  {"user-supplied artefact explicit scheme", "registry pull egress/creds explicit"},
	"trivy": {"artefact own/authorized", "DB egress/stale warning, secret matches hash-only"},
}

// rateFlags: derived subprocess rate discipline. {budget} is the
// scope rate (requests/sec) from the global per-host limiter.
// Empty means the tool is passive/offline or bounded by bases +
// timeout; network scanners must never run at vendor default.
var rateFlags = map[string]string{
	"naabu":  "-rate {budget}",
	"nuclei": "-rate-limit {budget}",
	"httpx":  "-rl {budget}",
	"dnsx":   "-rl {budget}", "ffuf": "-rate {budget}",
	"dirsearch": "--max-rate {budget}", "dalfox": "--worker 1 --delay 200",
	"gospider": "-t 1 -c 1 -m 5 --whitelist-domain <base-host>", "hakrawler": "-u -t 1 -d 1 -timeout 30 -size 1024 (no rate flag; depth1 link extraction only)",
	"gau": "--threads 1 --timeout 15 --retries 1 (passive archive APIs)", "waybackurls": "passive Wayback, no rate flag exists; runner timeout + 5000-URL cap",
	"urlfinder": "-rl {budget} -duc -fs fqdn -timeout 15 -max-time 2", "x8": "-c 1 -W 1 -d 200 --max 64 --timeout 10 --verify",
	"arjun": "-t 1 --rate-limit {budget} -T 10 --disable-redirects", "nosqli": "no rate flag exists; approve-gated cap 1/hunt, ~160-req burst measured (never claim budget compliance)",
	"gf": "offline pattern match, no requests", "unfurl": "offline transform, no requests", "feroxbuster": "-t 10 -L 1 --rate-limit {budget}",
	"wfuzz": "-t {budget}",
	// batch04 rate pins: -t is CONCURRENCY not req/s (hydra/
	// medusa), patator -x is a filter not rate (real knobs are
	// --threads/--rate-limit seconds-between-attempts), nikto
	// -Pause is seconds delay. Brute is pinned SLOWER than the
	// 5 req/s budget on purpose (lockout discipline): 1 thread,
	// ~1 attempt/sec, stop on first valid pair.
	"hydra":   "-t 1 -c 1 -I",
	"zaproxy": "-config scanner.threadPerHost=1",
	"sslscan": "--sleep=200",
	"puredns": "--rate-limit {budget}",
	// batch07 rate-flag corrections (live -h, laptop): ksubdomain
	// has no --bandwidth flag (real: -b/--band) and is now manual;
	// shuffledns -r is the RESOLVER FILE, not a rate -- its real
	// concurrency knob is -t (default 10000 concurrent resolves).
	"shuffledns": "-t 100 -retries 1 -wt 10", "subfinder": "-rl {budget}",
	"sdlookup": "-c 2", "cdncheck": "-t 2 -duc -retry 1",
	"asnmap": "-t 2 -duc",
	"nmap":   "--max-rate {budget}", "cariddi": "-c 1 -d 1", "gobuster": "-t 2 --delay 400ms",
	"jsubfinder": "-t 2",
	"kiterunner": "-x 3 -j 1", "findomain": "--lightweight-threads 5",
	"dnsrecon": "--threads 5 --lifetime 5",
	"nikto":    "-Pause 0.2",
	// batch03 rate-unit fixes: {budget} is req/s, these flags are
	// delays. wpscan --throttle is MILLISECONDS (--throttle 5 =
	// 200 req/s at 1 thread); sqlmap/ghauri/commix/xsser --delay is
	// SECONDS (--delay 5 = 0.2 req/s). Pin the delay that equals
	// the 5 req/s budget instead of substituting the budget raw.
	"wpscan":  "--throttle 200 --max-threads 1",
	"sqlmap":  "--delay 0.2 --threads 1",
	"ghauri":  "--delay 0.2 --threads 1",
	"commix":  "--delay 0.2",
	"xsser":   "--threads=1 --delay=1",
	"whatweb": "-a 1 -t 1",
	// batch05 rate pins: onesixtyone -w is ms between packets
	// (default 10 = 100 pps); smtp-user-enum -m is worker
	// processes (default 5); cloud_enum -t threads (default 5);
	// snmpcheck -t timeout/-r retries; snmpwalk -t/-r + -On
	// numeric OIDs (no MIB dependency); smbclient -t per-op
	// timeout; smbmap write-check CREATES dirs/files on shares
	// by default -- disabled, WRITE is then unproven (stated).
	"cloud-enum": "-t 1",
	// batch06: hakrevdns default 8 PTR workers; pin 2.
	// subfinder -rl / puredns --rate-limit already declared
	// above — batch06 wires them into the actual runner argv
	// (contract-only rate flags never reached the binary).
	"hakrevdns": "-t 2",
	// batch08 rate pins (live -h, laptop): tlsx has NO -rl flag
	// (concurrency -c default 300 is the knob; -delay paces);
	// cdnstrip -c default 20; favirecon -c default 50 with a real
	// -rl; shortscan -c default 20; wafme0w rate 0 = pacing OFF
	// and active probes by default (baseline pinned); webanalyze
	// -search default true widens to same-base-domain URLs.
	"tlsx":       "-c 5 -retry 1 -timeout 5 -duc",
	"cdnstrip":   "-c 2",
	"favirecon":  "-c 2 -rl {budget} -t 5",
	"shortscan":  "--concurrency 2 --timeout 5 --norecurse",
	"wafme0w":    "--baseline -c 1 --rate {budget} --per-origin-rate {budget} --max-requests 5",
	"webanalyze": "-worker 1 -crawl 0 -search=false",
	"uncover":    "-rl {budget} -duc -timeout 15 -retry 1",
	"katana":     "-rl {budget} -c 2 -p 1 -duc -fs fqdn -or -ob",
	// batch12-16 rate pins: manual network tools never vendor-default.

	"fping":      "-i 100 -r 1 -t 1000",
	"gowitness":  "--threads 2",
	"massdns":    "-s 100 concurrency -c 2 resolve-count (rate/QPS flag hai hi nahi, NEXT117)",
	"ncat":       "-w 10",
	"socat":      "-T 10",
	"traceroute": "-q 1 -m 15 -w 2",
	"urlcrazy":   "-n",
	// batch10 rate truth (live lab 16 Dec).
	"qsreplace":    "offline stdin transform, no requests; cap 5000 input URLs",
	"jsluice":      "offline staged files, no requests (remote-URL mode never used)",
	"page-fetch":   "-c 1 -d 200 --no-third-party (headless Chrome; cap 20 pages)",
	"sourcemapper": "single fetch per JS URL, cap 10, 120s each",
	"subjs":        "-c 2 -t 10 (vendor 10/15s), cap 200 inputs",
	"trufflehog":   "offline staged scan --concurrency=2 --no-verification --no-update, cap 20 files",
	"bxss":         "-c 1 -rl {budget} -X GET -a -t (unpinned cycles methods+headless)",
	"afrog":        "-rl {budget} -rlt {budget} -c 2 -timeout 10 -retries 0 -brute-max-requests 0 -w-assets=0 -w-favicon=false -doh -no-save-db -duc",

	"mapcidr": "offline expansion -silent -duc; total budget 262144 addresses",
	"s3enum":  "-workers 5 (vendor 50), DNS only, cap 500 buckets",
	// batch11 rate truth (live lab 16 Dec).
	"subjack": "-t 2 -timeout 10 -ssl (vendor -t 10; -ns/-axfr/-mail/-srv/-ar never)",
	"subover": "-t 2 -timeout 10 -https (vendor -t 20)",

	"subzy":             "--concurrency 2 --timeout 10 --https (vendor 10/10; upstream fingerprint check egress)",
	"sslyze":            "cap 2 hosts, explicit --certinfo/--sslv3/--tlsv1*/--heartbleed, 180s/host (no req/s flag)",
	"cloudlist":         "-silent -json -ep -duc (own provider APIs, no rate flag)",
	"s3scanner":         "-json -threads 2 (vendor 4; -enumerate/-db/-mq never; anonymous only, cap 500 buckets)",
	"interactsh-client": "-n 1 -json -pi 5 -duc -auth=false (poll 5s to own OAST server)",
}

// producesByCategory maps catalog category -> produced asset kinds
// for feeding tools; curated name overrides win.
var producesByCategory = map[string][]string{
	"subdomains": {KindHost}, "dns": {KindHost, KindContext},
	"ports": {KindService}, "crawling": {KindEndpoint},
	"fuzzing": {KindEndpoint, KindParam}, "recon": {KindHost, KindTech},
	"web": {KindCandidate, KindTech}, "xss": {KindCandidate},
	"sqli": {KindCandidate}, "ssrf": {KindCandidate},
	"secrets": {KindSecret}, "nuclei": {KindCandidate},
	"osint": {KindHost, KindContext}, "cloud": {KindCandidate, KindContext},
	"wordlists": {KindWordlist}, "reporting": {KindContext},
	"proxy": {KindContext}, "mobile": {KindContext},
	"crypto": {KindContext}, "exploitation-assist": {KindCandidate},
}

var producesOverride = map[string][]string{
	"httpx": {KindHost, KindTech}, "whatweb": {KindTech},
	// batch08: origin IPs are Context, never Host (a Host record
	// routes to probers; an origin may be out of scope). wpprobe
	// vulnerabilities are Candidates, not Tech. tlsx cert context
	// + in-scope SAN hosts. shortscan vulnerable = Candidate.
	"webanalyze": {KindTech, KindHost}, "wafme0w": {KindTech},
	"cdncheck": {KindTech, KindHost}, "wpprobe": {KindCandidate},
	"nextr4y": {KindEndpoint, KindTech}, "favirecon": {KindTech, KindContext},
	"shortscan": {KindCandidate, KindContext},
	"cdnstrip":  {KindContext},
	"tlsx":      {KindContext, KindHost}, "uncover": {KindHost},
	// batch04: testssl/sslscan/zap/braa runners emit NO
	// candidates (hints/context/record-only); nikto candidates only.
	"testssl": {KindContext}, "sslscan": {KindContext},
	"zaproxy":   {KindContext},
	"nikto":     {KindCandidate},
	"sslyze":    {KindContext}, // batch11: TLS hints, never candidates
	"cloudlist": {KindContext}, // batch11: own-asset inventory, scope-flagged by runner
	"openssl":   {KindCandidate, KindContext},
	"subjack":   {KindCandidate}, "subzy": {KindCandidate},
	"SubOver":   {KindCandidate},
	"s3scanner": {KindCandidate}, "s3enum": {KindHost},
	"arjun": {KindParam, KindEndpoint}, "x8": {KindParam, KindEndpoint},
	"kiterunner": {KindEndpoint}, "gf": {KindEndpoint, KindContext},
	// batch09: unfurl emits keys/paths/formatted endpoints, not
	// Host/Tech; nosqli annotates an existing candidate (weak
	// get-parameter shape is Context, never a confirmation);
	// ffuf/dirsearch found paths carry status context.
	"unfurl": {KindParam, KindEndpoint, KindContext}, "nosqli": {KindCandidate, KindContext},
	"ffuf": {KindEndpoint, KindContext}, "dirsearch": {KindEndpoint, KindContext},
	"qsreplace": {KindEndpoint}, "gxss": {KindCandidate},
	// batch10 produces truth.
	"jsluice": {KindSecret, KindEndpoint}, "trufflehog": {KindSecret},
	"page-fetch": {KindEndpoint}, "subjs": {KindEndpoint},
	"sourcemapper": {KindEndpoint, KindContext},
	"afrog":        {KindCandidate},
	"mapcidr":      {KindContext},
	"airixss":      {KindCandidate}, "bxss": {KindContext},
	"cewl": {KindWordlist}, "exploitdb": {KindContext},
	"interactsh-client": {KindContext},
	"jsubfinder":        {KindHost, KindSecret},
	"commix":            {KindContext}, "hydra": {KindCandidate},
	// batch05: service-enum runners emit candidates + summary
	// context (category recon Host/Tech was false); harvester
	// hosts only (emails counted, never stored).
	"swaks":        {KindCandidate, KindContext},
	"cloud-enum":   {KindCandidate, KindContext},
	"theharvester": {KindHost, KindContext},
	// batch06: hakip2host category recon implied Host+Tech;
	// it emits hostnames only (PTR/SAN/CN), no tech.
	"hakip2host": {KindHost}, "hakrevdns": {KindHost},
	// batch07: asnmap ranges are context hints (never probed),
	// sdlookup/shuffledns emit hostnames only (category dns
	// implied Host+Context), dnsx records route as hosts.
	"asnmap": {KindContext}, "sdlookup": {KindHost},
	"shuffledns": {KindHost}, "dnsx": {KindHost, KindContext},
	"whois": {KindContext},
	"lbd":   {KindTech, KindContext}, "findomain": {KindHost},
	"dnsrecon": {KindHost, KindContext},
	"dig":      {KindHost, KindContext}, "shodan": {KindHost, KindService},
	"censys": {KindHost, KindService},
	// batch12-16 crack produces: candidate hash-only proof.
	"john": {KindCandidate}, "hashcat": {KindCandidate},
}

func classDefaultJustification(class string) string {
	switch class {
	case FlowOfflineAnalysis:
		return JustOfflineAnalysis
	case FlowNetwork, FlowWireless:
		return JustNetworkRaw
	case FlowCatalogOnly:
		return JustInfra
	default:
		return JustOfflineAnalysis
	}
}

func packFor(lane, category, class string, feeds bool) string {
	if lane == "wsl" {
		switch category {
		case "web", "fuzzing", "crawling":
			return "L1"
		case "recon", "dns", "osint":
			return "L2/L3"
		case "ports":
			return "L4"
		case "crypto":
			return "L5"
		case "exploitation-assist", "sqli", "xss":
			return "L6"
		default:
			return "L7"
		}
	}
	switch category {
	case "subdomains", "dns":
		return "W1/W2"
	case "recon", "web":
		return "W3"
	case "fuzzing", "crawling", "xss":
		return "W4"
	case "osint", "cloud":
		return "W5/W8"
	case "secrets":
		return "W6"
	default:
		if !feeds {
			return "W7/W8"
		}
		return "W4"
	}
}

func checksumPolicy(method string) string {
	switch method {
	case "github-release":
		return "verify published sha256 checksums file; if none published, record sha256 pin + warn unverified"
	case "go":
		return "go module checksum via sumdb (GONOSUMDB off); binary sha256 pinned in manifest"
	case "apt":
		return "distro-signed .deb closure (apt signature check); extracted per-user, no system install"
	case "pip":
		return "PyPI package; installed version + sha256 of wheel recorded in manifest"
	default:
		return "record sha256 pin on first download; mismatch on reinstall is refused"
	}
}

func approveGate(name, category string) string {
	// batch12-16 approve gates: exploitation/osint/cloud/network/
	// proxy/notify/install/device/credential/crack/brute truth;
	// offline scanners explicitly none (category web over-gated).
	switch name {
	case "hashcat", "john":
		return "crack"
	case "git", "gpg":
		return "credential"
	case "adb":
		return "device"
	case "pdtm":
		return "install"
	case "fping", "gowitness", "ncat", "p0f", "socat", "tcpdump", "traceroute", "tshark", "wireshark":
		return "network"
	case "apktool", "bandit", "exiftool", "ghidra", "gosec", "govulncheck", "grype", "hashid", "jadx", "jq", "massdns", "syft", "trivy", "unew", "uro":
		return "none"
	case "urlcrazy":
		return "osint"
	case "wget":
		return "payload"
	case "burpsuite", "mitmproxy":
		return "proxy"
	}
	switch name {
	case "qsreplace", "interactsh-client", "webanalyze", "wpprobe", "shortscan":
		// Lane E1 gate reconcile (20 Dec 2026): category-default
		// payload over-gated these. qsreplace is an offline stdin
		// transform (zero network), interactsh-client is an OAST
		// callback watch gated by the oast.ready signal,
		// webanalyze/wpprobe-stealthy/shortscan are bounded
		// fingerprint probes, not payload injection. Seed flows
		// for all five are auto; contract now agrees.
		return "none"
	case "whatweb", "exploitdb":
		// whatweb -a=1 is one fingerprint GET per base (opclass
		// whatweb:fingerprint = Read); exploitdb/searchsploit is
		// an offline DB lookup that never runs exploit code.
		// Category defaults (web->payload, exploitation-assist->
		// exploit) over-gated both (batch03).
		return "none"
	case "hydra":
		return "brute"
	case "zaproxy":
		return "zap" // --approve zap; active scan, opt-in only
	case "swaks":
		return "smtp" // --approve smtp (relay: second gate)
	case "sqlmap", "ghauri", "commix", "metasploit", "msfconsole":
		return "exploit"
	}
	switch category {
	case "exploitation-assist":
		return "exploit"
	case "fuzzing", "xss", "sqli", "ssrf", "web":
		return "payload"
	}
	return "none"
}

// Contracts generates the contract for every catalog tool, sorted
// by name. Deterministic: same catalog+flow in, same contracts out.
func Contracts() ([]ToolContract, error) {
	cat, err := parseCatalog(embeddedCatalog)
	if err != nil {
		return nil, err
	}
	flow, err := LoadFlow()
	if err != nil {
		return nil, err
	}
	flowByName := map[string]FlowEntry{}
	for _, f := range flow.Tools {
		flowByName[strings.ToLower(f.Name)] = f
	}
	out := make([]ToolContract, 0, len(cat.Tools))
	for _, t := range cat.Tools {
		fe, ok := flowByName[strings.ToLower(t.Name)]
		if !ok {
			return nil, fmt.Errorf("tools: %s in catalog but missing from flow.json (declared-vs-actual diff)", t.Name)
		}
		out = append(out, contractFor(t, fe))
	}
	sort.Slice(out, func(i, j int) bool {
		return strings.ToLower(out[i].Name) < strings.ToLower(out[j].Name)
	})
	return out, nil
}

func contractFor(t Tool, fe FlowEntry) ToolContract {
	lane := "either"
	if t.SupportsOS("windows", "amd64") && t.SupportsOS("linux", "amd64") {
		lane = "either"
	} else if t.SupportsOS("windows", "amd64") {
		lane = "windows"
	} else {
		lane = "wsl"
	}
	if t.Name == "feroxbuster" || t.Name == "gitleaks" {
		// Official Windows releases exist (feroxbuster
		// x86_64-windows zip; gitleaks windows_x64 zip, native
		// 8.30.1 verified on laptop) + WSL apt: either lane.
		// apt/linux-only labelling forced a needless WSL hop.
		lane = "either"
	}
	if t.Name == "curl" {
		// curl.exe ships with Windows (8.23.0 on laptop) + WSL
		// apt curl: either lane. apt/linux-only was false.
		lane = "either"
	}
	if t.Name == "nmap" {
		// Native Windows nmap (D:\tools\nmap, resolve.go) + WSL
		// apt are both real lanes; catalog apt/linux-only alone
		// made the census false (lane A). Install stays apt/WSL;
		// a resolved native binary wins at runtime.
		lane = "either"
	}
	just, isManual := manualSets[t.Name]
	feeds := false
	switch {
	case isManual && just != "":
		feeds = false
	case feedsExtra[t.Name]:
		feeds = true
	case fe.Class == FlowWebPipeline:
		feeds = true
	default:
		feeds = false
		if just == "" {
			just = classDefaultJustification(fe.Class)
		}
	}
	c := ToolContract{
		Name: t.Name, Category: t.Category, FlowClass: fe.Class,
		Lane: lane, FeedsHunt: feeds,
		Install: t.Method, Source: t.Source,
		Checksum:    checksumPolicy(t.Method),
		Deps:        contractDeps[t.Name],
		RateFlag:    rateFlags[strings.ToLower(t.Name)],
		ApproveGate: approveGate(strings.ToLower(t.Name), t.Category),
	}
	c.Pack = packFor(lane, t.Category, fe.Class, feeds)
	if feeds {
		c.Parser = "fixture-tested-generic"
		c.ParserKind = parserKindFor(t.Name, t.Category)
		if c.RateFlag == "" {
			c.RateNote = rateNoteFor(c.Name)
		}
		prod := producesOverride[t.Name]
		if prod == nil {
			prod = producesByCategory[t.Category]
		}
		if prod == nil {
			prod = []string{KindCandidate}
		}
		c.Produces = prod
		c.Consumes = consumesFor(c.Produces, t.Category)
		c.Routing = routingFor(c.Produces, fe.Downstream)
		c.RoutingField = routingFieldsFor(c.Produces)
		c.Trigger = "on-demand"
		if c.ApproveGate != "none" || signalTriggerTools[t.Name] {
			c.Trigger = "signal"
		}
		c.Granularity = granularityFor(c.Produces)
	} else {
		c.Parser = "none"
		c.ParserKind = "none"
		c.ManualJust = just
		c.ManualNote = manualNote(just, t.Name)
		c.Consumes = []string{KindContext}
		c.Produces = []string{KindContext}
		c.Routing = []string{"manual-review"}
		c.RoutingField = []string{"name"}
		c.Trigger = "never-auto"
		c.Granularity = "offline"
	}
	return c
}

// rateNoteFor: honest bound for feeding tools with no vendor
// rate flag (batch04: testssl/openssl/braa/enum4linux-ng send
// real network probes — "passive/offline" was false).
func rateNoteFor(name string) string {
	switch name {
	case "testssl":
		return "no vendor rate flag claimed: 1 in-scope host, --warnings batch, 900s timeout; deep handshake matrix, hints only"
	case "openssl":
		return "fallback only (testssl+sslscan unavailable): max 2 hosts, 1 s_client handshake each, 30s/host"
	case "swaks":
		return "approve-smtp gated, max 2 SMTP hosts, EHLO probe quit-after EHLO (relay probe quit-after RCPT, no DATA ever), 60s/host"
	case "cewl":
		return "no vendor rate flag claimed: max 4 in-scope bases, depth 2, same-host only (no --offsite), 300s/base"
	case "theharvester":
		return "passive crtsh only (no traffic to target), -l 500 cap, 300s; emails counted never stored"
	case "assetfinder":
		return "no vendor rate/timeout flag exists: passive sources only, 300s runner timeout, --subs-only; dead sources fail inside the tool, never claimed as 0"
	case "chaos":
		return "single Chaos API request per domain (API limit 60/min/IP), PDCP-key gated, 120s timeout; no traffic to target"
	case "github-subdomains", "gitlab-subdomains":
		return "code-search API quota tool: token gated, quick mode (github -q), -k exit-on-rate-limit (github), 120s timeout; partial -o file parsed on timeout"
	case "alterx":
		return "offline permuter (no network): -duc, -limit 20000, merge cap 1000; downstream DNS load bounded by merge cap + resolver rate"
	case "gotator":
		return "offline permuter (no network, no vendor limit flag): seed cap + generated-parse cap + merge cap 1000 bound it; downstream DNS load bounded by merge cap"
	case "sigsubs":
		return "passive sources only (18 listed live 16 Dec; chaos/github keyed, sonar/threatcrowd stale), -silent -nC, 120s timeout; no traffic to target, dead sources never read as clean zero"
	case "subEX":
		return "search-engine scraping only, -i 3 pages (vendor default 10), 120s timeout; engines may block/rate-limit -- surfaces as run error, never 0 names claimed"
	case "hakip2host":
		return "no vendor concurrency flag: max 500 in-scope public IPs, 1 TLS handshake (443) + PTR per IP, 300s timeout; private/loopback derived IPs never probed"
	}
	return "passive/offline or bounded by crawl bases + timeout + global limiter; no vendor-default network rate"
}

func consumesFor(produces []string, category string) []string {
	switch category {
	case "subdomains", "dns", "osint":
		return []string{KindContext}
	case "ports":
		return []string{KindHost}
	case "crawling", "fuzzing", "xss", "sqli", "ssrf":
		return []string{KindHost, KindEndpoint}
	case "secrets":
		return []string{KindEndpoint}
	default:
		return []string{KindHost, KindEndpoint}
	}
}

func routingFor(produces, downstream []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if s != "" && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, k := range produces {
		switch k {
		case KindHost:
			add("asset-store:hosts")
			add("crawl-base")
		case KindService:
			add("asset-store:services")
			add("service-hunters")
		case KindEndpoint, KindParam:
			add("asset-store:endpoints")
			add("hunter-queue")
		case KindTech:
			add("asset-store:hosts.tech")
			add("tech-router")
		case KindSecret:
			add("candidate-queue:secret")
		case KindCandidate:
			add("candidate-queue")
			add("validate")
		case KindWordlist:
			add("content-discovery-input")
		case KindContext:
			add("asset-store:context")
		}
	}
	for _, d := range downstream {
		add("tool:" + d)
	}
	return out
}

func routingFieldsFor(produces []string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	for _, k := range produces {
		switch k {
		case KindHost:
			add("name")
			add("source")
		case KindService:
			add("host")
			add("port")
			add("service")
		case KindEndpoint, KindParam:
			add("url")
			add("param")
		case KindTech:
			add("tech")
			add("host")
		case KindSecret:
			add("fingerprint")
			add("url")
		case KindCandidate:
			add("class")
			add("url")
		default:
			add("value")
		}
	}
	return out
}

func granularityFor(produces []string) string {
	for _, k := range produces {
		if k == KindParam {
			return "per-param"
		}
		if k == KindEndpoint {
			return "per-endpoint"
		}
	}
	return "per-host"
}

// parserKindFor is the per-tool output-shape research result:
// the exact record shape the adapter must parse for this tool.
// Every feeding tool has a fixture test in its shape.
func parserKindFor(name, category string) string {
	switch strings.ToLower(name) {
	case "httpx", "dnsx", "asnmap":
		return "jsonl"
	// batch08 dedicated real shapes (live lab 16 Dec).
	case "katana":
		return "katana-jsonl"
	case "tlsx":
		return "tlsx-jsonl"
	case "uncover":
		return "uncover-jsonl"
	case "favirecon":
		return "favirecon-json"
	case "nextr4y":
		return "nextr4y-json"
	case "shortscan":
		return "shortscan-jsonl"
	case "wafme0w":
		return "wafme0w-json"
	case "webanalyze":
		return "webanalyze-json"
	case "wpprobe":
		return "wpprobe-json"
	case "cdnstrip":
		return "origin-ip-lines"
	// batch09 dedicated real shapes (live lab 16 Dec).
	case "gau", "waybackurls", "urlfinder":
		return "archive-url-lines"
	case "gospider", "hakrawler":
		return "crawl-url-lines"
	case "ffuf":
		return "ffuf-lines"
	case "dirsearch":
		return "dirsearch-json"
	case "nosqli":
		return "nosqli-verdict-lines"
	case "x8":
		return "x8-lines"
	case "arjun":
		return "arjun-json"
	case "gf":
		return "gf-lines"
	case "unfurl":
		return "unfurl-lines"
	case "jsleak", "jsubfinder", "secretz", "gitleaks":
		return "secret-or-candidate-lines"
	case "whatweb":
		return "whatweb-json"
	case "kxss":
		return "kxss-lines"
	case "sqlmap", "ghauri":
		return "sqli-technique-lines"
	case "wpscan":
		return "wpscan-json"
	case "joomscan":
		return "joomscan-lines"
	case "exploitdb":
		return "searchsploit-json"
	case "xsser":
		return "xsser-verdict-lines"
	case "commix":
		return "commix-annotation"
	case "nikto":
		return "nikto-json"
	case "zaproxy":
		return "zap-report"
	case "hydra":
		return "brute-found-lines"
	case "john", "hashcat":
		return "crack-found-lines" // batch12-16 redacted, hash-only
	case "testssl":
		return "testssl-json"
	case "sslscan":
		return "sslscan-xml"
	case "openssl":
		return "openssl-s_client-pem"
	case "swaks":
		return "swaks-transcript"
	case "cloud-enum":
		return "cloud-enum-log"
	case "theharvester":
		return "theharvester-json"
	case "lbd":
		return "tech-lines"
	case "dnsrecon":
		return "dnsrecon-json"
	case "nmap":
		return "service-lines"
	case "naabu":
		return "naabu-jsonl" // batch07: {ip,port,protocol,tls} live lab
	case "cdncheck":
		return "cdncheck-jsonl" // batch07: {host,cdn,cloud,waf}
	case "sdlookup":
		return "sdlookup-jsonl" // batch07: {ip,hostnames[]} internetdb
	case "cewl":
		return "wordlist-lines"
	case "dalfox":
		return "candidate-lines"
	case "chaos":
		// batch06: real chaos -json is ONE object
		// {"domain":..,"subdomains":[relative labels]} —
		// host-lines/JSONL parsing returned only the apex.
		return "chaos-json"
	case "subfinder", "amass", "assetfinder", "alterx", "gotator", "puredns", "shuffledns", "findomain", "sigsubs", "subex", "github-subdomains", "gitlab-subdomains":
		return "host-lines"
	case "cariddi", "getjs", "gobuster", "feroxbuster", "kiterunner":
		return "url-lines"
	// batch10 dedicated real shapes (live lab 16 Dec).
	case "qsreplace":
		return "qsreplace-lines"
	case "subjs":
		return "subjs-lines"
	case "page-fetch":
		return "pagefetch-lines"
	case "sourcemapper":
		return "sourcemapper-lines"
	case "jsluice":
		return "jsluice-jsonl"
	case "trufflehog":
		return "trufflehog-jsonl"
	case "bxss":
		return "bxss-lines"
	case "nuclei":
		return "nuclei-jsonl"
	case "afrog":
		return "afrog-json"
	case "mapcidr":
		return "mapcidr-lines"
	case "s3enum":
		return "s3enum-lines"
	// batch11 dedicated real shapes (live lab 16 Dec).
	case "subjack":
		return "subjack-json"
	case "subover":
		return "subover-lines"
	case "subzy":
		return "subzy-json"
	case "sslyze":
		return "sslyze-json"
	case "cloudlist":
		return "cloudlist-jsonl"
	case "s3scanner":
		return "s3scanner-jsonl"
	case "interactsh-client":
		return "interactsh-jsonl"
	case "cariddi-never":
		return "url-lines"
	}
	switch category {
	case "subdomains", "dns", "osint":
		return "host-lines"
	case "crawling", "fuzzing":
		return "url-lines"
	case "secrets":
		return "secret-or-candidate-lines"
	case "ports":
		return "service-lines"
	case "wordlists":
		return "wordlist-lines"
	case "recon":
		return "tech-lines"
	default:
		return "candidate-lines"
	}
}

// manualNotesB1216: batch12-16 per-tool manual truth (approve,
// consent, allowlist, redaction, never-auto). Generated from
// phase374 specs; catalog safe_note carries the same text.
var manualNotesB1216 = map[string]string{
	"adb": "manual never-auto: Manual only. Own/lab Android device only, pin -s <serial>; shell/pull/logcat can expose tokens/PII - redact serials, never adb connect to a device you did not pair. Install/root/remount/tcpip = explicit approve.",

	"apktool": "manual never-auto: Manual only. Own/authorized APK only; record sha256+provenance; decoded output may contain secrets - redact. Rebuild/sign/install is approve-gated, signing keys never archived.",

	"bandit":    "manual never-auto: Offline scan of captured Python source only; hits are candidates, prove live before reporting. Zero files scanned = coverage FAILED, never clean.",
	"burpsuite": "manual never-auto: Manual proxy, own traffic on authorized targets only; never capture third-party credentials. Loopback MCP only unless explicit remote approve. HAR/history import scope-filtered, cookie values hashed.",

	"exiftool": "manual never-auto: Offline read-only on captured files only; GPS/author/serial are PII - redact/hash. Untrusted files: keep exiftool current (>=12.24), read-only flag allowlist, write tags rejected, size/timeout caps.",

	"fping":       "manual never-auto: Manual active ICMP probing, LAN/internal liveness only; replies prove ICMP only, never prune web hosts on ICMP silence. Scope-check every target; -g/-l mass-probe forbidden unless CIDR engagement scope. Shared/CDN IPs are not the vhost.",
	"ghidra":      "manual never-auto: Offline analysis of captured binaries only; never run/debug/emulate the artefact. Allowlisted headless scripts only, quarantine dir, network off, pinned JDK major. Decompiler output is candidate-grade, disassembly check required.",
	"git":         "manual never-auto: Plumbing only. Clone is code-adjacent: quarantined, credential-isolated, never offer operator tokens to a target remote. No submodules/hooks/fsmonitor, depth+blob caps, scope-checked URL; exposed-.git reconstruction bounded via global limiter.",
	"gosec":       "manual never-auto: Offline scan of captured Go source only, GOPROXY=off, no module fetch; hits are candidates, prove live before reporting. Zero files scanned = coverage FAILED, never clean.",
	"govulncheck": "manual never-auto: Dependency reachability check on captured Go source/binary. Vulnerability DB fetch is network egress - snapshot mode preferred, live DB only on explicit approve; GOPROXY=off for source mode. Only symbol-level hits are candidates.",
	"gowitness":   "manual never-auto: Evidence only, active headless-Chrome loads of in-scope live URLs. One screenshotter per session, threads pinned, screenshots dir 0700 with sha256 manifest, OOS final-URL shots dropped+flagged.",
	"gpg":         "manual never-auto: OpenPGP verify/decrypt plumbing only. Isolated keyring, pin signer fingerprint, passphrase via agent/fd, never argv/book. Decrypt only user-supplied own-key files, output 0600, plaintext never logged.",

	"grype": "manual never-auto: Offline SBOM vuln matcher on user-supplied artefact. DB auto-update is network egress - disable for offline. Match is not exploitable; zero = no known CVE in DB of that date, never safe.",

	"hashid": "manual never-auto: Manual hash-type identification, canonical identifier; output is ambiguous candidates, human picks mode - never auto-select hashcat mode. Hash values sensitive - redact.",

	"jadx": "manual never-auto: Manual static decompiler only (no hooks), own/authorized APK. Decompiled code approximate; crafted APKs can carry traversal entries, plugins execute code. Record APK sha256, error-method count; secrets in output redacted, URL literals scope-checked before any candidate.",
	"jq":   "manual never-auto: JSON filter utility, manual only. Filters are code: --rawfile/$ENV read local files - forbidden in recipes. -r output can inject lines into host lists - re-validate scope after. Size cap, no slurp on large input.",

	"massdns": "manual never-auto: Infrastructure engine only: dependency of puredns/shuffledns, wrappers own scope+wildcard filtering and parsing. Standalone use manual only with vetted resolvers, capped concurrency/retries, scope-filtered input. Resolution is plumbing, not takeover proof.",

	"metasploit": "manual never-auto: Manual tiered approve-gated exploitation framework; authorized targets only, never exploits against production without approval, never post/* auto. Scanner tier port-gated; auth tier own test creds + lockout budget; exploit tier check-first fail-closed, lab/local session proof. Password via env/prompt/vault, never argv. Own valid login is context, not a finding.",
	"mitmproxy":  "manual never-auto: Manual proxy workbench, own traffic only; SHIKARI built-in intercept is hunt default. Loopback bind default, LAN/transparent/reverse/socks5 = approve+attest. Captures encrypted/redacted, CA per-engagement, cert-only export, addons pinned/reviewed only.",
	"ncat":       "manual never-auto: Manual socket tool. Connect/banner = read probe, in-scope only. Listen/exec/broker/chat = explicit approve, loopback/allowlist, time-boxed. Never public shell. Proxy-auth via env, SSL verify state recorded, UDP is not open proof.",

	"p0f":   "manual never-auto: Manual passive fingerprinting. Offline pcap (-r) = read; live/promiscuous (-i -p) = approve, BPF filter pinned to in-scope hosts. OS guess is candidate until corroborated; UA/host hashed in book.",
	"pdtm":  "manual never-auto: Supply-chain mutation tool: installs/updates/removes ProjectDiscovery binaries, no target. Manual approve first, one tool at a time, record version+sha256; -ia/-ra mass install/remove forbidden in recipes, no PATH edits.",
	"socat": "manual never-auto: Manual relay. Connect/banner = read probe in-scope. EXEC/SYSTEM/OPEN/listen/forward = explicit approve, loopback/bind+range allowlist, time-boxed, destination scope-checked. Never public shell/pivot. Dumps redacted 0600 deleted; UDP is not open proof.",

	"syft":    "manual never-auto: Manual offline SBOM generation from user-supplied image/dir/archive artefact only; registry pull is network egress with creds - explicit artefact scheme required. CycloneDX output feeds grype/trivy manual review; 0 packages = wrong/empty artefact, say which.",
	"tcpdump": "manual never-auto: Manual capture of YOUR interface only (root/CAP_NET_RAW; WSL sees guest NIC only). BPF filter pinned to hunt hosts/ports, count+seconds+bytes caps. Pcap may contain cleartext secrets - 0600, hash recorded, raw pcap excluded from book/bundle, redacted extract only.",

	"traceroute": "manual never-auto: Manual/context route probe to in-scope hosts only, hops capped, dedup by resolved IP. UDP default in unprivileged lane; ICMP/TCP modes need capability probe, EPERM is skip reason never silent. Last responding hop is not reached proof unless IP matches target.",
	"trivy":      "manual never-auto: Manual offline artefact scanner (image/fs/SBOM/IaC you own or are authorized to review); DB download on first run is egress, stale-DB warning if skipped. Secret findings hash-only (rule+file+sha256, never raw match). Parse JSON regardless of exit code.",
	"tshark":     "manual never-auto: Manual packet analysis: offline -r read of own/in-scope pcap is read-only; live capture (-i) = approve, duration+BPF scope filter+iface allowlist. Field allowlist only, credential fields denied by default; cleartext candidate only on verified proof. Untrusted pcap parsed unprivileged/sandbox.",
	"unew":       "canonical dedup-append local glue; 0 new lines is success, not failure.",
	"urlcrazy":   "manual never-auto: Manual brand-lookalike context: generates typosquat domains + DNS lookups for in-scope apex only, context only, never probe lookalikes. Roots capped, resolving+MX prioritised, dropped count recorded; timeout still writes summary.",
	"uro":        "manual never-auto: Offline URL dedup/normaliser on captured URL lists; output is a hygiene view, originals kept flagged superseded, never silently deleted. Query values redacted in samples, counts+drop reasons recorded, filters pinned+recorded.",
	"wget":       "manual never-auto: Manual single-file fetch only: scope-check URL + every redirect hop (max-redirect 0, hop loop), OOS hop recorded not fetched, size cap, sha256, quarantine before analysis. Recursive mode separate approve with domain allowlist+quota. Headers/cookies via 0600 config deleted after, never argv; TLS failure never auto-retried insecure.",
	"wireshark":  "manual never-auto: Manual GUI/forensics on own interface/lab traffic only; capture records third-party payloads, never run GUI/dissectors as root. Capture via dumpcap allowlisted iface+BPF+duration/filesize caps, promiscuous only with approval. Pcapng 0600 excluded from bundles/book, key logs never archived, untrusted pcap sandbox only.",
}

func manualNote(just, name string) string {
	if note, ok := manualNotesB1216[name]; ok {
		return note
	}
	switch name {
	case "wfuzz":
		return "superseded by ffuf placeholder fuzzing (-rate rps + JSON); manual recipe/iterator use only, never auto-run"
	case "gxss":
		return "superseded by dalfox discovery / kxss (upstream archived + deprecated by author); never auto-run"
	case "airixss":
		return "superseded by kxss + dalfox discovery (reflection triage duplicated, unmaintained); manual only, never auto-run"
	case "jsleak":
		return "BLOCKED provenance: catalog repo contract unverified, same-name projects exist; do not wire or auto-run until repo+output fixture verified"
	case "secretz":
		return "Travis CI org/build/log fetcher needing a Travis API key (Vault); credential-channel manual only, never auto-hunt; output dir goes through offline secret triangle"
	case "interactsh-server":
		return "infrastructure: self-hosted OAST server on a VPS (domain + public IP + NS delegation, binds 53/80/443/25/389/587); SHIKARI only readiness-checks it and records the start command, never starts it locally or per target; interactsh-client is the feeding lane"
	case "curl":
		return "infrastructure/manual validator transport: no runner, native HTTP re-confirmation is the validator; curl.exe (Windows) + WSL curl for manual PoC replay only, never auto-run (unbounded protocols/redirects/credentials in argv)"
	case "httpie":
		return "infrastructure/manual validator transport: apt package httpie provides `http`/`https` binaries (no `httpie` binary exists — catalog name could never resolve), no runner, native HTTP validates; manual PoC replay only pinned --ignore-stdin --timeout=15 --pretty=none, never --follow, never auto-run"
	}
	switch just {
	case JustSuperseded:
		return name + " superseded by httpx/native dedup; kept in catalog, never auto-run"
	case JustEvidenceOnly:
		return "screenshots are report evidence only; output does not feed hunters"
	case JustOSINTPerson:
		return "person-OSINT: never auto-run against target people; manual use only"
	case JustCloudAccount:
		return "needs the user's own cloud account credentials; approve-gated manual run"
	case JustADInternal:
		return "internal/AD engagement only; not part of web hunt"
	case JustNetworkRaw:
		return "raw capture/LAN position/root; manual only"
	case JustOfflineAnalysis:
		return "offline analysis of user-supplied artefacts; not auto-hunt input"
	case JustCredentialChannel:
		return "credential channel only; no hunt output"
	case JustProxyManual:
		return "interactive proxy/manual session tool; output enters via HAR/inventory import"
	default:
		return "infrastructure component, not a hunt tool"
	}
}

// ContractByName returns one tool's contract.
func ContractByName(name string) (ToolContract, bool, error) {
	all, err := Contracts()
	if err != nil {
		return ToolContract{}, false, err
	}
	for _, c := range all {
		if strings.EqualFold(c.Name, name) {
			return c, true, nil
		}
	}
	return ToolContract{}, false, nil
}

// ValidateContracts schema-checks every contract. Any violation is
// an error naming the tool — CI fails, the pack does not ship as
// connected. Returns distinct census counts.
type ContractCensus struct {
	Total, Distinct, WindowsLane, WSLLane, EitherLane int
	FeedsHunt, Manual, Unlabelled                     int
	ByPack                                            map[string]int
	ByJustification                                   map[string]int
}

func ValidateContracts(all []ToolContract) (ContractCensus, error) {
	cen := ContractCensus{ByPack: map[string]int{}, ByJustification: map[string]int{}}
	seen := map[string]bool{}
	for _, c := range all {
		cen.Total++
		key := strings.ToLower(c.Name)
		if seen[key] {
			return cen, fmt.Errorf("tools: duplicate contract for %s", c.Name)
		}
		seen[key] = true
		cen.Distinct++
		switch c.Lane {
		case "windows":
			cen.WindowsLane++
		case "wsl":
			cen.WSLLane++
		case "either":
			cen.EitherLane++
		default:
			return cen, fmt.Errorf("tools: %s bad lane %q", c.Name, c.Lane)
		}
		cen.ByPack[c.Pack]++
		if len(c.Consumes) == 0 || len(c.Produces) == 0 {
			return cen, fmt.Errorf("tools: %s empty consumes/produces", c.Name)
		}
		for _, k := range append(append([]string{}, c.Consumes...), c.Produces...) {
			if !validKinds[k] {
				return cen, fmt.Errorf("tools: %s bad asset kind %q", c.Name, k)
			}
		}
		if c.Source == "" || c.Checksum == "" || c.Trigger == "" {
			return cen, fmt.Errorf("tools: %s missing source/checksum/trigger", c.Name)
		}
		if c.FeedsHunt {
			cen.FeedsHunt++
			if c.Parser != "fixture-tested-generic" {
				return cen, fmt.Errorf("tools: %s feeds hunt but parser=%q", c.Name, c.Parser)
			}
			if len(c.Routing) == 0 || len(c.RoutingField) == 0 {
				return cen, fmt.Errorf("tools: %s feeds hunt but no routing", c.Name)
			}
			if c.ManualJust != "" {
				return cen, fmt.Errorf("tools: %s feeds hunt but has manual justification", c.Name)
			}
		} else {
			cen.Manual++
			if !validJustifications[c.ManualJust] {
				cen.Unlabelled++
				return cen, fmt.Errorf("tools: %s manual-only without valid justification (%q)", c.Name, c.ManualJust)
			}
			cen.ByJustification[c.ManualJust]++
			if c.Trigger != "never-auto" {
				return cen, fmt.Errorf("tools: %s manual-only but trigger=%q", c.Name, c.Trigger)
			}
		}
	}
	return cen, nil
}

// InstallPlan is the on-demand install wiring for one tool: what
// would be fetched, from where, with what verification, into which
// per-user dir, and what approval it needs. Building a plan never
// installs anything.
type InstallPlan struct {
	Name             string   `json:"name"`
	Lane             string   `json:"lane"`
	Method           string   `json:"method"`
	Trigger          string   `json:"trigger"`
	OfficialSource   string   `json:"official_source"`
	ChecksumPolicy   string   `json:"checksum_policy"`
	TargetDir        string   `json:"target_dir"` // per-user, no admin
	ApprovalRequired bool     `json:"approval_required"`
	AutoRun          bool     `json:"auto_run"` // false for manual-only
	Deps             []string `json:"deps,omitempty"`
	Blocked          string   `json:"blocked,omitempty"` // e.g. BLOCKED:wsl-missing
}

// PlanInstall builds the install plan. wslDistro is the detected
// WSL distro ("" when WSL absent); a wsl-lane tool with no distro
// is BLOCKED:wsl-missing — counted and shown, never silently
// skipped, and the hunt continues without it.
func PlanInstall(c ToolContract, wslDistro string) InstallPlan {
	p := InstallPlan{
		Name: c.Name, Lane: c.Lane, Method: c.Install,
		Trigger: c.Trigger, OfficialSource: c.Source,
		ChecksumPolicy: c.Checksum, TargetDir: BundledDir(),
		ApprovalRequired: true, AutoRun: c.FeedsHunt,
		Deps: c.Deps,
	}
	if c.Lane == "wsl" && wslDistro == "" {
		p.Blocked = "BLOCKED:wsl-missing"
	}
	return p
}

// LaneArgv builds the execution argv prefix for a tool in its
// lane, with the derived rate flag applied. budget is the scope
// rate (req/s) from the global limiter; budget<=0 means the
// limiter default. Blocked lanes return a BLOCKED reason instead
// of argv. Rate discipline: a network tool with a rate flag never
// runs at vendor default — the flag is always present in argv.
func LaneArgv(c ToolContract, binary string, args []string, budget int, wslDistro string) (argv []string, blocked string) {
	if budget <= 0 {
		budget = 5
	}
	rate := []string{}
	if c.RateFlag != "" {
		rate = strings.Fields(strings.ReplaceAll(c.RateFlag, "{budget}", strconv.Itoa(budget)))
	}
	switch c.Lane {
	case "wsl":
		if wslDistro == "" {
			return nil, "BLOCKED:wsl-missing"
		}
		argv = append([]string{"wsl", "-d", wslDistro, binary}, rate...)
		argv = append(argv, args...)
		return argv, ""
	default:
		argv = append([]string{binary}, rate...)
		argv = append(argv, args...)
		return argv, ""
	}
}

// ParsedRecord is one typed record parsed from tool output.
type ParsedRecord struct {
	Kind   string            `json:"kind"`
	Value  string            `json:"value"` // host / url / host:port / redacted fingerprint
	Host   string            `json:"host,omitempty"`
	Fields map[string]string `json:"fields,omitempty"`
	Source string            `json:"source"`
}

var (
	// NEXT39: scheme case-insensitive hai -- uppercase
	// HTTPS:// URL pehle har parser me chupke se gir jata
	// tha (data-loss, no-records jhooth).
	urlRe      = regexp.MustCompile(`(?i)https?://[^\s"'<>\]\)]+`)
	hostRe     = regexp.MustCompile(`^(?:[a-z0-9-]+\.)+[a-z]{2,}$`)
	hpRe       = regexp.MustCompile(`^([a-z0-9.-]+):(\d{1,5})$`)
	ipRe       = regexp.MustCompile(`^(?:\d{1,3}\.){3}\d{1,3}$`)
	pathWordRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._/-]*$`)
)

// ParseToolOutput is the generic fixture-tested adapter: raw tool
// output (lines, URLs, host:port, JSONL) -> typed records of the
// kinds the contract produces. Secret values are redacted to a
// sha256 fingerprint prefix at parse time — the raw secret never
// enters the asset store. Manual-only tools parse to zero routed
// records by contract (caller counts them orphaned/manual).
func ParseToolOutput(c ToolContract, raw string) []ParsedRecord {
	if !c.FeedsHunt {
		return nil
	}
	// Dedicated-shape dispatch (batch04): a tool with a dedicated
	// parser_kind parses through it, never the line heuristics.
	// Wrong format yields zero routed records here; the dedicated
	// parser itself errors loudly when called directly.
	switch c.ParserKind {
	case "whatweb-json":
		recs, err := ParseWhatWebJSON([]byte(raw))
		if err == nil {
			return recs
		}
		return nil
	case "kxss-lines":
		recs, err := ParseKXSSLines(raw)
		if err == nil {
			return recs
		}
		return nil
	case "joomscan-lines":
		recs, err := ParseJoomscanLines(raw)
		if err == nil {
			return recs
		}
		return nil
	case "searchsploit-json":
		recs, err := ParseSearchsploitJSON([]byte(raw))
		if err == nil {
			return recs
		}
		return nil
	case "nikto-json":
		recs, err := ParseNiktoJSON([]byte(raw))
		if err == nil {
			return recs
		}
		return nil
	case "zap-report":
		recs, err := ParseZAPReportRecords([]byte(raw))
		if err == nil {
			return recs
		}
		return nil
	case "crack-found-lines":
		return ParseCrackFoundLines(c.Name, raw)
	case "brute-found-lines":
		recs, err := ParseBruteFoundLines(strings.ToLower(c.Name), raw)
		if err == nil {
			return recs
		}
		return nil
	case "testssl-json":
		recs, err := ParseTestSSLJSON([]byte(raw))
		if err == nil {
			return recs
		}
		return nil
	case "sslscan-xml":
		recs, err := ParseSSLScanXML([]byte(raw))
		if err == nil {
			return recs
		}
		return nil
	case "dnsrecon-json":
		// Generic adapter has no target: derive it from the
		// first record's registrable domain so in-scope names
		// route; the runner re-filters against real scope.
		var rows []struct {
			Domain string `json:"domain"`
		}
		target := ""
		if json.Unmarshal([]byte(raw), &rows) == nil && len(rows) > 0 {
			parts := strings.Split(rows[0].Domain, ".")
			if len(parts) >= 2 {
				target = strings.Join(parts[len(parts)-2:], ".")
			}
		}
		recs, err := ParseDnsreconJSON([]byte(raw), target)
		if err == nil {
			return recs
		}
		return nil
	case "swaks-transcript", "cloud-enum-log", "theharvester-json":
		recs, err := ParseBatch05(c.Name, raw)
		if err == nil {
			return recs
		}
		return nil
	case "katana-jsonl", "tlsx-jsonl", "uncover-jsonl", "favirecon-json",
		"nextr4y-json", "shortscan-jsonl", "wafme0w-json",
		"webanalyze-json", "wpprobe-json", "origin-ip-lines":
		return ParseBatch08(c, raw)
	case "qsreplace-lines", "subjs-lines", "pagefetch-lines",
		"sourcemapper-lines", "jsluice-jsonl", "trufflehog-jsonl",
		"bxss-lines", "nuclei-jsonl", "afrog-json", "mapcidr-lines", "s3enum-lines":
		return ParseBatch10(c, raw)
	case "subjack-json", "subover-lines", "subzy-json",
		"sslyze-json", "cloudlist-jsonl", "s3scanner-jsonl", "interactsh-jsonl":
		return ParseBatch11(c, raw)
	case "archive-url-lines", "crawl-url-lines", "ffuf-lines",
		"dirsearch-json", "nosqli-verdict-lines", "x8-lines",
		"arjun-json", "gf-lines", "unfurl-lines":
		return ParseBatch09(c, raw)
	case "chaos-json":
		recs, err := ParseChaosJSONRecords(raw)
		if err == nil {
			return recs
		}
		return nil
	}
	want := map[string]bool{}
	for _, k := range c.Produces {
		want[k] = true
	}
	seen := map[string]bool{}
	var out []ParsedRecord
	add := func(r ParsedRecord) {
		key := r.Kind + "|" + strings.ToLower(r.Value)
		if r.Value == "" || seen[key] {
			return
		}
		seen[key] = true
		r.Source = c.Name
		out = append(out, r)
	}
	for _, line := range strings.Split(raw, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if line == "[]" || line == "{}" || line == "[" || line == "]" {
			continue // empty JSON result (dalfox []) is not a candidate
		}
		// JSONL record (nuclei/httpx/dnsx shape)
		if strings.HasPrefix(line, "{") {
			var m map[string]any
			if json.Unmarshal([]byte(line), &m) == nil {
				parseJSONRecord(c, want, m, add)
				continue
			}
		}
		// URLs -> Endpoint (+ Host)
		if urls := urlRe.FindAllString(line, -1); len(urls) > 0 {
			for _, u := range urls {
				u = strings.TrimRight(u, ".,;")
				host := ""
				if pu, err := url.Parse(u); err == nil {
					host = pu.Hostname()
				}
				if want[KindEndpoint] || want[KindParam] {
					add(ParsedRecord{Kind: KindEndpoint, Value: u, Host: host})
				} else if want[KindCandidate] {
					add(ParsedRecord{Kind: KindCandidate, Value: u, Host: host,
						Fields: map[string]string{"class": c.Category, "evidence": truncate(line, 160)}})
				} else if want[KindHost] && host != "" {
					add(ParsedRecord{Kind: KindHost, Value: host, Host: host})
				}
			}
			continue
		}
		// host:port -> Service
		if m := hpRe.FindStringSubmatch(strings.ToLower(line)); m != nil && want[KindService] {
			add(ParsedRecord{Kind: KindService, Value: line, Host: m[1],
				Fields: map[string]string{"port": m[2]}})
			continue
		}
		// bare hostname -> Host
		if hostRe.MatchString(strings.ToLower(line)) && want[KindHost] {
			add(ParsedRecord{Kind: KindHost, Value: strings.ToLower(line), Host: strings.ToLower(line)})
			continue
		}
		// tech line "host [Tech1, Tech2]" (whatweb/webanalyze shape);
		// Host-only producers (cdnstrip/cut-cdn) still yield the host.
		if want[KindTech] || want[KindHost] {
			if host, tech, ok := parseTechLine(line); ok {
				if want[KindTech] {
					add(ParsedRecord{Kind: KindTech, Value: host + "|" + tech, Host: host,
						Fields: map[string]string{"tech": tech}})
				} else if want[KindHost] {
					add(ParsedRecord{Kind: KindHost, Value: host, Host: host})
				}
				continue
			}
		}
		// bare IP -> Host (mapcidr/unfurl real output, live 16 Dec)
		if ipRe.MatchString(line) && want[KindHost] {
			add(ParsedRecord{Kind: KindHost, Value: line, Host: line})
			continue
		}
		// relative path / bare path word -> Endpoint (getJS /app.js,
		// ffuf -s word, gobuster "admin (Status: 200)" live shapes)
		if want[KindEndpoint] || want[KindParam] {
			tok := strings.Fields(line)[0]
			if strings.HasPrefix(tok, "/") && len(tok) > 1 {
				add(ParsedRecord{Kind: KindEndpoint, Value: tok})
				continue
			}
			if pathWordRe.MatchString(tok) && (len(strings.Fields(line)) == 1 || strings.Contains(line, "(Status:")) {
				add(ParsedRecord{Kind: KindEndpoint, Value: "/" + tok})
				continue
			}
		} // secret line -> redacted fingerprint only
		if want[KindSecret] {
			sum := sha256.Sum256([]byte(line))
			add(ParsedRecord{Kind: KindSecret,
				Value:  "sha256:" + hex.EncodeToString(sum[:])[:16],
				Fields: map[string]string{"class": c.Category}})
			continue
		}
		// wordlist line
		if want[KindWordlist] {
			add(ParsedRecord{Kind: KindWordlist, Value: line})
			continue
		}
		// candidate finding line
		if want[KindCandidate] {
			add(ParsedRecord{Kind: KindCandidate, Value: truncate(line, 200),
				Fields: map[string]string{"class": c.Category}})
			continue
		}
		if want[KindHost] {
			found := false
			for _, tok := range strings.Fields(strings.ToLower(line)) {
				tok = strings.Trim(tok, ".,;:[]()")
				if hostRe.MatchString(tok) {
					add(ParsedRecord{Kind: KindHost, Value: tok, Host: tok})
					found = true
					break
				}
			}
			if found {
				continue
			}
		}
		if want[KindContext] {
			add(ParsedRecord{Kind: KindContext, Value: truncate(line, 200)})
		}
	}
	return out
}

func parseJSONRecord(c ToolContract, want map[string]bool, m map[string]any, add func(ParsedRecord)) {
	get := func(keys ...string) string {
		for _, k := range keys {
			if v, ok := m[k].(string); ok && v != "" {
				return v
			}
		}
		return ""
	}
	host := get("host", "hostname", "input")
	u := get("url", "matched-at", "matched_at")
	name := get("name", "template-id", "template_id", "title")
	// batch07 real JSONL shapes the generic parser dropped whole:
	// sdlookup {ip,hostnames[]}, asnmap {as_range[]},
	// naabu {ip,port,protocol} (no host/scheme fields live),
	// cdncheck {host,cdn,cloud,waf}, httpx {host,url,tech[]},
	// dnsx {host,a,aaaa,cname}.
	strList := func(key string) []string {
		var out []string
		if arr, ok := m[key].([]any); ok {
			for _, v := range arr {
				if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
					out = append(out, strings.TrimSpace(s))
				}
			}
		}
		return out
	}
	if want[KindHost] {
		for _, h := range strList("hostnames") {
			h = strings.ToLower(strings.TrimSuffix(h, "."))
			add(ParsedRecord{Kind: KindHost, Value: h, Host: h})
		}
	}
	if want[KindContext] {
		for _, r := range strList("as_range") {
			add(ParsedRecord{Kind: KindContext, Value: r,
				Fields: map[string]string{"class": "asn-range"}})
		}
	}
	if want[KindService] {
		if pf, ok := m["port"].(float64); ok && pf >= 1 && pf <= 65535 {
			h := host
			if h == "" {
				h = get("ip")
			}
			if h != "" {
				svc := get("protocol", "scheme", "service")
				add(ParsedRecord{Kind: KindService,
					Value: h + ":" + strconv.Itoa(int(pf)), Host: strings.ToLower(h),
					Fields: map[string]string{"port": strconv.Itoa(int(pf)), "service": svc}})
				return
			}
		}
	}
	if want[KindTech] && host != "" {
		techs := strList("tech")
		for _, k := range []string{"cdn", "cloud", "waf"} {
			if v := get(k); v != "" && v != "no" && v != "false" {
				techs = append(techs, k+":"+v)
			}
		}
		if len(techs) > 0 {
			add(ParsedRecord{Kind: KindTech, Value: strings.ToLower(host) + "|" + strings.Join(techs, ","),
				Host: strings.ToLower(host), Fields: map[string]string{"tech": strings.Join(techs, ",")}})
		}
	}
	if u != "" && (want[KindCandidate] || want[KindEndpoint] || want[KindParam]) {
		kind := KindEndpoint
		if want[KindCandidate] {
			kind = KindCandidate
		}
		h := host
		if pu, err := url.Parse(u); err == nil && pu.Hostname() != "" {
			h = pu.Hostname()
		}
		add(ParsedRecord{Kind: kind, Value: u, Host: h,
			Fields: map[string]string{"class": firstNonEmpty(name, c.Category)}})
		return
	}
	if want[KindContext] && (name != "" || u != "") {
		v := name
		if v == "" {
			v = u
		}
		add(ParsedRecord{Kind: KindContext, Value: v, Host: strings.ToLower(host),
			Fields: map[string]string{"class": c.Category}})
		return
	}
	if host != "" && want[KindHost] {
		add(ParsedRecord{Kind: KindHost, Value: strings.ToLower(host), Host: strings.ToLower(host)})
		return
	}
	if name != "" && want[KindCandidate] {
		add(ParsedRecord{Kind: KindCandidate, Value: name, Host: host,
			Fields: map[string]string{"class": c.Category}})
	}
}

func parseTechLine(line string) (host, tech string, ok bool) {
	// "example.com [WordPress, PHP]" or "example.com WordPress"
	fields := strings.Fields(line)
	if len(fields) < 2 {
		return "", "", false
	}
	h := strings.ToLower(strings.TrimSuffix(fields[0], ":"))
	if !hostRe.MatchString(h) {
		return "", "", false
	}
	tech = strings.Trim(strings.Join(fields[1:], " "), "[]")
	if tech == "" {
		return "", "", false
	}
	return h, tech, true
}

func truncate(s string, n int) string {
	if len(s) > n {
		return s[:n]
	}
	return s
}

func firstNonEmpty(a, b string) string {
	if a != "" {
		return a
	}
	return b
}
