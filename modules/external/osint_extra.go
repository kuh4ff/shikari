// Cloud / OSINT / external intel runners, Batch 6 (wire-all Phase 2,
// 2026-11-28). Six NEW runners live here:
//
//	s3enum       S3 bucket-name enumeration from the target keyword
//	theharvester OSINT harvester, crtsh source only (subdomains)
//	recon-ng     OSINT framework, subdomain modules only (scripted)
//	spiderfoot   automated OSINT, sfp_crtsh + sfp_dnsresolve only
//	metagoofil   public-document metadata (docs on in-scope hosts)
//	goofile      public-document file search (same role, lists only)
//
// Four more tools in this batch are cred-lane Batch 9 runners
// (shodan.go, censys.go, cloud.go: RunShodan, RunCensys,
// RunCloudEnum, RunS3Scanner) — DEFINED + TESTED there with ZERO
// production call sites (the cred-9 dead-code finding, whole-tree
// laptop grep 2026-11-28 08:00 IST, 54 hits). This batch wires
// their CALL SITES in cmdDiscover only; it does NOT rewrite them.
// Batch05: RunCloudEnum now resolves via resolveLinuxTool
// (WSL lane) with native fallback -- the mismatch below is fixed.
// Their interfaces fit the call sites as-is (RunShodan(s, outDir),
// RunCensys(s, outDir), RunCloudEnum(s, outDir),
// RunS3Scanner(buckets, outDir)); CloudEnumNames below reads
// cloud-enum.json back because RunCloudEnum returns only a
// ToolStatus. ONE mismatch, documented not rewritten: RunCloudEnum
// resolves "cloud_enum" through tools.Resolve (native PATH), but
// cloud-enum is an apt/Linux-only tool — on the Windows laptop it
// lives in WSL/Kali, so the call site will skip with "not
// installed" even when it IS installed in WSL. The fix is a
// WSL-routed variant (resolveLinuxTool, like the runners below),
// owned by cred-lane Batch 9 follow-up; see REPORT.md.
//
// Scope rules (standing, INVENTORY.md "Exploitation shape"):
//   - shodan/censys results are external-asset context, scope-
//     filtered to in-scope hosts only; nothing returned is ever
//     probed and nothing merges into the inventory.
//   - s3enum -> s3scanner chain: names first, then the READ-ONLY
//     public-read test. The s3scanner WRITE test NEVER runs.
//   - theharvester/recon-ng/spiderfoot subdomain output merges
//     via discovery.MergeOSINTSubdomains (scope-guarded addURL
//     path, HostAllowed-filtered); the rest of their output is
//     context, never merged, never probed.
//   - metagoofil/goofile touch public documents on in-scope
//     hosts ONLY; metadata is recon context, usernames are
//     masked in evidence, email addresses are counted, never
//     stored.
//
// DRIFT (pipelines.json left UNCHANGED per lane convention):
//   - theharvester: catalog binary "theharvester", but the Kali
//     command is "theHarvester" (capitals; lowercase is
//     deprecated) — resolved with both candidates, capitals
//     first. pipelines argv (-d {target} -b crtsh) is correct;
//     this runner adds -l 500 and -f <base> (JSON report).
//   - recon-ng: v5 marketplace model — subdomain modules must
//     be marketplace-installed first (the resource script does
//     it); pipelines "-r {input_file}" is correct but says
//     nothing about which modules. Only certificate_transparency
//   - hackertarget (both keyless) are scripted.
//   - spiderfoot: pipelines "-s {target}" is correct but the
//     safe minimal form is "-m sfp_crtsh,sfp_dnsresolve -o json
//     -f <file> -q" (subdomain/IP output only); -o json enforces
//     -q. The -f file is preferred, stdout is the fallback.
//   - s3enum: pipelines "-wordlist {wordlist}" is correct; the
//     positional BASE name (target keyword) and -suffixlist are
//     missing from it. This runner builds the wordlist from a
//     built-in common-terms list (no wordlist is bundled with
//     SHIKARI), passes -nameserver 1.1.1.1 (the tool reads
//     /etc/resolv.conf by default, which does not exist on
//     Windows) and -workers 20. Detection is DNS CNAME under
//     s3.amazonaws.com; us-east-1 buckets are indistinguishable
//     from non-existent ones (upstream limitation, noted).
//   - metagoofil: pipelines has NO invocation (non_web_excluded,
//     catalog-only). The Kali/opsdisk fork SKIPS metadata
//     analysis by design and defers to exiftool (class (c),
//     not wired) — so this runner records the documents found
//   - downloaded and whatever metadata the installed fork
//     itself prints, and says so. Classic -d/-t/-l/-n/-o/-f
//     argv is used; -f is a links file on the fork, an HTML
//     report on the classic build — both shapes are parsed.
//   - goofile: pipelines has NO invocation (non_web_excluded,
//     catalog-only). Kali usage is "goofile -d <domain>
//     -f <filetype>" (v1.5, Google Custom Search; -k/-e for a
//     CSE key, optional). It SEARCHES for files only — it does
//     not download them and extracts no metadata (that is
//     metagoofil's job); the INVENTORY "same role" line is
//     imprecise, corrected here and in REPORT.md.
package external

import (
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/strategy"
	"shikari/discovery"
	"shikari/tools"
)

const (
	s3enumTimeout     = 180 * time.Second
	s3enumWorkers     = "5" // phase374 B5 vendor default 50
	s3enumNameserver  = "1.1.1.1"
	maxS3EnumBuckets  = 500
	harvesterTimeout  = 300 * time.Second
	maxHarvesterHosts = 500
	maxHarvesterIPs   = 100
)

// s3enumWords is the built-in bucket-term wordlist s3enum
// combines with the target base name (delimiters -, _, . and
// none). No bucket wordlist is bundled with SHIKARI, so the
// runner carries a small common-terms list: 40 words, bounded
// by design — a large wordlist would turn a name check into a
// brute-force sweep. The bare base name itself is always
// checked too (s3enum prints it when it exists).
var s3enumWords = []string{
	"api", "app", "assets", "backup", "backups", "beta", "cdn",
	"config", "content", "data", "db", "dev", "docs", "documents",
	"download", "downloads", "files", "images", "img", "logs",
	"media", "private", "prod", "production", "public",
	"resources", "stage", "staging", "static", "storage", "test",
	"testing", "uploads", "www", "archive", "archives", "bucket",
	"cloud", "site", "web",
}

// s3BaseName derives the bucket base name from the scope target:
// the registrable label ("hostinger" from "hostinger.com",
// "example" from "api.example.co.uk"). A second-level suffix
// (co/com/org/net/gov/ac/edu) is skipped. An IP target has no
// base name and returns "".
func s3BaseName(target string) string {
	host := strings.ToLower(strings.TrimSpace(target))
	host = strings.TrimSuffix(host, ".")
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if net.ParseIP(host) != nil {
		return ""
	}
	labels := strings.Split(host, ".")
	if len(labels) < 2 {
		return host
	}
	secondLevel := map[string]bool{
		"co": true, "com": true, "org": true, "net": true,
		"gov": true, "ac": true, "edu": true,
	}
	base := labels[len(labels)-2]
	if secondLevel[base] && len(labels) >= 3 {
		base = labels[len(labels)-3]
	}
	return base
}

// extractTargetHosts pulls hostnames ending in the target domain
// out of free-form tool output (tables, [*] lines, URLs). It
// tokenises on hostname-like runs and then requires the token
// to be exactly the target or a proper subdomain of it — a
// plain substring search is wrong here: "evil-example.com"
// contains "example.com" but is a different domain, and
// "sub.example.com.evil.com" is not under the target at all.
// A leading "*." (crt.sh wildcard) and a trailing "." are
// stripped; emails yield only the bare target, which dedups
// harmlessly. Returned deduped, lowercase, first-seen order.
// Callers scope-flag them afterwards — extraction is not a
// scope decision.
func extractTargetHosts(data, target string) []string {
	target = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(target, ".")))
	if target == "" {
		return nil
	}
	tokenRe := regexp.MustCompile(`[a-zA-Z0-9_.*-]+(?:\.[a-zA-Z0-9_.*-]+)*`)
	hostRe := regexp.MustCompile(`^(?:[a-z0-9-]+\.)*` + regexp.QuoteMeta(target) + `$`)
	seen := map[string]bool{}
	var out []string
	for _, tok := range tokenRe.FindAllString(data, -1) {
		h := strings.ToLower(strings.Trim(tok, ".*"))
		if h == "" || seen[h] || !hostRe.MatchString(h) {
			continue
		}
		seen[h] = true
		out = append(out, h)
	}
	return out
}

// scopeFlag splits hosts into in-scope / out-of-scope counts
// through discovery.SubdomainInScope (target itself, HostAllowed,
// or a proper subdomain — the same rule the subdomain chain
// uses). The returned lists keep the input order.
func scopeFlag(s *core.Scope, hosts []string) (inScope, outOfScope []string) {
	for _, h := range hosts {
		if s != nil && discovery.SubdomainInScope(s, h) {
			inScope = append(inScope, h)
		} else {
			outOfScope = append(outOfScope, h)
		}
	}
	return inScope, outOfScope
}

// extractIPv4 pulls dotted-quad addresses out of free-form
// output (theharvester/spiderfoot IP sections). Deduped,
// first-seen order, capped by the caller.
func extractIPv4(data string) []string {
	re := regexp.MustCompile(`\b(?:\d{1,3}\.){3}\d{1,3}\b`)
	seen := map[string]bool{}
	var out []string
	for _, m := range re.FindAllString(data, -1) {
		if ip := net.ParseIP(m); ip == nil || ip.To4() == nil {
			continue
		}
		if !seen[m] {
			seen[m] = true
			out = append(out, m)
		}
	}
	return out
}

// ---------------------------------------------------------------- s3enum

// S3EnumSummary is s3enum.json: candidate bucket names that
// exist (DNS CNAME under s3.amazonaws.com). Candidates only —
// whether one is publicly readable is s3scanner's job.
type S3EnumSummary struct {
	Tool       string   `json:"tool"`
	Found      bool     `json:"found"`
	Ran        bool     `json:"ran"`
	Note       string   `json:"note,omitempty"`
	Target     string   `json:"target"`
	Base       string   `json:"base"`
	Nameserver string   `json:"nameserver,omitempty"`
	Buckets    []string `json:"buckets"`
	Total      int      `json:"total"`
	Generated  string   `json:"generated"`
}

// s3enumNameserverFor picks the nameserver s3enum queries
// (NEXT138): the scope-configured resolver first (twin lab:
// 127.0.0.1:15353, bucket queries loopback se bahar nahi),
// else the historical public resolver. Hardcoded public
// resolver lab naam leak karta tha aur seeded bucket kabhi
// dikhta hi nahi tha.
func s3enumNameserverFor(s *core.Scope) string {
	if s != nil {
		if cfg := core.DNSConfigFromScope(s); len(cfg.Servers) > 0 {
			return cfg.Servers[0]
		}
	}
	return s3enumNameserver
}

// s3BaseForScope derives the bucket base (NEXT138): target
// domain label, else -- IP target par -- pehle named
// in_scope domain ka label (twin.lab -> twin). Bina named
// domain ke "" hi, purana IP skip sach rehta hai.
func s3BaseForScope(s *core.Scope) string {
	if s == nil {
		return ""
	}
	if base := s3BaseName(s.Target); base != "" {
		return base
	}
	for _, h := range s.InScope {
		// admin.127.0.0.1 jaisi IP-embedded naam se base
		// "0" banta tha (lab B proof) -- numeric TLD wala
		// host bucket base nahi hai.
		labels := strings.Split(strings.ToLower(strings.TrimSpace(h)), ".")
		if len(labels) == 0 {
			continue
		}
		last := labels[len(labels)-1]
		numeric := last != ""
		for _, c := range last {
			if c < '0' || c > '9' {
				numeric = false
			}
		}
		if numeric {
			continue
		}
		if base := s3BaseName(h); base != "" {
			return base
		}
	}
	return ""
}

// s3enumArgv builds the s3enum argv: -wordlist <file>
// -suffixlist <file> -nameserver <ns> -workers 5 <base>.
// -suffixlist is REQUIRED by the installed build (proven 3 Dec
// 2026: without it the tool prints its usage and exits 1 in
// ~25 ms, never scanning; with an empty suffixlist file it
// exits 0 and scans with its built-in suffixes — the old
// comment claiming it was optional was wrong, and the live
// 20261203-162949 hunt shows exactly this exit=1). The
// -nameserver is load-bearing on Windows: the tool reads
// /etc/resolv.conf by default, which does not exist there.
func s3enumArgv(path, wordlist, suffixlist, base string) []string {
	return s3enumArgvNS(path, wordlist, suffixlist, base, s3enumNameserver)
}

func s3enumArgvNS(path, wordlist, suffixlist, base, nameserver string) []string {
	if nameserver == "" {
		nameserver = s3enumNameserver
	}
	return []string{path, "-wordlist", wordlist, "-suffixlist", suffixlist, "-nameserver", nameserver, "-workers", s3enumWorkers, base}
}

// parseS3Enum parses s3enum stdout: one existing bucket name
// per line. Anything that is not a plausible bucket name
// (spaces, slashes, uppercase, wildcards) is dropped — the
// tool prints only found buckets, but a version banner or an
// error line must never become a bucket candidate.
func parseS3Enum(out []byte) []string {
	bucketRe := regexp.MustCompile(`^[a-z0-9][a-z0-9.-]{2,62}$`)
	seen := map[string]bool{}
	var out2 []string
	for _, line := range strings.Split(string(out), "\n") {
		b := strings.ToLower(strings.TrimSpace(line))
		if b == "" || seen[b] || !bucketRe.MatchString(b) {
			continue
		}
		seen[b] = true
		out2 = append(out2, b)
	}
	sort.Strings(out2)
	return out2
}

// RunS3Enum generates candidate S3 bucket names for the scope
// target with s3enum and returns them plus the status. The
// names are CANDIDATES: existence (DNS) is not public-read,
// and testing is RunS3Scanner's read-only job. An IP target
// has no base name and skips; a missing binary skips with the
// install hint.
func RunS3Enum(s *core.Scope, outDir string, strat *strategy.Strategy) ([]string, discovery.ToolStatus) {
	sum := S3EnumSummary{Tool: "s3enum", Generated: time.Now().UTC().Format(time.RFC3339)}
	fail := func(note string) ([]string, discovery.ToolStatus) {
		sum.Note = note
		_ = writeReconSummary(outDir, "s3enum.json", sum)
		return nil, discovery.ToolStatus{Tool: "s3enum", Found: false, Ran: false, Note: note}
	}
	if s == nil || strings.TrimSpace(s.Target) == "" {
		return fail("s3enum: no scope target")
	}
	base := s3BaseForScope(s)
	if base == "" {
		return fail("s3enum: IP target - no bucket base name to derive")
	}
	path, _, ok := tools.Resolve("s3enum")
	if !ok {
		return fail("s3enum not installed - run `shikari tools install s3enum`")
	}
	tmp, err := os.CreateTemp("", "shikari-s3enum-wordlist-*.txt")
	if err != nil {
		return fail("s3enum: cannot make wordlist file: " + err.Error())
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.WriteString(strings.Join(s3enumWords, "\n") + "\n"); err != nil {
		_ = tmp.Close()
		return fail("s3enum: cannot write wordlist file: " + err.Error())
	}
	_ = tmp.Close()
	// The installed s3enum build requires -suffixlist (see
	// s3enumArgv): an empty file is enough — the binary scans
	// with its built-in suffixes either way.
	suf, err := os.CreateTemp("", "shikari-s3enum-suffixlist-*.txt")
	if err != nil {
		return fail("s3enum: cannot make suffixlist file: " + err.Error())
	}
	sufName := suf.Name()
	defer os.Remove(sufName)
	_ = suf.Close()
	argv := s3enumArgvNS(path, tmpName, sufName, base, s3enumNameserverFor(s))
	out, _, timedOut, runErr := runReconEnvWithStrategy("", s3enumTimeout, -1, nil, strat, argv...)
	if timedOut {
		return fail(fmt.Sprintf("s3enum timed out after %s on %s", s3enumTimeout, base))
	}
	if runErr != nil {
		// s3enum exits non-zero when nothing is found in some
		// builds; stdout is the parse source either way, so a
		// run error with parseable output is still a run.
		// Only a run error with NO output is a failure.
		if len(bytesTrim(out)) == 0 {
			return fail(fmt.Sprintf("s3enum failed on %s: %v", base, runErr))
		}
	}
	buckets := parseS3Enum(out)
	if len(buckets) > maxS3EnumBuckets {
		buckets = buckets[:maxS3EnumBuckets]
	}
	sum.Found, sum.Ran = true, true
	sum.Target, sum.Base = s.Target, base
	sum.Nameserver = s3enumNameserverFor(s)
	sum.Buckets, sum.Total = buckets, len(buckets)
	if len(buckets) == 0 {
		sum.Note = fmt.Sprintf("s3enum: 0 existing bucket(s) for base %q (%d wordlist terms) - us-east-1 buckets are indistinguishable from non-existent ones (upstream limitation)", base, len(s3enumWords))
	} else {
		sum.Note = fmt.Sprintf("s3enum: %d existing bucket candidate(s) for base %q - candidates for s3scanner, not findings", len(buckets), base)
	}
	if err := writeReconSummary(outDir, "s3enum.json", sum); err != nil {
		return buckets, discovery.ToolStatus{Tool: "s3enum", Found: true, Ran: true,
			Note: "s3enum: cannot write s3enum.json: " + err.Error()}
	}
	return buckets, discovery.ToolStatus{Tool: "s3enum", Found: true, Ran: true, Note: sum.Note}
}

// bytesTrim is strings.TrimSpace over bytes (avoids importing
// bytes for one call).
func bytesTrim(b []byte) []byte {
	return []byte(strings.TrimSpace(string(b)))
}

// CloudEnumNames reads the bucket/resource names back out of a
// cloud-enum.json written by cred-lane RunCloudEnum (which
// returns only a ToolStatus). Missing or unreadable file yields
// nil — the s3scanner chain then runs on s3enum names alone.
// This is a read of SHIKARI's own summary, never a re-run.
func CloudEnumNames(outDir string) []string {
	data, err := os.ReadFile(filepath.Join(outDir, "cloud-enum.json"))
	if err != nil {
		return nil
	}
	var sum CloudEnumSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		return nil
	}
	return sum.Names
}

// ---------------------------------------------------------------- theharvester

// HarvesterSummary is theharvester.json: crtsh subdomains for
// the target. Emails are COUNTED ONLY (never stored — PII);
// IPs are public infra data and are stored capped.
type HarvesterSummary struct {
	Tool       string   `json:"tool"`
	Found      bool     `json:"found"`
	Ran        bool     `json:"ran"`
	Note       string   `json:"note,omitempty"`
	Target     string   `json:"target"`
	Source     string   `json:"source"`
	Hosts      []string `json:"hosts"`
	InScope    int      `json:"in_scope_count"`
	OutOfScope int      `json:"out_of_scope_count"`
	Emails     int      `json:"emails_count"`
	IPs        []string `json:"ips,omitempty"`
	// phase374 union verify: hosts merge via MergeOSINTSubdomains
	// in main (source=theharvester); crtsh-only is degraded, capped flag.
	Capped     bool   `json:"capped,omitempty"`
	TotalHosts int    `json:"total_hosts,omitempty"`
	UnionNote  string `json:"union_note,omitempty"`
	Generated  string `json:"generated"`
}

// harvesterArgv builds the theHarvester argv: -d <target>
// -b crtsh -l 500 -f <base>. crtsh is the keyless CT source —
// the ONLY source wired (the pre-flight row for theharvester
// is Tier B "default -b crtsh only"; Shodan/Hunter sources
// would duplicate RunShodan and need keys SHIKARI never
// injects here). -f writes <base>.json + <base>.xml; stdout
// is the fallback parse source.
func harvesterArgv(lt linuxTool, target, base string) []string {
	return []string{"-d", target, "-b", "crtsh", "-l", "500", "-f", lt.path(base)}
}

// parseHarvesterJSON parses a theHarvester -f JSON report
// (top-level object; hosts/hostnames/subdomains arrays).
// Unknown shapes yield nothing rather than a guess.
func parseHarvesterJSON(data []byte) (hosts []string, emails int, ips []string) {
	var doc map[string]json.RawMessage
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, 0, nil
	}
	var strs []string
	for _, key := range []string{"hosts", "hostnames", "subdomains"} {
		if raw, ok := doc[key]; ok {
			var arr []string
			if err := json.Unmarshal(raw, &arr); err == nil {
				strs = append(strs, arr...)
			}
		}
	}
	seen := map[string]bool{}
	for _, h := range strs {
		h = strings.TrimPrefix(strings.ToLower(strings.TrimSpace(strings.TrimSuffix(h, "."))), "*.")
		// Batch05: real theHarvester JSON hosts are "host:ip";
		// keeping the suffix broke scope-flagging and merging.
		if i := strings.LastIndex(h, ":"); i > 0 && net.ParseIP(h[i+1:]) != nil {
			h = h[:i]
		}
		if h != "" && !seen[h] {
			seen[h] = true
			hosts = append(hosts, h)
		}
	}
	if raw, ok := doc["emails"]; ok {
		var arr []string
		if err := json.Unmarshal(raw, &arr); err == nil {
			emails = len(arr)
		}
	}
	if raw, ok := doc["ips"]; ok {
		var arr []string
		if err := json.Unmarshal(raw, &arr); err == nil {
			for _, ip := range arr {
				if net.ParseIP(strings.TrimSpace(ip)) != nil {
					ips = append(ips, strings.TrimSpace(ip))
				}
			}
		}
	}
	sort.Strings(hosts)
	return hosts, emails, ips
}

// parseHarvesterStdout parses theHarvester stdout: target-
// suffixed hostnames anywhere in the output, email-looking
// tokens counted (never stored), IPv4 tokens stored capped.
// The "Hosts found" section is the usual source, but the
// extractor is section-agnostic — a version that prints the
// hosts elsewhere still parses.
func parseHarvesterStdout(out []byte, target string) (hosts []string, emails int, ips []string) {
	text := string(out)
	hosts = extractTargetHosts(text, target)
	emailRe := regexp.MustCompile(`(?i)[a-z0-9._%+-]+@[a-z0-9.-]+\.[a-z]{2,}`)
	seenMail := map[string]bool{}
	for _, m := range emailRe.FindAllString(text, -1) {
		m = strings.ToLower(m)
		if !seenMail[m] {
			seenMail[m] = true
			emails++
		}
	}
	ips = extractIPv4(text)
	if len(ips) > maxHarvesterIPs {
		ips = ips[:maxHarvesterIPs]
	}
	return hosts, emails, ips
}

// RunTheHarvester runs theHarvester -b crtsh for the scope
// target and returns the subdomain list plus the status.
// SUBDOMAIN MODULES ONLY: crtsh (Certificate Transparency,
// keyless, passive). No -r (resolve), no -n (DNS lookup), no
// --dns-brute, no keyed sources — the run sends no traffic to
// the target at all. An IP target has no CT query and skips.
func RunTheHarvester(s *core.Scope, outDir string, strat *strategy.Strategy) ([]string, discovery.ToolStatus) {
	sum := HarvesterSummary{Tool: "theharvester", Source: "crtsh", Generated: time.Now().UTC().Format(time.RFC3339)}
	fail := func(note string) ([]string, discovery.ToolStatus) {
		sum.Note = note
		_ = writeReconSummary(outDir, "theharvester.json", sum)
		return nil, discovery.ToolStatus{Tool: "theharvester", Found: false, Ran: false, Note: note}
	}
	if s == nil || strings.TrimSpace(s.Target) == "" {
		return fail("theharvester: no scope target")
	}
	if net.ParseIP(strings.TrimSpace(s.Target)) != nil {
		return fail("theharvester: IP target - the crtsh source needs a domain")
	}
	lt, skip := resolveLinuxTool("theHarvester", "theharvester")
	if skip != "" {
		return fail("theharvester: " + skip)
	}
	tmp, err := os.CreateTemp("", "shikari-harvester-*")
	if err != nil {
		return fail("theharvester: cannot make report file: " + err.Error())
	}
	base := tmp.Name()
	_ = tmp.Close()
	_ = os.Remove(base)
	defer os.Remove(base + ".json")
	defer os.Remove(base + ".xml")
	defer os.Remove(base + ".jsonl") // primary format; contains finding values (phase374)
	argv := harvesterArgv(lt, s.Target, base)
	out, _, timedOut, runErr := runResolvedToolStrat(lt, harvesterTimeout, -1, strat, argv...)
	if timedOut {
		return fail(fmt.Sprintf("theharvester timed out after %s on %s", harvesterTimeout, s.Target))
	}
	// -f JSON is the parse source when the tool wrote it;
	// stdout is the fallback (a build that ignores -f still
	// yields parseable hosts). A run error with parseable
	// output is still a run; only no-output + error fails.
	var hosts []string
	var emails int
	var ips []string
	if data, rerr := os.ReadFile(base + ".json"); rerr == nil && len(data) > 0 {
		hosts, emails, ips = parseHarvesterJSON(data)
	}
	if len(hosts) == 0 {
		hosts, emails, ips = parseHarvesterStdout(out, s.Target)
	}
	if runErr != nil && len(hosts) == 0 && len(bytesTrim(out)) == 0 {
		return fail(fmt.Sprintf("theharvester failed on %s: %v", s.Target, runErr))
	}
	sum.TotalHosts = len(hosts)
	if len(hosts) > maxHarvesterHosts {
		sum.Capped = true
		hosts = hosts[:maxHarvesterHosts]
	}
	sum.UnionNote = "crtsh-only keyless source (degraded union - other passive sources run in the subdomain chain); in-scope hosts merge into inventory, out-of-scope recorded only"
	inScope, outOfScope := scopeFlag(s, hosts)
	sum.Found, sum.Ran = true, true
	sum.Target = s.Target
	sum.Hosts = hosts
	sum.InScope, sum.OutOfScope = len(inScope), len(outOfScope)
	sum.Emails = emails
	sum.IPs = ips
	if len(hosts) == 0 {
		sum.Note = fmt.Sprintf("theharvester (crtsh): 0 subdomain(s) for %s", s.Target)
	} else {
		sum.Note = fmt.Sprintf("theharvester (crtsh): %d subdomain(s) for %s (%d in scope, %d out of scope - out-of-scope names are recorded only, never probed or merged; %d email(s) counted, never stored)",
			len(hosts), s.Target, sum.InScope, sum.OutOfScope, emails)
	}
	if err := writeReconSummary(outDir, "theharvester.json", sum); err != nil {
		return hosts, discovery.ToolStatus{Tool: "theharvester", Found: true, Ran: true,
			Note: "theharvester: cannot write theharvester.json: " + err.Error()}
	}
	return hosts, discovery.ToolStatus{Tool: "theharvester", Found: true, Ran: true, Note: sum.Note}
}

// ---------------------------------------------------------------- recon-ng

// ---------------------------------------------------------------- spiderfoot

// ---------------------------------------------------------------- metagoofil

// ---------------------------------------------------------------- goofile
