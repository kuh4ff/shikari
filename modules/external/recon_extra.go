// Recon runners, Batch 7 (tools lane, 2026-11-27): whois, dig,
// openssl-conditional — the three census-deep pipeline
// candidates (VERDICT.md §4, §6 point 4; backlog 26 -> 29).
// All three are Linux-only (apt method in the catalog: whois,
// dnsutils, openssl) and discovery-phase, read-only, and all
// three reuse the Batch 4 WSL layer from this same package
// (resolveLinuxTool / runResolvedTool / linuxTool in
// webscan.go) — no WSL code is duplicated here. That reuse is
// WHY these runners live in package external instead of
// package discovery: external already imports discovery, so
// discovery importing the WSL layer back would be an import
// cycle. The dig CNAME merge still goes through discovery's
// addURL, via the small exported bridge in
// discovery/recon_extra.go (MergeDigCNAMEs / DigHosts /
// SubdomainInScope). Dependency: Batch 4 must be applied first
// (apply order 1->2->3->4->5->6->7).
//
// pipelines.json has NO argv for any of the three (name /
// category / binary / method / source only — verified
// 2026-11-27 in shikari-mod/tools/pipelines.json), so every
// argv below is taken from the tools' own documentation, not
// from the pipeline file, and each runner's drift note says
// so. pipelines.json is left UNCHANGED (lane convention: drift
// reference).
//
//   - whois: `whois <domain>` — one run per in-scope root
//     domain in discover. Registration context only (registrar
//     / created / expires / nameservers); NO candidates.
//     Output format varies by registrar, so the parser is
//     defensive: missing fields stay empty, the raw text is
//     kept (redacted + capped), and a parse miss never fails
//     the run. (manpages / IANA record shape verified from
//     public whois output 2026-11-27: "Registrar:",
//     "Creation Date:", "Registry Expiry Date:",
//     "Registrar Registration Expiration Date:",
//     "Name Server:".)
//   - dig: `dig +short <host> A <host> AAAA <host> CNAME
//     <host> TXT` — ONE invocation per host for all four types
//     (the BIND 9 man page: "The BIND 9 implementation of dig
//     supports specifying multiple queries on the command
//     line"; `dig +short example.com A example.com AAAA
//     example.com MX` is the documented shape). One call per
//     type would be 4 WSL spawns per host; the single call
//     classifies +short lines by shape instead (IP -> A/AAAA,
//     quoted -> TXT, bare hostname -> CNAME). Records go into
//     dig.json + the inventory (CNAME merge via addURL); NO
//     findings. Hosts are the Live in-scope names from
//     RunSubdomains, capped at 50.
//   - openssl: `openssl s_client -connect <host> -servername
//     <host> -showcerts` with stdin closed (</dev/null —
//     without it s_client waits for input and appears to hang;
//     exec.Cmd's nil Stdin is /dev/null, so no shell redirect
//     is needed). The PEM chain on stdout is parsed with Go's
//     crypto/x509 — no second openssl invocation and no shell
//     pipe across the WSL boundary; openssl fetches, Go reads
//     the dates. CONDITIONAL and LOW priority: testssl +
//     sslscan (Batch 4) already cover this, so openssl runs
//     ONLY when BOTH are unavailable (see
//     opensslFallbackDecision). Expiry <30 days -> a Low
//     candidate (module tools_openssl); validate re-checks the
//     expiry with a fresh s_client run
//     (ReconfirmOpenSSLExpiry). Never a High, never auto-filed.
//
// Safety rules (same as Batch 4/5): scope-filter every host
// before a binary sees it; input first, binary second (the
// Batch 3 most-specific-reason rule); Found follows the Batch
// 5 precedent (true when the binary exists but a prerequisite
// is missing, false only when the binary itself is absent);
// WSL-missing warns "install WSL or Linux", never fails the
// run; every run uses a context timeout (read BEFORE cancel()
// — runResolvedTool owns that trap); ToolStart/ToolDone come
// from runResolvedTool.
package external

import (
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strconv"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/strategy"
	"shikari/discovery"
)

// Timeouts per run, with justification.
//   - whois 60s/domain: one query follows the registry ->
//     registrar referral across whois servers (port 43); a
//     slow registrar answers in seconds, 60s bounds a hung
//     referral chain. One domain per discover, so the bound
//     is the whole whois cost.
//   - dig 15s/host: the system resolver answers in
//     milliseconds; 15s bounds a dead resolver (dig's own
//     default retry is 5s per try). 50 hosts worst-case is
//     ~12 minutes only if EVERY host hangs — seconds typical.
//   - openssl 30s/host: one TLS handshake + cert fetch;
//     30s absorbs a slow handshake set. 2 hosts, so the
//     bound is 60s for the whole fallback.
const (
	whoisTimeout   = 60 * time.Second
	digTimeout     = 15 * time.Second
	opensslTimeout = 30 * time.Second
)

// Caps. Stored lists are capped so a huge result cannot bloat
// a summary file; Counts always reflect the full total.
//   - dig 50 hosts: Live in-scope names only (see DigHosts);
//     a larger enum's tail is DNS trivia, not recon signal.
//   - openssl 2 hosts: the same fast-pass cap as sslscan
//     (Batch 4) — the fallback covers the same slot, not a
//     wider one.
//   - whois has no host cap to set: one run per in-scope root
//     domain, and a run has exactly one target.
//   - openssl expiry 30 days: the standard renewal-warning
//     horizon (certbot's own -checkend 2592000 = 30 days).
const (
	maxDigHosts        = 50
	maxOpenSSLHosts    = 2
	opensslExpiryDays  = 30
	maxWhoisRawChars   = 4000
	maxDigStoredPerTyp = 100
)

// testsslBinaries is Batch 4's binary-name list
// (modules/external/webscan.go), reused here for the
// fallback gate — NOT redeclared: the Kali package installs
// /usr/bin/testssl.sh and the bare `testssl` name is not
// guaranteed on every install. The gate must try both names,
// exactly the way RunTestSSL resolves them — checking only
// "testssl" would run the fallback on a host where testssl.sh
// is installed and covering the slot.

// ---------------------------------------------------------------- whois

// WhoisRecord is one domain's registration context. Dates are
// kept as the raw strings whois printed: formats vary by
// registrar ("1995-08-14T04:00:00Z", "14-aug-1995",
// "1995.08.14") and whois is context only — no candidate
// depends on parsing a date, so no date parser is invented.
// Raw is the full record, redacted (core.Redact masks emails
// and secret-looking strings — some records still carry
// registrant contact emails) and capped.
type WhoisRecord struct {
	Domain      string   `json:"domain"`
	Org         string   `json:"org,omitempty"`
	Registrar   string   `json:"registrar,omitempty"`
	Created     string   `json:"created,omitempty"`
	Expires     string   `json:"expires,omitempty"`
	NameServers []string `json:"name_servers,omitempty"`
	Raw         string   `json:"raw,omitempty"`
}

// WhoisSummary is discovery/whois.json.
type WhoisSummary struct {
	Tool      string        `json:"tool"`
	Found     bool          `json:"found"`
	Ran       bool          `json:"ran"`
	Note      string        `json:"note"`
	Generated string        `json:"generated"`
	Domains   []WhoisRecord `json:"domains,omitempty"`
}

// whoisCreatedKeys / whoisExpiresKeys are the field names the
// parser accepts, in first-match order. The registry section
// and the registrar section of one record repeat the same
// fields under different names ("Creation Date" vs "Created
// On", "Registry Expiry Date" vs "Registrar Registration
// Expiration Date"); first-wins keeps the registry's values,
// which are the authoritative ones, and the raw text is kept
// anyway so a missed alias is visible, not hidden.
var (
	whoisCreatedKeys = []string{"creation date", "created on", "created", "registration date", "registered on"}
	whoisExpiresKeys = []string{"registry expiry date", "registrar registration expiration date", "expiry date", "expiration date", "expire date", "paid-till"}
)

// parseWhois parses `whois <domain>` text output into a
// WhoisRecord. The format varies by registrar — there is no
// fixed schema — so the parser is defensive by design: it
// matches "Key: value" lines case-insensitively, takes the
// first value for each single field, collects every "Name
// Server:" line (deduped, lowercased, trailing dot stripped),
// and never errors. A record with no recognised fields still
// returns a record with the raw text — a parse miss is a thin
// record, never a failed run. Contact fields (registrant /
// admin / tech emails, phones, addresses) are deliberately NOT
// parsed: they are third-party personal data and a fingerprint
// summary must never store them (the Batch 4 whatweb "Email"
// plugin precedent). core.Redact on Raw is the second layer.
func parseWhois(data []byte) WhoisRecord {
	rec := WhoisRecord{}
	seenNS := map[string]bool{}
	setFirst := func(dst *string, v string) {
		if *dst == "" && strings.TrimSpace(v) != "" {
			*dst = strings.TrimSpace(v)
		}
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "%") || strings.HasPrefix(line, "#") {
			continue
		}
		i := strings.Index(line, ":")
		if i <= 0 {
			continue
		}
		key := strings.ToLower(strings.TrimSpace(line[:i]))
		val := strings.TrimSpace(line[i+1:])
		if val == "" {
			continue
		}
		switch key {
		case "domain name":
			setFirst(&rec.Domain, val)
		case "registrant organization", "orgname", "organisation",
			"organization", "registrant org":
			// NEXT138: org field hi org.terms-known producer
			// hai (parseWhoisLines wala hi key set). Org naam
			// hai, contact PII nahi -- email/phone/address
			// ab bhi parse nahi hote.
			setFirst(&rec.Org, val)
		case "registrar":
			setFirst(&rec.Registrar, val)
		case "name server", "nameserver", "nserver":
			ns := strings.ToLower(strings.TrimSuffix(val, "."))
			if ns != "" && !seenNS[ns] {
				seenNS[ns] = true
				rec.NameServers = append(rec.NameServers, ns)
			}
		default:
			for _, k := range whoisCreatedKeys {
				if key == k {
					setFirst(&rec.Created, val)
				}
			}
			for _, k := range whoisExpiresKeys {
				if key == k {
					setFirst(&rec.Expires, val)
				}
			}
		}
	}
	sort.Strings(rec.NameServers)
	raw := core.Redact(string(data))
	if len(raw) > maxWhoisRawChars {
		raw = raw[:maxWhoisRawChars] + "\n... [truncated]"
	}
	rec.Raw = raw
	return rec
}

// whoisDomains returns the root domains whois may query: the
// scope target's registrable domain, and nothing else — a run
// has exactly one target, and its registration is the context.
// The target is reduced to its registrable domain first:
// registries refuse a `www.` (or deeper subdomain) name —
// `whois www.hostinger.com` is a VeriSign refusal (exit 1),
// while `whois hostinger.com` records the domain (tui-blank
// diagnosis §6b, 2026-11-28) — so the www. label is stripped
// and the eTLD+1 is taken. The derivation is best-effort
// without a public-suffix list (registrableDomain): the last
// two labels win, except for a small built-in set of known
// two-label public suffixes, where the last three win. An IP
// target has no registration record to ask for (whois on an IP
// returns allocation data, not domain context, and is out of
// this runner's scope) and a single-label target (e.g.
// "localhost") has no public record either; both skip with a
// reason instead of querying.
func whoisDomains(s *core.Scope) []string {
	if s == nil {
		return nil
	}
	t := strings.ToLower(strings.TrimSpace(s.Target))
	if t != "" && net.ParseIP(t) == nil && strings.Contains(t, ".") {
		return []string{registrableDomain(t)}
	}
	// NEXT138: IP target par bhi, jab operator ne
	// scope-configured whois_server diya ho, named in_scope
	// domains ka record usi server se manga ja sakta hai
	// (twin lab). Bina configured server ke public registry
	// ko lab naam leak nahi hoga -- purana NA waisa hi.
	if strings.TrimSpace(s.WhoisServer) == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, h := range s.InScope {
		h = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(h, ".")))
		if h == "" || net.ParseIP(h) != nil || !strings.Contains(h, ".") {
			continue
		}
		// admin.127.0.0.1: numeric TLD, registry naam nahi.
		last := h[strings.LastIndex(h, ".")+1:]
		numeric := last != ""
		for _, c := range last {
			if c < '0' || c > '9' {
				numeric = false
			}
		}
		if numeric {
			continue
		}
		d := registrableDomain(h)
		if !seen[d] {
			seen[d] = true
			out = append(out, d)
		}
	}
	return out
}

// whoisArgv builds the whois argv honouring the
// scope-configured server (NEXT138): -h host [-p port]
// domain. No configured server = plain `whois domain`
// (system referral chain, purana behaviour).
func whoisArgv(binary string, s *core.Scope, domain string) []string {
	argv := []string{binary}
	if s != nil && strings.TrimSpace(s.WhoisServer) != "" {
		if host, port, err := core.ParseWhoisServer(s.WhoisServer); err == nil {
			argv = append(argv, "-h", host)
			if port != "" {
				argv = append(argv, "-p", port)
			}
		}
	}
	return append(argv, domain)
}

// registrableDomain reduces host to its registrable domain: a
// leading www. label is dropped, then the eTLD+1 is taken.
// Without a public-suffix list this is best-effort: the last
// two labels win unless they form a known two-label public
// suffix (twoLabelSuffixes), in which case the last three
// labels win. A host with two or fewer labels is returned
// as-is.
func registrableDomain(host string) string {
	host = strings.TrimPrefix(host, "www.")
	labels := strings.Split(host, ".")
	if len(labels) <= 2 {
		return host
	}
	if twoLabelSuffixes[labels[len(labels)-2]+"."+labels[len(labels)-1]] {
		return strings.Join(labels[len(labels)-3:], ".")
	}
	return strings.Join(labels[len(labels)-2:], ".")
}

// twoLabelSuffixes is the small built-in set of public suffixes
// that themselves have two labels. Without a public-suffix list
// these are the common cases; anything not listed falls back to
// last-two-labels (correct for single-label TLDs, which cover
// the usual in-scope targets).
var twoLabelSuffixes = map[string]bool{
	"co.uk": true, "org.uk": true, "ac.uk": true, "gov.uk": true,
	"com.au": true, "net.au": true, "org.au": true,
	"co.nz": true, "org.nz": true,
	"com.br": true, "com.cn": true, "com.tw": true,
	"co.jp": true, "co.kr": true, "co.in": true, "co.za": true,
	"com.mx": true, "com.ar": true, "com.pl": true,
}

// runWhoisDomain runs `whois <domain>` once and returns the
// parsed record. whois exits 0 even for an unregistered
// domain ("No match for ..."), so a run with no recognised
// fields is still a successful run — the record carries the
// raw text and the caller says so in the note.
func runWhoisDomain(lt linuxTool, s *core.Scope, domain string, strat *strategy.Strategy) (WhoisRecord, error) {
	argv := whoisArgv("whois", s, domain)
	out, _, timedOut, runErr := runResolvedToolStrat(lt, whoisTimeout, -1, strat, argv[1:]...)
	if timedOut {
		return WhoisRecord{}, fmt.Errorf("whois timed out after %s on %s", whoisTimeout, domain)
	}
	if runErr != nil {
		return WhoisRecord{}, fmt.Errorf("whois failed on %s: %v", domain, runErr)
	}
	rec := parseWhois(out)
	if rec.Domain == "" {
		rec.Domain = domain
	}
	return rec, nil
}

// RunWhois records the registration context of the in-scope
// root domain (`whois <domain>`) and writes whois.json under
// outDir (the discovery dir). Context only — no candidate is
// ever created from a whois match. Check order is input
// first, binary second (the Batch 3 most-specific-reason
// rule): an IP target reports "IP target", not "not
// installed". Found follows the Batch 5 precedent: resolved
// first, true when the binary exists even if the input check
// then skips.
func RunWhois(s *core.Scope, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	_, whoisSkip := resolveLinuxTool("whois")
	found := whoisSkip == ""
	// resolveLinuxTool's skip string is only computed when
	// needed below; Found is the binary-presence answer.
	sum := WhoisSummary{Tool: "whois", Found: found, Generated: time.Now().UTC().Format(time.RFC3339)}
	fail := func(note string) discovery.ToolStatus {
		sum.Note = note
		_ = writeReconSummary(outDir, "whois.json", sum)
		return discovery.ToolStatus{Tool: "whois", Found: found, Ran: false, Note: note}
	}
	domains := whoisDomains(s)
	if len(domains) == 0 {
		return fail("whois: no in-scope root domain to query (IP or single-label target — no registration record to ask for)")
	}
	lt, skip := resolveLinuxTool("whois")
	if skip != "" {
		return fail("whois: " + skip)
	}
	var failures []string
	for _, d := range domains {
		rec, err := runWhoisDomain(lt, s, d, strat)
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		sum.Domains = append(sum.Domains, rec)
	}
	if len(sum.Domains) == 0 {
		return fail("whois: every domain failed: " + strings.Join(failures, "; "))
	}
	sum.Ran = true
	thin := 0
	for _, r := range sum.Domains {
		if r.Registrar == "" && r.Created == "" && r.Expires == "" {
			thin++
		}
	}
	sum.Note = fmt.Sprintf("whois: %d domain(s) recorded", len(sum.Domains))
	if thin > 0 {
		sum.Note += fmt.Sprintf(" (%d with no recognised registrar/date fields — raw text kept in whois.json)", thin)
	}
	if len(failures) > 0 {
		sum.Note += "; failed: " + strings.Join(failures, "; ")
	}
	if err := writeReconSummary(outDir, "whois.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "whois", Found: true, Ran: true,
			Note: "whois: cannot write whois.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "whois", Found: true, Ran: true, Note: sum.Note}
}

// ------------------------------------------------------------------ dig

// DigRecords is one host's +short answers, classified by line
// shape (see parseDigShort). A record type with no answer is
// an empty list — NXDOMAIN / NODATA is a legitimate answer,
// not an error.
type DigRecords struct {
	A     []string `json:"a,omitempty"`
	AAAA  []string `json:"aaaa,omitempty"`
	CNAME []string `json:"cname,omitempty"`
	TXT   []string `json:"txt,omitempty"`
}

// DigHostResult is one host's dig run in dig.json.
type DigHostResult struct {
	Host    string     `json:"host"`
	Records DigRecords `json:"records"`
	Error   string     `json:"error,omitempty"`
}

// DigSummary is discovery/dig.json.
type DigSummary struct {
	Tool      string          `json:"tool"`
	Found     bool            `json:"found"`
	Ran       bool            `json:"ran"`
	Note      string          `json:"note"`
	Generated string          `json:"generated"`
	Hosts     []DigHostResult `json:"hosts,omitempty"`
	CNAMEs    []string        `json:"cnames,omitempty"`
	Capped    bool            `json:"capped,omitempty"`
}

// parseDigShort parses `dig +short` output: one answer per
// line, with the record type NOT labelled (that is the cost of
// the single-invocation form — +short prints only the data).
// Lines are classified by shape, in this order:
//   - quoted ("...") -> TXT. A TXT answer can be several
//     quoted strings; the quotes are stripped per segment
//     and the segments joined with a space.
//   - a parseable IP -> A (no colon) or AAAA (colon).
//   - a bare hostname (letters/digits/hyphen/dot, no spaces,
//     no semicolons) -> CNAME target (trailing dot stripped,
//     lowercased). This covers both a direct CNAME answer and
//     the CNAME hop an A/AAAA answer prints first when the
//     host is an alias — either way the name IS a CNAME target
//     for this host.
//   - anything else (banner junk, a comment, a line with
//     spaces) is dropped, never guessed.
//
// Lines are deduped first-seen per type. An empty input
// parses as zero records, not an error.
func parseDigShort(data []byte) DigRecords {
	var rec DigRecords
	seen := map[string]map[string]bool{"a": {}, "aaaa": {}, "cname": {}, "txt": {}}
	add := func(kind, v string) {
		if v == "" || seen[kind][v] {
			return
		}
		seen[kind][v] = true
		switch kind {
		case "a":
			rec.A = append(rec.A, v)
		case "aaaa":
			rec.AAAA = append(rec.AAAA, v)
		case "cname":
			rec.CNAME = append(rec.CNAME, v)
		case "txt":
			rec.TXT = append(rec.TXT, v)
		}
	}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, ";;") {
			continue
		}
		if strings.HasPrefix(line, "\"") {
			// TXT: one or more quoted segments.
			var parts []string
			rest := line
			for len(rest) > 0 {
				rest = strings.TrimSpace(rest)
				if rest == "" || rest[0] != '"' {
					break
				}
				end := 1
				for end < len(rest) && rest[end] != '"' {
					end++
				}
				if end >= len(rest) {
					break
				}
				if unq, err := strconv.Unquote(rest[:end+1]); err == nil {
					parts = append(parts, unq)
				} else {
					parts = append(parts, strings.Trim(rest[:end+1], "\""))
				}
				rest = rest[end+1:]
			}
			if len(parts) > 0 {
				add("txt", strings.Join(parts, " "))
			}
			continue
		}
		if strings.ContainsAny(line, " \t;") {
			continue
		}
		if ip := net.ParseIP(line); ip != nil {
			if strings.Contains(line, ":") {
				add("aaaa", line)
			} else {
				add("a", line)
			}
			continue
		}
		host := strings.ToLower(strings.TrimSuffix(line, "."))
		if host == "" || len(host) > 253 {
			continue
		}
		ok := true
		for _, r := range host {
			if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
				ok = false
				break
			}
		}
		if ok {
			add("cname", host)
		}
	}
	return rec
}

// runDigHost runs `dig +short <host> A <host> AAAA <host>
// CNAME <host> TXT` once — one invocation for all four types
// (see the file header for why, and the BIND 9 multiple-query
// rule). A non-zero dig exit (dead resolver, timeout) is an
// error for this host only; the caller records it and moves
// on. An exit-0 run with no answers is NOT an error:
// NXDOMAIN / NODATA is a legitimate answer.
func runDigHost(lt linuxTool, host string, strat *strategy.Strategy) (DigRecords, error) {
	out, _, timedOut, runErr := runResolvedToolStrat(lt, digTimeout, -1, strat,
		"+short", host, "A", host, "AAAA", host, "CNAME", host, "TXT")
	if timedOut {
		return DigRecords{}, fmt.Errorf("dig timed out after %s on %s", digTimeout, host)
	}
	if runErr != nil {
		return DigRecords{}, fmt.Errorf("dig failed on %s: %v", host, runErr)
	}
	return parseDigShort(out), nil
}

// RunDig records DNS answers for the Live in-scope hosts
// RunSubdomains produced (`dig +short <host> A/AAAA/CNAME/
// TXT`, one invocation per host) and writes dig.json under
// outDir (the discovery dir). Records go into the inventory
// only through the CNAME merge — the returned CNAME targets
// are scope-filtered, deduped and sorted; main.go merges them
// via discovery.MergeDigCNAMEs after RunEndpoints assembles
// the inventory. NO findings are ever created from DNS
// records. Check order is input first, binary second (Batch
// 3 rule); Found follows the Batch 5 precedent.
func RunDig(s *core.Scope, results []discovery.SubdomainResult, outDir string, strat *strategy.Strategy) ([]string, discovery.ToolStatus) {
	_, digSkip := resolveLinuxTool("dig")
	found := digSkip == ""
	sum := DigSummary{Tool: "dig", Found: found, Generated: time.Now().UTC().Format(time.RFC3339)}
	fail := func(note string) ([]string, discovery.ToolStatus) {
		sum.Note = note
		_ = writeReconSummary(outDir, "dig.json", sum)
		return nil, discovery.ToolStatus{Tool: "dig", Found: found, Ran: false, Note: note}
	}
	if s == nil || net.ParseIP(s.Target) != nil {
		return fail("dig: IP target - no hostnames to resolve (dig queries names, not addresses)")
	}
	hosts := discovery.DigHosts(s, results, maxDigHosts)
	capped := len(hosts) == maxDigHosts
	if len(hosts) == 0 {
		return fail("dig: no in-scope live hosts to query")
	}
	lt, skip := resolveLinuxTool("dig")
	if skip != "" {
		// The summary still names the input: a skip must show
		// WHAT was not queried, so the scope filter is
		// auditable without the binary.
		sum.Hosts = make([]DigHostResult, 0, len(hosts))
		for _, h := range hosts {
			sum.Hosts = append(sum.Hosts, DigHostResult{Host: h})
		}
		sum.Capped = capped
		return fail("dig: " + skip)
	}
	seenCNAME := map[string]bool{}
	var cnames []string
	answered := 0
	for _, h := range hosts {
		rec, err := runDigHost(lt, h, strat)
		hr := DigHostResult{Host: h, Records: rec}
		if err != nil {
			hr.Error = err.Error()
		} else {
			if len(rec.A)+len(rec.AAAA)+len(rec.CNAME)+len(rec.TXT) > 0 {
				answered++
			}
			for _, c := range rec.CNAME {
				if discovery.SubdomainInScope(s, c) && !seenCNAME[c] {
					seenCNAME[c] = true
					cnames = append(cnames, c)
				}
			}
		}
		sum.Hosts = append(sum.Hosts, hr)
	}
	sort.Strings(cnames)
	sum.CNAMEs = cnames
	sum.Capped = capped
	if len(sum.Hosts) == 0 {
		return fail("dig: no hosts queried")
	}
	sum.Ran = true
	sum.Note = fmt.Sprintf("dig: %d host(s) queried, %d answered, %d in-scope CNAME target(s)", len(sum.Hosts), answered, len(cnames))
	if capped {
		sum.Note += fmt.Sprintf(" (hosts capped at %d — Live in-scope names only)", maxDigHosts)
	}
	if err := writeReconSummary(outDir, "dig.json", sum); err != nil {
		return cnames, discovery.ToolStatus{Tool: "dig", Found: true, Ran: true,
			Note: "dig: cannot write dig.json: " + err.Error()}
	}
	return cnames, discovery.ToolStatus{Tool: "dig", Found: true, Ran: true, Note: sum.Note}
}

// -------------------------------------------------------------- openssl

// OpenSSLResult is one host's certificate as openssl fetched
// it. Dates are RFC3339 (parsed from the DER, not from
// s_client's text — the text date format is locale-shaped and
// must never be re-parsed). DaysLeft is whole days from the
// run to NotAfter (negative when already expired). Expiring
// is DaysLeft < opensslExpiryDays — the candidate trigger.
// VerifyReturn is s_client's "Verify return code" line
// ("18 (self-signed certificate)" etc.); it is context, not a
// verdict — a self-signed cert with 300 days left is not a
// candidate, and a trusted cert expiring tomorrow is.
type OpenSSLResult struct {
	Host         string   `json:"host"`
	Subject      string   `json:"subject,omitempty"`
	Issuer       string   `json:"issuer,omitempty"`
	NotBefore    string   `json:"not_before,omitempty"`
	NotAfter     string   `json:"not_after,omitempty"`
	DaysLeft     int      `json:"days_left"`
	ChainLength  int      `json:"chain_length"`
	SANs         []string `json:"sans,omitempty"`
	VerifyReturn string   `json:"verify_return,omitempty"`
	Expiring     bool     `json:"expiring"`
	Issues       []string `json:"issues,omitempty"`
}

// OpenSSLSummary is discovery/openssl.json.
type OpenSSLSummary struct {
	Tool      string          `json:"tool"`
	Found     bool            `json:"found"`
	Ran       bool            `json:"ran"`
	Note      string          `json:"note"`
	Generated string          `json:"generated"`
	CoveredBy string          `json:"covered_by,omitempty"`
	Hosts     []OpenSSLResult `json:"hosts,omitempty"`
	Capped    bool            `json:"capped,omitempty"`
}

// parseOpenSSLCerts extracts every PEM certificate from
// `openssl s_client` stdout and parses each with Go's x509 —
// openssl fetches, Go reads the dates (no second openssl
// invocation, no shell pipe across the WSL boundary). The
// first certificate is the leaf. It also pulls s_client's
// "Verify return code: N (...)" line when present. Zero
// certificates is an error, never 0 results — a handshake
// that yields no cert is a failed fetch, not a clean host.
func parseOpenSSLCerts(out []byte) ([]*x509.Certificate, string, error) {
	var certs []*x509.Certificate
	rest := out
	for {
		var block *pem.Block
		block, rest = pem.Decode(rest)
		if block == nil {
			break
		}
		if block.Type != "CERTIFICATE" {
			continue
		}
		cert, err := x509.ParseCertificate(block.Bytes)
		if err != nil {
			return nil, "", fmt.Errorf("openssl: unparseable certificate in s_client output: %v", err)
		}
		certs = append(certs, cert)
	}
	if len(certs) == 0 {
		return nil, "", fmt.Errorf("openssl: no certificate in s_client output (handshake failed or host sent nothing)")
	}
	verify := ""
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "Verify return code:") {
			verify = strings.TrimSpace(strings.TrimPrefix(line, "Verify return code:"))
			break
		}
	}
	return certs, verify, nil
}

// opensslCertResult turns a fetched chain into the stored
// result: the leaf's subject/issuer/dates/SANs, the chain
// length, and the expiry verdict.
func opensslCertResult(host string, certs []*x509.Certificate, verify string, s *core.Scope) OpenSSLResult {
	// Leaf = cert whose SAN/CN matches host, not blindly [0]
	// (chain order is server-controlled).
	hostname := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		hostname = h
	}
	leaf := certs[0]
	for _, c := range certs {
		if c.VerifyHostname(hostname) == nil {
			leaf = c
			break
		}
	}
	// Floor, not truncate (batch04): expired 12h ago is -1 day,
	// not 0 — truncation made expired and expiring-today equal.
	days := int(math.Floor(time.Until(leaf.NotAfter).Hours() / 24))
	r := OpenSSLResult{
		Host:         host,
		Subject:      leaf.Subject.String(),
		Issuer:       leaf.Issuer.String(),
		NotBefore:    leaf.NotBefore.UTC().Format(time.RFC3339),
		NotAfter:     leaf.NotAfter.UTC().Format(time.RFC3339),
		DaysLeft:     days,
		ChainLength:  len(certs),
		VerifyReturn: verify,
		Expiring:     days < opensslExpiryDays,
	}
	for _, san := range leaf.DNSNames {
		san = strings.ToLower(strings.TrimSuffix(san, "."))
		base := strings.TrimPrefix(san, "*.")
		// OOS SANs are never stored (tlsx rule); with no scope,
		// only the host itself is stored.
		if s != nil {
			if s.HostAllowed(base) {
				r.SANs = append(r.SANs, san)
			}
		} else if base == strings.ToLower(hostname) {
			r.SANs = append(r.SANs, san)
		}
	}
	if leaf.VerifyHostname(hostname) != nil {
		r.Issues = append(r.Issues, "san-mismatch")
	}
	if time.Now().Before(leaf.NotBefore) {
		r.Issues = append(r.Issues, "not-yet-valid")
	}
	if days < 0 {
		r.Issues = append(r.Issues, "expired")
	} else if r.Expiring {
		r.Issues = append(r.Issues, "expiring")
	}
	if verify != "" && !strings.HasPrefix(verify, "0 ") && verify != "0" {
		r.Issues = append(r.Issues, "verify-failed")
	}
	return r
}

// runOpenSSLHost runs `openssl s_client -connect <host>
// -servername <hostname> -showcerts` once and returns the
// leaf result. stdin is closed by the exec layer (nil Stdin
// is /dev/null) — without that s_client waits for input after
// the handshake and appears to hang. A non-zero s_client exit
// is NOT fatal on its own: s_client's exit code reflects the
// handshake/verify outcome, and a run that still delivered a
// certificate has its result — only a run with no PEM at all
// fails. That is why runErr is ignored when the parse
// succeeds, and named when it does not.
func runOpenSSLHost(lt linuxTool, host string, strat *strategy.Strategy, s *core.Scope) (OpenSSLResult, error) {
	hostname := host
	connect := host
	if h, _, err := net.SplitHostPort(host); err == nil {
		hostname = h
	} else {
		// Batch04 critical: s_client -connect with no port goes
		// to 4433, NOT 443 — bare https hosts always knocked on
		// the wrong port. Append :443 explicitly.
		hostname = strings.Trim(host, "[]")
		connect = host + ":443"
	}
	// -verify_hostname: s_client checks no name by default;
	// verify_return then carries hostname mismatch (62) too.
	out, _, timedOut, runErr := runResolvedToolStrat(lt, opensslTimeout, -1, strat,
		"s_client", "-connect", connect, "-servername", hostname,
		"-verify_hostname", hostname, "-showcerts")
	if timedOut {
		return OpenSSLResult{}, fmt.Errorf("openssl timed out after %s on %s", opensslTimeout, host)
	}
	certs, verify, err := parseOpenSSLCerts(out)
	if err != nil {
		if runErr != nil {
			return OpenSSLResult{}, fmt.Errorf("openssl failed on %s: %v (%v)", host, runErr, err)
		}
		return OpenSSLResult{}, fmt.Errorf("openssl failed on %s: %v", host, err)
	}
	return opensslCertResult(host, certs, verify, s), nil
}

// opensslFallbackDecision is the fallback gate, pure so the
// truth table is unit-testable without binaries: the fallback
// runs ONLY when BOTH testssl and sslscan are unavailable.
// Either skip string empty means that tool resolved (its
// resolveLinuxTool skip is "" when present). The reason names
// the covering tool so the skip line says WHY openssl stood
// down — "covered by testssl/sslscan" is the whole point of
// the conditional wiring, and a bare "skipped" would hide it.
func opensslFallbackDecision(testsslSkip, sslscanSkip string) (bool, string) {
	if testsslSkip == "" {
		return false, "covered by testssl"
	}
	if sslscanSkip == "" {
		return false, "covered by sslscan"
	}
	return true, ""
}

// opensslFallbackGate is the real gate: it resolves testssl
// (both binary names, exactly the way RunTestSSL does) and
// sslscan (exactly the way RunSSLScan does) and delegates to
// opensslFallbackDecision. Presence is checked through
// resolveLinuxTool, not tools.Resolve directly, so a WSL-only
// install counts — a native-only check would run the fallback
// on a laptop where testssl is installed in WSL and covering
// the slot.
func opensslFallbackGate() (bool, string) {
	_, testsslSkip := resolveLinuxTool(testsslBinaries...)
	_, sslscanSkip := resolveLinuxTool("sslscan")
	return opensslFallbackDecision(testsslSkip, sslscanSkip)
}

// RunOpenSSLFallback is the openssl fallback: it fetches each
// in-scope HTTPS host's certificate with `openssl s_client`
// and writes openssl.json under outDir (the discovery dir).
// It runs ONLY when BOTH testssl and sslscan are unavailable
// — when either is present the run skips with "covered by
// testssl/sslscan" and no binary is invoked. Hosts come from
// tlsHosts (Batch 4, same package: base hosts first, then
// inventory HTTPS hosts), capped at maxOpenSSLHosts — the
// fallback covers sslscan's fast-pass slot, not a wider one.
// Check order is input first, gate second, binary third:
// a no-hosts run reports "no hosts", a covered run reports
// the covering tool, and only an uncovered run can report
// "not installed". Found follows the Batch 5 precedent.
func RunOpenSSLFallback(inv discovery.Inventory, s *core.Scope, bases []string, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	_, opensslSkip := resolveLinuxTool("openssl")
	found := opensslSkip == ""
	sum := OpenSSLSummary{Tool: "openssl", Found: found, Generated: time.Now().UTC().Format(time.RFC3339)}
	fail := func(note string) discovery.ToolStatus {
		sum.Note = note
		_ = writeReconSummary(outDir, "openssl.json", sum)
		return discovery.ToolStatus{Tool: "openssl", Found: found, Ran: false, Note: note}
	}
	hosts := tlsHosts(inv, s, bases, maxOpenSSLHosts)
	if len(hosts) == 0 {
		return fail("openssl: no in-scope HTTPS hosts to check")
	}
	needed, coveredBy := opensslFallbackGate()
	if !needed {
		sum.CoveredBy = coveredBy
		return fail("openssl: skipped — " + coveredBy + " already covers certificate checks (fallback runs only when both testssl and sslscan are unavailable)")
	}
	lt, skip := resolveLinuxTool("openssl")
	if skip != "" {
		return fail("openssl: " + skip)
	}
	var failures []string
	for _, h := range hosts {
		r, err := runOpenSSLHost(lt, h, strat, s)
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		sum.Hosts = append(sum.Hosts, r)
	}
	if len(sum.Hosts) == 0 {
		return fail("openssl: every host failed: " + strings.Join(failures, "; "))
	}
	sum.Ran = true
	expiring := 0
	for _, r := range sum.Hosts {
		if r.Expiring {
			expiring++
		}
	}
	sum.Note = fmt.Sprintf("openssl: %d host(s) checked, %d cert(s) expiring within %d days (fallback — testssl/sslscan unavailable)", len(sum.Hosts), expiring, opensslExpiryDays)
	if len(failures) > 0 {
		sum.Note += "; failed hosts: " + strings.Join(failures, "; ")
	}
	if err := writeReconSummary(outDir, "openssl.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "openssl", Found: true, Ran: true,
			Note: "openssl: cannot write openssl.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "openssl", Found: true, Ran: true, Note: sum.Note}
}

// LoadOpenSSLExpiring reads discovery/openssl.json from a run
// dir (the file RunOpenSSLFallback wrote in discover) and
// returns the hosts whose certs expire within
// opensslExpiryDays. A missing or corrupt file is an error —
// cmdHunt prints it as a skip line, so a hunt over a
// pre-Batch-7 run dir visibly adds nothing instead of
// silently claiming no expiring certs. (The subjack
// LoadSubjackHits cross-phase file pattern, Batch 5.)
func LoadOpenSSLExpiring(runDir string) ([]OpenSSLResult, error) {
	data, err := os.ReadFile(filepath.Join(runDir, "discovery", "openssl.json"))
	if err != nil {
		return nil, fmt.Errorf("openssl: no discovery/openssl.json (%w) — run `shikari discover` first", err)
	}
	var sum OpenSSLSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		return nil, fmt.Errorf("openssl: discovery/openssl.json is not valid JSON: %w", err)
	}
	var out []OpenSSLResult
	for _, h := range sum.Hosts {
		// Recompute at hunt time: a stale summary must not
		// candidate a renewed cert, nor miss a now-expired one.
		if na, err := time.Parse(time.RFC3339, h.NotAfter); err == nil {
			h.DaysLeft = int(math.Floor(time.Until(na).Hours() / 24))
			h.Expiring = h.DaysLeft < opensslExpiryDays
		}
		if h.Expiring || len(h.Issues) > 0 {
			out = append(out, h)
		}
	}
	return out, nil
}

// OpenSSLCandidates converts expiring hosts into candidates:
// module tools_openssl, Severity Low, Confidence Medium.
// Low, never higher: an expiring certificate is a
// soon-to-lapse trust anchor, not an exploitable flaw — the
// hunter still has to show impact (an expired cert the target
// keeps serving, a client that still trusts it) by hand.
// OWASP A02 / CWE-295 (improper certificate validation —
// expiry is one of the checks validation performs) is the
// honest bucket for the class; no narrower expiry CWE exists.
// The proof carries the host + expiry date + days-left at
// hunt time so validate's re-check has the baseline to compare
// against, and says (candidate) in the title AND the proof so
// the row is never stored or shown as a confirmed finding.
func OpenSSLCandidates(expiring []OpenSSLResult, start int) []core.Candidate {
	var cands []core.Candidate
	for i, h := range expiring {
		title := fmt.Sprintf("openssl: TLS certificate for %s expires %s (%d day(s) left) (candidate)", h.Host, h.NotAfter, h.DaysLeft)
		if len(h.Issues) > 0 && !h.Expiring {
			title = fmt.Sprintf("openssl: TLS certificate issue %s for %s (candidate)", strings.Join(h.Issues, ","), h.Host)
		}
		if h.DaysLeft < 0 {
			title = fmt.Sprintf("openssl: TLS certificate for %s EXPIRED %s (%d day(s) ago) (candidate)", h.Host, h.NotAfter, -h.DaysLeft)
		}
		if len(title) > 120 {
			title = title[:117] + "..."
		}
		proof := fmt.Sprintf("openssl s_client host=%s not_after=%s days_left=%d chain=%d", h.Host, h.NotAfter, h.DaysLeft, h.ChainLength)
		if h.VerifyReturn != "" {
			proof += " verify_return=" + h.VerifyReturn
		}
		proof += " issues=" + strings.Join(h.Issues, ",") + " (candidate — certificate issue only; validate re-checks the expiry with a fresh s_client run, and expiry alone is not an exploitable flaw)"
		cands = append(cands, core.Candidate{
			ID:         fmt.Sprintf("EV-OPENSSL-%03d", start+i+1),
			Module:     "tools_openssl",
			Title:      title,
			URL:        "https://" + h.Host,
			Severity:   "Low",
			Confidence: "Medium",
			OWASP:      "A02",
			CWE:        "CWE-295",
			Proof:      proof,
		})
	}
	return cands
}

// ReconfirmOpenSSLExpiry re-checks a tools_openssl candidate
// in cmdValidate: it re-runs s_client against the host in the
// candidate's URL and confirms ONLY if the freshly fetched
// leaf still expires within opensslExpiryDays. A renewed cert
// (expiry now beyond the horizon) rejects with the new date —
// the hunt-time expiry is stale the moment the operator
// renews, and a stale expiry must never confirm. A host that
// no longer answers TLS rejects with the fetch error, never
// confirms on the old reading. The openssl binary missing at
// validate time is a reject with the reason, not a silent pass.
func ReconfirmOpenSSLExpiry(cd core.Candidate) (bool, string) {
	u, err := url.Parse(cd.URL)
	if err != nil || u.Host == "" {
		return false, "no host in candidate URL — cannot re-check expiry"
	}
	lt, skip := resolveLinuxTool("openssl")
	if skip != "" {
		return false, "openssl: " + skip + " — cannot re-confirm expiry"
	}
	r, err := runOpenSSLHost(lt, u.Host, nil, nil)
	if err != nil {
		return false, fmt.Sprintf("openssl re-check failed on %s: %v", u.Host, err)
	}
	if r.Expiring {
		return true, fmt.Sprintf("re-check: cert for %s still expires %s (%d day(s) left)", r.Host, r.NotAfter, r.DaysLeft)
	}
	return false, fmt.Sprintf("cert for %s no longer expiring soon (now expires %s, %d day(s) left — renewed since the hunt)", r.Host, r.NotAfter, r.DaysLeft)
}
