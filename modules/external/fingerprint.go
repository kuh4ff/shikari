// Web-fingerprinting / recon runners, wire-all Phase 2 Batch 4
// (2026-11-28): cdncheck, cdnstrip, cut-cdn, cvemap, exploitdb,
// favirecon, lbd, shortscan, urlcrazy, wafme0w. All ten are
// discover-phase fingerprinters feeding the inventory /
// correlation layer. NONE of them emits a finding directly: a
// fingerprinted version with a known CVE is a correlation input,
// not a finding on its own; a WAF identity is payload-selection
// input; CDN/LB presence is scope understanding.
//
// Execution split (catalog method):
//   - Go binaries, native via tools.Resolve: cdncheck, cdnstrip,
//     cut-cdn, cvemap, favirecon, shortscan, wafme0w.
//   - apt-only (Linux), via the Batch 4 (tools lane) WSL layer
//     in webscan.go — resolveLinuxTool / runResolvedTool —
//     exactly like whatweb/testssl/sslscan/nikto/wpscan:
//     exploitdb (binary searchsploit), lbd, urlcrazy.
//
// Safety rules that apply to every runner here (INVENTORY.md
// "Exploitation shape" + Batch 4 scope-care rules — recon-only
// batch, so no --approve gates, but the scope rules are
// absolute):
//  1. Scope-guard every fetch/probe with HostAllowed before a
//     binary sees a target. Bases come from s.CrawlBases();
//     hosts from the inventory + bases, in-scope only.
//  2. cut-cdn / cdnstrip origin IPs are RECON CONTEXT, not
//     targets. An origin IP may be OUT of scope: it is
//     reported (with its in-scope verdict) and NEVER fed to a
//     prober — no naabu/nmap/port step runs on it here, even
//     though pipelines.json lists naabu/nmap as downstream.
//     The pipelines downstream is deliberately NOT wired.
//  3. urlcrazy lookalikes are CONTEXT ONLY, never targets.
//     Only lookalikes that are in-scope per scope.yaml could
//     ever feed follow-up (usually none), and this runner
//     feeds none: it records each generated domain with its
//     in-scope verdict and stops there.
//  4. exploitdb is an OFFLINE DB lookup only (searchsploit
//     --json). It NEVER runs the exploit code it finds: no
//     -m (mirror/copy) and no -x (examine) flag is ever
//     passed; the exploit Path is recorded as a reference
//     only.
//  5. favirecon fetches the in-scope favicon only (one -u
//     base per run, scope-guarded bases).
//  6. A missing binary, a missing WSL, a missing input or a
//     failed run is a skip with a reason, never a hunt
//     failure and never faked output. Check order is input
//     first, binary second (Batch 3 most-specific-reason
//     rule).
//  7. Every run uses a context timeout (read the timeout
//     BEFORE cancel() — the runRecon / runResolvedTool
//     contract) and events.Emit ToolStart/ToolDone via those
//     helpers.
//  8. No candidate is ever created here. Summaries are
//     <tool>.json under the discovery dir.
//
// DRIFT NOTES (pipelines.json vs reality, verified 2026-11-28
// against the fresh catalog + pipelines files):
//   - cdncheck: pipelines argv [-i <file> -silent -jsonl] is
//     CORRECT and flags_verified; the runner uses it verbatim.
//   - cut-cdn: pipelines argv [-i <file> -q] is CORRECT and
//     flags_verified; the runner uses it verbatim. The
//     pipelines "fallback cdnstrip" is honoured in main.go:
//     cdnstrip runs only when cut-cdn revealed 0 origins.
//   - cdnstrip: pipelines argv [-n <file>] with hosts on
//     stdin is CORRECT and flags_verified; the runner uses
//     it verbatim. -cdn (CDN IPs) is never used — only -n
//     (non-CDN IPs, i.e. origins).
//   - cvemap: pipelines argv uses -cwe-id {query}, which is a
//     CWE filter, not a product query. The correlation input
//     here is a fingerprinted PRODUCT (name from
//     whatweb.json), so the runner queries -product <name>
//     -json -o <file> -silent instead. The pipelines -cwe-id
//     form is the wrong shape for version -> CVE mapping.
//     cvemap reports CVEs per product; the runner does NOT
//     assert a version match — the correlate step must match
//     affected ranges (see RunCVEmap).
//     FIX-ROUND 2026-11-28: installed cvemap requires a PDCP
//     API key (proven live: "[FTL] Could not create runner:
//     api key cannot be empty", exit 1; -auth=false and -duc
//     do not bypass it). RunCVEmap is gated on hasPDCPKey()
//     like the cred-9 runners and the key reaches cvemap as
//     PDCP_API_KEY on the child env only (pdcpChildEnv);
//     -auth is never passed (boolean interactive prompt).
//   - exploitdb: pipelines.json has NO web-pipeline entry
//     for it (it sits in non_web_excluded as
//     "offline-analysis"); the inventory (b) classifies it
//     wireable as an offline lookup. The runner uses
//     `searchsploit --json <product>` (stdout JSON) with a
//     plain-table fallback parser. No pipelines argv exists
//     to drift from.
//   - favirecon: pipelines argv [-u <base> -silent -json]
//     is CORRECT and flags_verified, but the runner does NOT
//     use -silent: v1.1.0 fatals on -silent + -v together
//     ("incompatible flags specified: silent and verbose"),
//     and -v is required — the "hash not found" verdict (a
//     definitive unknown-hash answer) is printed on stderr
//     ONLY with -v (proven live on the laptop 2026-11-28:
//     -silent -json gives exit 0 with empty stdout AND empty
//     stderr, so the runner could not tell an unknown hash
//     from a failed fetch). The runner passes -json -v and
//     reads the verdict from stderr; stdout stays JSON-only
//     (the banner goes to stderr), so the parser is unchanged.
//   - lbd: argv is a bare DOMAIN (usage: lbd [domain], Kali
//     docs; batch02 fix — the runner used to pass the https://
//     base URL, which breaks lbd's DNS/HTTP checks, and the
//     parser searched for "load balanc" while real output says
//     "Load-balancing", so verdicts were always unknown).
//     Binary still not installed; parser fixture is the
//     documented Kali output shape.
//   - shortscan: pipelines argv [--output json <base>] is
//     CORRECT and flags_verified; the runner adds
//     --norecurse (bounds the probe — the pipelines note
//     names it) and parses the JSON object.
//   - urlcrazy: pipelines argv [<target>] is UNVERIFIED
//     (not installed, flags_verified false). The runner
//     uses the positional domain only. First laptop run
//     must confirm `urlcrazy --help` accepts a bare
//     positional domain.
//   - wafme0w: pipelines argv [-t <base> -O <file>] is
//     CORRECT and flags_verified; the runner uses it
//     verbatim (JSON output by .json extension).
package external

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/events"
	"shikari/core/strategy"
	"shikari/discovery"
	"shikari/tools"
)

// Timeouts per run, with justification.
//   - cdncheck 120s for the whole bulk run: one lightweight
//     check per host (DNS + a header fetch), 10 hosts in
//     parallel finish in seconds; 120s absorbs a slow origin.
//   - cut-cdn / cdnstrip 120s: DNS + HTTP origin checks per
//     host; same bulk shape as cdncheck.
//   - cvemap 60s per product: a read-only CVE lookup (local
//     index / NVD API round trip); 60s absorbs a slow API.
//   - exploitdb 60s per product: searchsploit is an offline
//     local-DB grep; 60s absorbs a cold DB load.
//   - favirecon 60s/base: one favicon fetch + hash per base.
//   - lbd 120s/base: DNS + HTTP probes with sleeps between
//     them by design (it pauses to compare responses).
//   - shortscan 120s/base: bounded (--norecurse) 8.3 probing.
//   - urlcrazy 120s: pure offline generation over one domain
//     (no network per variant by default); 120s absorbs the
//     full variant table.
//   - wafme0w 120s/base: a few benign probes per base.
const (
	fpCDNCheckTimeout  = 120 * time.Second
	fpCDNStripTimeout  = 120 * time.Second
	fpExploitDBTimeout = 60 * time.Second
	fpFaviReconTimeout = 60 * time.Second
	fpLBDTimeout       = 120 * time.Second
	fpShortScanTimeout = 120 * time.Second
	fpURLCrazyTimeout  = 120 * time.Second
	fpWAFMe0wTimeout   = 120 * time.Second
)

// Caps. Stored lists are capped so a huge result cannot bloat a
// summary file; Counts always reflect the full (pre-cap) total.
const (
	maxFingerprintHosts    = 100 // batch08: IPs checked per cdnstrip run (offline range check; cap 10 truncated surface)
	maxCDNCheckHosts       = 100 // batch07: cdncheck is DNS-only; cap 10 truncated live-host surface
	maxFingerprintBases    = 25  // batch08: bases per run (favirecon 1 favicon req, wafme0w baseline 1 req; cap 4 truncated live surface)
	maxLBDBases            = 2   // bases probed by lbd
	maxShortScanBases      = 2   // bases probed by shortscan
	maxFingerprintProducts = 3   // fingerprinted products queried (cvemap/exploitdb)
	maxExploitDBStored     = 20  // searchsploit rows stored per product
	maxURLCrazyStored      = 100 // lookalike domains stored (count is full)
	maxOriginsStored       = 100 // origin IPs stored (count is full)
	maxLBDStoredLines      = 40  // raw lbd output lines stored
)

// ----------------------------------------------- shared input helpers

// fpHosts returns the distinct in-scope hostnames (bare, no
// port) to feed a host-list tool: base hosts first, then
// distinct hosts from the inventory's endpoints (any scheme —
// a CDN check is not TLS-only). Out-of-scope hosts are
// dropped before any binary sees them. Capped at capN,
// first-seen order.
func fpHosts(inv discovery.Inventory, s *core.Scope, bases []string, capN int) []string {
	seen := map[string]bool{}
	var out []string
	add := func(rawurl string) {
		if len(out) >= capN {
			return
		}
		u, err := url.Parse(rawurl)
		if err != nil || u.Host == "" {
			return
		}
		host := u.Hostname()
		if host == "" || seen[host] {
			return
		}
		if !s.HostAllowed(host) {
			return
		}
		seen[host] = true
		out = append(out, host)
	}
	for _, b := range bases {
		add(b)
	}
	for _, ep := range inv.Endpoints {
		add(ep.URL)
	}
	return out
}

// fpBases returns the in-scope crawl bases (full URLs, any
// scheme — favirecon/lbd/shortscan/wafme0w probe HTTP as well
// as HTTPS), capped at capN, first-seen order.
func fpBases(s *core.Scope, bases []string, capN int) []string {
	var out []string
	for _, b := range bases {
		if len(out) >= capN {
			break
		}
		u, err := url.Parse(b)
		if err != nil || u.Scheme == "" || u.Host == "" {
			continue
		}
		if !s.HostAllowed(u.Hostname()) {
			continue
		}
		out = append(out, b)
	}
	return out
}

// fpResolveNative resolves a native Go binary through
// tools.Resolve. It returns the path or a skip note ("not
// installed - run `shikari tools install <name>`").
func fpResolveNative(name string) (string, string) {
	path, _, ok := tools.Resolve(name)
	if !ok {
		return "", fmt.Sprintf("%s not installed - run `shikari tools install %s`", name, name)
	}
	return path, ""
}

// fpAnyString renders a JSON value that may be a string, a
// bool or a number as a string: bools become "yes"/"no" so a
// cdncheck-style {cdn: true} still reads as a value.
func fpAnyString(v any) string {
	switch t := v.(type) {
	case nil:
		return ""
	case string:
		return strings.TrimSpace(t)
	case bool:
		if t {
			return "yes"
		}
		return "no"
	case float64:
		if t == float64(int64(t)) {
			return fmt.Sprintf("%d", int64(t))
		}
		return fmt.Sprintf("%v", t)
	default:
		return fmt.Sprintf("%v", v)
	}
}

// fpAnyBool reads a JSON value that may be a bool or a "yes" /
// "true" / "1" string as a bool.
func fpAnyBool(v any) bool {
	switch t := v.(type) {
	case bool:
		return t
	case string:
		switch strings.ToLower(strings.TrimSpace(t)) {
		case "yes", "true", "1", "y":
			return true
		}
	}
	return false
}

// fpAnyStringList reads a JSON value that may be a string, a
// list of strings, or absent as a string list.
func fpAnyStringList(v any) []string {
	switch t := v.(type) {
	case nil:
		return nil
	case string:
		if strings.TrimSpace(t) == "" {
			return nil
		}
		return []string{strings.TrimSpace(t)}
	case []any:
		var out []string
		for _, item := range t {
			if s := fpAnyString(item); s != "" {
				out = append(out, s)
			}
		}
		return out
	default:
		if s := fpAnyString(v); s != "" {
			return []string{s}
		}
		return nil
	}
}

// fpProduct is one fingerprinted product (name + version where
// whatweb found one) to query against the CVE / exploit DBs.
type fpProduct struct {
	Name    string `json:"name"`
	Version string `json:"version,omitempty"`
}

// fpWhatWebProducts reads discovery/whatweb.json (written by
// RunWhatWeb earlier in the same --deep run) and extracts the
// distinct fingerprinted products from its Tech entries
// ("Name[version]"). The "Title" plugin is page metadata, not
// a product, and is dropped. An absent or empty whatweb.json
// yields no products — the caller skips with a reason instead
// of querying blind.
func fpWhatWebProducts(outDir string) []fpProduct {
	data, err := os.ReadFile(filepath.Join(outDir, "whatweb.json"))
	if err != nil || len(data) == 0 {
		return nil
	}
	var sum WhatWebSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		return nil
	}
	seen := map[string]bool{}
	var out []fpProduct
	for _, r := range sum.Results {
		for _, tech := range r.Tech {
			name := tech
			version := ""
			if i := strings.Index(tech, "["); i >= 0 {
				name = strings.TrimSpace(tech[:i])
				version = strings.TrimSuffix(strings.TrimSpace(tech[i+1:]), "]")
			}
			if name == "" || strings.EqualFold(name, "Title") {
				continue
			}
			key := strings.ToLower(name)
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, fpProduct{Name: name, Version: version})
		}
	}
	return out
}

// -------------------------------------------------------------- cdncheck

// CDNCheckResult is one host's CDN verdict: whether it hides
// behind a CDN (and which, when the tool names it), whether it
// sits on a cloud, and whether a WAF was seen. Feeds the
// cut-cdn/cdnstrip decision — a "yes" here is why the origin
// step runs at all.
type CDNCheckResult struct {
	Host  string `json:"host"`
	CDN   string `json:"cdn"`
	Cloud string `json:"cloud,omitempty"`
	WAF   string `json:"waf,omitempty"`
	IP    string `json:"ip,omitempty"`
	ASN   string `json:"asn,omitempty"`
	// NEXT138: Verdict is the counted answer per host:
	// "cdn"/"waf"/"cloud" when cdncheck matched, else
	// "not-cdn-resolved" -- the host RESOLVED through the
	// scope resolver (ResolvedIP proof) and cdncheck ran
	// clean with no match. Bina resolution proof ke negative
	// kabhi nahi banta; unanswered alag rehta hai.
	Verdict    string `json:"verdict,omitempty"`
	ResolvedIP string `json:"resolved_ip,omitempty"`
}

// CDNCheckSummary is cdncheck.json: the CDN verdict per host.
type CDNCheckSummary struct {
	Tool         string           `json:"tool"`
	Found        bool             `json:"found"`
	Ran          bool             `json:"ran"`
	Note         string           `json:"note,omitempty"`
	Hosts        []CDNCheckResult `json:"hosts"`
	HostsChecked int              `json:"hosts_checked"`
	CDNCount     int              `json:"cdn_count"`
	WAFCount     int              `json:"waf_count,omitempty"`
	Unanswered   []string         `json:"hosts_unanswered,omitempty"`
}

// parseCDNCheck parses `cdncheck -jsonl` output: one JSON
// object per line ({"host", "cdn", "cloud", "waf"}). cdn /
// cloud / waf may be bools or strings across versions, so the
// parser reads them through fpAnyString; a "cdn_name" /
// "provider" field, when present, wins over a bare "yes" for
// the CDN value. A line that is not JSON, or has no host, is
// dropped.
func parseCDNCheck(out []byte) []CDNCheckResult {
	var hosts []CDNCheckResult
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || !strings.HasPrefix(line, "{") {
			continue
		}
		var m map[string]any
		if err := json.Unmarshal([]byte(line), &m); err != nil {
			continue
		}
		host := fpAnyString(m["host"])
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		r := CDNCheckResult{Host: host, CDN: fpAnyString(m["cdn"])}
		if name := fpAnyString(m["cdn_name"]); name != "" {
			r.CDN = name
		} else if name := fpAnyString(m["provider"]); name != "" && r.CDN == "yes" {
			r.CDN = name
		}
		r.Cloud = fpAnyString(m["cloud"])
		if name := fpAnyString(m["cloud_name"]); name != "" {
			r.Cloud = name
		}
		r.WAF = fpAnyString(m["waf"])
		if name := fpAnyString(m["waf_name"]); name != "" {
			r.WAF = name
		}
		r.IP = fpAnyString(m["ip"])
		r.ASN = fpAnyString(m["asn"])
		hosts = append(hosts, r)
	}
	return hosts
}

// CDNCheckArgv builds the cdncheck argv (batch07): -t 2
// threads (vendor default 50), -duc, -retry 1 (default 2).
func CDNCheckArgv(path, hostsFile string) []string {
	return CDNCheckArgvWithResolver(path, hostsFile, "")
}

// CDNCheckArgvWithResolver adds -r <resolver> (NEXT138,
// --help verified: -r list of resolvers) when the operator
// configured one -- twin.lab queries twin resolver ko jayen,
// public DNS ko leak 0.
func CDNCheckArgvWithResolver(path, hostsFile, resolver string) []string {
	argv := []string{path, "-i", hostsFile, "-silent", "-jsonl", "-t", "2", "-duc", "-retry", "1"}
	if strings.TrimSpace(resolver) != "" {
		argv = append(argv, "-r", resolver)
	}
	return argv
}

// cdncheckHosts is fpHosts plus named in-scope hosts
// (NEXT138): inventory sirf 127.0.0.1 tha isliye cdncheck
// 0/1 degraded-empty raha, jabki twin.lab in-scope tha aur
// twin resolver par resolve hota tha. Named scope hosts
// pehle-class input hain, HostAllowed phir bhi gate hai.
func cdncheckHosts(inv discovery.Inventory, s *core.Scope, bases []string, capN int) []string {
	hosts := fpHosts(inv, s, bases, capN)
	if s == nil {
		return hosts
	}
	seen := map[string]bool{}
	for _, h := range hosts {
		seen[strings.ToLower(h)] = true
	}
	for _, h := range s.InScope {
		if len(hosts) >= capN {
			break
		}
		h = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(h, ".")))
		if h == "" || seen[h] || !s.HostAllowed(h) {
			continue
		}
		seen[h] = true
		hosts = append(hosts, h)
	}
	return hosts
}

// cdncheckVerdicts merges cdncheck match lines with
// NEXT138 resolution-confirmed negatives (clean run only).
func cdncheckVerdicts(hosts []string, out []byte, s *core.Scope, clean bool) []CDNCheckResult {
	// batch07: re-check output hosts against the input set --
	// a poisoned/mismatched record must not enter the summary.
	inputSet := map[string]bool{}
	for _, h := range hosts {
		inputSet[strings.ToLower(h)] = true
	}
	var results []CDNCheckResult
	for _, r := range parseCDNCheck(out) {
		r.Host = strings.ToLower(r.Host)
		if inputSet[r.Host] {
			switch {
			case r.CDN != "" && r.CDN != "no" && r.CDN != "false":
				r.Verdict = "cdn"
			case r.WAF != "" && r.WAF != "no" && r.WAF != "false":
				r.Verdict = "waf"
			case r.Cloud != "" && r.Cloud != "no" && r.Cloud != "false":
				r.Verdict = "cloud"
			default:
				r.Verdict = "not-cdn-resolved"
				r.ResolvedIP = r.IP
			}
			results = append(results, r)
		}
	}
	// NEXT138 resolution-confirmed negative: cdncheck sirf
	// match par line deta hai, isliye clean run + host ka
	// scope-resolver se resolution proof = counted negative
	// verdict. Resolution fail ho to host unanswered hi
	// rehta hai -- DNS failure ko clean kabhi nahi kehte.
	if clean {
		answeredSet := map[string]bool{}
		for _, r := range results {
			answeredSet[r.Host] = true
		}
		dnsRes := core.NewDNSResolver(core.DNSConfigFromScope(s))
		for _, h := range hosts {
			lh := strings.ToLower(h)
			if answeredSet[lh] {
				continue
			}
			if ip := net.ParseIP(h); ip != nil {
				results = append(results, CDNCheckResult{Host: lh, CDN: "no",
					Verdict: "not-cdn-resolved", ResolvedIP: h, IP: h})
				continue
			}
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			addrs, _, rerr := dnsRes.Resolve(ctx, h)
			cancel()
			if rerr == nil && len(addrs) > 0 {
				results = append(results, CDNCheckResult{Host: lh, CDN: "no",
					Verdict: "not-cdn-resolved", ResolvedIP: addrs[0].String(), IP: addrs[0].String()})
			}
		}
	}
	return results
}

// RunCDNCheck runs `cdncheck -i <hosts file> -silent -jsonl`
// once over the distinct in-scope hosts and writes
// cdncheck.json under outDir. It answers one question — does
// the host hide behind a CDN? — and feeds the cut-cdn /
// cdnstrip decision. Check order is input first, binary
// second (Batch 3 most-specific-reason rule).
func RunCDNCheck(inv discovery.Inventory, s *core.Scope, bases []string, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	hosts := cdncheckHosts(inv, s, bases, maxCDNCheckHosts)
	if len(hosts) == 0 {
		return discovery.ToolStatus{Tool: "cdncheck", Found: false, Ran: false,
			Note: "cdncheck: no in-scope hosts to check"}
	}
	path, skip := fpResolveNative("cdncheck")
	if skip != "" {
		return discovery.ToolStatus{Tool: "cdncheck", Found: false, Ran: false, Note: "cdncheck: " + skip}
	}
	hostsFile, err := writeLinesTemp("shikari-cdncheck-*.txt", hosts)
	if err != nil {
		return discovery.ToolStatus{Tool: "cdncheck", Found: true, Ran: false,
			Note: "cdncheck: cannot make hosts file: " + err.Error()}
	}
	defer os.Remove(hostsFile)
	resolver := ""
	if cfg := core.DNSConfigFromScope(s); len(cfg.Servers) > 0 {
		resolver = cfg.Servers[0]
	}
	out, _, timedOut, runErr := runReconWithStrategyParsed("", fpCDNCheckTimeout, -1, strat, func(out []byte, exit int) int {
		// Journal parsed proof = verdict records (match +
		// resolution-confirmed negative), summary channel.
		if exit != 0 {
			return len(parseCDNCheck(out))
		}
		return len(cdncheckVerdicts(hosts, out, s, true))
	}, CDNCheckArgvWithResolver(path, hostsFile, resolver)...)
	partial := ""
	if timedOut {
		partial = " (PARTIAL: timed out after " + fpCDNCheckTimeout.String() + "; verdicts below are incomplete)"
	} else if runErr != nil {
		partial = fmt.Sprintf(" (PARTIAL: cdncheck exited with error: %v; verdicts below are incomplete)", runErr)
	}
	if partial != "" && len(parseCDNCheck(out)) == 0 {
		return discovery.ToolStatus{Tool: "cdncheck", Found: true, Ran: true,
			Note: "cdncheck: no verdicts" + partial}
	}
	results := cdncheckVerdicts(hosts, out, s, partial == "")
	sum := CDNCheckSummary{Tool: "cdncheck", Found: true, Ran: true, Hosts: results, HostsChecked: len(hosts)}
	answered := map[string]bool{}
	for _, r := range results {
		answered[r.Host] = true
		if r.CDN != "" && r.CDN != "no" && r.CDN != "false" {
			sum.CDNCount++
		}
		if r.WAF != "" && r.WAF != "no" && r.WAF != "false" {
			sum.WAFCount++
		}
	}
	for _, h := range hosts {
		if !answered[strings.ToLower(h)] {
			sum.Unanswered = append(sum.Unanswered, h)
		}
	}
	if len(results) == 0 {
		sum.Note = fmt.Sprintf("cdncheck: 0 of %d hosts answered (no CDN verdict — DNS failure/no-match indistinguishable, not clean)", len(hosts))
	} else {
		sum.Note = fmt.Sprintf("cdncheck: %d host(s) checked, %d verdict(s), %d behind a CDN, %d behind a WAF, %d unanswered — see cdncheck.json", len(hosts), len(results), sum.CDNCount, sum.WAFCount, len(sum.Unanswered)) + partial
	}
	if err := writeReconSummary(outDir, "cdncheck.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "cdncheck", Found: true, Ran: true,
			Note: "cdncheck: cannot write cdncheck.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "cdncheck", Found: true, Ran: true, Parsed: len(results), OutputChannel: string(core.ChannelSummary), Note: sum.Note}
}

// ------------------------------------------------- cut-cdn / cdnstrip

// OriginIP is one revealed origin IP. InScope is the
// scope.yaml verdict for that IP — and the whole point of the
// field: an origin IP may be OUT of scope, in which case it
// is recon context ONLY and must never be probed. No runner
// in this batch (and no downstream wired here) ever receives
// an origin IP as a target.
type OriginIP struct {
	IP      string `json:"ip"`
	InScope bool   `json:"in_scope"`
}

// OriginSummary is cut-cdn.json / cdnstrip.json: the origin
// IPs revealed behind a CDN, each with its scope verdict.
type OriginSummary struct {
	Tool    string     `json:"tool"`
	Found   bool       `json:"found"`
	Ran     bool       `json:"ran"`
	Note    string     `json:"note,omitempty"`
	Origins []OriginIP `json:"origins"`
	Count   int        `json:"count"`
	Capped  bool       `json:"capped"`
}

// parseOriginIPs parses a cut-cdn / cdnstrip origin list: one
// IP per line. Non-IP lines (headers, blanks, hostnames) are
// dropped — an origin is an IP or it is not recorded. Each IP
// carries its HostAllowed verdict at parse time.
func parseOriginIPs(out []byte, s *core.Scope) []OriginIP {
	var origins []OriginIP
	seen := map[string]bool{}
	for _, line := range splitLines(out) {
		ip := strings.TrimSpace(line)
		if ip == "" || seen[ip] {
			continue
		}
		if net.ParseIP(ip) == nil {
			continue
		}
		seen[ip] = true
		inScope := false
		if s != nil {
			inScope = s.HostAllowed(ip)
		}
		origins = append(origins, OriginIP{IP: ip, InScope: inScope})
	}
	return origins
}

// fpOriginNote renders the scope-care line every origin
// summary carries: origins are context, never targets.
func fpOriginNote(tool string, origins []OriginIP) string {
	inScope := 0
	for _, o := range origins {
		if o.InScope {
			inScope++
		}
	}
	return fmt.Sprintf("%s: %d origin IP(s) revealed (%d in-scope) — origins are recon context only, NEVER probed; see %s.json",
		tool, len(origins), inScope, tool)
}

// capStoredOrigins caps an origin list like capStored does
// for string lists.
func capStoredOrigins(in []OriginIP, capN int) ([]OriginIP, bool) {
	if len(in) <= capN {
		return in, false
	}
	return in[:capN], true
}

// RunCDNStrip runs `cdnstrip -n <file>` with the in-scope
// hosts on stdin and writes cdnstrip.json under outDir. It is
// the pipelines fallback for cut-cdn: main.go calls it only
// when cut-cdn revealed 0 origins (cutOrigins == 0). When
// cutOrigins > 0 it skips with a reason naming the count —
// running both would only re-derive the same origins. The
// same SCOPE CARE as cut-cdn applies: origins are reported,
// never probed.
// CDNStripArgs builds the cdnstrip argv (batch08): -c 2
// concurrency (vendor default 20), -n non-CDN output file.
// Input is IPs on stdin -- live lab 16 Dec: hostname input
// errors "unable to parse IP" per line and yields 0 origins,
// which is what the old host-feeding runner always produced.
func CDNStripArgs(path, outFile string) []string {
	return []string{path, "-c", "2", "-n", outFile}
}

// cdnstripInputIPs reads discovery/subdomains.json (dnsx
// A/AAAA per in-scope host) and returns distinct PUBLIC IPs.
// Private/loopback/link-local IPs are dropped: they are not
// CDN candidates and must not be recorded as origins.
func cdnstripInputIPs(s *core.Scope, outDir string) []string {
	data, err := os.ReadFile(filepath.Join(outDir, "subdomains.json"))
	if err != nil {
		return nil
	}
	var doc struct {
		Subdomains []struct {
			Name string   `json:"name"`
			IPs  []string `json:"ips"`
		} `json:"subdomains"`
		Results []struct {
			Name string   `json:"name"`
			IPs  []string `json:"ips"`
		} `json:"results"`
	}
	if json.Unmarshal(data, &doc) != nil {
		return nil
	}
	rows := doc.Subdomains
	if len(rows) == 0 {
		rows = doc.Results
	}
	seen := map[string]bool{}
	var ips []string
	for _, r := range rows {
		if !s.HostAllowed(strings.ToLower(r.Name)) {
			continue
		}
		for _, raw := range r.IPs {
			ip := net.ParseIP(strings.TrimSpace(raw))
			if ip == nil || ip.IsPrivate() || ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsUnspecified() {
				continue
			}
			if !seen[ip.String()] {
				seen[ip.String()] = true
				ips = append(ips, ip.String())
			}
		}
	}
	sort.Strings(ips)
	return ips
}

// cdncheckVerdictGate reads discovery/cdncheck.json: when
// cdncheck ran and found NO host behind a CDN, the origin-IP
// step has nothing to reveal and is skipped honestly. No
// cdncheck summary (tool missing/not run) does not block
// cdnstrip standalone; unanswered hosts are named, never
// read as clean.
func cdncheckVerdictGate(outDir string) (skip string) {
	data, err := os.ReadFile(filepath.Join(outDir, "cdncheck.json"))
	if err != nil {
		return ""
	}
	var sum CDNCheckSummary
	if json.Unmarshal(data, &sum) != nil || !sum.Ran {
		return ""
	}
	if sum.CDNCount > 0 {
		return ""
	}
	return fmt.Sprintf("cdnstrip: skipped — cdncheck verdict gates downstream: 0 of %d host(s) behind a CDN (%d unanswered, not clean); origin-IP reveal not applicable", sum.HostsChecked, len(sum.Unanswered))
}

func RunCDNStrip(inv discovery.Inventory, s *core.Scope, bases []string, outDir string, cutOrigins int, strat *strategy.Strategy) discovery.ToolStatus {
	// batch08: cdnstrip is the PRIMARY origin-IP step now
	// (cut-cdn MANUAL:superseded); cutOrigins is legacy and
	// no longer gates it.
	_ = cutOrigins
	if skip := cdncheckVerdictGate(outDir); skip != "" {
		return discovery.ToolStatus{Tool: "cdnstrip", Found: true, Ran: false, Note: skip}
	}
	ips := cdnstripInputIPs(s, outDir)
	if len(ips) == 0 {
		return discovery.ToolStatus{Tool: "cdnstrip", Found: false, Ran: false,
			Note: "cdnstrip: no public IPs for in-scope hosts in subdomains.json (dnsx resolve first; input is IPs, not hostnames)"}
	}
	truncated := 0
	if len(ips) > maxFingerprintHosts {
		truncated = len(ips) - maxFingerprintHosts
		ips = ips[:maxFingerprintHosts]
	}
	path, skip := fpResolveNative("cdnstrip")
	if skip != "" {
		return discovery.ToolStatus{Tool: "cdnstrip", Found: false, Ran: false, Note: "cdnstrip: " + skip}
	}
	tmp, err := os.MkdirTemp("", "shikari-cdnstrip-*")
	if err != nil {
		return discovery.ToolStatus{Tool: "cdnstrip", Found: true, Ran: false,
			Note: "cdnstrip: cannot make temp dir: " + err.Error()}
	}
	defer os.RemoveAll(tmp)
	outFile := filepath.Join(tmp, "origins.txt")
	stdin := strings.Join(ips, "\n") + "\n"
	out, _, timedOut, runErr := runReconWithStrategy(stdin, fpCDNStripTimeout, -1, strat, CDNStripArgs(path, outFile)...)
	_ = out // cdnstrip reports via the -n file (and stdout)
	if timedOut {
		return discovery.ToolStatus{Tool: "cdnstrip", Found: true, Ran: true,
			Note: "cdnstrip timed out after " + fpCDNStripTimeout.String()}
	}
	if runErr != nil {
		return discovery.ToolStatus{Tool: "cdnstrip", Found: true, Ran: true,
			Note: fmt.Sprintf("cdnstrip failed: %v", runErr)}
	}
	data, err := os.ReadFile(outFile)
	if err != nil {
		return discovery.ToolStatus{Tool: "cdnstrip", Found: true, Ran: true,
			Note: "cdnstrip: no -n output file (no non-CDN IPs found, or the run wrote nothing)"}
	}
	// Only IPs we actually asked about, public only: a
	// loopback/private "origin" is never recorded.
	inputSet := map[string]bool{}
	for _, ip := range ips {
		inputSet[ip] = true
	}
	var origins []OriginIP
	for _, o := range parseOriginIPs(data, s) {
		if inputSet[o.IP] {
			origins = append(origins, o)
		}
	}
	stored, capped := capStoredOrigins(origins, maxOriginsStored)
	sum := OriginSummary{Tool: "cdnstrip", Found: true, Ran: true, Origins: stored, Count: len(origins), Capped: capped}
	sum.Note = fpOriginNote("cdnstrip", origins)
	sum.Note += fmt.Sprintf(" (%d public IP(s) checked)", len(ips))
	if truncated > 0 {
		sum.Note += fmt.Sprintf(" (%d IP(s) beyond cap %d not checked)", truncated, maxFingerprintHosts)
	}
	if err := writeReconSummary(outDir, "cdnstrip.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "cdnstrip", Found: true, Ran: true,
			Note: "cdnstrip: cannot write cdnstrip.json: " + err.Error()}
	}
	st := discovery.ToolStatus{Tool: "cdnstrip", Found: true, Ran: true, Note: sum.Note}
	st.Funnel = discovery.Funnel{In: len(ips), Parsed: len(origins), Deduped: len(origins), InScope: len(origins), Routed: len(origins)}
	st.Feed = discovery.ToolFeedLabel("cdnstrip")
	return st
}

// ---------------------------------------------------------------- cvemap

// ------------------------------------------------------------- exploitdb

// ExploitDBMatch is one searchsploit row for a fingerprinted
// product. Path is the local exploit-db path as a REFERENCE
// only — the runner never copies (-m) or opens (-x) it, and
// nothing in this batch ever executes it.
type ExploitDBMatch struct {
	Title    string `json:"title"`
	EDBID    string `json:"edb_id,omitempty"`
	Date     string `json:"date,omitempty"`
	Type     string `json:"type,omitempty"`
	Platform string `json:"platform,omitempty"`
	Path     string `json:"path,omitempty"`
}

// ExploitDBProductResult is the searchsploit lookup for one
// fingerprinted product.
type ExploitDBProductResult struct {
	Product string           `json:"product"`
	Version string           `json:"version,omitempty"`
	Results []ExploitDBMatch `json:"results"`
	Count   int              `json:"count"`
}

// ExploitDBSummary is exploitdb.json: the per-product
// searchsploit lookups. Offline DB lookup only.
type ExploitDBSummary struct {
	Tool     string                   `json:"tool"`
	Found    bool                     `json:"found"`
	Ran      bool                     `json:"ran"`
	Note     string                   `json:"note,omitempty"`
	Products []ExploitDBProductResult `json:"products"`
}

// parseSearchsploitJSON parses `searchsploit --json` output:
// ONE object {SEARCH, DB_PATH_EXPLOIT, RESULTS_EXPLOIT: [{Title,
// EDB-ID, Date, Author, Type, Platform, Path}], RESULTS_SHELLCODE,
// RESULTS_PAPER} (upstream shape, batch03). The old parser
// expected a bare array / single row, so every real lookup
// parsed to zero and the runner errored "unparseable". Rows with
// no title are dropped; empty RESULTS_* is an honest zero.
func parseSearchsploitJSON(data []byte) []ExploitDBMatch {
	var doc struct {
		ResultsExploit []map[string]any `json:"RESULTS_EXPLOIT"`
		ResultsPaper   []map[string]any `json:"RESULTS_PAPER"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		// Bare-array shape (older searchsploit -j): rows directly.
		var rows []map[string]any
		if json.Unmarshal(data, &rows) != nil {
			return nil
		}
		doc.ResultsExploit = rows
	}
	var out []ExploitDBMatch
	seen := map[string]bool{}
	add := func(rows []map[string]any) {
		for _, m := range rows {
			title := fpAnyString(m["Title"])
			if title == "" {
				continue
			}
			key := title + "\n" + fpAnyString(m["Path"])
			if seen[key] {
				continue
			}
			seen[key] = true
			out = append(out, ExploitDBMatch{
				Title: title, EDBID: fpAnyString(m["EDB-ID"]), Date: fpAnyString(m["Date"]),
				Type: fpAnyString(m["Type"]), Platform: fpAnyString(m["Platform"]), Path: fpAnyString(m["Path"]),
			})
		}
	}
	add(doc.ResultsExploit)
	add(doc.ResultsPaper)
	if out == nil {
		out = []ExploitDBMatch{}
	}
	return out
}

// parseSearchsploitTable parses plain searchsploit output as
// a fallback when --json is unavailable: the table rows are
// "Exploit Title | Path" (separated by " | "), with a header
// and footer of dashes. The EDB-ID is the numeric tail of
// the Path (exploits/<id>/... or exploits/...-<id>.ext).
// Rows that do not look like table rows are dropped.
func parseSearchsploitTable(out []byte) []ExploitDBMatch {
	var rows []ExploitDBMatch
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		if !strings.Contains(line, " | ") {
			continue
		}
		parts := strings.SplitN(line, " | ", 2)
		title := strings.TrimSpace(parts[0])
		path := strings.TrimSpace(parts[1])
		if title == "" || title == "Exploit Title" || strings.HasPrefix(title, "---") {
			continue
		}
		if !strings.Contains(path, "/") && !strings.HasSuffix(path, ".txt") {
			continue
		}
		key := title + "\n" + path
		if seen[key] {
			continue
		}
		seen[key] = true
		rows = append(rows, ExploitDBMatch{Title: title, Path: path, EDBID: fpEDBIDFromPath(path)})
	}
	return rows
}

// fpEDBIDFromPath extracts the numeric exploit-db id from a
// searchsploit path such as "exploits/linux/local/40871.c"
// or "exploits/php/webapps/12345.txt". Empty when none.
func fpEDBIDFromPath(path string) string {
	base := path
	if i := strings.LastIndex(base, "/"); i >= 0 {
		base = base[i+1:]
	}
	if i := strings.LastIndex(base, "."); i > 0 {
		base = base[:i]
	}
	if i := strings.LastIndex(base, "-"); i >= 0 {
		base = base[i+1:]
	}
	for _, c := range base {
		if c < '0' || c > '9' {
			return ""
		}
	}
	if base == "" {
		return ""
	}
	return base
}

// runSearchsploitProduct runs `searchsploit --json <product>`
// once (WSL: searchsploit is apt-only) and returns the parsed
// rows. When --json output does not parse, the plain-table
// parser is tried; when neither yields rows, the run is a
// failure, not a 0-result lookup.
func runSearchsploitProduct(lt linuxTool, product string, strat *strategy.Strategy) ([]ExploitDBMatch, error) {
	out, _, timedOut, runErr := runResolvedToolStrat(lt, fpExploitDBTimeout, -1, strat, "--json", product)
	if timedOut {
		return nil, fmt.Errorf("searchsploit timed out after %s on %s", fpExploitDBTimeout, product)
	}
	if runErr != nil {
		return nil, fmt.Errorf("searchsploit failed on %s: %v", product, runErr)
	}
	if rows := parseSearchsploitJSON(out); rows != nil {
		return rows, nil // includes honest zero (empty RESULTS_*)
	}
	if rows := parseSearchsploitTable(out); len(rows) > 0 {
		return rows, nil
	}
	if strings.Contains(string(out), "RESULTS_EXPLOIT") {
		return nil, nil // parsed shape, zero rows
	}
	return nil, fmt.Errorf("searchsploit: unparseable output for %s (is the exploitdb database installed? `searchsploit -u` updates it)", product)
}

// RunExploitDB looks each fingerprinted product (from
// discovery/whatweb.json, same source as RunCVEmap) up in
// the local exploit-db with `searchsploit --json <product>`
// and writes exploitdb.json under outDir. OFFLINE DB LOOKUP
// ONLY: it never runs the exploit code it finds (no -m, no
// -x — the Path is a reference only). Like RunCVEmap it
// skips with a reason when whatweb.json holds no products,
// and a CVE/exploit match here is correlation input, never a
// finding.
func RunExploitDB(outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	products := fpWhatWebProducts(outDir)
	if len(products) == 0 {
		return discovery.ToolStatus{Tool: "exploitdb", Found: false, Ran: false,
			Note: "exploitdb: no fingerprinted products (whatweb.json absent or empty — run discover --deep with whatweb first)"}
	}
	lt, skip := resolveLinuxTool("searchsploit")
	if skip != "" {
		return discovery.ToolStatus{Tool: "exploitdb", Found: false, Ran: false, Note: "exploitdb: " + skip}
	}
	if len(products) > maxFingerprintProducts {
		products = products[:maxFingerprintProducts]
	}
	sum := ExploitDBSummary{Tool: "exploitdb", Found: true}
	var failures []string
	for _, p := range products {
		rows, err := runSearchsploitProduct(lt, p.Name, strat)
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		stored, _ := capStoredExploitDB(rows, maxExploitDBStored)
		sum.Products = append(sum.Products, ExploitDBProductResult{
			Product: p.Name, Version: p.Version, Results: stored, Count: len(rows),
		})
	}
	if len(sum.Products) == 0 {
		return discovery.ToolStatus{Tool: "exploitdb", Found: true, Ran: false,
			Note: "exploitdb: every product lookup failed: " + strings.Join(failures, "; ")}
	}
	sum.Ran = true
	total := 0
	for _, pr := range sum.Products {
		total += pr.Count
	}
	sum.Note = fmt.Sprintf("exploitdb: %d product(s) looked up, %d exploit-db row(s) — offline lookup only, exploit code never run; see exploitdb.json", len(sum.Products), total)
	if len(failures) > 0 {
		sum.Note += "; failed products: " + strings.Join(failures, "; ")
	}
	if err := writeReconSummary(outDir, "exploitdb.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "exploitdb", Found: true, Ran: true,
			Note: "exploitdb: cannot write exploitdb.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "exploitdb", Found: true, Ran: true, Note: sum.Note}
}

// capStoredExploitDB caps a searchsploit row list like
// capStored does for string lists.
func capStoredExploitDB(in []ExploitDBMatch, capN int) ([]ExploitDBMatch, bool) {
	if len(in) <= capN {
		return in, false
	}
	return in[:capN], true
}

// ------------------------------------------------------------- favirecon

// FaviReconResult is one base's favicon fingerprint: the
// favicon hash and the technology it maps to (when the tool
// knows it), plus any CVE the tool associates with it.
// A favicon-hash CVE is correlation input, never a finding.
type FaviReconResult struct {
	Base string `json:"base"`
	Host string `json:"host,omitempty"`
	Hash string `json:"favicon_hash,omitempty"`
	Tech string `json:"tech,omitempty"`
}

// FaviReconSummary is favirecon.json: the favicon
// fingerprint per base.
type FaviReconSummary struct {
	Tool         string            `json:"tool"`
	Found        bool              `json:"found"`
	Ran          bool              `json:"ran"`
	Note         string            `json:"note,omitempty"`
	Results      []FaviReconResult `json:"results"`
	HashNotFound []string          `json:"hash_not_found_bases,omitempty"`
	Matched      int               `json:"matched"`
	BasesChecked int               `json:"bases_checked"`
}

// parseFaviRecon parses `favirecon -json` output: one JSON
// object per line, a single object, or a JSON array. Fields
// are read from a generic map: the host from "host" / "url",
// the hash from "favicon_hash" / "hash" (a number or a
// string), the tech from "tech" / "technology" /
// "technologies" (a string or a list). An entry with neither
// a hash nor a tech is dropped — the favicon yielded
// nothing.
func parseFaviRecon(data []byte) []FaviReconResult {
	decode := func(b []byte) []map[string]any {
		var arr []map[string]any
		if err := json.Unmarshal(b, &arr); err == nil {
			return arr
		}
		var one map[string]any
		if err := json.Unmarshal(b, &one); err == nil && len(one) > 0 {
			return []map[string]any{one}
		}
		return nil
	}
	raw := decode(data)
	if raw == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			raw = append(raw, decode([]byte(line))...)
		}
	}
	var out []FaviReconResult
	seen := map[string]bool{}
	for _, m := range raw {
		host := fpAnyString(m["host"])
		if host == "" {
			host = fpAnyString(m["url"])
		}
		hash := fpAnyString(m["favicon_hash"])
		if hash == "" {
			hash = fpAnyString(m["hash"])
		}
		tech := ""
		for _, k := range []string{"tech", "technology", "technologies"} {
			if v := fpAnyStringList(m[k]); len(v) > 0 {
				tech = strings.Join(v, ", ")
				break
			}
		}
		if hash == "" && tech == "" {
			continue
		}
		key := host + "\n" + hash + "\n" + tech
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, FaviReconResult{Host: host, Hash: hash, Tech: tech})
	}
	return out
}

// faviHashDigits keeps only digits and '-' from a favicon hash
// scraped from stderr (ANSI colour escapes leaked into Hash).
func faviHashDigits(h string) string {
	var b strings.Builder
	for _, r := range h {
		if (r >= '0' && r <= '9') || r == '-' {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// RunFaviRecon fingerprints each in-scope base's favicon
// with `favirecon -u <base> -json -v` (one run per base,
// capped at maxFingerprintBases) and writes favirecon.json
// under outDir. It fetches the in-scope favicon only — the
// bases are scope-guarded before the binary sees them.
// Check order is input first, binary second (Batch 3
// most-specific-reason rule). -silent is NOT passed: it is
// incompatible with -v (v1.1.0 fatals), and -v is required
// because the "hash not found" verdict is printed on stderr
// only with -v. A clean exit-0 run whose stderr reports
// "hash not found" is a DEFINITIVE answer — the hash is not
// in the favirecon DB — so that base counts as ran with 0
// matches (Ran:true, Found:false), not a failure. Ran:false
// is only for a real failure: non-zero exit, timeout, or an
// empty result with no hash-not-found signal (no favicon, or
// unparseable output).
// faviReconHashNotFound reports whether favirecon's stderr
// carries the "hash not found" verdict: the favicon was
// fetched and its hash is not in the favirecon DB. The exact
// line shape is from favirecon v1.1.0 -v, proven live on the
// laptop 2026-11-28: `[ERR] [1240242987]
// [http://127.0.0.1:18099/favicon.ico] hash not found`.
func faviReconHashNotFound(stderr string) bool {
	return strings.Contains(stderr, "hash not found")
}

// FaviReconArgs builds the favirecon argv (batch08): -c 2
// concurrency (vendor default 50), -rl 5 rate (default
// unlimited), -t 5 timeout (default 10). -v is required for
// the hash-not-found verdict on stderr; -silent is
// incompatible with -v in v1.1.0.
func FaviReconArgs(path, base string) []string {
	return []string{path, "-u", base, "-json", "-v", "-c", "2", "-rl", "5", "-t", "5"}
}

// faviReconHash extracts the favicon hash from the -v stderr
// verdict line "[ERR] [1362974262] [url] hash not found"
// (live lab 16 Dec). The hash is the Shodan/Censys pivot even
// when the favirecon DB has no tech for it; discarding it
// threw away the only portable evidence.
func faviReconHash(stderr string) string {
	for _, line := range strings.Split(stderr, "\n") {
		if !strings.Contains(line, "hash not found") {
			continue
		}
		// [ERR] [<hash>] [<url>] hash not found
		parts := strings.Split(line, "[")
		for _, part := range parts {
			tok := strings.TrimSpace(strings.SplitN(part, "]", 2)[0])
			if tok != "" && tok != "ERR" && !strings.Contains(tok, "/") && !strings.Contains(tok, " ") {
				return tok
			}
		}
	}
	return ""
}

// runFaviReconOnce runs one favirecon invocation and returns
// its stdout, whether stderr reported "hash not found", and
// the runRecon timeout/error contract. It exists because
// runRecon discards stderr, and the hash-not-found verdict
// lives on stderr (only with -v). The timeout is read BEFORE
// cancel(), same trap as runRecon.
func runFaviReconOnce(strat *strategy.Strategy, argv ...string) (out []byte, hashNotFound bool, hash string, timedOut bool, err error) {
	argv = strategy.ApplyFragments(argv, strat)
	ctx, cancel := context.WithCancel(core.HuntContext()) // lane C toolwatch
	events.Emit(events.ToolStart(argv))
	start := time.Now()
	cmd := boundToolCmd(exec.CommandContext(ctx, argv[0], argv[1:]...))
	tool := core.ToolNameFromArgv0(argv[0])
	watched := runWatchedCmd(ctx, cancel, cmd, tool, argv, fpFaviReconTimeout, 0, nil)
	stdout := watched.Out
	stderr := watched.Stderr
	runErr := watched.Err
	timedOut = watched.TimedOut() || ctx.Err() != nil
	cancel()
	ms := time.Since(start).Milliseconds()
	exit := -1
	if cmd.ProcessState != nil {
		exit = cmd.ProcessState.ExitCode()
	}
	if timedOut {
		events.Emit(events.ToolDone(argv, -1, ms, argv[0]+" timed out after "+fpFaviReconTimeout.String()))
		return stdout, false, "", true, nil
	}
	if runErr != nil {
		note := fmt.Sprintf("%s failed (exit %d): %s", argv[0], exit, tailString(string(stderr), 200))
		events.Emit(events.ToolDone(argv, exit, ms, note))
		return stdout, false, "", false, runErr
	}
	events.Emit(events.ToolDone(argv, exit, ms, fmt.Sprintf("%s: %d byte(s) output", argv[0], len(stdout))))
	return stdout, faviReconHashNotFound(string(stderr)), faviReconHash(string(stderr)), false, nil
}

func RunFaviRecon(s *core.Scope, bases []string, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	// Dedup by host (prefer https) before the cap so http+https
	// twins of one host cannot eat two of the few base slots.
	{
		byHost := map[string]string{}
		var order []string
		for _, b := range bases {
			u, err := url.Parse(b)
			if err != nil || u.Host == "" {
				continue
			}
			h := strings.ToLower(u.Hostname())
			if prev, ok := byHost[h]; !ok {
				byHost[h] = b
				order = append(order, h)
			} else if strings.HasPrefix(b, "https://") && !strings.HasPrefix(prev, "https://") {
				byHost[h] = b
			}
		}
		bases = nil
		for _, h := range order {
			bases = append(bases, byHost[h])
		}
	}
	cappedBases := fpBases(s, bases, maxFingerprintBases)
	if len(cappedBases) == 0 {
		return discovery.ToolStatus{Tool: "favirecon", Found: false, Ran: false,
			Note: "favirecon: no in-scope bases to fingerprint"}
	}
	path, skip := fpResolveNative("favirecon")
	if skip != "" {
		return discovery.ToolStatus{Tool: "favirecon", Found: false, Ran: false, Note: "favirecon: " + skip}
	}
	sum := FaviReconSummary{Tool: "favirecon", Found: true, BasesChecked: len(cappedBases)}
	var failures []string
	for _, b := range cappedBases {
		out, hashNotFound, hash, timedOut, runErr := runFaviReconOnce(strat, FaviReconArgs(path, b)...)
		if timedOut {
			failures = append(failures, fmt.Sprintf("favirecon timed out after %s on %s", fpFaviReconTimeout, b))
			continue
		}
		if runErr != nil {
			failures = append(failures, fmt.Sprintf("favirecon failed on %s: %v", b, runErr))
			continue
		}
		results := parseFaviRecon(out)
		if len(results) == 0 {
			if hashNotFound {
				// Definitive tool answer, not a failure:
				// the favicon was fetched and its hash is
				// simply not in the favirecon DB. Ran:true,
				// Found:false for that base.
				sum.HashNotFound = append(sum.HashNotFound, b)
				if faviHashDigits(hash) != "" {
					// Keep the hash as a result row: it is the
					// shodan/censys pivot even with no tech match.
					sum.Results = append(sum.Results, FaviReconResult{Base: b, Hash: faviHashDigits(hash)})
				}
				continue
			}
			failures = append(failures, fmt.Sprintf("favirecon: no favicon hash for %s (no favicon, or unparseable output)", b))
			continue
		}
		for _, r := range results {
			if r.Base == "" {
				r.Base = b
			}
			sum.Results = append(sum.Results, r)
		}
	}
	if len(sum.Results) == 0 && len(sum.HashNotFound) == 0 {
		// Lane A: it RAN and failed on every base -- error,
		// not skipped (Ran:false masked failures as skips).
		return discovery.ToolStatus{Tool: "favirecon", Found: true, Ran: true, Status: "failed",
			Note: "favirecon: every base failed: " + strings.Join(failures, "; ")}
	}
	sum.Ran = true
	if matched0 := func() bool {
		for _, r := range sum.Results {
			if r.Tech != "" {
				return false
			}
		}
		return true
	}(); matched0 && len(sum.HashNotFound) > 0 {
		// Every base ran cleanly and answered "hash not in
		// favirecon DB": the tool ran, the answer is 0
		// matches. The summary is written so the outcome is
		// on record.
		sum.Found = false
		sum.Note = fmt.Sprintf("favirecon: %d base(s) checked, hash not in favirecon DB — see favirecon.json", len(sum.HashNotFound))
		if err := writeReconSummary(outDir, "favirecon.json", sum); err != nil {
			return discovery.ToolStatus{Tool: "favirecon", Found: false, Ran: true,
				Note: "favirecon: cannot write favirecon.json: " + err.Error()}
		}
		// Lane A: summary-channel answer (hash not in DB) is a
		// truthful empty, never degraded-empty.
		return discovery.ToolStatus{Tool: "favirecon", Found: false, Ran: true, Status: "ok",
			OutputChannel: string(core.ChannelSummary), Note: sum.Note}
	}
	matched := 0
	for _, r := range sum.Results {
		if r.Tech != "" {
			matched++
		}
	}
	sum.Matched = matched
	sum.Note = fmt.Sprintf("favirecon: %d base(s) fingerprinted (%d with a known tech from the favicon hash) — see favirecon.json", len(sum.Results), matched)
	if len(sum.HashNotFound) > 0 {
		sum.Note += fmt.Sprintf("; %d base(s): hash not in favirecon DB", len(sum.HashNotFound))
	}
	if len(failures) > 0 {
		sum.Note += "; failed bases: " + strings.Join(failures, "; ")
	}
	if err := writeReconSummary(outDir, "favirecon.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "favirecon", Found: true, Ran: true,
			Note: "favirecon: cannot write favirecon.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "favirecon", Found: true, Ran: true, Status: "ok",
		Parsed: len(sum.Results), OutputChannel: string(core.ChannelSummary), Note: sum.Note}
}

// ------------------------------------------------------------------- lbd

// LBDResult is one base's load-balancer verdict. Known is
// false when the text output carried no recognisable verdict
// line — a missing verdict is recorded as unknown, never as
// "no load balancer".
type LBDResult struct {
	Base   string   `json:"base"`
	UsesLB bool     `json:"uses_load_balancer"`
	Known  bool     `json:"verdict_known"`
	Lines  []string `json:"output_lines,omitempty"`
}

// LBDSummary is lbd.json: the load-balancer verdict per base.
type LBDSummary struct {
	Tool    string      `json:"tool"`
	Found   bool        `json:"found"`
	Ran     bool        `json:"ran"`
	Note    string      `json:"note,omitempty"`
	Results []LBDResult `json:"results"`
}

// parseLBD parses lbd's text output for one domain. Real output
// (Kali lbd docs, batch02): per-method lines first
// ("Checking for DNS-Loadbalancing: NOT FOUND", "Checking for
// HTTP-Loadbalancing [Server]: ... FOUND"), then ONE conclusion
// line: "<domain> does Load-balancing. Found via Methods: ..." or
// "<domain> does NOT use Load-balancing." Only the conclusion
// line decides; the old parser searched for "load balanc" (space)
// which never matches the hyphenated real output, so every
// verdict was unknown. No conclusion = unknown, never "no LB".
func parseLBD(out []byte) LBDResult {
	r := LBDResult{}
	lines := splitLines(out)
	stored, _ := capStored(lines, maxLBDStoredLines)
	r.Lines = stored
	for _, line := range lines {
		low := strings.ToLower(line)
		if strings.Contains(low, "does not use load-balancing") || strings.Contains(low, "does not use load balancing") {
			r.UsesLB, r.Known = false, true
			return r
		}
		if strings.Contains(low, "does load-balancing") || strings.Contains(low, "uses load balancing") {
			r.UsesLB, r.Known = true, true
			return r
		}
	}
	return r
}

// RunLBD runs `lbd <domain>` (bare domain only, no URL, no
// flags exist — Kali lbd usage; batch02 fix)
// once per in-scope base, capped at maxLBDBases, and writes
// lbd.json under outDir. Benign probes (DNS + HTTP checks);
// the verdict feeds scope understanding (LB/CDN presence).
// lbd is apt-only, so it resolves through the WSL layer.
func RunLBD(s *core.Scope, bases []string, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	cappedBases := fpBases(s, bases, maxLBDBases)
	if len(cappedBases) == 0 {
		return discovery.ToolStatus{Tool: "lbd", Found: false, Ran: false,
			Note: "lbd: no in-scope bases to check"}
	}
	lt, skip := resolveLinuxTool("lbd")
	if skip != "" {
		return discovery.ToolStatus{Tool: "lbd", Found: false, Ran: false, Note: "lbd: " + skip}
	}
	sum := LBDSummary{Tool: "lbd", Found: true}
	var failures []string
	for _, b := range cappedBases {
		// lbd takes a bare domain (usage: lbd [domain]); passing
		// the https:// base URL breaks its DNS/HTTP checks.
		domain := b
		if u, err := url.Parse(b); err == nil && u.Hostname() != "" {
			domain = u.Hostname()
		}
		out, _, timedOut, runErr := runResolvedToolStrat(lt, fpLBDTimeout, -1, strat, domain)
		if timedOut {
			failures = append(failures, fmt.Sprintf("lbd timed out after %s on %s", fpLBDTimeout, b))
			continue
		}
		if runErr != nil {
			failures = append(failures, fmt.Sprintf("lbd failed on %s: %v", b, runErr))
			continue
		}
		r := parseLBD(out)
		r.Base = b
		sum.Results = append(sum.Results, r)
	}
	if len(sum.Results) == 0 {
		return discovery.ToolStatus{Tool: "lbd", Found: true, Ran: false,
			Note: "lbd: every base failed: " + strings.Join(failures, "; ")}
	}
	sum.Ran = true
	lb := 0
	unknown := 0
	for _, r := range sum.Results {
		if !r.Known {
			unknown++
		} else if r.UsesLB {
			lb++
		}
	}
	sum.Note = fmt.Sprintf("lbd: %d base(s) checked, %d behind a load balancer", len(sum.Results), lb)
	if unknown > 0 {
		sum.Note += fmt.Sprintf(" (%d verdict unknown — see lbd.json)", unknown)
	}
	if len(failures) > 0 {
		sum.Note += "; failed bases: " + strings.Join(failures, "; ")
	}
	if err := writeReconSummary(outDir, "lbd.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "lbd", Found: true, Ran: true,
			Note: "lbd: cannot write lbd.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "lbd", Found: true, Ran: true, Note: sum.Note}
}

// ------------------------------------------------------------- shortscan

// ShortScanResult is one base's IIS short-filename (8.3)
// verdict. Vulnerable false on a completed run is a real
// negative — the technique is IIS-only, so most targets
// answer "no" and that is the expected result, not a skip.
type ShortScanResult struct {
	Base       string   `json:"base"`
	Vulnerable bool     `json:"vulnerable"`
	Paths      []string `json:"paths,omitempty"`
}

// ShortScanSummary is shortscan.json: the 8.3 verdict per
// base. Fingerprint support only — no candidate is ever
// created from a shortscan result here.
type ShortScanSummary struct {
	Tool    string            `json:"tool"`
	Found   bool              `json:"found"`
	Ran     bool              `json:"ran"`
	Note    string            `json:"note,omitempty"`
	Results []ShortScanResult `json:"results"`
}

// parseShortScan parses `shortscan --output json` output: a
// JSON object ({"vulnerable", "paths"/"files"/"found", ...}),
// a JSON array of such objects, or JSONL, one object per line
// (v0.9.2: a {"type":"status",...} record plus a
// {"type":"statistics",...} record — status records only,
// the rest skipped). "vulnerable" may be a bool or a
// "yes"/"true" string. An unparseable document is an error,
// never a "not vulnerable" verdict.
func parseShortScan(data []byte) ([]ShortScanResult, error) {
	decode := func(b []byte) []map[string]any {
		var arr []map[string]any
		if err := json.Unmarshal(b, &arr); err == nil {
			return arr
		}
		var one map[string]any
		if err := json.Unmarshal(b, &one); err == nil && len(one) > 0 {
			return []map[string]any{one}
		}
		return nil
	}
	raw := decode(data)
	if raw == nil {
		// JSONL fallback: installed shortscan v0.9.2 emits
		// one JSON object per line — a {"type":"status",
		// ...,"vulnerable":...} record plus a
		// {"type":"statistics",...} record (proven live on
		// the laptop 2026-11-28). A line with no "type" is
		// kept (a bare result object); the type filter below
		// drops the non-status records.
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			raw = append(raw, decode([]byte(line))...)
		}
	}
	var out []ShortScanResult
	for _, m := range raw {
		// A record with a "type" other than "status"
		// (statistics etc.) carries no verdict — dropping
		// it here also covers a bare statistics object,
		// which the single-object decode above would
		// otherwise accept as a "not vulnerable" result.
		if typ := fpAnyString(m["type"]); typ != "" && typ != "status" {
			continue
		}
		r := ShortScanResult{Vulnerable: fpAnyBool(m["vulnerable"])}
		for _, k := range []string{"paths", "files", "found", "short_paths"} {
			if v := fpAnyStringList(m[k]); len(v) > 0 {
				r.Paths = append(r.Paths, v...)
			}
		}
		out = append(out, r)
	}
	if len(out) == 0 {
		return nil, fmt.Errorf("shortscan: unparseable --output json output")
	}
	return out, nil
}

// RunShortScan runs `shortscan --output json --norecurse
// <base>` once per in-scope base, capped at
// maxShortScanBases, and writes shortscan.json under outDir.
// --norecurse bounds the probe (the pipelines note names
// it). The 8.3 technique is IIS-only; a completed "not
// vulnerable" is a negative, not a failure.
// ShortScanArgs builds the shortscan argv (batch08):
// --concurrency 2 (vendor default 20), --timeout 5,
// --norecurse, --isvuln bail-after-verdict. Live lab 16 Dec:
// even --isvuln sent 258 requests incl. TRACE/DEBUG/PUT/
// DELETE method probes -- this is IIS-only active probing,
// never a generic fingerprint pass.
func ShortScanArgs(path, base string) []string {
	return []string{path, "--output", "json", "--norecurse", "--isvuln",
		"--concurrency", "2", "--timeout", "5", base}
}

// looksIIS reports an IIS fingerprint signal: whatweb.json
// tech or inventory paths (.aspx/.asp) on in-scope hosts.
func looksIIS(inv discovery.Inventory, s *core.Scope, outDir string) (bool, string) {
	if data, err := os.ReadFile(filepath.Join(outDir, "whatweb.json")); err == nil {
		low := strings.ToLower(string(data))
		if strings.Contains(low, "microsoft-iis") || strings.Contains(low, "iis/") || strings.Contains(low, "\"iis\"") {
			return true, "whatweb fingerprinted Microsoft-IIS"
		}
	}
	for _, ep := range inv.Endpoints {
		u, err := url.Parse(ep.URL)
		if err != nil || (!s.HostAllowed(u.Hostname())) {
			continue
		}
		low := strings.ToLower(u.Path)
		if strings.HasSuffix(low, ".aspx") || strings.HasSuffix(low, ".asp") || strings.Contains(low, ".aspx/") {
			return true, "inventory holds IIS path " + ep.URL
		}
	}
	return false, "no IIS fingerprint (no Microsoft-IIS in whatweb.json, no .aspx/.asp paths) — shortscan 8.3 probing is IIS-only and sends ~258 method probes, never runs blind"
}

func RunShortScan(inv discovery.Inventory, s *core.Scope, bases []string, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	if ok, reason := looksIIS(inv, s, outDir); !ok {
		return discovery.ToolStatus{Tool: "shortscan", Found: false, Ran: false,
			Note: "shortscan: skipped — " + reason}
	}
	// NEXT137 per-endpoint tailored: IIS evidence wala root
	// pehle. Sirf crawl base scan karne se shortscan main
	// twin (non-IIS) par chala aur asal IIS service (18084)
	// kabhi measure hi nahi hui -- vulnerable:false wahan
	// jhootha negative tha. Inventory .aspx roots pehle,
	// phir diye gaye bases, cap waisa hi.
	ordered := []string{}
	seenBase := map[string]bool{}
	for _, ep := range inv.Endpoints {
		u, err := url.Parse(ep.URL)
		if err != nil || u.Host == "" || !s.HostAllowed(u.Hostname()) {
			continue
		}
		low := strings.ToLower(u.Path)
		if !strings.HasSuffix(low, ".aspx") && !strings.HasSuffix(low, ".asp") {
			continue
		}
		root := u.Scheme + "://" + u.Host
		if !seenBase[root] {
			seenBase[root] = true
			ordered = append(ordered, root)
		}
	}
	for _, b := range bases {
		if !seenBase[b] {
			seenBase[b] = true
			ordered = append(ordered, b)
		}
	}
	cappedBases := fpBases(s, ordered, maxShortScanBases)
	if len(cappedBases) == 0 {
		return discovery.ToolStatus{Tool: "shortscan", Found: false, Ran: false,
			Note: "shortscan: no in-scope bases to scan"}
	}
	path, skip := fpResolveNative("shortscan")
	if skip != "" {
		return discovery.ToolStatus{Tool: "shortscan", Found: false, Ran: false, Note: "shortscan: " + skip}
	}
	sum := ShortScanSummary{Tool: "shortscan", Found: true}
	var failures []string
	for _, b := range cappedBases {
		out, _, timedOut, runErr := runReconWithStrategy("", fpShortScanTimeout, -1, strat, ShortScanArgs(path, b)...)
		if timedOut {
			failures = append(failures, fmt.Sprintf("shortscan timed out after %s on %s", fpShortScanTimeout, b))
			continue
		}
		if runErr != nil {
			failures = append(failures, fmt.Sprintf("shortscan failed on %s: %v", b, runErr))
			continue
		}
		results, err := parseShortScan(out)
		if err != nil {
			failures = append(failures, fmt.Sprintf("shortscan on %s: %v", b, err))
			continue
		}
		for _, r := range results {
			r.Base = b
			sum.Results = append(sum.Results, r)
		}
		if len(results) == 0 {
			failures = append(failures, fmt.Sprintf("shortscan: empty result for %s", b))
		}
	}
	if len(sum.Results) == 0 {
		return discovery.ToolStatus{Tool: "shortscan", Found: true, Ran: false,
			Note: "shortscan: every base failed: " + strings.Join(failures, "; ")}
	}
	sum.Ran = true
	vuln := 0
	for _, r := range sum.Results {
		if r.Vulnerable {
			vuln++
		}
	}
	sum.Note = fmt.Sprintf("shortscan: %d base(s) scanned, %d with 8.3 short-filename behaviour (IIS-only technique) — see shortscan.json", len(sum.Results), vuln)
	if len(failures) > 0 {
		sum.Note += "; failed bases: " + strings.Join(failures, "; ")
	}
	if err := writeReconSummary(outDir, "shortscan.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "shortscan", Found: true, Ran: true,
			Note: "shortscan: cannot write shortscan.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "shortscan", Found: true, Ran: true, Note: sum.Note}
}

// ------------------------------------------------------------- urlcrazy

// URLCrazyResult is one generated lookalike domain. InScope
// is the scope.yaml verdict — the STRICT scope filter: only
// lookalikes that are in-scope ever feed follow-up, and this
// runner feeds none (usually the count is 0). Generated
// lookalikes are context only, never targets.
type URLCrazyResult struct {
	Domain  string `json:"domain"`
	InScope bool   `json:"in_scope"`
}

// URLCrazySummary is urlcrazy.json: the generated lookalike
// domains for the scope root, each with its scope verdict.
type URLCrazySummary struct {
	Tool    string           `json:"tool"`
	Found   bool             `json:"found"`
	Ran     bool             `json:"ran"`
	Note    string           `json:"note,omitempty"`
	Root    string           `json:"root_domain"`
	Domains []URLCrazyResult `json:"domains"`
	Count   int              `json:"count"`
	InScope int              `json:"in_scope_count"`
	Capped  bool             `json:"capped"`
}

// fpDomainRe matches a bare domain token (one label or more,
// TLD of 2+ letters). urlcrazy prints a table, so the parser
// takes the first domain-looking token per line.
var fpDomainRe = regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]*[a-zA-Z0-9])?)+$`)

// parseURLCrazy parses urlcrazy's text output for one root
// domain: one generated domain per line (the first
// domain-looking token on the line). Header lines ("Typo",
// "URLCrazy", dashes), the "Original:" line and the root
// domain itself are skipped. Each domain carries its
// HostAllowed verdict at parse time.
func parseURLCrazy(out []byte, root string, s *core.Scope) []URLCrazyResult {
	var domains []URLCrazyResult
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		low := strings.ToLower(line)
		if strings.HasPrefix(low, "typo") || strings.HasPrefix(low, "urlcrazy") ||
			strings.HasPrefix(low, "original") || strings.HasPrefix(low, "domain") ||
			strings.HasPrefix(line, "---") || strings.HasPrefix(line, "===") {
			continue
		}
		var domain string
		for _, tok := range strings.Fields(line) {
			tok = strings.Trim(tok, ",;:")
			if fpDomainRe.MatchString(tok) {
				domain = strings.ToLower(tok)
				break
			}
		}
		if domain == "" || domain == strings.ToLower(root) || seen[domain] {
			continue
		}
		seen[domain] = true
		inScope := false
		if s != nil {
			inScope = s.HostAllowed(domain)
		}
		domains = append(domains, URLCrazyResult{Domain: domain, InScope: inScope})
	}
	return domains
}

// RunURLCrazy runs `urlcrazy <root domain>` (positional
// domain only — the pipelines entry is flags-unverified, so
// no flag is passed) once for the scope root and writes
// urlcrazy.json under outDir. The root is the hostname of
// the first in-scope crawl base. STRICT scope filter: every
// generated lookalike is recorded with its in-scope verdict
// and NONE of them is ever fed to a prober — this runner
// produces context only. urlcrazy is apt-only, so it
// resolves through the WSL layer.
func RunURLCrazy(s *core.Scope, bases []string, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	root := ""
	for _, b := range fpBases(s, bases, 1) {
		if u, err := url.Parse(b); err == nil && u.Hostname() != "" {
			root = u.Hostname()
			break
		}
	}
	if root == "" {
		return discovery.ToolStatus{Tool: "urlcrazy", Found: false, Ran: false,
			Note: "urlcrazy: no in-scope base to derive a root domain from"}
	}
	lt, skip := resolveLinuxTool("urlcrazy")
	if skip != "" {
		return discovery.ToolStatus{Tool: "urlcrazy", Found: false, Ran: false, Note: "urlcrazy: " + skip}
	}
	out, _, timedOut, runErr := runResolvedToolStrat(lt, fpURLCrazyTimeout, -1, strat, root)
	if timedOut {
		return discovery.ToolStatus{Tool: "urlcrazy", Found: true, Ran: true,
			Note: "urlcrazy timed out after " + fpURLCrazyTimeout.String() + " on " + root}
	}
	if runErr != nil {
		return discovery.ToolStatus{Tool: "urlcrazy", Found: true, Ran: true,
			Note: fmt.Sprintf("urlcrazy failed on %s: %v", root, runErr)}
	}
	domains := parseURLCrazy(out, root, s)
	stored, capped := capStoredURLCrazy(domains, maxURLCrazyStored)
	inScope := 0
	for _, d := range domains {
		if d.InScope {
			inScope++
		}
	}
	sum := URLCrazySummary{Tool: "urlcrazy", Found: true, Ran: true, Root: root,
		Domains: stored, Count: len(domains), InScope: inScope, Capped: capped}
	sum.Note = fmt.Sprintf("urlcrazy: %d lookalike domain(s) generated for %s, %d in-scope — lookalikes are context only, never targets; see urlcrazy.json",
		len(domains), root, inScope)
	if err := writeReconSummary(outDir, "urlcrazy.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "urlcrazy", Found: true, Ran: true,
			Note: "urlcrazy: cannot write urlcrazy.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "urlcrazy", Found: true, Ran: true, Note: sum.Note}
}

// capStoredURLCrazy caps a lookalike list like capStored
// does for string lists.
func capStoredURLCrazy(in []URLCrazyResult, capN int) ([]URLCrazyResult, bool) {
	if len(in) <= capN {
		return in, false
	}
	return in[:capN], true
}

// -------------------------------------------------------------- wafme0w

// WAFMe0wResult is one base's WAF fingerprint: which WAF, if
// any, fronts it. It is payload-selection input (which WAF,
// what it eats) for the hunters — not a finding.
type WAFMe0wResult struct {
	Base     string `json:"base"`
	Detected bool   `json:"detected"`
	WAF      string `json:"waf,omitempty"`
}

// WAFMe0wSummary is wafme0w.json: the WAF fingerprint per
// base.
type WAFMe0wSummary struct {
	Tool    string          `json:"tool"`
	Found   bool            `json:"found"`
	Ran     bool            `json:"ran"`
	Note    string          `json:"note,omitempty"`
	Results []WAFMe0wResult `json:"results"`
}

// parseWAFMe0w parses a `wafme0w -O <file.json>` report: a
// JSON object, a JSON array of objects, or JSONL. The WAF
// name is read from "waf" (string, or a list whose first
// entry wins), "waf_name" or "detected_waf"; "detected" may
// be a bool or inferred from a non-empty WAF name. An entry
// with neither a name nor a detected=true is a completed
// "no WAF" result, not a parse failure — the caller records
// it as Detected=false.
func parseWAFMe0w(data []byte) []WAFMe0wResult {
	// batch08 live lab real shape: a JSON array of
	// {target, origin, outcome:{state, matches:[{product}]}}.
	// No match = outcome without matches (a completed
	// "no WAF" result, kept so the base is accounted for).
	var rows []struct {
		Target   string `json:"target"`
		WAF      string `json:"waf"`
		Detected *bool  `json:"detected"`
		Outcome  struct {
			State   string `json:"state"`
			Matches []struct {
				Product string `json:"product"`
				Name    string `json:"name"`
			} `json:"matches"`
		} `json:"outcome"`
	}
	if json.Unmarshal(data, &rows) != nil {
		var one struct {
			Target   string `json:"target"`
			WAF      string `json:"waf"`
			Detected *bool  `json:"detected"`
			Outcome  struct {
				State   string `json:"state"`
				Matches []struct {
					Product string `json:"product"`
					Name    string `json:"name"`
				} `json:"matches"`
			} `json:"outcome"`
		}
		if json.Unmarshal(data, &one) != nil || one.Target == "" {
			return nil
		}
		rows = append(rows, one)
	}
	var out []WAFMe0wResult
	for _, r := range rows {
		var names []string
		for _, m := range r.Outcome.Matches {
			n := m.Product
			if n == "" {
				n = m.Name
			}
			if n != "" {
				names = append(names, n)
			}
		}
		if len(names) == 0 && r.WAF != "" && !strings.EqualFold(r.WAF, "none") {
			names = append(names, r.WAF)
		}
		if len(names) == 0 {
			out = append(out, WAFMe0wResult{Base: r.Target})
			continue
		}
		out = append(out, WAFMe0wResult{Base: r.Target, Detected: true, WAF: strings.Join(names, ", ")})
	}
	return out
}

// WAFMe0wArgs builds the wafme0w argv (batch08): --baseline
// (one normal request; vendor default is ACTIVE probing with
// XSS/XXE/LFI/SQLi/CMDi payloads at concurrency 20, rate
// pacing OFF -- live lab 16 Dec), -c 1, --rate/--per-origin-
// rate 5, --max-requests 5, --no-colors.
func WAFMe0wArgs(path, base, outFile string) []string {
	return []string{path, "-t", base, "-O", outFile, "--baseline",
		"-c", "1", "--rate", "5", "--per-origin-rate", "5",
		"--max-requests", "5", "--no-colors"}
}

// RunWAFMe0w fingerprints each in-scope base's WAF with
// `wafme0w -t <base> -O <file.json>` (one run per base,
// capped at maxFingerprintBases) and writes wafme0w.json
// under outDir. A few benign probes per base; the WAF
// identity feeds hunter payload choice. Check order is
// input first, binary second (Batch 3 most-specific-reason
// rule).
func RunWAFMe0w(s *core.Scope, bases []string, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	cappedBases := fpBases(s, bases, maxFingerprintBases)
	if len(cappedBases) == 0 {
		return discovery.ToolStatus{Tool: "wafme0w", Found: false, Ran: false,
			Note: "wafme0w: no in-scope bases to fingerprint"}
	}
	path, skip := fpResolveNative("wafme0w")
	if skip != "" {
		return discovery.ToolStatus{Tool: "wafme0w", Found: false, Ran: false, Note: "wafme0w: " + skip}
	}
	sum := WAFMe0wSummary{Tool: "wafme0w", Found: true}
	var failures []string
	for _, b := range cappedBases {
		tmp, err := os.MkdirTemp("", "shikari-wafme0w-*")
		if err != nil {
			failures = append(failures, "wafme0w: cannot make temp dir: "+err.Error())
			continue
		}
		outFile := filepath.Join(tmp, "wafme0w.json")
		_, _, timedOut, runErr := runReconWithStrategy("", fpWAFMe0wTimeout, -1, strat, WAFMe0wArgs(path, b, outFile)...)
		if timedOut {
			failures = append(failures, fmt.Sprintf("wafme0w timed out after %s on %s", fpWAFMe0wTimeout, b))
			os.RemoveAll(tmp)
			continue
		}
		if runErr != nil {
			failures = append(failures, fmt.Sprintf("wafme0w failed on %s: %v", b, runErr))
			os.RemoveAll(tmp)
			continue
		}
		data, err := os.ReadFile(outFile)
		os.RemoveAll(tmp)
		if err != nil || len(data) == 0 {
			failures = append(failures, fmt.Sprintf("wafme0w: no -O output for %s", b))
			continue
		}
		results := parseWAFMe0w(data)
		if len(results) == 0 {
			failures = append(failures, fmt.Sprintf("wafme0w: unparseable -O output for %s", b))
			continue
		}
		for _, r := range results {
			r.Base = b
			sum.Results = append(sum.Results, r)
		}
	}
	if len(sum.Results) == 0 {
		return discovery.ToolStatus{Tool: "wafme0w", Found: true, Ran: false,
			Note: "wafme0w: every base failed: " + strings.Join(failures, "; ")}
	}
	sum.Ran = true
	detected := 0
	names := map[string]bool{}
	for _, r := range sum.Results {
		if r.Detected {
			detected++
			if r.WAF != "" {
				names[r.WAF] = true
			}
		}
	}
	var wafNames []string
	for n := range names {
		wafNames = append(wafNames, n)
	}
	sort.Strings(wafNames)
	sum.Note = fmt.Sprintf("wafme0w: %d base(s) fingerprinted, %d behind a WAF", len(sum.Results), detected)
	if len(wafNames) > 0 {
		sum.Note += " (" + strings.Join(wafNames, ", ") + ")"
	}
	sum.Note += " — see wafme0w.json"
	if len(failures) > 0 {
		sum.Note += "; failed bases: " + strings.Join(failures, "; ")
	}
	if err := writeReconSummary(outDir, "wafme0w.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "wafme0w", Found: true, Ran: true,
			Note: "wafme0w: cannot write wafme0w.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "wafme0w", Found: true, Ran: true, Note: sum.Note}
}
