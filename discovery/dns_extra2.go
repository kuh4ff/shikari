// Takeover corroboration + IP-to-hostname enrichment (wire-all
// Phase 2, Batch 2, 2026-11-28): subzy + SubOver + subzy
// (hunt-phase takeover checkers) and hakrevdns + hakip2host
// (discovery-phase reverse-DNS enrichment). All five only ever
// touch in-scope hosts, through the same subdomainInScope rule
// Batch 5 established (discovery/dns_extra.go): OutOfScope
// vetoes first; then the target itself, HostAllowed, or a proper
// subdomain of the target. Every runner filters its binary input
// through it AND re-checks tool output through it before merging
// or storing anything.
//
// Merge points:
//   - subzy / SubOver / subzy run OUTSIDE the chain, in
//     cmdDiscover right after subjack, on the same in-scope
//     subdomain set, and write discovery/subzy.json /
//     subover.json / subzy.json; cmdHunt converts the hits
//     to candidates (LoadSubzyHits + SubzyCandidates, and the
//     same for the other two). A fingerprint hit is a
//     CANDIDATE (Low/Medium), never a finding — the takeover
//     still needs the hunter's manual proof (claiming the
//     dangling resource), same as subjack.
//   - hakrevdns / hakip2host run INSIDE RunSubdomains
//     (discovery/subdomains.go), after dnsx and before
//     puredns: they map the IPs dnsx just resolved back to
//     hostnames, and in-scope hostnames merge into the shared
//     `names` map (the shuffledns precedent) so they flow
//     through puredns -> httpx like any enumerated name.
//     The merge is scope-guarded (subdomainInScope) and
//     capped; out-of-scope hostnames are dropped and counted,
//     never fed to a follow-up. There is deliberately NO
//     addURL/Inventory merge here: addURL dedups on (method,
//     path) host-blind, so a new hostname would not
//     materialise as a follow-up probe — the names-map merge
//     is the one that actually feeds httpx (see the dig
//     CNAME honest limit in discovery/recon_extra.go).
//
// pipelines.json drift in this batch (the file is the drift
// reference and is left UNCHANGED, per lane convention):
//   - subzy gains `--https --timeout 30 --output <file>.json`:
//     --https matches subjack -ssl / SubOver -https (the input
//     hosts are bare names, so without it the tool defaults
//     to http://); --timeout 30 is the per-host budget
//     attested in real usage; --output writes the JSON file
//     that is the parse source (DeepWiki: "export the result
//     to a JSON file if output is enabled").
//   - subzy gains `-o <file>.json`: the pipelines argv has
//     no output flag, but -o is the only machine-readable
//     output (README: "If the file ends with .json, subzy
//     will automatically switch to JSON format"); stdout is
//     never parsed for subzy.
//   - SubOver, hakrevdns and hakip2host match their pipelines
//     argv exactly (SubOver -l -https -t 20; hakrevdns -d on
//     stdin; hakip2host with no flags on stdin). traceroute
//     has no pipelines argv (non_web_excluded, class
//     network); its argv is documented in
//     modules/external/traceroute.go.
//
// Output formats — what is VERIFIED vs what is TOLERANT
// (read before trusting a 0-hit run):
//   - hakrevdns: VERIFIED (README via DeepWiki, main.go
//     110-115): stdin IPs, `-d` prints one bare hostname per
//     line, trailing dot stripped; default form is
//     `IP<TAB>hostname.` — the parser accepts both.
//   - hakip2host: VERIFIED (repo README): stdin IPs; lines
//     are `[DNS-PTR] <IP> <host>.`, `[SSL-SAN] <IP> <host>`
//     and `[SSL-CN] <IP> <host>` (PTR + TLS SAN/CN checks).
//   - subzy JSON: NOT pinned to a primary source — the
//     README documents -o/.json switching but shows no
//     schema. ParseTakeoverJSON accepts the subjack Result
//     shape {subdomain, vulnerable, service,
//     nonexist_domain} (subzy is "based on @haccer's
//     subjack script"), the Take-Over shape {target,
//     vulnerable, service}, a {"results": [...]} wrapper,
//     JSONL and plain-string arrays. A run whose JSON file
//     is missing, or whose rows carry no recognisable host
//     field, is a PARSE FAILURE, never "0 hits" — the first
//     laptop run must confirm which shape the installed
//     build emits (same open question as Batch 5's subjack
//     fingerprints.json).
//   - subzy JSON: the --output file shape is NOT pinned
//     (DeepWiki confirms a JSON export exists and the Result
//     carries a ResStatus enum — "http error" / "response
//     error" / "vulnerable" / "not vulnerable" — but not the
//     marshalled field names). The runner parses the JSON
//     file first and falls back to the console lines
//     ([ VULNERABLE ] / [ NOT VULNERABLE ] / [HTTP ERROR],
//     attested in terminal recordings) when the file is
//     missing or unparseable; a run with neither a parsable
//     file nor a recognisable console line is a parse
//     failure, never "0 hits".
//   - SubOver stdout: NOT pinned to a primary source
//     (SubOver is discontinued upstream; the revival fork
//     documents the flags only). The parser is line-tolerant:
//     a line counts as a hit when it contains VULNERABLE
//     (not NOT VULNERABLE) AND names an input host. The
//     first laptop run must confirm the exact line shape.
//   - SubOver also needs its fingerprint data file:
//     providers.json next to the binary (or -p <path>), per
//     the revival fork ("either have a file named
//     providers.json in your current working directory or
//     provide the path via -p"). The runner passes -p when
//     it finds providers.json / provider.json next to the
//     binary or in the CWD; when it finds neither it runs
//     without -p and lets the exit code speak. subzy has
//     the same shape of question with ./fingerprints.json
//     (README: `-c`, default `./fingerprints.json`) —
//     likewise left to the first run to confirm.
package discovery

import (
	"bufio"
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"shikari/core"
	"shikari/tools"
)

// Timeouts: the three takeover checkers are bulk runs over a
// whole subdomain set, so they get the 600s bulk-run bound
// (same as subjack/arjun/dirsearch). hakrevdns/hakip2host get
// the chain-step standard 300s (same as dnsx/httpx): PTR
// lookups are milliseconds each, and hakip2host's TLS fetches
// are one handshake per IP — a normal enum finishes in well
// under a minute.
const (
	takeoverTimeoutSec = 600
	hakTimeoutSec      = 300
)

// maxTakeoverHits caps the hits stored per takeover checker
// (same 100 as subjack — a fingerprint match is the
// exception, but a pathological enum must not flood the
// summary; the cap is named in the note when hit).
const maxTakeoverHits = 100

// maxHakNew caps the new hostnames one hak run may add to the
// shared enum map (same 1000 as shuffledns — the tool output
// itself is never truncated, only the merge).
const maxHakNew = 1000

// maxHakIPs caps the IPs fed to one hak run (reverse DNS at
// scale is still one lookup per IP; a huge enum's tail is
// shared-infra trivia, not recon signal — the cap is named in
// the note when hit).
const maxHakIPs = 500

// TakeoverHit is one vulnerable row from any of the three
// corroborating takeover checkers (subzy, SubOver, subzy):
// the host the fingerprint matched on, the service it claims,
// and the nonexistent domain when the tool reports one. It is
// the same shape as Batch 5's SubjackHit, so the three
// corroborators convert to candidates through the same
// contract (Low/Medium, candidate only).
type TakeoverHit struct {
	Host              string `json:"host"`
	Service           string `json:"service,omitempty"`
	NonexistentDomain string `json:"nonexist_domain,omitempty"`
}

// TakeoverSummary is discovery/subzy.json, discovery/subover.json
// and discovery/subzy.json (one shared shape — the `tool`
// field names which checker wrote it — instead of three
// identical structs). ParseFrom records which source the hits
// came from ("json" or "stdout"); it is empty on a skip.
type TakeoverSummary struct {
	Tool        string        `json:"tool"`
	Found       bool          `json:"found"`
	Ran         bool          `json:"ran"`
	Note        string        `json:"note"`
	Generated   string        `json:"generated"`
	Checked     int           `json:"checked"`
	Hits        []TakeoverHit `json:"hits,omitempty"`
	Capped      bool          `json:"capped,omitempty"`
	ParseFrom   string        `json:"parse_from,omitempty"`
	Fingerprint string        `json:"fingerprint_file,omitempty"`
}

// HakSummary is discovery/hakrevdns.json and
// discovery/hakip2host.json (one shared shape; `tool` names
// which one). Dropped counts hostnames the tool returned that
// failed the scope filter — shared-infra names that are not
// subdomains of the target never feed follow-up, and the drop
// is visible here instead of silent.
type HakSummary struct {
	Tool       string   `json:"tool"`
	Found      bool     `json:"found"`
	Ran        bool     `json:"ran"`
	Note       string   `json:"note"`
	Generated  string   `json:"generated"`
	Input      int      `json:"input"`
	Added      int      `json:"added"`
	Dropped    int      `json:"dropped"`
	FoundNames []string `json:"found_names,omitempty"`
	Capped     bool     `json:"capped,omitempty"`
}

// takeoverInputHosts returns the scope-filtered, sorted hosts a
// takeover checker may see, from the SubdomainResults
// RunSubdomains produced. It mirrors RunSubjack's input filter
// (same loop, same rule) so the three corroborators check
// exactly the set subjack checked — an out-of-scope row never
// reaches a binary and never becomes a hit.
func takeoverInputHosts(s *core.Scope, results []SubdomainResult) []string {
	var hosts []string
	seen := map[string]bool{}
	for _, r := range results {
		h := strings.ToLower(strings.TrimSpace(r.Name))
		if h == "" || seen[h] || !subdomainInScope(s, h) {
			continue
		}
		seen[h] = true
		hosts = append(hosts, h)
	}
	sort.Strings(hosts)
	return hosts
}

// takeoverRow is one row of a takeover checker's JSON output,
// in any of the shapes the tools are documented to emit:
//   - subjack/subzy: {subdomain, vulnerable, service,
//     nonexist_domain} (pkg.go.dev: subjack.Results; subzy
//     is "based on @haccer's subjack script").
//   - Take-Over lineage: {target, vulnerable, service,
//     http_error} (bytesizego, 2026-06-07).
//   - subzy: the --output JSON export (field names not pinned
//     — see the file header); host may arrive as subdomain,
//     target, host, domain or url, and vulnerability as a
//     boolean or a status string ("vulnerable" /
//     "not vulnerable" / "http error" / "response error").
//
// A row with no `vulnerable` key and no status string is read
// as a vulnerable-only list entry (vulnerable = true): the -o
// files of these tools record hits, and a file that lists a
// host without a verdict is a hit list, not a full report.
type takeoverRow struct {
	Subdomain   string `json:"subdomain"`
	Target      string `json:"target"`
	Host        string `json:"host"`
	Domain      string `json:"domain"`
	URL         string `json:"url"`
	Service     string `json:"service"`
	Nonexistent string `json:"nonexist_domain"`
	Vulnerable  *bool  `json:"vulnerable"`
	Status      string `json:"status"`
	ResStatus   string `json:"res_status"`
}

func (r takeoverRow) hostname() string {
	for _, h := range []string{r.Subdomain, r.Target, r.Host, r.Domain, r.URL} {
		h = strings.ToLower(strings.TrimSpace(h))
		h = strings.TrimPrefix(h, "https://")
		h = strings.TrimPrefix(h, "http://")
		h = strings.TrimSuffix(h, "/")
		if h != "" {
			return h
		}
	}
	return ""
}

func (r takeoverRow) isVulnerable() bool {
	if r.Vulnerable != nil {
		return *r.Vulnerable
	}
	for _, st := range []string{r.Status, r.ResStatus} {
		if st = strings.ToLower(strings.TrimSpace(st)); st != "" {
			return st == "vulnerable"
		}
	}
	return true
}

// TakeoverParse is the result of ParseTakeoverJSON: the hits,
// plus Rows (row objects decoded, any shape) and Unparsed
// (rows decoded that carried no recognisable host field). A
// file that parses but yields Rows > 0, Hits == 0 and
// Unparsed == Rows is a schema mismatch, not a clean run —
// the caller reports it as a parse failure, never "0 hits".
type TakeoverParse struct {
	Hits     []TakeoverHit
	Rows     int
	Unparsed int
}

// ParseTakeoverJSON parses a takeover checker's -o/--output
// JSON file: a JSON array of row objects, a {"results": [...]}
// (or {"hits": [...]}) wrapper, a single row object, JSONL
// (one row per line), or an array of bare hostname strings.
// Only vulnerable rows become hits; a not-vulnerable row is
// not a hit and is dropped, never stored. Hosts are
// lowercased, a stray scheme prefix is stripped, duplicates
// collapse (first service wins). An empty file parses as zero
// hits with zero rows, not an error — the CALLER
// distinguishes "ran, 0 hits" (empty array) from "no output
// file" (file missing) by checking the file exists first.
func ParseTakeoverJSON(data []byte) (TakeoverParse, error) {
	var out TakeoverParse
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return out, nil
	}
	var raw []json.RawMessage
	switch trimmed[0] {
	case '[':
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return out, fmt.Errorf("takeover JSON: %w", err)
		}
	case '{':
		var wrapper struct {
			Results []json.RawMessage `json:"results"`
			Hits    []json.RawMessage `json:"hits"`
		}
		if err := json.Unmarshal(trimmed, &wrapper); err != nil {
			// Not one object — maybe JSONL (one object
			// per line, so the blob starts with '{' too).
			if lines := jsonlLines(data); len(lines) > 0 {
				raw = lines
			} else {
				return out, fmt.Errorf("takeover JSON: %w", err)
			}
		} else {
			switch {
			case len(wrapper.Results) > 0:
				raw = wrapper.Results
			case len(wrapper.Hits) > 0:
				raw = wrapper.Hits
			default:
				raw = []json.RawMessage{trimmed}
			}
		}
	default:
		raw = jsonlLines(data)
		if len(raw) == 0 {
			return out, fmt.Errorf("takeover JSON: unrecognised content")
		}
	}
	seen := map[string]bool{}
	for _, m := range raw {
		out.Rows++
		// A bare string row is a hostname in a
		// vulnerable-only list.
		var s string
		if err := json.Unmarshal(m, &s); err == nil {
			h := strings.ToLower(strings.TrimSpace(s))
			h = strings.TrimPrefix(h, "https://")
			h = strings.TrimPrefix(h, "http://")
			h = strings.TrimSuffix(h, "/")
			if h == "" || !validDNSName(h) || seen[h] {
				out.Unparsed++
				continue
			}
			seen[h] = true
			out.Hits = append(out.Hits, TakeoverHit{Host: h})
			continue
		}
		var r takeoverRow
		if err := json.Unmarshal(m, &r); err != nil {
			return out, fmt.Errorf("takeover JSON row %s: %w", string(m), err)
		}
		h := r.hostname()
		if h == "" || !validDNSName(h) {
			out.Unparsed++
			continue
		}
		if !r.isVulnerable() || seen[h] {
			continue
		}
		seen[h] = true
		out.Hits = append(out.Hits, TakeoverHit{Host: h, Service: r.Service, NonexistentDomain: r.Nonexistent})
	}
	return out, nil
}

// jsonlLines splits data into its non-empty lines (each a
// standalone JSON value) for the JSONL shape.
func jsonlLines(data []byte) []json.RawMessage {
	var raw []json.RawMessage
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		raw = append(raw, append([]byte(nil), line...))
	}
	return raw
}

var takeoverParenRe = regexp.MustCompile(`\(([^()]*)\)`)

// parseVulnerableStdout parses a takeover checker's console
// output (subzy's `[ VULNERABLE ]` / `[ NOT VULNERABLE ]` /
// `[HTTP ERROR]` lines, attested in terminal recordings, and
// SubOver's `[VULNERABLE] <host> (<service>)` line shape):
// a line counts as a hit when it contains VULNERABLE (not NOT
// VULNERABLE) AND names an input host. `checked` is true when
// any recognisable result line was seen at all — the caller
// uses it to tell "ran, 0 hits" from "output I cannot read".
// The service is the first parenthesised group on the line,
// when there is one. Hosts are matched against the input set
// only: a VULNERABLE line naming a host the tool was never
// asked about is banner junk, not a hit.
func parseVulnerableStdout(data []byte, input map[string]bool) (hits []TakeoverHit, checked bool) {
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := sc.Text()
		upper := strings.ToUpper(line)
		if !strings.Contains(upper, "VULNERABLE") && !strings.Contains(upper, "HTTP ERROR") {
			continue
		}
		checked = true
		if strings.Contains(upper, "NOT VULNERABLE") {
			continue
		}
		// An HTTP ERROR line proves the output is
		// readable (checked) but is not a hit: the
		// host errored, it was not found vulnerable.
		if !strings.Contains(upper, "VULNERABLE") {
			continue
		}
		var host string
		for _, f := range strings.Fields(line) {
			c := strings.ToLower(strings.TrimSpace(f))
			c = strings.TrimPrefix(c, "https://")
			c = strings.TrimPrefix(c, "http://")
			c = strings.Trim(c, ".,;)]}/\"'")
			if c != "" && input[c] && !seen[c] {
				host = c
				break
			}
		}
		if host == "" || seen[host] {
			continue
		}
		seen[host] = true
		service := ""
		if m := takeoverParenRe.FindStringSubmatch(line); m != nil {
			service = strings.TrimSpace(m[1])
		}
		hits = append(hits, TakeoverHit{Host: host, Service: service})
	}
	return hits, checked
}

// ParseHakRevDNSLines parses `hakrevdns -d` output: one bare
// hostname per line (README: "-d prints domains only (no PTR
// decoration)", trailing dot stripped by the tool). The
// default `IP<TAB>hostname.` form is accepted too, so a run
// without -d still parses. Lines are lowercased, the trailing
// dot is stripped, and anything that is not a bare hostname
// is dropped. Scope filtering is the CALLER's job.
func ParseHakRevDNSLines(data []byte) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		h = strings.TrimSuffix(h, ".")
		h = strings.TrimPrefix(h, "*.")
		// batch06: a bare IP line is not a hostname.
		if h == "" || net.ParseIP(h) != nil || !validDNSName(h) || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 2 && net.ParseIP(fields[0]) != nil {
			add(fields[1])
			continue
		}
		if len(fields) == 1 {
			add(line)
		}
	}
	return out, sc.Err()
}

// ParseHakIP2HostLines parses `hakip2host` output (repo
// README, verified 2026-11-28): `[DNS-PTR] <IP> <host>.`,
// `[SSL-SAN] <IP> <host>` and `[SSL-CN] <IP> <host>` — one
// hostname per line, the last field, trailing dot stripped.
// A bare `IP host` line is accepted too. Scope filtering is
// the CALLER's job.
func ParseHakIP2HostLines(data []byte) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		h = strings.TrimSuffix(h, ".")
		// batch06: wildcard SANs ("*.example.com") are the
		// most valuable hakip2host output and were dropped
		// by validDNSName; merge the wildcard parent.
		h = strings.TrimPrefix(h, "*.")
		if h == "" || net.ParseIP(h) != nil || !validDNSName(h) || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		// Tagged form: [DNS-PTR] / [SSL-SAN] / [SSL-CN].
		if len(fields) >= 3 && strings.HasPrefix(fields[0], "[") && net.ParseIP(fields[1]) != nil {
			add(fields[len(fields)-1])
			continue
		}
		// Bare form: IP host.
		if len(fields) == 2 && net.ParseIP(fields[0]) != nil {
			add(fields[1])
			continue
		}
	}
	return out, sc.Err()
}

// hakInputIPs returns the IPs a hak tool may resolve: the
// target itself when it is an IP, else the distinct A/AAAA
// answers dnsx returned for the enumerated names, sorted for
// a stable run. Capped at maxHakIPs (capped reports whether
// the cap bit). A hostname target with no dnsx answers yields
// no IPs — the caller skips with that reason.
func hakInputIPs(s *core.Scope, dnsRecords []DNSRecord) (ips []string, capped bool) {
	if s == nil {
		return nil, false
	}
	if ip := net.ParseIP(strings.TrimSpace(s.Target)); ip != nil {
		return []string{ip.String()}, false
	}
	seen := map[string]bool{}
	for _, r := range dnsRecords {
		// batch06: only IPs of in-scope records, and never
		// private/loopback/link-local derived IPs —
		// hakip2host TLS-connects to every IP it is fed, so
		// a name resolving to 127.0.0.1/10.x (rebinding or
		// internal split-horizon) must not become a probe
		// of the hunter's own network. An explicitly-scoped
		// IP target above is the user's own choice and is
		// unaffected.
		if !subdomainInScope(s, r.Host) {
			continue
		}
		for _, ip := range append(append([]string{}, r.A...), r.AAAA...) {
			ip = strings.TrimSpace(ip)
			parsedIP := net.ParseIP(ip)
			if ip == "" || seen[ip] || parsedIP == nil {
				continue
			}
			if parsedIP.IsLoopback() || parsedIP.IsPrivate() ||
				parsedIP.IsLinkLocalUnicast() || parsedIP.IsLinkLocalMulticast() ||
				parsedIP.IsUnspecified() {
				continue
			}
			seen[ip] = true
			ips = append(ips, ip)
		}
	}
	sort.Strings(ips)
	if len(ips) > maxHakIPs {
		return ips[:maxHakIPs], true
	}
	return ips, false
}

// mergeHakHosts merges hak-discovered hostnames into the
// shared enum map: scope-filtered (a hostname outside the
// subdomain boundary never enters the map), deduped against
// the enum, merge capped at maxHakNew (the tool output itself
// is never truncated — only the merge). dropped counts the
// out-of-scope hostnames, so shared-infra noise is visible.
// stored is the added names for the summary, capped at
// maxDNSStored. Pure, so the cap and scope rules are
// unit-testable without the binary.
func mergeHakHosts(s *core.Scope, names map[string]bool, found []string) (added int, stored []string, dropped int, capped bool) {
	for _, h := range found {
		if !subdomainInScope(s, h) {
			dropped++
			continue
		}
		if names[h] {
			continue
		}
		if added >= maxHakNew {
			capped = true
			continue
		}
		names[h] = true
		added++
		if len(stored) < maxDNSStored {
			stored = append(stored, h)
		}
	}
	return added, stored, dropped, capped
}

// capTakeoverHits caps the hits stored in a takeover summary
// at maxTakeoverHits. Pure, so the cap is unit-testable
// without the binary.
func capTakeoverHits(hits []TakeoverHit) ([]TakeoverHit, bool) {
	if len(hits) > maxTakeoverHits {
		return hits[:maxTakeoverHits], true
	}
	return hits, false
}

// runTakeover is the shared body of the three takeover
// checkers: scope-filtered input file, one binary run, hits
// from the tool's parse source, scope re-check, cap, summary
// in every case. parse is the tool-specific hit extraction
// (it receives the raw stdout and the JSON-file bytes when
// the tool wrote one, or nil); the note names which source
// the hits came from. A non-zero exit is a failed run, not a
// result — the hits from a run that errored are never
// trusted.
func runTakeover(s *core.Scope, bus *core.Bus, results []SubdomainResult, outDir, tool, binary string, argv func(hostsFile, outFile string) []string, parse func(stdout, jsonFile []byte, input map[string]bool) ([]TakeoverHit, string, error)) ([]TakeoverHit, ToolStatus) {
	return runTakeoverFP(s, bus, results, outDir, tool, binary, "", argv, parse)
}

func runTakeoverFP(s *core.Scope, bus *core.Bus, results []SubdomainResult, outDir, tool, binary, fingerprint string, argv func(hostsFile, outFile string) []string, parse func(stdout, jsonFile []byte, input map[string]bool) ([]TakeoverHit, string, error)) ([]TakeoverHit, ToolStatus) {
	return runTakeoverFPDir(s, bus, results, outDir, tool, binary, fingerprint, "", argv, parse)
}

// runTakeoverFPDir is runTakeoverFP with a child working
// directory (SubOver providers.json CWD lookup, Lane C).
func runTakeoverFPDir(s *core.Scope, bus *core.Bus, results []SubdomainResult, outDir, tool, binary, fingerprint, dir string, argv func(hostsFile, outFile string) []string, parse func(stdout, jsonFile []byte, input map[string]bool) ([]TakeoverHit, string, error)) ([]TakeoverHit, ToolStatus) {
	sum := TakeoverSummary{Tool: tool, Generated: dnsGenerated(), Fingerprint: fingerprint}
	_, found := ResolveToolPath(binary)
	sum.Found = found
	fail := func(note string) ([]TakeoverHit, ToolStatus) {
		sum.Note = note
		writeDNSSummary(outDir, tool+".json", sum)
		return nil, ToolStatus{Tool: tool, Found: found, Ran: false, Note: note}
	}
	if s == nil || net.ParseIP(s.Target) != nil {
		return fail("IP target - " + tool + " skipped (no subdomains to check for an IP)")
	}
	hosts := takeoverInputHosts(s, results)
	if len(hosts) == 0 {
		return fail(tool + ": no in-scope subdomains to check")
	}
	if !found {
		return fail(tool + ": " + tools.MissingNote())
	}
	sum.Checked = len(hosts)
	hostsFile, err := writeHostsFile(hosts)
	if err != nil {
		sum.Note = tool + ": cannot write input file: " + err.Error()
		writeDNSSummary(outDir, tool+".json", sum)
		return nil, ToolStatus{Tool: tool, Found: found, Ran: false, Note: sum.Note}
	}
	defer os.Remove(hostsFile)
	outFile := hostsFile + ".json"
	defer os.Remove(outFile)
	input := map[string]bool{}
	for _, h := range hosts {
		input[h] = true
	}
	var out []byte
	var st ToolStatus
	if dir != "" {
		out, st = runToolInDir(outDir, binary, dir, takeoverTimeoutSec, argv(hostsFile, outFile)...)
	} else {
		out, st = runTool(outDir, binary, takeoverTimeoutSec, argv(hostsFile, outFile)...)
	}
	st.Tool = tool // the runner's slug stays lowercase ("subover")
	// even though the binary is "SubOver" — the summary file,
	// the loader and the coverage list all use the slug.
	if !st.Found {
		sum.Note = st.Note
		writeDNSSummary(outDir, tool+".json", sum)
		return nil, st
	}
	if strings.Contains(st.Note, "ran but exited with error") {
		st.Note = tool + " failed: " + st.Note + " — raw output streamed to raw/" + binary + ".out"
		sum.Note = st.Note
		writeDNSSummary(outDir, tool+".json", sum)
		return nil, st
	}
	var jsonData []byte
	if data, err := os.ReadFile(outFile); err == nil {
		jsonData = data
	}
	hits, from, err := parse(out, jsonData, input)
	if err != nil {
		st.Note = "parse failed, raw output streamed to raw/" + binary + ".out: " + err.Error()
		sum.Note = st.Note
		writeDNSSummary(outDir, tool+".json", sum)
		return nil, st
	}
	// Belt-and-braces: a hit for a host outside scope never
	// leaves this function.
	var kept []TakeoverHit
	for _, h := range hits {
		if subdomainInScope(s, h.Host) {
			kept = append(kept, h)
		}
	}
	hits, capped := capTakeoverHits(kept)
	sum.Ran = true
	sum.Hits = hits
	sum.Capped = capped
	sum.ParseFrom = from
	sum.Note = fmt.Sprintf("ran OK, %d subdomain(s) checked, %d takeover candidate(s) (%s)", sum.Checked, len(hits), from)
	if capped {
		sum.Note += fmt.Sprintf(" (hits capped at %d)", maxTakeoverHits)
	}
	sum.Note += " — candidates only, takeover must be proven by hand"
	writeDNSSummary(outDir, tool+".json", sum)
	if bus != nil {
		bus.Publish(core.Event{Kind: "discovery." + tool,
			Summary: fmt.Sprintf("%s: %d checked, %d takeover candidate(s)", tool, sum.Checked, len(hits))})
	}
	st.Ran = true
	st.Note = sum.Note
	return hits, st
}

// parseSubzy extracts subzy hits: the --output JSON file
// first (ParseTakeoverJSON); when the file is missing or
// carries no recognisable host field, the console lines
// ([ VULNERABLE ] / [ NOT VULNERABLE ] / [HTTP ERROR]).
// A run with neither a parsable file nor a recognisable
// console line is an error, never "0 hits".
func parseSubzy(stdout, jsonFile []byte, input map[string]bool) ([]TakeoverHit, string, error) {
	if len(jsonFile) > 0 {
		p, err := ParseTakeoverJSON(jsonFile)
		if err == nil && (p.Rows == 0 || p.Unparsed < p.Rows) {
			// batch11 lab: 2 targets produced 1 JSON row --
			// upstream drops rows; name incompleteness, never
			// present checked=len(hosts) as fully verified.
			if p.Rows < len(input) {
				return p.Hits, "json (incomplete upstream rows)", nil
			}
			return p.Hits, "json", nil
		}
		if err == nil && p.Rows > 0 && p.Unparsed == p.Rows {
			// Rows decoded but none carried a host — a
			// schema mismatch; fall through to stdout
			// before giving up.
		} else if err != nil {
			// Unparseable JSON — fall through to stdout.
		}
	}
	hits, checked := parseVulnerableStdout(stdout, input)
	if checked {
		return hits, "stdout", nil
	}
	if len(jsonFile) == 0 {
		return nil, "", fmt.Errorf("subzy wrote no --output JSON file and stdout carries no recognisable result line — 0 hits is not claimed; raw output streamed to raw/subzy.out")
	}
	return nil, "", fmt.Errorf("subzy JSON output carries no recognisable host field and stdout carries no recognisable result line — first run must confirm the installed build's output shape; raw output streamed to raw/subzy.out")
}

// parseSubOver extracts SubOver hits from its console output
// (the tool has no machine-readable output flag — see the
// file header). A run that exits 0 and prints no VULNERABLE
// line is a legitimate 0-hit run: non-verbose SubOver prints
// vulnerable hits only, so silence is the clean result, not
// a parse failure. The exit-code check in runTakeover is
// what catches a real failure (e.g. a missing
// providers.json).
func parseSubOver(stdout, jsonFile []byte, input map[string]bool) ([]TakeoverHit, string, error) {
	hits, _ := parseVulnerableStdout(stdout, input)
	return hits, "stdout", nil
}

// RunSubzy checks the subdomains RunSubdomains produced for
// takeover fingerprints with subzy (`subzy run --targets
// <file> --https --timeout 30 --output <file>.json`) and
// writes discovery/subzy.json. subzy's fingerprint set comes
// from can-i-take-over-xyz and differs from subjack's, so a
// hit here corroborates (or adds to) subjack's — it never
// vetoes it. A hit is a CANDIDATE (Low/Medium — see
// SubzyCandidates), never a finding.
func RunSubzy(s *core.Scope, bus *core.Bus, results []SubdomainResult, outDir string) ([]TakeoverHit, ToolStatus) {
	return runTakeover(s, bus, results, outDir, "subzy", "subzy",
		func(hostsFile, outFile string) []string {
			return []string{"run", "--targets", hostsFile, "--https", "--concurrency", "2", "--timeout", "10", "--output", outFile} // batch11: vendor concurrency 10/timeout 10; upstream fingerprint-integrity egress each run named in contract
		}, parseSubzy)
}

// RunSubOver checks the same subdomain set with SubOver
// (`SubOver -l <file> -https -t 20`, plus `-p
// <providers.json>` when the fingerprint data file is found
// next to the binary or in the working directory) and writes
// discovery/subover.json. SubOver's fingerprint set differs
// from subjack's and subzy's — a third opinion before filing.
func RunSubOver(s *core.Scope, bus *core.Bus, results []SubdomainResult, outDir string) ([]TakeoverHit, ToolStatus) {
	// phase374 B6: installed SubOver (Ice3man543) has NO -p flag
	// (help-verified 16 Dec: -a/-https/-l/-o/-t/-timeout/-v).
	// Passing -p when a providers file existed broke every such
	// run. Silence is only clean when providers.json is present
	// beside the binary/CWD; without it, skip honestly instead
	// of claiming 0 takeovers.
	// Validation first (IP target / no in-scope hosts / binary
	// missing keep their specific reasons); providers preflight
	// only gates an otherwise-runnable check.
	if s == nil || net.ParseIP(s.Target) != nil || len(takeoverInputHosts(s, results)) == 0 {
		return runTakeover(s, bus, results, outDir, "subover", "SubOver",
			func(hostsFile, outFile string) []string {
				return []string{"-l", hostsFile, "-https", "-t", "2", "-timeout", "10"}
			}, parseSubOver)
	}
	provPath, provOK := findSubOverProviders()
	if !provOK || !validSubOverProviders(provPath) {
		// Lane C: shape preflight, not just presence. A
		// providers.json that parses as JSON but holds no
		// fingerprint-shaped entries made SubOver exit 1 in
		// 50ms (19 Dec) with preflight green.
		sum := TakeoverSummary{Tool: "subover", Generated: dnsGenerated(),
			Note: "BLOCKED:fingerprint-data (subover providers.json missing, empty, or not fingerprint-shaped beside binary or in CWD - fingerprint set unproven, 0 hits is not claimed; place a valid providers.json next to SubOver to enable)"}
		writeDNSSummary(outDir, "subover.json", sum)
		return nil, ToolStatus{Tool: "subover", Found: true, Ran: false, Status: "skipped", ExitCode: -1, Note: sum.Note}
	}
	// Lane C: run from the providers file's directory.
	// SubOver resolves providers.json relative to its CWD;
	// preflight finding it beside the binary while the
	// child ran in shikari's launch dir is the other half
	// of the 50ms exit-1 shape.
	return runTakeoverFPDir(s, bus, results, outDir, "subover", "SubOver", fingerprintID(provPath), filepath.Dir(provPath),
		func(hostsFile, outFile string) []string {
			return []string{"-l", hostsFile, "-https", "-t", "2", "-timeout", "10"}
		}, parseSubOver)
}

// fingerprintID is basename + sha256[:16] of a fingerprint
// data file, for summary provenance.
func fingerprintID(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return ""
	}
	sum := sha256.Sum256(data)
	return filepath.Base(path) + " sha256:" + hex.EncodeToString(sum[:])[:16]
}

// findSubOverProviders locates SubOver's fingerprint data
// file: providers.json (or provider.json, the revival fork's
// spelling) next to the resolved binary, then in the working
// directory. No path is invented and no file is written:
// without one the runner runs without -p and lets the exit
// code speak (see the file header).
// validFingerprintFile reports whether a takeover fingerprint
// data file is a non-empty JSON array/object. batch11 lab: an
// empty [] providers.json made SubOver exit 0 with banner-only
// silence (runner would claim clean 0) and empty fingerprints
// made subzy write no output at all. Presence is not proof.
func validFingerprintFile(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return false
	}
	var arr []json.RawMessage
	if json.Unmarshal(data, &arr) == nil {
		return len(arr) > 0
	}
	var obj map[string]json.RawMessage
	if json.Unmarshal(data, &obj) == nil {
		return len(obj) > 0
	}
	return false
}

func findSubOverProviders() (string, bool) {
	var dirs []string
	if p, ok := ResolveToolPath("SubOver"); ok {
		dirs = append(dirs, filepath.Dir(p))
	}
	dirs = append(dirs, ".")
	for _, d := range dirs {
		for _, name := range []string{"providers.json", "provider.json"} {
			c := filepath.Join(d, name)
			if st, err := os.Stat(c); err == nil && !st.IsDir() {
				return c, true
			}
		}
	}
	return "", false
}

// runHak is the shared body of the two hak runners: IPs in
// (from dnsx, or the target itself), hostnames out, in-scope
// names merged into the shared `names` map. Check order is
// input first, binary second (the Batch 3
// most-specific-reason rule); Found follows the Batch 2
// asnmap precedent (true when the binary exists but a
// prerequisite is missing, false only when the binary itself
// is absent). The summary is written in every case.
func runHak(s *core.Scope, outDir string, names map[string]bool, dnsRecords []DNSRecord, tool string, args []string, parse func([]byte) ([]string, error)) ToolStatus {
	sum := HakSummary{Tool: tool, Generated: dnsGenerated()}
	_, found := ResolveToolPath(tool)
	sum.Found = found
	fail := func(note string) ToolStatus {
		sum.Note = note
		writeDNSSummary(outDir, tool+".json", sum)
		return ToolStatus{Tool: tool, Found: found, Ran: false, Note: note}
	}
	if s == nil {
		return fail(tool + ": no scope (nil)")
	}
	ips, capped := hakInputIPs(s, dnsRecords)
	if len(ips) == 0 {
		return fail(tool + ": no in-scope IPs to map (dnsx resolved nothing for this target)")
	}
	if !found {
		return fail(tool + ": " + tools.MissingNote())
	}
	sum.Input = len(ips)
	stdin := strings.Join(ips, "\n")
	out, st := runToolStdin(outDir, tool, hakTimeoutSec, stdin, args...)
	if !st.Found {
		sum.Note = st.Note
		writeDNSSummary(outDir, tool+".json", sum)
		return st
	}
	parsed, err := parse(out)
	if err != nil {
		st.Note = "parse failed, raw output streamed to discovery/raw/" + tool + ".out: " + err.Error()
		sum.Note = st.Note
		writeDNSSummary(outDir, tool+".json", sum)
		return st
	}
	added, stored, dropped, mergeCapped := mergeHakHosts(s, names, parsed)
	sum.Ran = true
	sum.Added = added
	sum.Dropped = dropped
	sum.FoundNames = stored
	sum.Capped = capped || mergeCapped
	sum.Note = fmt.Sprintf("ran OK, %d IP(s) mapped, %d in-scope hostname(s) added, %d out-of-scope dropped", len(ips), added, dropped)
	if capped {
		sum.Note += fmt.Sprintf(" (input capped at %d IPs)", maxHakIPs)
	}
	if mergeCapped {
		sum.Note += fmt.Sprintf(" (merge capped at %d)", maxHakNew)
	}
	sum.Note += " — raw output streamed to raw/" + tool + ".out"
	writeDNSSummary(outDir, tool+".json", sum)
	st.Ran = true
	st.Note = sum.Note
	st.Funnel = Funnel{In: len(ips), Parsed: len(parsed), Deduped: len(parsed), InScope: added, Routed: added}
	st.Feed = ToolFeedLabel(tool)
	return st
}

// RunHakrevdns maps IPs back to hostnames with reverse DNS
// (`hakrevdns -d` on stdin) and merges the in-scope results
// into the shared `names` map, so sibling hosts on shared
// infra still reach puredns -> httpx. It is called from
// RunSubdomains after dnsx and before puredns. A skip leaves
// `names` untouched and the chain unchanged.
func RunHakrevdns(s *core.Scope, outDir string, names map[string]bool, dnsRecords []DNSRecord) ToolStatus {
	// batch06: -t 2 (vendor default 8 PTR workers).
	return runHak(s, outDir, names, dnsRecords, "hakrevdns", []string{"-d", "-t", "2"}, ParseHakRevDNSLines)
}

// RunHakip2host maps IPs back to hostnames with PTR lookups
// plus TLS certificate SAN/CN reads (`hakip2host` on stdin,
// no flags) and merges the in-scope results into the shared
// `names` map. The TLS check connects to the in-scope IPs
// themselves (port 443) — no third-party host is ever
// probed. Same call site as RunHakrevdns.
func RunHakip2host(s *core.Scope, outDir string, names map[string]bool, dnsRecords []DNSRecord) ToolStatus {
	// batch06: -t 2 (vendor default 32 threads, each TLS-connecting).
	return runHak(s, outDir, names, dnsRecords, "hakip2host", []string{"-t", "2"}, ParseHakIP2HostLines)
}

// loadTakeoverHits reads a discovery/<tool>.json summary from
// a run dir (the file the matching runner wrote in discover)
// and returns its hits. A missing or corrupt file is an
// error — cmdHunt prints it as a skip line, so a hunt over a
// pre-Batch-2 run dir visibly adds nothing instead of
// silently claiming a clean takeover check.
func loadTakeoverHits(runDir, file, tool string) ([]TakeoverHit, error) {
	data, err := os.ReadFile(filepath.Join(runDir, "discovery", file))
	if err != nil {
		return nil, fmt.Errorf("%s: no discovery/%s (%w) — run `shikari discover` first", tool, file, err)
	}
	var sum TakeoverSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		return nil, fmt.Errorf("%s: discovery/%s is not valid JSON: %w", tool, file, err)
	}
	return sum.Hits, nil
}

// LoadSubzyHits reads discovery/subzy.json from a run dir.
func LoadSubzyHits(runDir string) ([]TakeoverHit, error) {
	return loadTakeoverHits(runDir, "subzy.json", "subzy")
}

// LoadSubOverHits reads discovery/subover.json from a run dir.
func LoadSubOverHits(runDir string) ([]TakeoverHit, error) {
	return loadTakeoverHits(runDir, "subover.json", "SubOver")
}

// takeoverCandidates converts takeover hits into candidates:
// module tools_<tool>, Severity Low, Confidence Medium — a
// fingerprint match proves a dangling DNS record, not a
// takeover; the hunter must still claim the resource (or
// prove it unclaimable) by hand. OWASP A01 / CWE-284 is the
// standard takeover bucket. The proof carries the service so
// the hunter knows exactly what to try to claim, and says
// (candidate) in the title AND the proof so the row is never
// stored or shown as a confirmed finding.
func takeoverCandidates(hits []TakeoverHit, module, prefix string, start int) []core.Candidate {
	var cands []core.Candidate
	for i, h := range hits {
		title := module + ": " + h.Host + " may be takeoverable"
		if h.Service != "" {
			title += " via " + h.Service
		}
		title += " (candidate)"
		if len(title) > 120 {
			title = title[:117] + "..."
		}
		proof := fmt.Sprintf("%s service=%s host=%s", module, h.Service, h.Host)
		if h.NonexistentDomain != "" {
			proof += " nonexist_domain=" + h.NonexistentDomain
		}
		proof += " (candidate — fingerprint match only; takeover must be proven by claiming the dangling resource by hand, never filed on this match alone)"
		cands = append(cands, core.Candidate{
			ID:         fmt.Sprintf("EV-%s-%03d", prefix, start+i+1),
			Module:     module,
			Title:      title,
			URL:        "https://" + h.Host,
			Severity:   "Low",
			Confidence: "Medium",
			OWASP:      "A01",
			CWE:        "CWE-284",
			Proof:      proof,
		})
	}
	return cands
}

// SubzyCandidates converts subzy hits into candidates.
func SubzyCandidates(hits []TakeoverHit, start int) []core.Candidate {
	return takeoverCandidates(hits, "tools_subzy", "SUBZY", start)
}

// SubOverCandidates converts SubOver hits into candidates.
func SubOverCandidates(hits []TakeoverHit, start int) []core.Candidate {
	return takeoverCandidates(hits, "tools_subover", "SUBOVER", start)
}

// validSubOverProviders is the shape preflight for SubOver's
// providers.json (Lane C): a non-empty JSON array whose
// entries are objects, at least half carrying a fingerprint
// key (name/cname/response/fingerprint/service). Presence +
// parseable JSON was not enough -- a wrong-shape file passed
// preflight and the tool exited 1 in 50ms. An object-rooted
// file is rejected here (SubOver expects the array form);
// validFingerprintFile stays the looser check.
func validSubOverProviders(path string) bool {
	data, err := os.ReadFile(path)
	if err != nil || len(data) == 0 {
		return false
	}
	var arr []map[string]json.RawMessage
	if json.Unmarshal(data, &arr) != nil || len(arr) == 0 {
		return false
	}
	shaped := 0
	for _, entry := range arr {
		for _, key := range []string{"name", "cname", "response", "fingerprint", "service"} {
			if _, ok := entry[key]; ok {
				shaped++
				break
			}
		}
	}
	return shaped*2 >= len(arr)
}
