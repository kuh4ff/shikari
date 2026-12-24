// Subdomain / DNS tools (tools lane, Batch 5, 2026-11-27): subjack +
// puredns + shuffledns. All three are discovery-phase and all three
// only ever touch in-scope hosts — but "in scope" for a subdomain
// name cannot be core.Scope.HostAllowed alone: HostAllowed
// (core/scope.go) is an EXACT match against target/in_scope, so it
// would drop every enumerated subdomain not literally listed in
// scope.yaml — including the very names RunSubdomains just produced
// — while the chain itself feeds those names to dnsx/httpx
// unchecked. The rule used here, subdomainInScope, is the
// subdomain-scope reading of the same decision: a name is in scope
// when it IS the target, is HostAllowed, or is a proper subdomain
// of the target (suffix "."+target, so evil-hostinger.com and
// hostinger.com.evil.com do NOT pass), and OutOfScope always vetoes
// (exact match, checked first, mirroring HostAllowed). Every runner
// filters its binary input through it AND re-checks tool output
// through it before merging anything.
//
// Merge points (see main_patch_spec.md for the full decision):
//   - shuffledns bruteforce runs INSIDE RunSubdomains
//     (discovery/subdomains.go), right after the enum chain and
//     before dnsx: it is the only tool in this batch that ADDS
//     names, and only there do its names flow through dnsx ->
//     puredns -> httpx like any enumerated name.
//   - puredns resolve runs INSIDE RunSubdomains, after dnsx and
//     before httpx: its confirmed set becomes the httpx probe
//     set (wildcard/poisoned answers filtered), but only when it
//     ran OK and confirmed at least one name.
//   - subjack runs OUTSIDE the chain, in cmdDiscover right after
//     RunSubdomains returns: it checks the produced subdomains
//     for takeover fingerprints and writes discovery/subjack.json;
//     cmdHunt converts the hits to candidates (LoadSubjackHits +
//     SubjackCandidates). A fingerprint hit is a CANDIDATE, never
//     a finding — the takeover still needs the hunter's manual
//     proof (claiming the dangling resource).
//
// pipelines.json drift in this batch (the file is the drift
// reference and is left UNCHANGED, per lane convention):
//   - subjack gains `-o <file>.json`: the pipelines argv has no
//     output flag, but the JSON Result array is the only
//     machine-readable format verified from public sources
//     (pkg.go.dev: Result{subdomain, vulnerable, service,
//     nonexist_domain}; README: "For JSON: -o results.json").
//     The stdout line format could not be verified from any
//     public source, so stdout is never parsed — it is only
//     streamed to raw/subjack.out by runTool.
//   - puredns gains `-r <resolvers>` + `--bin <massdns>`: both
//     flags verified live (`puredns resolve --help` on the VM,
//     2026-11-27). Passing them explicitly removes the CWD
//     dependence (puredns otherwise defaults to
//     ./resolvers.txt / ~/.config/puredns/resolvers.txt and to
//     a massdns on PATH).
//   - shuffledns gains `-r <resolvers>` + `-mode bruteforce` +
//     `-m <massdns>` + `-duc`: every README example passes -r
//     (the pipelines argv omits it); -mode is passed explicitly
//     because the pipelines argv leaves the mode to inference;
//     -m points at the resolved massdns binary (on Windows the
//     tool cannot find a Linux massdns by itself); -duc is the
//     same no-per-run-update-check rationale as uncover/tlsx.
//     All four flags verified live (`shuffledns -h` on the VM).
package discovery

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/tools"
)

// Timeouts: subjack and shuffledns are bulk runs over a whole
// subdomain set / wordlist, so they get the 600s bulk-run bound
// (same as arjun/dirsearch). subjack's own per-host timeout is
// 30s at 100 threads, so 600s covers ~2000 hosts even if every
// host burns its full per-host budget in sequence per batch;
// a typical enum (tens to low hundreds of names) finishes in
// under a minute. puredns gets the chain-step standard 300s
// (same as dnsx/httpx/subfinder in RunSubdomains): massdns
// resolves thousands of names per second, and wildcard
// filtering + trusted validation of a normal enum is minutes
// at most.
const (
	subjackTimeoutSec    = 600
	purednsTimeoutSec    = 300
	shufflednsTimeoutSec = 600
)

// maxSubjackHits caps the hits stored in subjack.json (hits are
// rare — a fingerprint match is the exception — but a pathological
// enum must not flood the summary; the cap is named in the note
// when hit).
const maxSubjackHits = 100

// maxShufflednsNew caps the new names one shuffledns brute-force
// may add to the shared enum map (a large wordlist must not flood
// dnsx/httpx downstream; the cap is named in the status note when
// hit). The wordlist itself is never truncated — only the merge.
const maxShufflednsNew = 1000

// maxDNSStored caps the name lists kept in puredns.json /
// shuffledns.json (same 500 as maxCrawlStored for crawl summaries).
const maxDNSStored = 500

// SubjackHit is one vulnerable row of subjack -o results.json:
// the Result struct from the subjack package (verified on
// pkg.go.dev 2026-11-27: subdomain, vulnerable, service,
// nonexist_domain). Only vulnerable rows are kept — a
// not-vulnerable row is not a hit and is not stored.
type SubjackHit struct {
	Host              string `json:"host"`
	Service           string `json:"service,omitempty"`
	NonexistentDomain string `json:"nonexist_domain,omitempty"`
}

// SubjackSummary is discovery/subjack.json.
type SubjackSummary struct {
	Tool      string       `json:"tool"`
	Found     bool         `json:"found"`
	Ran       bool         `json:"ran"`
	Note      string       `json:"note"`
	Generated string       `json:"generated"`
	Checked   int          `json:"checked"`
	Hits      []SubjackHit `json:"hits,omitempty"`
	Capped    bool         `json:"capped,omitempty"`
}

// PurednsSummary is discovery/puredns.json.
type PurednsSummary struct {
	Tool       string   `json:"tool"`
	Found      bool     `json:"found"`
	Ran        bool     `json:"ran"`
	Note       string   `json:"note"`
	Generated  string   `json:"generated"`
	Resolvers  string   `json:"resolvers,omitempty"`
	Massdns    string   `json:"massdns,omitempty"`
	Input      int      `json:"input"`
	Confirmed  []string `json:"confirmed,omitempty"`
	Pruned     int      `json:"pruned"`
	PrunedName []string `json:"pruned_names,omitempty"`
	Capped     bool     `json:"capped,omitempty"`
}

// ShufflednsSummary is discovery/shuffledns.json.
type ShufflednsSummary struct {
	Tool       string   `json:"tool"`
	Found      bool     `json:"found"`
	Ran        bool     `json:"ran"`
	Note       string   `json:"note"`
	Generated  string   `json:"generated"`
	Wordlist   string   `json:"wordlist,omitempty"`
	Resolvers  string   `json:"resolvers,omitempty"`
	Massdns    string   `json:"massdns,omitempty"`
	Added      int      `json:"added"`
	FoundNames []string `json:"found_names,omitempty"`
	Capped     bool     `json:"capped,omitempty"`
}

// subdomainInScope is the subdomain-scope rule (see the file
// header): OutOfScope vetoes first; then the target itself,
// HostAllowed, or a proper subdomain of the target. An IP target
// has no subdomains, so the suffix arm never fires for one — IP
// targets skip these runners outright (see the IP guards).
func subdomainInScope(s *core.Scope, host string) bool {
	if s == nil {
		return false
	}
	host = strings.ToLower(strings.TrimSpace(host))
	if host == "" {
		return false
	}
	for _, bad := range s.OutOfScope {
		bad = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(bad, ".")))
		bad = strings.TrimPrefix(bad, "*.")
		// batch06: OOS vetoes the whole subtree, not only
		// the exact name — x.admin.example.com must not
		// slip past an admin.example.com exclusion.
		if bad != "" && (host == bad || strings.HasSuffix(host, "."+bad)) {
			return false
		}
	}
	if s.HostAllowed(host) {
		return true
	}
	// phase374 B4/B6 SAFETY: a proper subdomain of the target is
	// in scope ONLY on an explicit wildcard grant (*.target in
	// scope.yaml). The old suffix arm admitted every *.target
	// under apex-only scope, so github/gitlab/gotator/sigsubs/
	// subEX/shuffledns names were dnsx/httpx-probed without a
	// program grant. Apex-only = apex only.
	if s.HasWildcard() && s.Target != "" && strings.HasSuffix(host, "."+strings.ToLower(strings.TrimSpace(s.Target))) {
		return true
	}
	return false
}

// validDNSName is a light shape check for a hostname coming out
// of a tool: lowercased, non-empty, dot/hyphen/digit/letter
// characters only, no leading/trailing dot or hyphen. It is a
// sanity filter, not a validator — puredns sanitizes its own
// input, so its output is already clean; this only stops banner
// junk or a poisoned answer from entering a merge.
func validDNSName(host string) bool {
	if host == "" || len(host) > 253 {
		return false
	}
	if strings.HasPrefix(host, ".") || strings.HasSuffix(host, ".") ||
		strings.HasPrefix(host, "-") || strings.HasSuffix(host, "-") {
		return false
	}
	for _, r := range host {
		if !(r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '.' || r == '-') {
			return false
		}
	}
	return true
}

// findMassdns resolves the massdns binary the puredns/shuffledns
// wrappers shell out to. tools.Resolve is the only lookup: bundled
// bin/ first, then $SHIKARI_TOOLS_DIR, ~/workspace/bin, ~/bin, the
// exe dir, PATH (and D:\tools on Windows). A massdns that lives
// only inside WSL is NOT visible to a native puredns/shuffledns
// and does not count — that is a real gap on a Windows laptop,
// not a detection bug: bridging it needs a massdns shim that
// forwards to `wsl.exe massdns` (follow-up, not this batch).
// The resolved path is passed to the tools explicitly
// (puredns --bin / shuffledns -m) so the run never depends on
// massdns being on PATH.
func findMassdns() (string, bool) {
	return ResolveToolPath("massdns")
}

// findResolversFile locates the public-resolvers list puredns and
// shuffledns both need, in the order the puredns README documents
// (verified on pkg.go.dev 2026-11-27): ./resolvers.txt in the
// current working directory, then ~/.config/puredns/resolvers.txt.
// No path is invented and no default list is written: without a
// file the runners skip with a reason. The file must be non-empty
// and hold at least one parseable IP line — a resolvers file of
// garbage fails this gate with a reason instead of failing inside
// massdns. The trusted-resolvers file is NOT required: both tools
// default it to 8.8.8.8/8.8.4.4 (puredns README, verified).
func findResolversFile() (string, string) {
	cands := []string{"resolvers.txt"}
	if home, err := os.UserHomeDir(); err == nil && home != "" {
		cands = append(cands, filepath.Join(home, ".config", "puredns", "resolvers.txt"))
	}
	var tried []string
	for _, c := range cands {
		tried = append(tried, c)
		data, err := os.ReadFile(c)
		if err != nil {
			continue
		}
		ips := 0
		for _, l := range strings.Split(string(data), "\n") {
			if net.ParseIP(strings.TrimSpace(l)) != nil {
				ips++
			}
		}
		if ips == 0 {
			return "", fmt.Sprintf("resolvers file %s holds no parseable resolver IPs", c)
		}
		abs, err := filepath.Abs(c)
		if err != nil {
			abs = c
		}
		return abs, ""
	}
	return "", "no resolvers file found (checked " + strings.Join(tried, " and ") + ") — place a list of public DNS resolvers at ./resolvers.txt or ~/.config/puredns/resolvers.txt (e.g. github.com/trickest/resolvers)"
}

// ResolveShufflednsWordlist resolves the wordlist shuffledns
// brute-forces with. Order: (1) an explicit path (must exist — a
// named-but-missing file is an error, not a silent skip to the
// next source); (2) $SHIKARI_DNS_WORDLIST (documented opt-in;
// must exist). No path is hardcoded and no wordlist is bundled
// with SHIKARI: the VM lane copy
// (~/workspace/wiring-lane/shikari-mod/tools/ and the repo) holds
// no subdomain wordlist, and the shuffledns README names no
// default — it points at a custom wordlist or the
// commonspeak2-wordlist, neither of which ships with the tool.
// To enable brute-forcing, point the env var at a wordlist (e.g.
// a SecLists Discovery/DNS list). Without one the runner skips
// with "no wordlist configured" and the chain is unchanged.
func ResolveShufflednsWordlist(explicit string) (string, string) {
	if strings.TrimSpace(explicit) != "" {
		if _, err := os.Stat(explicit); err != nil {
			return "", "shuffledns wordlist not found: " + explicit
		}
		return explicit, ""
	}
	if env := strings.TrimSpace(os.Getenv("SHIKARI_DNS_WORDLIST")); env != "" {
		if _, err := os.Stat(env); err != nil {
			return "", "SHIKARI_DNS_WORDLIST points at a missing file: " + env
		}
		return env, ""
	}
	return "", "no wordlist configured (set SHIKARI_DNS_WORDLIST to a subdomain wordlist file to enable shuffledns brute-forcing; no wordlist is bundled)"
}

// writeDNSSummary persists a <tool>.json summary under outDir
// (puredns.json / shuffledns.json / subjack.json). It is the same
// shape as writeCrawlSummary: the summary is written in every
// case — tool missing, skipped, or run — so a skip is visible on
// disk, not just in a status note.
func writeDNSSummary(outDir, file string, v any) {
	_ = WriteJSON(outDir, file, v)
}

func dnsGenerated() string {
	return time.Now().UTC().Format(time.RFC3339)
}

// subjackResult mirrors the subjack package's Result struct
// (pkg.go.dev, github.com/haccer/subjack/subjack, read
// 2026-11-27): subdomain, vulnerable, service, nonexist_domain.
type subjackResult struct {
	Subdomain   string `json:"subdomain"`
	Vulnerable  bool   `json:"vulnerable"`
	Service     string `json:"service"`
	Nonexistent string `json:"nonexist_domain"`
}

// ParseSubjackJSON parses a subjack -o results.json file: a JSON
// array of Result objects, or JSONL (one Result per line —
// accepted so a future build that streams JSONL still parses).
// Only vulnerable rows become hits; a not-vulnerable row is not
// a hit and is dropped, never stored. Hosts are lowercased, a
// stray scheme prefix is stripped, duplicates collapse (first
// service wins). An empty file parses as zero hits, not an error
// — the CALLER distinguishes "ran, 0 hits" from "no output file"
// by checking the file exists first.
func ParseSubjackJSON(data []byte) ([]SubjackHit, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}
	var raw []subjackResult
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return nil, fmt.Errorf("subjack JSON: %w", err)
		}
	} else {
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(make([]byte, 1024*1024), 1024*1024)
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 {
				continue
			}
			var r subjackResult
			if err := json.Unmarshal(line, &r); err != nil {
				return nil, fmt.Errorf("subjack JSONL line %q: %w", line, err)
			}
			raw = append(raw, r)
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	seen := map[string]bool{}
	var hits []SubjackHit
	for _, r := range raw {
		if !r.Vulnerable {
			continue
		}
		host := strings.ToLower(strings.TrimSpace(r.Subdomain))
		host = strings.TrimPrefix(host, "https://")
		host = strings.TrimPrefix(host, "http://")
		host = strings.TrimSuffix(host, "/")
		if host == "" || !validDNSName(host) || seen[host] {
			continue
		}
		seen[host] = true
		hits = append(hits, SubjackHit{Host: host, Service: r.Service, NonexistentDomain: r.Nonexistent})
	}
	return hits, nil
}

// ParsePurednsLines parses `puredns resolve -q` output: one
// resolved domain per line (README: "-q ... output only the
// domains found"). Lines are lowercased and deduped first-seen;
// blank lines and anything that is not a bare hostname (a scheme,
// a space, banner junk) are dropped. puredns does NOT dedupe its
// own output (README FAQ), so the parser does. Scope filtering
// is the CALLER's job — the parser keeps every clean name so the
// summary can show what the tool actually returned.
func ParsePurednsLines(data []byte) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.ToLower(strings.TrimSpace(sc.Text()))
		// batch07: wildcard names ("*.api.example.com") and
		// trailing-dot FQDNs from passive sources (sigsubs/subEX)
		// were dropped whole by validDNSName; the wildcard
		// parent is the probe target (subfinder precedent).
		line = strings.TrimPrefix(strings.TrimSuffix(line, "."), "*.")
		if line == "" || line == "*" || strings.Contains(line, " ") || strings.Contains(line, "://") {
			continue
		}
		if !validDNSName(line) || seen[line] {
			continue
		}
		seen[line] = true
		out = append(out, line)
	}
	return out, sc.Err()
}

// shufflednsRecord is one `-json` (ndjson) record from shuffledns.
// The README documents -json as ndjson but does not pin the field
// names, so the parser accepts host, subdomain and domain —
// whichever the installed build emits — and the plain-line
// fallback covers a build that prints bare names. A record with
// none of those fields is dropped, never guessed.
type shufflednsRecord struct {
	Host      string   `json:"host"`
	Subdomain string   `json:"subdomain"`
	Domain    string   `json:"domain"`
	IP        []string `json:"ip"`
}

// ParseShufflednsJSONL parses `shuffledns -silent -json` output:
// ndjson records (host/subdomain/domain field) or, failing that,
// one bare hostname per line (the -silent plain form). Lines are
// lowercased and deduped first-seen; anything that is not a bare
// hostname is dropped. Scope filtering is the CALLER's job.
func ParseShufflednsJSONL(data []byte) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(h))
		h = strings.TrimPrefix(h, "https://")
		h = strings.TrimPrefix(h, "http://")
		h = strings.TrimSuffix(h, "/")
		if h == "" || !validDNSName(h) || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := bytes.TrimSpace(sc.Bytes())
		if len(line) == 0 {
			continue
		}
		if line[0] == '{' {
			var r shufflednsRecord
			if err := json.Unmarshal(line, &r); err != nil {
				return nil, fmt.Errorf("shuffledns JSONL line %q: %w", line, err)
			}
			for _, h := range []string{r.Host, r.Subdomain, r.Domain} {
				if h != "" {
					add(h)
					break
				}
			}
			continue
		}
		add(string(line))
	}
	return out, sc.Err()
}

// inScopeSubdomainNames returns the scope-filtered, sorted names
// from the shared enum map: the exact list a binary is allowed to
// see. Sorting keeps the temp input file (and the run) stable
// across runs — namesList in subdomains.go iterates the map and
// is deliberately left unordered there.
func inScopeSubdomainNames(s *core.Scope, names map[string]bool) []string {
	var out []string
	for n := range names {
		if subdomainInScope(s, n) {
			out = append(out, n)
		}
	}
	sort.Strings(out)
	return out
}

// mergeShufflednsNames merges brute-forced names into the shared
// enum map: scope-filtered (a brute-forced name outside the
// subdomain boundary never enters the map), deduped against the
// enum, merge capped at maxShufflednsNew (the tool output itself
// is never truncated — only the merge). stored is the added names
// for the summary, capped at maxDNSStored. Pure, so the cap and
// scope rules are unit-testable without the binary.
func mergeShufflednsNames(s *core.Scope, names map[string]bool, found []string) (added int, stored []string, capped bool) {
	for _, h := range found {
		if !subdomainInScope(s, h) || names[h] {
			continue
		}
		if added >= maxShufflednsNew {
			capped = true
			continue
		}
		names[h] = true
		added++
		if len(stored) < maxDNSStored {
			stored = append(stored, h)
		}
	}
	return added, stored, capped
}

// purednsProbeSet splits puredns output into confirmed/pruned and
// builds the httpx probe set. confirmed = parsed names that were
// in the input (puredns can return unrelated domains per its own
// FAQ — those are dropped here, never trusted) and are in scope.
// pruned = input names puredns did not confirm. probe is the
// confirmed set plus the seed target (never pruned), or nil when
// nothing was confirmed — a 0-confirmation run is a resolver-side
// failure, not proof the names are dead, so the caller then probes
// the full set. Pure, so the filter rule is unit-testable without
// the binary.
func purednsProbeSet(s *core.Scope, input, parsed []string) (probe map[string]bool, confirmed, pruned []string) {
	inputSet := map[string]bool{}
	for _, n := range input {
		inputSet[n] = true
	}
	confirmedSet := map[string]bool{}
	for _, h := range parsed {
		if !inputSet[h] || !subdomainInScope(s, h) || confirmedSet[h] {
			continue
		}
		confirmedSet[h] = true
		confirmed = append(confirmed, h)
	}
	for _, n := range input {
		if !confirmedSet[n] {
			pruned = append(pruned, n)
		}
	}
	if len(confirmed) == 0 {
		return nil, confirmed, pruned
	}
	probe = map[string]bool{s.Target: true}
	for _, h := range confirmed {
		probe[h] = true
	}
	return probe, confirmed, pruned
}

// capSubjackHits caps the hits stored in subjack.json at
// maxSubjackHits. Pure, so the cap is unit-testable without the
// binary.
func capSubjackHits(hits []SubjackHit) ([]SubjackHit, bool) {
	if len(hits) > maxSubjackHits {
		return hits[:maxSubjackHits], true
	}
	return hits, false
}

// RunShuffledns brute-forces subdomains of s.Target with
// shuffledns (`-d <target> -w <wordlist> -r <resolvers> -mode
// bruteforce -silent -json -duc -m <massdns>`) and adds the names
// it finds to the shared `names` map, capped at
// maxShufflednsNew. It is called from RunSubdomains right after
// the enum chain and before dnsx, so brute-forced names flow
// through dnsx -> puredns -> httpx like any enumerated name.
//
// Check order is input first, binary second (the Batch 3
// most-specific-reason rule): an IP target, a missing wordlist,
// a missing massdns and missing resolvers are all reported with
// the specific reason, not as "not installed". A skip leaves
// `names` untouched and the chain unchanged. The summary is
// written in every case.
func RunShuffledns(s *core.Scope, outDir string, names map[string]bool) ToolStatus {
	sum := ShufflednsSummary{Tool: "shuffledns", Generated: dnsGenerated()}
	// Found is resolved FIRST and carried through every skip: the
	// Batch 2 precedent (asnmap key gate) is Found:true when the
	// binary exists but a prerequisite is missing, Found:false
	// only when the binary itself is absent. The NOTE still names
	// the most specific reason first (Batch 3 check order).
	_, found := ResolveToolPath("shuffledns")
	sum.Found = found
	fail := func(note string) ToolStatus {
		sum.Note = note
		writeDNSSummary(outDir, "shuffledns.json", sum)
		return ToolStatus{Tool: "shuffledns", Found: found, Ran: false, Note: note}
	}
	if s == nil || net.ParseIP(s.Target) != nil {
		return fail("IP target - subdomain brute-force skipped (no names to brute-force for an IP)")
	}
	wordlist, reason := ResolveShufflednsWordlist("")
	if reason != "" {
		return fail("shuffledns: " + reason)
	}
	sum.Wordlist = wordlist
	massdns, ok := findMassdns()
	if !ok {
		return fail("shuffledns: massdns not found (" + tools.MissingNote() + ") — shuffledns is a massdns wrapper and cannot run without it; install massdns where tools.Resolve looks (bundled bin/, $SHIKARI_TOOLS_DIR, PATH, D:\\tools on Windows)")
	}
	sum.Massdns = massdns
	resolvers, reason := findResolversFile()
	if reason != "" {
		return fail("shuffledns: " + reason)
	}
	sum.Resolvers = resolvers
	if !found {
		return fail("shuffledns: " + tools.MissingNote())
	}
	// batch07: -t is concurrent massdns resolves (vendor
	// default 10000), -retries default 5, -wt default 250;
	// -sw strict-wildcard checks every found name. Contract
	// rate flag "-r {budget}" was wrong: -r is the resolver file.
	out, st := runTool(outDir, "shuffledns", shufflednsTimeoutSec,
		ShufflednsArgs(s.Target, wordlist, resolvers, massdns)...)
	if !st.Found {
		sum.Note = st.Note
		writeDNSSummary(outDir, "shuffledns.json", sum)
		return st
	}
	if strings.Contains(st.Note, "ran but exited with error") {
		// phase374 B6: exit-error/timeout is not a clean 0.
		st.Note = "shuffledns failed (partial output not merged): " + st.Note
		sum.Note = st.Note
		writeDNSSummary(outDir, "shuffledns.json", sum)
		return st
	}
	parsed, err := ParseShufflednsJSONL(out)
	if err != nil {
		st.Note = "parse failed, raw output streamed to discovery/raw/shuffledns.out: " + err.Error()
		sum.Note = st.Note
		writeDNSSummary(outDir, "shuffledns.json", sum)
		return st
	}
	// Merge: scope-filter (a brute-forced name outside the
	// subdomain boundary never enters the map), dedupe against
	// the enum, cap the merge — not the tool output.
	added, stored, capped := mergeShufflednsNames(s, names, parsed)
	sum.Ran = true
	sum.Added = added
	sum.FoundNames = stored
	sum.Capped = capped
	sum.Note = fmt.Sprintf("ran OK, %d new subdomain(s) brute-forced", added)
	if capped {
		sum.Note += fmt.Sprintf(" (merge capped at %d)", maxShufflednsNew)
	}
	sum.Note += " — raw output streamed to raw/shuffledns.out"
	writeDNSSummary(outDir, "shuffledns.json", sum)
	st.Ran = true
	st.Note = sum.Note
	st.Funnel = Funnel{In: 1, Parsed: len(parsed), Deduped: len(parsed), InScope: added, Routed: added}
	st.Feed = ToolFeedLabel("shuffledns")
	return st
}

// ShufflednsArgs builds the shuffledns bruteforce argv (batch07).
func ShufflednsArgs(target, wordlist, resolvers, massdns string) []string {
	return []string{"-d", target, "-w", wordlist, "-r", resolvers, "-mode", "bruteforce",
		"-silent", "-json", "-duc", "-m", massdns,
		"-t", "20", "-retries", "1", "-wt", "10", "-sw"} // phase374 B6: was 100 concurrent massdns resolves
}

// RunPuredns re-resolves the enumerated names with puredns
// (`resolve <file> -q -r <resolvers> --bin <massdns>`) and
// returns the httpx probe set: the confirmed names plus the seed
// target — or nil when puredns did not run or confirmed nothing,
// in which case the caller keeps the full set (a 0-confirmation
// run is treated as a puredns-side failure, never as proof the
// names are dead). Names puredns drops are pruned from the probe
// set only, never from the shared `names` map: they stay in the
// results as Live:false rows, and puredns.json lists them, so
// the gap is visible, not hidden.
//
// WHY this filters at all: puredns validates answers against
// trusted resolvers and filters wildcard/poisoned answers, which
// dnsx does not — and its own README FAQ warns its output "can
// sometimes contain answers unrelated to the queries" and leaves
// scope-sanitizing to the caller, so the output is scope-filtered
// here before anything is trusted. The seed target is never
// pruned: a run that fails to confirm the target itself has
// failed as a resolver, and pruning it would hide the target.
//
// Check order is input first, binary second (Batch 3 rule): an
// IP target, a missing massdns and missing resolvers are reported
// with the specific reason. The summary is written in every case.
func RunPuredns(s *core.Scope, outDir string, names map[string]bool) (map[string]bool, ToolStatus) {
	sum := PurednsSummary{Tool: "puredns", Generated: dnsGenerated()}
	// Found is resolved FIRST and carried through every skip
	// (Batch 2 asnmap precedent): Found:true when the binary
	// exists but a prerequisite is missing, Found:false only
	// when the binary itself is absent. The NOTE still names
	// the most specific reason first (Batch 3 check order).
	_, found := ResolveToolPath("puredns")
	sum.Found = found
	fail := func(note string) (map[string]bool, ToolStatus) {
		sum.Note = note
		writeDNSSummary(outDir, "puredns.json", sum)
		return nil, ToolStatus{Tool: "puredns", Found: found, Ran: false, Note: note}
	}
	if s == nil || net.ParseIP(s.Target) != nil {
		return fail("IP target - puredns resolve skipped (no names to resolve for an IP)")
	}
	massdns, ok := findMassdns()
	if !ok {
		return fail("puredns: massdns not found (" + tools.MissingNote() + ") — puredns shells out to massdns and cannot run without it; install massdns where tools.Resolve looks (bundled bin/, $SHIKARI_TOOLS_DIR, PATH, D:\\tools on Windows)")
	}
	sum.Massdns = massdns
	resolvers, reason := findResolversFile()
	if reason != "" {
		return fail("puredns: " + reason)
	}
	sum.Resolvers = resolvers
	if !found {
		return fail("puredns: " + tools.MissingNote())
	}
	input := inScopeSubdomainNames(s, names)
	if len(input) == 0 {
		sum.Note = "puredns: no in-scope names to resolve"
		writeDNSSummary(outDir, "puredns.json", sum)
		return nil, ToolStatus{Tool: "puredns", Found: found, Ran: false, Note: sum.Note}
	}
	sum.Input = len(input)
	hostsFile, err := writeHostsFile(input)
	if err != nil {
		sum.Note = "puredns: cannot write input file: " + err.Error()
		writeDNSSummary(outDir, "puredns.json", sum)
		return nil, ToolStatus{Tool: "puredns", Found: found, Ran: false, Note: sum.Note}
	}
	defer os.Remove(hostsFile)
	out, st := runTool(outDir, "puredns", purednsTimeoutSec,
		PurednsResolveArgs(hostsFile, resolvers, massdns, SubprocessRate(s))...)
	if !st.Found {
		sum.Note = st.Note
		writeDNSSummary(outDir, "puredns.json", sum)
		return nil, st
	}
	parsed, err := ParsePurednsLines(out)
	if err != nil {
		st.Note = "parse failed, raw output streamed to discovery/raw/puredns.out: " + err.Error()
		sum.Note = st.Note
		writeDNSSummary(outDir, "puredns.json", sum)
		return nil, st
	}
	// Confirmed = parsed names that were in the input (puredns
	// can return unrelated domains per its own FAQ — those are
	// dropped here, never trusted) and are in scope.
	probe, confirmed, pruned := purednsProbeSet(s, input, parsed)
	sum.Ran = true
	sum.Pruned = len(pruned)
	if len(confirmed) > maxDNSStored {
		sum.Confirmed = confirmed[:maxDNSStored]
		sum.Capped = true
	} else {
		sum.Confirmed = confirmed
	}
	if len(pruned) > maxDNSStored {
		sum.PrunedName = pruned[:maxDNSStored]
		sum.Capped = true
	} else {
		sum.PrunedName = pruned
	}
	if len(confirmed) == 0 {
		// 0 confirmations is a resolver-side failure, not proof
		// the names are dead: probe everything as before.
		sum.Note = fmt.Sprintf("ran OK, 0 of %d name(s) confirmed — treating as a puredns-side failure, httpx probes the full set; raw output streamed to raw/puredns.out", len(input))
		writeDNSSummary(outDir, "puredns.json", sum)
		st.Ran = true
		st.Note = sum.Note
		return nil, st
	}
	sum.Note = fmt.Sprintf("ran OK, %d of %d name(s) confirmed, %d pruned from the httpx probe set (target never pruned)", len(confirmed), len(input), len(pruned))
	if sum.Capped {
		sum.Note += fmt.Sprintf(" (stored lists capped at %d)", maxDNSStored)
	}
	sum.Note += " — raw output streamed to raw/puredns.out"
	writeDNSSummary(outDir, "puredns.json", sum)
	st.Ran = true
	st.Note = sum.Note
	return probe, st
}

// RunSubjack checks the subdomains RunSubdomains produced for
// dangling-DNS takeover fingerprints (`subjack -w <file> -ssl -t
// 100 -timeout 30 -o <file>.json`) and writes
// discovery/subjack.json. Input is the scope-filtered host list
// (subdomainInScope); an out-of-scope row in `results` never
// reaches the binary and never becomes a hit. A hit is a
// CANDIDATE (Low/Medium — see SubjackCandidates), never a
// finding. The summary is written in every case; the bus event
// carries the hit count.
func RunSubjack(s *core.Scope, bus *core.Bus, results []SubdomainResult, outDir string) ([]SubjackHit, ToolStatus) {
	sum := SubjackSummary{Tool: "subjack", Generated: dnsGenerated()}
	// Found is resolved FIRST and carried through every skip
	// (Batch 2 asnmap precedent — see RunShuffledns above).
	_, found := ResolveToolPath("subjack")
	sum.Found = found
	fail := func(note string) ([]SubjackHit, ToolStatus) {
		sum.Note = note
		writeDNSSummary(outDir, "subjack.json", sum)
		return nil, ToolStatus{Tool: "subjack", Found: found, Ran: false, Note: note}
	}
	if s == nil || net.ParseIP(s.Target) != nil {
		return fail("IP target - subjack skipped (no subdomains to check for an IP)")
	}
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
	if len(hosts) == 0 {
		return fail("subjack: no in-scope subdomains to check")
	}
	if !found {
		return fail("subjack: " + tools.MissingNote())
	}
	sum.Checked = len(hosts)
	hostsFile, err := writeHostsFile(hosts)
	if err != nil {
		sum.Note = "subjack: cannot write input file: " + err.Error()
		writeDNSSummary(outDir, "subjack.json", sum)
		return nil, ToolStatus{Tool: "subjack", Found: found, Ran: false, Note: sum.Note}
	}
	defer os.Remove(hostsFile)
	outFile := hostsFile + ".json"
	defer os.Remove(outFile)
	out, st := runTool(outDir, "subjack", subjackTimeoutSec,
		"-w", hostsFile, "-ssl", "-t", "2", "-timeout", "10", "-o", outFile) // batch11: -t vendor 10 -> 2 (budget); -ns/-axfr/-mail/-srv/-ar arms NEVER pinned (NS/AXFR/mail takeover probes are separate approve class); fingerprints embedded in this build (no -c flag in -h)
	_ = out // stdout is streamed to raw/subjack.out by runTool and
	// never parsed: the stdout line format could not be verified
	// from any public source (see the file header); the JSON
	// file is the parse source.
	if !st.Found {
		sum.Note = st.Note
		writeDNSSummary(outDir, "subjack.json", sum)
		return nil, st
	}
	if strings.Contains(st.Note, "ran but exited with error") {
		st.Note = "subjack failed (checked count is input, not completed): " + st.Note
		sum.Note = st.Note
		writeDNSSummary(outDir, "subjack.json", sum)
		return nil, st
	}
	data, err := os.ReadFile(outFile)
	if err != nil {
		st.Note = "subjack ran but wrote no JSON output file (" + outFile + " missing) — 0 hits is not claimed; raw output streamed to raw/subjack.out"
		sum.Note = st.Note
		writeDNSSummary(outDir, "subjack.json", sum)
		return nil, st
	}
	if len(data) == 0 {
		st.Note = "subjack wrote an empty JSON output file — 0 hits is not claimed (crash after create?)"
		sum.Note = st.Note
		writeDNSSummary(outDir, "subjack.json", sum)
		return nil, st
	}
	hits, err := ParseSubjackJSON(data)
	if err != nil {
		st.Note = "parse failed, JSON output kept at raw/subjack.out: " + err.Error()
		sum.Note = st.Note
		writeDNSSummary(outDir, "subjack.json", sum)
		return nil, st
	}
	// Belt-and-braces: a hit for a host outside scope (a
	// fingerprint file naming something odd, or a stale row)
	// never leaves this function.
	asked := map[string]bool{}
	for _, h := range hosts {
		asked[h] = true
	}
	var kept []SubjackHit
	for _, h := range hits {
		if asked[strings.ToLower(h.Host)] && subdomainInScope(s, h.Host) {
			kept = append(kept, h)
		}
	}
	hits, capped := capSubjackHits(kept)
	sum.Ran = true
	sum.Hits = hits
	sum.Capped = capped
	sum.Note = fmt.Sprintf("ran OK, %d subdomain(s) checked, %d takeover candidate(s)", sum.Checked, len(hits))
	if capped {
		sum.Note += fmt.Sprintf(" (hits capped at %d)", maxSubjackHits)
	}
	sum.Note += " — candidates only, takeover must be proven by hand"
	writeDNSSummary(outDir, "subjack.json", sum)
	if bus != nil {
		bus.Publish(core.Event{Kind: "discovery.subjack",
			Summary: fmt.Sprintf("subjack: %d checked, %d takeover candidate(s)", sum.Checked, len(hits))})
	}
	st.Ran = true
	st.Note = sum.Note
	return hits, st
}

// LoadSubjackHits reads discovery/subjack.json from a run dir
// (the file RunSubjack wrote in discover) and returns its hits.
// A missing or corrupt file is an error — cmdHunt prints it as a
// skip line, so a hunt over a pre-Batch-5 run dir visibly adds
// nothing instead of silently claiming a clean takeover check.
func LoadSubjackHits(runDir string) ([]SubjackHit, error) {
	data, err := os.ReadFile(filepath.Join(runDir, "discovery", "subjack.json"))
	if err != nil {
		return nil, fmt.Errorf("subjack: no discovery/subjack.json (%w) — run `shikari discover` first", err)
	}
	var sum SubjackSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		return nil, fmt.Errorf("subjack: discovery/subjack.json is not valid JSON: %w", err)
	}
	return sum.Hits, nil
}

// SubjackCandidates converts subjack hits into candidates:
// module tools_subjack, Severity Low, Confidence Medium — a
// fingerprint match proves a dangling DNS record, not a
// takeover; the hunter must still claim the resource (or prove
// it unclaimable) by hand. OWASP A01 / CWE-284 is the standard
// takeover bucket (dangling DNS = improper access control on
// the name). The proof carries the service + the nonexistent
// domain so the hunter knows exactly what to try to claim, and
// says (candidate) in the title AND the proof so the row is
// never stored or shown as a confirmed finding.
func SubjackCandidates(hits []SubjackHit, start int) []core.Candidate {
	var cands []core.Candidate
	for i, h := range hits {
		title := "subjack: " + h.Host + " may be takeoverable via " + h.Service + " (candidate)"
		if len(title) > 120 {
			title = title[:117] + "..."
		}
		proof := fmt.Sprintf("subjack service=%s host=%s", h.Service, h.Host)
		if h.NonexistentDomain != "" {
			proof += " nonexist_domain=" + h.NonexistentDomain
		}
		proof += " (candidate — fingerprint match only; takeover must be proven by claiming the dangling resource by hand, never filed on this match alone)"
		cands = append(cands, core.Candidate{
			ID:         fmt.Sprintf("EV-SUBJACK-%03d", start+i+1),
			Module:     "tools_subjack",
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

// PurednsResolveArgs builds the puredns resolve argv
// (batch06). Rate discipline: puredns/massdns default is
// UNLIMITED queries/sec to public resolvers — the contract
// declared --rate-limit {budget} but the runner never passed
// it. DNS resolution is not target HTTP traffic, so the cap
// is a resolver-politeness bound, not the 5 req/s HTTP
// budget: 200 qps public / 20 qps trusted (trusted default
// is 500 in v2.1.1; validation set is small). {budget} scales it down
// when the scope rate is tighter than default.
func PurednsResolveArgs(hostsFile, resolvers, massdns string, budget int) []string {
	rate, trusted := 200, 20
	if budget > 0 && budget < 5 {
		rate = 40 * budget
		trusted = 4 * budget // flow P0.2: trusted pool scales too (scope=1 => 4 qps)
	}
	return []string{"resolve", hostsFile, "-q", "-r", resolvers,
		"--bin", massdns,
		"--rate-limit", fmt.Sprintf("%d", rate),
		"--rate-limit-trusted", fmt.Sprintf("%d", trusted), "-t", "10"} // -t: wildcard-filter threads (vendor default 100)
}
