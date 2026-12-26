// Subdomain expansion, wire-all Phase 2 Batch 1 (2026-11-28):
// alterx + crobat + gotator + ksubdomain + nextr4y + sdlookup +
// sigsubs + subEX. All eight are discovery-phase; the other three
// Batch 1 tools (chaos, github-subdomains, gitlab-subdomains)
// already have runners in modules/external (cred-lane Batch 9:
// pdcp.go RunChaos, gh_subdomains.go RunGitHubSubdomains /
// RunGitLabSubdomains) with zero call sites — this batch wires
// THEM in by passing them as EnumSource values to RunSubdomains
// (see subdomains.go), it does NOT re-implement them.
//
// Why the split: package external already imports package
// discovery, so discovery cannot import external for those
// three runners (import cycle — the same reason Batch 7's
// whois/dig/openssl runners live in external with only a small
// bridge in discovery/recon_extra.go). The new runners here
// need no child-process env (no credentials) and no WSL layer,
// so they live in discovery next to Batch 5's dns_extra.go and
// use the same helpers (runTool / runToolStdin /
// ResolveToolPath / writeHostsFile / writeDNSSummary).
//
// Merge points (all inside RunSubdomains unless noted):
//   - crobat, sigsubs, subEX (passive, add names): after the
//     enum chain, before dnsx — their names flow through dnsx
//     -> puredns -> httpx like any enumerated name.
//   - alterx, gotator (permuters, add names): after
//     shuffledns, before dnsx — they permute the names the
//     chain + passive sources produced, so they must run after
//     those sources, and their names must still reach dnsx.
//   - ksubdomain (brute-force, adds names): same slot, after
//     shuffledns, before dnsx.
//   - sdlookup (IP -> hostname enrichment, adds names): after
//     dnsx, before puredns — it needs the IPs dnsx just
//     resolved (Shodan internetdb hostnames for those IPs),
//     and its names must still reach puredns -> httpx.
//   - nextr4y: NOT in RunSubdomains at all — it is not a
//     subdomain tool (see its header below). It runs in
//     cmdDiscover after RunSubdomains, like subjack.
//
// Scope: every runner filters its binary input through
// subdomainInScope AND re-checks tool output through it
// before merging anything (the Batch 5 rule). The current
// chain already probes enumerated subdomains unfiltered, but
// these runners still filter — the inventory is explicit
// that this is NOT a widening.
//
// pipelines.json drift in this batch (the file is the drift
// reference and is left UNCHANGED, per lane convention):
//   - alterx gains `-en` (target-aware enrichment from the
//     input names — the documented enrich mode) + `-limit
//     100000` (bounds a permuter that can otherwise emit
//     millions of lines; the merge cap below bounds the
//     chain, the limit bounds the tool itself).
//   - gotator: the pipelines argv `-sub {target} -depth 1
//     -silent` with stdin "hosts" is WRONG in two ways
//     (README, Josue87/gotator, read 2026-11-28): -sub is a
//     FILE of subdomains (mandatory), not the target domain,
//     and gotator reads no stdin. The runner passes
//     `-sub <file> -depth 1 -silent -mindup -prefixes -adv`:
//     -prefixes supplies the built-in default permutation
//     list and -adv extracts permutation words from the
//     input subdomains, so no external -perm wordlist file
//     is needed; -mindup dedups the (very large) output.
//   - github-subdomains: the pipelines argv `-d {target} -q`
//     is missing `-o <file>` (the tool defaults to writing
//     <domain>.txt in the CWD) and has NO -q problem — -q is
//     real — but the runner is the existing cred-lane one,
//     which already adds -o; see gh_subdomains.go.
//   - ksubdomain: the pipelines argv `enum -d {target}
//     --silent` is exact; -f (wordlist) and -r (resolvers
//     file) are OPTIONAL additions the runner passes only
//     when configured / present — the tool ships a built-in
//     100k dictionary and built-in resolvers (README,
//     boy-hack/ksubdomain, read 2026-11-28), so neither is
//     a skip gate. The task's "wordlist-gated, resolvers
//     file required" premise is corrected here with that
//     evidence; see RunKsubdomain.
//   - sdlookup: the pipelines argv `-json` with stdin
//     "hosts" is wrong about the input kind — sdlookup
//     reads IPs (or CIDRs) on stdin, not hostnames
//     (README, j3ssie/sdlookup: `echo '1.2.3.4' | sdlookup
//     -json`), and it is an IP lookup (Shodan internetdb),
//     not a subdomain aggregator. The runner feeds it the
//     IPs dnsx resolved and mines its `hostnames` field.
//     See RunSdlookup.
//   - nextr4y: the inventory + pipelines classification
//     ("passive subdomain enumeration") is WRONG — nextr4y
//     is a Next.js site scanner (`scan -f json -o
//     results.json https://target`, README,
//     rodrigopv/nextr4y, read 2026-11-28): it outputs
//     routes, assets and versions for ONE site and no
//     hostnames at all. It is wired as what it is — a
//     discover-phase fingerprint step — not as a subdomain
//     source. See RunNextr4y.
//   - subEX: the pipelines argv `-d {target} -o
//     {output_file}` is trusted (flags_verified) but its
//     usage is an image in the README, not verifiable text;
//     the runner parses the -o file AND stdout lines, so
//     either channel yields names. First laptop run must
//     confirm which channel the installed build uses.
//   - crobat: pipelines argv `-s {target}` is exact
//     (README, cgboal/sonarsearch). WARNING, also from
//     that README: the public Crobat API (sonar.omnisint.io)
//     was taken offline / is extremely out of date (Rapid7
//     revoked public dataset access). The runner still runs
//     the binary — a dead API surfaces as a run error with
//     a reason, never as 0 names claimed — but the first
//     laptop run must establish whether the API answers at
//     all; if it does not, crobat stays a skip-by-remote-
//     failure, not a broken runner.
package discovery

import (
	"bufio"
	"bytes"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"shikari/core"
	"shikari/tools"
)

// Timeouts: the passive sources get the chain-step standard
// 300s (same as dnsx/httpx/subfinder in RunSubdomains);
// alterx/gotator get 300s (offline generation is fast, but
// a large seed list can still take minutes); ksubdomain gets
// the 600s bulk-run bound (same as shuffledns — a 100k
// built-in dictionary at the default 2m band is minutes);
// sdlookup gets 300s (one internetdb lookup per IP, capped
// input); nextr4y gets 120s (a single-site scan; the tool
// itself caps each HTTP attempt at 20s).
const (
	batch1PassiveTimeoutSec = 120 // batch07: was 300; passive sources/search scraping must not burn 5min/hunt
	batch1PermuteTimeoutSec = 300
	sdlookupTimeoutSec      = 300
	nextr4yTimeoutSec       = 120
)

// maxBatch1New caps the new names ONE tool may add to the
// shared enum map (same 1000 as maxShufflednsNew — a large
// passive/permuted/brute-forced set must not flood dnsx/httpx
// downstream; the tool output itself is never truncated,
// only the merge, and the cap is named in the note when hit).
const maxBatch1New = 1000

// maxBatch1Stored caps the name lists kept in a <tool>.json
// summary (same 500 as maxDNSStored).
const maxBatch1Stored = 500

// maxSdlookupIPs caps the IPs fed to sdlookup in one run
// (one internetdb lookup per IP; the dnsx answer set for a
// big enum can be thousands of IPs, and sdlookup is only an
// enrichment — the cap is named in the note when hit).
const maxSdlookupIPs = 200

// alterxLimit bounds alterx's own output (-limit): a
// permuter with no bound can emit millions of lines for a
// large seed list (the gotator README warns of >10 GB
// outputs for the same shape). The merge cap below bounds
// the chain; this bounds the tool.
const alterxLimit = 20000 // batch06: was 100000; merge cap is 1000, generating 100x the merge bound only burns CPU/RAM (runTool buffers stdout in memory)

// batch06 permuter bounds (see runAlterxGotator).
const (
	maxPermuteSeeds     = 200
	maxPermuteGenerated = 20000
)

// EnumSummary is the <tool>.json summary for the plain-line
// passive sources (crobat, sigsubs, subEX): scope-kept
// names found, with the out-of-scope count visible.
type EnumSummary struct {
	Tool      string   `json:"tool"`
	Found     bool     `json:"found"`
	Ran       bool     `json:"ran"`
	Note      string   `json:"note"`
	Generated string   `json:"generated"`
	Target    string   `json:"target"`
	Names     []string `json:"names,omitempty"`
	Total     int      `json:"total"`
	Dropped   int      `json:"dropped_out_of_scope"`
}

// PermuteSummary is the <tool>.json summary for the
// permuters (alterx, gotator): how many names went in, how
// many permutations came out, how many were merged.
type PermuteSummary struct {
	Tool      string   `json:"tool"`
	Found     bool     `json:"found"`
	Ran       bool     `json:"ran"`
	Note      string   `json:"note"`
	Target    string   `json:"target"`
	Input     int      `json:"input"`
	Generated int      `json:"generated_count"`
	Added     int      `json:"added"`
	Names     []string `json:"found_names,omitempty"`
	Capped    bool     `json:"capped,omitempty"`
}

// SdlookupSummary is discovery/sdlookup.json.
type SdlookupSummary struct {
	Tool      string   `json:"tool"`
	Found     bool     `json:"found"`
	Ran       bool     `json:"ran"`
	Note      string   `json:"note"`
	Generated string   `json:"generated"`
	Target    string   `json:"target"`
	Queried   int      `json:"queried_ips"`
	Added     int      `json:"added"`
	Names     []string `json:"found_names,omitempty"`
	Capped    bool     `json:"capped,omitempty"`
}

// Nextr4ySummary is discovery/nextr4y.json: the Next.js
// fingerprint of the target site. Routes are manifest route
// patterns on the SAME origin (paths, not hostnames) — they
// are context, never merged into the subdomain chain.
type Nextr4ySummary struct {
	Tool            string   `json:"tool"`
	Found           bool     `json:"found"`
	Ran             bool     `json:"ran"`
	Note            string   `json:"note"`
	Generated       string   `json:"generated"`
	Target          string   `json:"target"`
	IsNextJS        *bool    `json:"is_nextjs,omitempty"`
	DetectionStatus string   `json:"detection_status,omitempty"`
	NextVersion     string   `json:"nextjs_version,omitempty"`
	ReactVersion    string   `json:"react_version,omitempty"`
	BuildID         string   `json:"build_id,omitempty"`
	Router          string   `json:"router,omitempty"`
	Routes          []string `json:"routes,omitempty"`
	RouteCount      int      `json:"route_count"`
	DiscoveredURLs  int      `json:"discovered_urls"`
	BasesScanned    int      `json:"bases_scanned,omitempty"`
	URLsMerged      int      `json:"urls_merged,omitempty"`
	URLs            []string `json:"urls,omitempty"`
}

// mergeEnumNames merges tool-found names into the shared
// enum map: scope-filtered (a name outside the subdomain
// boundary never enters the map), deduped against the enum,
// merge capped at maxBatch1New (the tool output itself is
// never truncated — only the merge). stored is the added
// names for the summary, capped at maxBatch1Stored; dropped
// counts the out-of-scope names seen, so the operator can
// see what the tool returned that was not followed up.
// Pure, so the cap and scope rules are unit-testable without
// any binary.
func mergeEnumNames(s *core.Scope, names map[string]bool, found []string) (added int, stored []string, capped bool, dropped int) {
	for _, h := range found {
		if !subdomainInScope(s, h) {
			dropped++
			continue
		}
		if names[h] {
			continue
		}
		if added >= maxBatch1New {
			capped = true
			continue
		}
		names[h] = true
		added++
		if len(stored) < maxBatch1Stored {
			stored = append(stored, h)
		}
	}
	return added, stored, capped, dropped
}

// runPlainEnumMerge is the shared runner body for the plain-line
// shared body for crobat / sigsubs, which parse stdout
// lines and merge them into `names`.
func runPlainEnumMerge(s *core.Scope, outDir, tool string, timeoutSec int, names map[string]bool, argv ...string) ToolStatus {
	sum := EnumSummary{Tool: tool, Generated: dnsGenerated()}
	_, found := ResolveToolPath(tool)
	sum.Found = found
	fail := func(note string) ToolStatus {
		sum.Note = note
		writeDNSSummary(outDir, tool+".json", sum)
		return ToolStatus{Tool: tool, Found: found, Ran: false, Note: note}
	}
	if s == nil || strings.TrimSpace(s.Target) == "" {
		return fail(tool + ": no scope target")
	}
	sum.Target = s.Target
	if net.ParseIP(s.Target) != nil {
		return fail("IP target - " + tool + " skipped (no subdomains to enumerate for an IP)")
	}
	if !found {
		return fail(tool + ": " + tools.MissingNote())
	}
	out, st := runTool(outDir, tool, timeoutSec, argv...)
	if !st.Found {
		sum.Note = st.Note
		writeDNSSummary(outDir, tool+".json", sum)
		return st
	}
	parsed, err := ParsePurednsLines(out)
	if err != nil {
		st.Note = "parse failed, raw output streamed to discovery/raw/" + tool + ".out: " + err.Error()
		sum.Note = st.Note
		writeDNSSummary(outDir, tool+".json", sum)
		return st
	}
	return finishPlainEnumMerge(s, outDir, tool, sum, st, parsed, names)
}

// finishPlainEnumMerge merges parsed names into `names`
// and writes the summary. Pure merge via mergeEnumNames, so
// the scope and cap rules are the tested ones. A nil map
// means record-only: count what WOULD have merged, without
// touching a map (used only by tests).
func finishPlainEnumMerge(s *core.Scope, outDir, tool string, sum EnumSummary, st ToolStatus, parsed []string, names map[string]bool) ToolStatus {
	added, stored, capped, dropped := 0, []string{}, false, 0
	if names != nil {
		added, stored, capped, dropped = mergeEnumNames(s, names, parsed)
	} else {
		// Record-only: count what WOULD have merged, without
		// touching a map (used only by tests / callers that
		// already merged).
		for _, h := range parsed {
			if !subdomainInScope(s, h) {
				dropped++
				continue
			}
			added++
			if len(stored) < maxBatch1Stored {
				stored = append(stored, h)
			}
		}
	}
	sum.Ran = true
	sum.Names = stored
	sum.Total = added
	sum.Dropped = dropped
	if strings.Contains(st.Note, "ran but exited with error") {
		// phase374 B6: engine block/captcha/timeout must not
		// read as a clean run; partial names are labelled.
		sum.Note = fmt.Sprintf("PARTIAL (tool exited with error): %d subdomain(s) merged for %s (%d out-of-scope dropped) — %s", added, s.Target, dropped, st.Note)
	} else {
		sum.Note = fmt.Sprintf("ran OK, %d subdomain(s) for %s (%d out-of-scope name(s) dropped)", added, s.Target, dropped)
	}
	if capped {
		sum.Note += fmt.Sprintf(" (merge capped at %d)", maxBatch1New)
	}
	sum.Note += " — raw output streamed to raw/" + tool + ".out"
	writeDNSSummary(outDir, tool+".json", sum)
	st.Ran = true
	st.Note = sum.Note
	st.Funnel = Funnel{In: 1, Parsed: len(parsed), Deduped: len(parsed), InScope: added, Routed: added}
	st.Feed = ToolFeedLabel(tool)
	return st
}

// RunSigsubs gathers subdomains passively from CT /
// signature sources (`sigsubs -d <target> -silent`,
// pipelines argv, exact) and merges the names into the
// shared enum map. No key is passed: sigsubs reads its own
// chaos/github keys from $HOME/.config/sigsubs/conf.yaml
// when present, and its keyless sources run without one —
// a missing conf.yaml is therefore NOT a skip gate.
// SigsubsArgs builds the sigsubs argv (batch07): -nC no-color
// (banner/ANSI otherwise pollutes raw output; 18 sources listed
// live 16 Dec, chaos/github keyed in sigsubs own config).
func SigsubsArgs(target string) []string {
	return []string{"-d", target, "-silent", "-nC"}
}

// SubEXArgs builds the subEX argv (batch07): -i 3 search pages
// (vendor default 10 interactions per engine).
func SubEXArgs(target, outFile string) []string {
	return []string{"-d", target, "-i", "3", "-o", outFile}
}

func RunSigsubs(s *core.Scope, outDir string, names map[string]bool) ToolStatus {
	return runPlainEnumMerge(s, outDir, "sigsubs", batch1PassiveTimeoutSec, names, SigsubsArgs(sTarget(s))...)
}

// sTarget returns the scope target or "" when there is no
// scope (keeps the argv builders nil-safe; the runners
// themselves fail first on a nil/empty scope).
func sTarget(s *core.Scope) string {
	if s == nil {
		return ""
	}
	return s.Target
}

// RunSubEX scrapes search engines for subdomains
// (`subEX -d <target> -o <file>`, pipelines argv) and
// merges the names into the shared enum map. The -o file
// is the parse source (the tool writes its results there);
// stdout lines are the fallback when the file is
// missing/empty — the README usage is an image, not
// verifiable text, so the first laptop run must confirm
// which channel the installed build uses. Search engines
// may block or rate-limit the run; that surfaces as a run
// error with a reason, never as 0 names claimed.
func RunSubEX(s *core.Scope, outDir string, names map[string]bool) ToolStatus {
	tool := "subEX"
	sum := EnumSummary{Tool: tool, Generated: dnsGenerated()}
	_, found := ResolveToolPath(tool)
	sum.Found = found
	fail := func(note string) ToolStatus {
		sum.Note = note
		writeDNSSummary(outDir, tool+".json", sum)
		return ToolStatus{Tool: tool, Found: found, Ran: false, Note: note}
	}
	if s == nil || strings.TrimSpace(s.Target) == "" {
		return fail(tool + ": no scope target")
	}
	sum.Target = s.Target
	if net.ParseIP(s.Target) != nil {
		return fail("IP target - " + tool + " skipped (no subdomains to enumerate for an IP)")
	}
	// Lane C panic guard, input side: subEX panicked
	// (index out of range, exit 2) on the 19 Dec run.
	// Degenerate targets (scheme/path/space/no dot) never
	// reach the binary -- honest skip, named reason.
	if !validEnumTarget(s.Target) {
		return fail("BLOCKED:degenerate-target (subEX needs a bare hostname, got " + s.Target + "); tool not run")
	}
	if !found {
		return fail(tool + ": " + tools.MissingNote())
	}
	outFile := filepath.Join(os.TempDir(), fmt.Sprintf("shikari-subex-%d.txt", time.Now().UnixNano()))
	defer os.Remove(outFile)
	out, st := runTool(outDir, tool, batch1PassiveTimeoutSec, SubEXArgs(s.Target, outFile)...)
	if !st.Found {
		sum.Note = st.Note
		writeDNSSummary(outDir, tool+".json", sum)
		return st
	}
	// Lane J1 panic partial harvest: names written before
	// the upstream crash are real evidence and merge below
	// (finishPlainEnumMerge labels PARTIAL with the BLOCKED
	// reason in the note); zero names still reads PARTIAL 0,
	// never a clean 0. The old early return discarded the
	// output file unread.
	data, err := os.ReadFile(outFile)
	if err != nil || len(bytes.TrimSpace(data)) == 0 {
		data = out
	}
	parsed, perr := ParsePurednsLines(data)
	if perr != nil {
		st.Note = "parse failed, raw output streamed to discovery/raw/" + tool + ".out: " + perr.Error()
		sum.Note = st.Note
		writeDNSSummary(outDir, tool+".json", sum)
		return st
	}
	return finishPlainEnumMerge(s, outDir, tool, sum, st, parsed, names)
}

// RunAlterx permutes the enumerated subdomains
// (`alterx -l <file> -silent -en -limit 100000`) and merges
// the variants into the shared enum map. -en is the
// documented target-aware enrichment (words from the input
// names join the pattern list); -limit bounds the tool's
// own output — both are drift from the pipelines argv (see
// the file header). The permuted names are NOT resolved
// here; dnsx/puredns downstream resolve them, scope-guarded.
func RunAlterx(s *core.Scope, outDir string, names map[string]bool) ToolStatus {
	// Shared body with gotator (runAlterxGotator): the input
	// file must exist before the argv is built, so the two
	// permuters share one body instead of a placeholder.
	return runAlterxGotator(s, outDir, "alterx", names)
}

// RunGotator permutes the enumerated subdomains
// (`gotator -sub <file> -depth 1 -silent -mindup
// -prefixes -adv`) and merges the variants into the shared
// enum map. Depth 1 is the task default (blast radius).
// -prefixes supplies gotator's built-in default permutation
// list and -adv extracts permutation words from the input
// subdomains, so no external -perm wordlist file is needed;
// -mindup dedups the large output. -sub is a FILE of
// subdomains — the pipelines argv passing the bare target
// there is wrong (README) and is corrected here; see the
// file header.
func RunGotator(s *core.Scope, outDir string, names map[string]bool) ToolStatus {
	return runAlterxGotator(s, outDir, "gotator", names)
}

// runAlterxGotator is the permuter body with the input file
// in scope (runPermuter's argv placeholder cannot name a
// file that does not exist yet when the argv is built, so
// the two permuters share this body instead).
func runAlterxGotator(s *core.Scope, outDir, tool string, names map[string]bool) ToolStatus {
	sum := PermuteSummary{Tool: tool}
	_, found := ResolveToolPath(tool)
	sum.Found = found
	fail := func(note string) ToolStatus {
		sum.Note = note
		writeDNSSummary(outDir, tool+".json", sum)
		return ToolStatus{Tool: tool, Found: found, Ran: false, Note: note}
	}
	if s == nil || strings.TrimSpace(s.Target) == "" {
		return fail(tool + ": no scope target")
	}
	sum.Target = s.Target
	if net.ParseIP(s.Target) != nil {
		return fail("IP target - " + tool + " skipped (no subdomains to permute for an IP)")
	}
	input := inScopeSubdomainNames(s, names)
	if len(input) == 0 {
		return fail(tool + ": no in-scope names to permute")
	}
	// batch06: seed cap. Permutation output grows with the
	// seed set and gotator has NO vendor limit flag (README
	// warns of >10GB outputs); runTool buffers stdout in
	// memory, so an uncapped seed set is a RAM/disk hazard
	// on an 8GB laptop. 200 seeds is far beyond a human
	// hunter's permutation seed list.
	if len(input) > maxPermuteSeeds {
		input = input[:maxPermuteSeeds]
	}
	sum.Input = len(input)
	if !found {
		return fail(tool + ": " + tools.MissingNote())
	}
	hostsFile, err := writeHostsFile(input)
	if err != nil {
		sum.Note = tool + ": cannot write input file: " + err.Error()
		writeDNSSummary(outDir, tool+".json", sum)
		return ToolStatus{Tool: tool, Found: found, Ran: false, Note: sum.Note}
	}
	defer os.Remove(hostsFile)
	var argv []string
	var out []byte
	var st ToolStatus
	if tool == "alterx" {
		// batch06 LIVE (alterx v0.1.0 on laptop): -l <file>,
		// -list=<file> and -l a,b all exit "no input found";
		// -ex does not exist in this build. Stdin is the
		// only working input channel (1849 permutations
		// from 3 seeds, offline lab). The pre-batch06
		// runner therefore never produced a name.
		argv = []string{"-silent", "-en", "-duc",
			"-limit", fmt.Sprintf("%d", alterxLimit)}
		out, st = runToolStdin(outDir, tool, batch1PermuteTimeoutSec,
			strings.Join(input, "\n"), argv...)
	} else {
		// -t 4: vendor default 100 goroutines.
		argv = []string{"-sub", hostsFile, "-depth", "1", "-silent", "-mindup", "-prefixes", "-adv", "-t", "4"}
		out, st = runTool(outDir, tool, batch1PermuteTimeoutSec, argv...)
	}
	if !st.Found {
		sum.Note = st.Note
		writeDNSSummary(outDir, tool+".json", sum)
		return st
	}
	parsed, perr := ParsePurednsLines(out)
	if perr != nil {
		st.Note = "parse failed, raw output streamed to discovery/raw/" + tool + ".out: " + perr.Error()
		sum.Note = st.Note
		writeDNSSummary(outDir, tool+".json", sum)
		return st
	}
	// batch06: generated-parse cap (gotator has no -limit;
	// alterx is already tool-capped). Names beyond the cap
	// are counted in the note, never silently merged.
	generatedTotal := len(parsed)
	if len(parsed) > maxPermuteGenerated {
		parsed = parsed[:maxPermuteGenerated]
	}
	added, stored, capped, _ := mergeEnumNames(s, names, parsed)
	sum.Ran = true
	sum.Generated = generatedTotal
	sum.Added = added
	sum.Names = stored
	sum.Capped = capped
	if strings.Contains(st.Note, "ran but exited with error") {
		sum.Note = fmt.Sprintf("PARTIAL (tool exited with error/timeout): %d permutation(s) parsed from %d seed name(s), %d new subdomain(s) merged — not a complete generation", len(parsed), len(input), added)
	} else {
		sum.Note = fmt.Sprintf("ran OK, %d permutation(s) generated from %d seed name(s), %d new subdomain(s) merged", len(parsed), len(input), added)
	}
	if capped {
		sum.Note += fmt.Sprintf(" (merge capped at %d)", maxBatch1New)
	}
	sum.Note += " — raw output streamed to raw/" + tool + ".out"
	writeDNSSummary(outDir, tool+".json", sum)
	st.Ran = true
	st.Note = sum.Note
	st.Funnel = Funnel{In: len(input), Parsed: generatedTotal, Deduped: len(parsed), InScope: added, Routed: added}
	st.Feed = ToolFeedLabel(tool)
	return st
}

// sdlookupRecord is one `sdlookup -json` record: the raw
// Shodan internetdb response for one IP. Only `hostnames`
// feeds the subdomain chain; ports/cpes/tags/vulns are
// recorded nowhere (an IP lookup is not a finding, and the
// vuln list is third-party data about an in-scope IP, not
// a verified local result).
type sdlookupRecord struct {
	IP        string   `json:"ip"`
	Hostnames []string `json:"hostnames"`
	Hostname  string   `json:"hostname"`
}

// runExtraSources runs the EnumSource values passed into
// RunSubdomains (the cred-lane runners chaos / github-subdomains
// / gitlab-subdomains, passed as values by main.go because
// discovery cannot import external) and merges the names each
// returns into the shared enum map. It returns the sources'
// statuses for the caller to append. A source that skips (no
// key, no binary) leaves the map unchanged. Kept as a helper
// (not inlined in RunSubdomains) so tests can prove the merge
// without running the full chain — the chain executes real
// binaries whenever they resolve (bundled bin/, ~/workspace/bin,
// PATH), so a RunSubdomains-level test is a live network test,
// not a unit test (proven on the VM 2026-11-28: the full-chain
// test hung in a real httpx probe child for 350 s).
func runExtraSources(s *core.Scope, outDir string, names map[string]bool, extra ...EnumSource) []ToolStatus {
	var statuses []ToolStatus
	for _, src := range extra {
		found, st := src(s, outDir)
		statuses = append(statuses, st)
		if st.Ran {
			mergeEnumNames(s, names, found)
		}
	}
	return statuses
}

// ParseSdlookupJSON parses `sdlookup -json` output: one
// internetdb JSON object per line, or a JSON array of them.
// Every `hostnames` entry (plus a lone `hostname` string)
// is collected, lowercased and deduped; a line that is not
// JSON is skipped, never fatal — the tool may print progress
// or errors to stdout alongside the records. Scope
// filtering is the CALLER's job (mergeEnumNames).
func ParseSdlookupJSON(data []byte) ([]string, error) {
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return nil, nil
	}
	var raw []sdlookupRecord
	if trimmed[0] == '[' {
		if err := json.Unmarshal(trimmed, &raw); err != nil {
			return nil, fmt.Errorf("sdlookup JSON: %w", err)
		}
	} else {
		sc := bufio.NewScanner(bytes.NewReader(data))
		sc.Buffer(make([]byte, 1024*1024), 1024*1024)
		for sc.Scan() {
			line := bytes.TrimSpace(sc.Bytes())
			if len(line) == 0 || line[0] != '{' {
				continue
			}
			var r sdlookupRecord
			if err := json.Unmarshal(line, &r); err != nil {
				continue
			}
			raw = append(raw, r)
		}
		if err := sc.Err(); err != nil {
			return nil, err
		}
	}
	seen := map[string]bool{}
	var out []string
	add := func(h string) {
		h = strings.ToLower(strings.TrimSpace(strings.TrimSuffix(h, ".")))
		if h == "" || !validDNSName(h) || seen[h] {
			return
		}
		seen[h] = true
		out = append(out, h)
	}
	for _, r := range raw {
		for _, h := range r.Hostnames {
			add(h)
		}
		add(r.Hostname)
	}
	sort.Strings(out)
	return out, nil
}

// sdlookupIPs returns the distinct IPs sdlookup may query:
// the A/AAAA answers dnsx just recorded for the enum names,
// capped at maxSdlookupIPs (sorted, so the cap is stable
// across runs). An IP target contributes nothing here —
// its hostnames could never pass subdomainInScope — so the
// caller skips IP targets outright (see RunSdlookup).
func sdlookupIPs(records []DNSRecord) []string {
	seen := map[string]bool{}
	var out []string
	add := func(ip string) {
		ip = strings.TrimSpace(ip)
		parsed := net.ParseIP(ip)
		// batch07: private/loopback/link-local/unspecified IPs
		// (DNS rebinding answers) must never be sent to Shodan
		// internetdb -- live lab proved 127.0.0.1 was queried.
		if ip == "" || seen[ip] || parsed == nil || parsed.IsPrivate() ||
			parsed.IsLoopback() || parsed.IsLinkLocalUnicast() ||
			parsed.IsLinkLocalMulticast() || parsed.IsUnspecified() {
			return
		}
		seen[ip] = true
		out = append(out, ip)
	}
	for _, r := range records {
		for _, ip := range r.A {
			add(ip)
		}
		for _, ip := range r.AAAA {
			add(ip)
		}
	}
	sort.Strings(out)
	if len(out) > maxSdlookupIPs {
		out = out[:maxSdlookupIPs]
	}
	return out
}

// RunSdlookup enriches the enum with hostnames Shodan
// internetdb knows for the IPs dnsx just resolved
// (`sdlookup -json` over the IP list on stdin) and merges
// the in-scope hostnames into the shared enum map, so they
// still reach puredns -> httpx. It runs after dnsx and
// before puredns, and only there: it needs dnsx's IPs, and
// a name it adds after puredns would never be confirmed or
// probed. CORRECTION (see the file header): sdlookup is an
// IP lookup, not a subdomain aggregator — its input is IPs,
// its `hostnames` field is the subdomain feed, and the
// pipelines "stdin: hosts" is wrong about the input kind.
// A hostname internetdb returns for a shared-hosting IP is
// usually OUT of scope; mergeEnumNames drops it and the
// summary counts it, so shared hosting never widens scope.
func RunSdlookup(s *core.Scope, outDir string, names map[string]bool, dnsRecords []DNSRecord) ToolStatus {
	tool := "sdlookup"
	sum := SdlookupSummary{Tool: tool, Generated: dnsGenerated()}
	_, found := ResolveToolPath(tool)
	sum.Found = found
	fail := func(note string) ToolStatus {
		sum.Note = note
		writeDNSSummary(outDir, tool+".json", sum)
		return ToolStatus{Tool: tool, Found: found, Ran: false, Note: note}
	}
	if s == nil || strings.TrimSpace(s.Target) == "" {
		return fail(tool + ": no scope target")
	}
	sum.Target = s.Target
	if net.ParseIP(s.Target) != nil {
		return fail("IP target - " + tool + " skipped (no subdomain boundary for an IP target; internetdb hostnames for the target IP could never be in scope)")
	}
	ips := sdlookupIPs(dnsRecords)
	if len(ips) == 0 {
		return fail(tool + ": no resolved IPs to look up (dnsx confirmed nothing)")
	}
	sum.Queried = len(ips)
	if !found {
		return fail(tool + ": " + tools.MissingNote())
	}
	out, st := runToolStdin(outDir, tool, sdlookupTimeoutSec, strings.Join(ips, "\n"), SdlookupArgs()...)
	if !st.Found {
		sum.Note = st.Note
		writeDNSSummary(outDir, tool+".json", sum)
		return st
	}
	parsed, err := ParseSdlookupJSON(out)
	if err != nil {
		st.Note = "parse failed, raw output streamed to discovery/raw/" + tool + ".out: " + err.Error()
		sum.Note = st.Note
		writeDNSSummary(outDir, tool+".json", sum)
		return st
	}
	added, stored, capped, _ := mergeEnumNames(s, names, parsed)
	sum.Ran = true
	sum.Added = added
	sum.Names = stored
	sum.Capped = capped
	if strings.Contains(st.Note, "ran but exited with error") {
		sum.Note = fmt.Sprintf("PARTIAL (sdlookup exited with error): %d IP(s) queried, %d in-scope hostname(s) merged from partial output", len(ips), added)
	} else {
		sum.Note = fmt.Sprintf("ran OK, %d IP(s) looked up, %d in-scope hostname(s) merged", len(ips), added)
	}
	if len(ips) == maxSdlookupIPs {
		sum.Note += fmt.Sprintf(" (IP input capped at %d)", maxSdlookupIPs)
	}
	if capped {
		sum.Note += fmt.Sprintf(" (merge capped at %d)", maxBatch1New)
	}
	sum.Note += " — raw output streamed to raw/" + tool + ".out"
	writeDNSSummary(outDir, tool+".json", sum)
	st.Ran = true
	st.Note = sum.Note
	st.Funnel = Funnel{In: len(ips), Parsed: len(parsed), Deduped: len(parsed), InScope: added, Routed: added}
	st.Feed = ToolFeedLabel(tool)
	return st
}

// SdlookupArgs builds the sdlookup argv (batch07): -c 2
// concurrency (vendor default 20 internetdb lookups at once).
func SdlookupArgs() []string { return []string{"-json", "-c", "2"} }

// nextr4yResult is the ScanResult JSON `nextr4y scan -f
// json` writes: IsNextJS is a pointer because the tool
// reports null when evidence is unavailable (README:
// "IsNextJS is now null when evidence is unavailable").
// Routes maps manifest route patterns to their assets;
// DiscoveredURLs is the observed same-origin URL list.
type nextr4yResult struct {
	BaseURL         string              `json:"BaseURL"`
	IsNextJS        *bool               `json:"IsNextJS"`
	DetectionStatus string              `json:"DetectionStatus"`
	ScanStatus      string              `json:"ScanStatus"`
	NextVersion     string              `json:"DetectedNextVersion"`
	ReactVersion    string              `json:"DetectedReactVersion"`
	BuildID         string              `json:"BuildID"`
	Router          string              `json:"Router"`
	Routes          map[string][]string `json:"Routes"`
	DiscoveredURLs  []string            `json:"DiscoveredURLs"`
	ExecutionError  any                 `json:"ExecutionError"`
}

// ParseNextr4yJSON parses `nextr4y scan -f json` output
// (one JSON document, written to -o or stdout) into the
// route patterns (sorted keys of Routes) and the
// fingerprint fields. A document that is not JSON is an
// error — the tool's JSON output is machine-readable by
// design, and a non-JSON document means the run did not
// produce a scan result.
func ParseNextr4yJSON(data []byte) (nextr4yResult, error) {
	var r nextr4yResult
	trimmed := bytes.TrimSpace(data)
	if len(trimmed) == 0 {
		return r, fmt.Errorf("nextr4y JSON: empty output")
	}
	if err := json.Unmarshal(trimmed, &r); err != nil {
		return r, fmt.Errorf("nextr4y JSON: %w", err)
	}
	return r, nil
}

// nextr4yRoutes returns the sorted route patterns of a
// scan result, capped at maxBatch1Stored for the summary.
// Route patterns are paths ("/sign-in"), not hostnames —
// they are never fed to any resolver or prober as hosts.
func nextr4yRoutes(r nextr4yResult) []string {
	var out []string
	for route := range r.Routes {
		out = append(out, route)
	}
	sort.Strings(out)
	if len(out) > maxBatch1Stored {
		out = out[:maxBatch1Stored]
	}
	return out
}

// RunNextr4y fingerprints the target site as a Next.js
// application (`nextr4y scan -f json -o <file>
// https://<target>`, pipelines argv, exact) and writes
// discovery/nextr4y.json: Next.js detection, versions,
// build ID, router, and the manifest route patterns.
//
// CORRECTION — this tool is NOT a subdomain enumerator
// (see the file header): its output contains no hostnames,
// so it adds nothing to the subdomain chain and merges
// nothing. It runs in cmdDiscover after RunSubdomains
// (like subjack), on the target site only — same-origin
// fetches, TLS verification ON (the tool's -k flag is
// never passed). A non-Next.js target is a normal result
// (IsNextJS false), not a failure; the summary records it.
func RunNextr4y(s *core.Scope, bus *core.Bus, outDir string, inv *Inventory, bases []string) ToolStatus {
	tool := "nextr4y"
	sum := Nextr4ySummary{Tool: tool, Generated: dnsGenerated()}
	_, found := ResolveToolPath(tool)
	sum.Found = found
	fail := func(note string) ToolStatus {
		sum.Note = note
		writeDNSSummary(outDir, tool+".json", sum)
		return ToolStatus{Tool: tool, Found: found, Ran: false, Note: note}
	}
	if s == nil || strings.TrimSpace(s.Target) == "" {
		return fail(tool + ": no scope target")
	}
	sum.Target = s.Target
	if !found {
		return fail(tool + ": " + tools.MissingNote())
	}
	// batch08: scan the apex plus every live in-scope base
	// (capped, truncation named), not the apex alone -- a
	// Next.js app on a subdomain is hunt surface too. Bases
	// are scope-rechecked before the binary sees them.
	// NEXT22: apex base is the seed origin when named, not a
	// fabricated https://target bina-port base.
	scanBases := []string{s.OriginForHost(strings.TrimSuffix(s.Target, "/"))}
	seenBase := map[string]bool{scanBases[0]: true}
	for _, b := range bases {
		if u, err := url.Parse(b); err == nil && s.HostAllowed(u.Hostname()) && !seenBase[b] {
			seenBase[b] = true
			scanBases = append(scanBases, b)
		}
	}
	const maxNextr4yBases = 10
	truncated := 0
	if len(scanBases) > maxNextr4yBases {
		truncated = len(scanBases) - maxNextr4yBases
		scanBases = scanBases[:maxNextr4yBases]
	}
	var firstSt ToolStatus
	anyNext := false
	maxFileBytes := 0 // Lane A: -o file channel volume
	for _, baseURL := range scanBases {
		outFile := filepath.Join(os.TempDir(), fmt.Sprintf("shikari-nextr4y-%d.json", time.Now().UnixNano()))
		out, st := runTool(outDir, tool, nextr4yTimeoutSec, "scan", "-f", "json", "-o", outFile, baseURL)
		if firstSt.Tool == "" {
			firstSt = st
		}
		data, err := os.ReadFile(outFile)
		if len(data) > maxFileBytes {
			maxFileBytes = len(data)
		}
		os.Remove(outFile)
		if err != nil || len(bytes.TrimSpace(data)) == 0 {
			data = out
		}
		res, perr := ParseNextr4yJSON(data)
		if perr != nil {
			continue
		}
		sum.BasesScanned++
		// batch08 live lab: real nextr4y JSON has NO IsNextJS
		// field; DetectionStatus="detected" is the verdict.
		// The old code reported every real Next.js site as
		// "inconclusive".
		isNext := res.IsNextJS
		if isNext == nil {
			switch strings.ToLower(res.DetectionStatus) {
			case "detected":
				v := true
				isNext = &v
			case "not-detected", "not_detected", "none":
				v := false
				isNext = &v
			}
		}
		if sum.BasesScanned == 1 {
			sum.IsNextJS = isNext
			sum.DetectionStatus = res.DetectionStatus
			sum.NextVersion = res.NextVersion
			sum.ReactVersion = res.ReactVersion
			sum.BuildID = res.BuildID
			sum.Router = res.Router
		}
		if isNext != nil && *isNext {
			anyNext = true
			if sum.IsNextJS == nil || !*sum.IsNextJS {
				sum.IsNextJS = isNext
				sum.DetectionStatus = res.DetectionStatus
				sum.NextVersion = res.NextVersion
				sum.ReactVersion = res.ReactVersion
				sum.BuildID = res.BuildID
				sum.Router = res.Router
			}
		}
		routes := nextr4yRoutes(res)
		sum.Routes = append(sum.Routes, routes...)
		sum.RouteCount += len(res.Routes)
		sum.DiscoveredURLs += len(res.DiscoveredURLs)
		// Merge discovered URLs + manifest routes into the
		// inventory (scope-filtered by addURL): routes were
		// context-only orphans before batch08.
		sum.URLs = append(sum.URLs, res.DiscoveredURLs...)
		for _, route := range routes {
			if strings.HasPrefix(route, "/") {
				sum.URLs = append(sum.URLs, strings.TrimSuffix(baseURL, "/")+route)
			}
		}
		if inv != nil {
			for _, u := range res.DiscoveredURLs {
				if addURL(inv, s, "GET", u, "nextr4y") {
					sum.URLsMerged++
				}
			}
			for _, route := range routes {
				if strings.HasPrefix(route, "/") {
					if addURL(inv, s, "GET", strings.TrimSuffix(baseURL, "/")+route, "nextr4y") {
						sum.URLsMerged++
					}
				}
			}
		}
	}
	if sum.BasesScanned == 0 {
		sum.Note = "parse failed, raw output streamed to discovery/raw/" + tool + ".out"
		writeDNSSummary(outDir, tool+".json", sum)
		firstSt.Note = sum.Note
		return firstSt
	}
	sum.Ran = true
	if anyNext {
		sum.Note = fmt.Sprintf("ran OK, Next.js detected (Next.js %s, React %s, build %s, %d route(s), %d URL(s) merged)", sum.NextVersion, sum.ReactVersion, sum.BuildID, sum.RouteCount, sum.URLsMerged)
	} else if sum.IsNextJS != nil {
		sum.Note = "ran OK, target is NOT Next.js — no Next.js evidence found"
	} else {
		sum.Note = "ran OK, Next.js detection inconclusive (no evidence — redirect loop, blocked response, or unreachable target)"
	}
	sum.Note += fmt.Sprintf(" — %d base(s) scanned", sum.BasesScanned)
	if truncated > 0 {
		sum.Note += fmt.Sprintf(" (%d base(s) beyond cap %d not scanned)", truncated, maxNextr4yBases)
	}
	sum.Note += ", raw output streamed to raw/" + tool + ".out"
	writeDNSSummary(outDir, tool+".json", sum)
	if bus != nil {
		bus.Publish(core.Event{Kind: "discovery.nextr4y", Summary: sum.Note})
	}
	firstSt.Ran = true
	firstSt.Note = sum.Note
	firstSt.Funnel = Funnel{In: sum.BasesScanned, Parsed: sum.DiscoveredURLs + sum.RouteCount, Deduped: sum.DiscoveredURLs + sum.RouteCount, InScope: sum.URLsMerged, Routed: sum.URLsMerged}
	firstSt.Feed = ToolFeedLabel(tool)
	// Lane A: output lands in the -o file, not stdout -- stamp
	// the channel and re-judge degraded with parsed counts so
	// a 46KB file scan is never DEGRADED-EMPTY.
	firstSt.OutputChannel = string(core.ChannelFile)
	firstSt.FileBytes = maxFileBytes
	return RefineParsed(firstSt, firstSt.Funnel.Parsed, sum.URLsMerged)
}

// validEnumTarget reports whether target is a bare hostname
// an enum tool can consume: no scheme, path, port, space or
// wildcard, and either dotted or localhost. Degenerate input
// is the subEX panic class -- guard before exec, always.
func validEnumTarget(target string) bool {
	t := strings.TrimSpace(target)
	if t == "" || t != target {
		return false
	}
	if strings.ContainsAny(t, "/\\: \t*?#@") {
		return false
	}
	if t == "localhost" {
		return true
	}
	if !strings.Contains(t, ".") {
		return false
	}
	for _, label := range strings.Split(t, ".") {
		if label == "" || strings.HasPrefix(label, "-") || strings.HasSuffix(label, "-") {
			return false
		}
	}
	return true
}
