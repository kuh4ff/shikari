// Recon runners, Batch 2 (tools lane, 2026-11-27): gf, unfurl, unew,
// mapcidr, asnmap, uncover, cloudlist.
//
// These seven are pure parsing / local transforms / passive
// third-party lookups. NONE of them originates a request to a
// target the inventory/scope has not already approved:
//
//   - gf / unfurl read inventory URLs on stdin and re-format or
//     pattern-match them. No requests at all.
//   - unew dedup-appends lines to a file. No requests at all.
//   - mapcidr expands CIDRs to IPs arithmetically. No requests.
//   - asnmap queries the ProjectDiscovery Cloud API for ASN data
//     (a third-party API, not the target).
//   - uncover queries search-engine APIs (Shodan/Censys/...).
//   - cloudlist queries the researcher's OWN cloud-provider APIs
//     for assets already registered to those accounts.
//
// Safety rules that apply to every runner here:
//  1. Every host a tool returns is scope-filtered (HostAllowed)
//     before ANY follow-up use. In this batch there is no
//     follow-up use at all: results are summaries (hints only),
//     nothing is merged into the inventory and nothing returned
//     is ever probed. asnmap ranges are scope-DEFINITION hints
//     (what could be in scope), never a probe list.
//  2. No secret or API key value is ever read, printed, stored
//     or returned. Key checks resolve through the §3.1 chain
//     (stored keys.yaml value, then env var, then the tool's own
//     config file — keys.ToolConfigResolver, credentials.go) and
//     only booleans leave them; a value leaves only as an env var
//     on the child process (runReconEnv / runResolvedToolEnv),
//     never on argv, never in a log or an event.
//  3. A missing binary, a missing pattern file, missing keys or
//     missing scope input is a skip with a reason, never a hunt
//     failure and never faked output.
//  4. Every run uses tools.Resolve, a context timeout (read the
//     timeout BEFORE cancel() — the same trap as RunDalfox), and
//     events.Emit(ToolStart/ToolDone).
//
// DRIFT NOTES (pipelines.json vs reality, verified 2026-11-27):
//   - asnmap: pipelines.json documents it with no auth. The
//     current asnmap REQUIRES a ProjectDiscovery Cloud Platform
//     token (PDCP_API_KEY env, or interactive `asnmap -auth`);
//     without one the client returns 401. RunASNMap therefore
//     gates on PDCP_API_KEY/PD_API_KEY presence and skips with
//     that reason. pipelines.json should gain the key gate.
//     Batch 3 (cred-lane) resolves the gate through the §3.1
//     chain (stored PDCP value, PDCP_API_KEY/PD_API_KEY,
//     ~/.config/projectdiscovery/pdcp.yaml) and injects the
//     resolved key as PDCP_API_KEY on the child env only.
//     pipelines.json itself stays UNCHANGED (it still documents
//     asnmap with no auth) — the drift is recorded here, not
//     fixed in the file, per the cred-lane boundary.
//   - uncover: pipelines.json documents `-q ... -silent -json`.
//     The runner adds `-duc` (disable update check): every
//     uncover run otherwise phones api.pdtm.sh for a version
//     check. Same rationale as trufflehog --no-update.
//   - unew: pipelines.json documents `unew -q -t <file>`. The
//     runner drops `-q`: quiet mode suppresses stdout, which is
//     the only channel reporting which lines were added, so a
//     -q run can never return its result. File-append behaviour
//     is identical without -q.
//   - unfurl: pipelines.json documents keys/paths/format only.
//     The runner also runs the `apexes` mode (documented in the
//     unfurl README) because the summary needs apex domains.
//   - gf: pipelines.json is CORRECT (`gf <pattern>`, URLs on
//     stdin), but it omits the load-bearing precondition: a
//     pattern only exists if its JSON file is installed under
//     ~/.config/gf/ (preferred) or ~/.gf/. RunGF checks the
//     file per pattern and skips the pattern with that reason.
//   - mapcidr / cloudlist: argv matches pipelines.json exactly.
//     cloudlist's `-o` file is the parse source; stdout is the
//     fallback when the file is missing/empty.
//
// unew — PROVEN UNWIRED (not forced, documented, not decorated):
// unew's only job is dedup-append across ROUNDS: it keeps a
// persistent master list file and appends only lines not already
// in it. SHIKARI has no such file and no such round boundary:
//
//	(a) inside one run, dedup already happens in memory —
//	    RunGospider/RunHakrawler keep a local `seen` map
//	    (discovery/crawl_extra.go) and mergeCrawlURLs goes
//	    through addURL (discovery/endpoints.go), which returns
//	    false for an already-present (method, path) row and
//	    merges params instead of duplicating;
//	(b) across runs, inventory.json is OVERWRITTEN by
//	    WriteInventory (discovery/types.go) — the previous run
//	    is saved aside as inventory-prev.json, never appended
//	    to — and subdomains.json is likewise overwritten by
//	    RunSubdomains. There is no accumulating URL/host list
//	    file for unew to append to.
//
// So RunUnew is implemented, tested (missing-binary + live) and
// left unwired: it activates the day a persistent master list
// (e.g. a cross-round subdomains master file) exists. Wiring it
// into mergeCrawlURLs would add a file round-trip per URL for
// zero new dedup.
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
	"shikari/core/toolwatch"
	"shikari/discovery"
	"shikari/tools"
)

// Timeouts per run. gf/unfurl/unew/mapcidr are local transforms
// over already-collected data (60s is generous — a grep over a
// capped URL list finishes in milliseconds); asnmap/uncover/
// cloudlist call third-party APIs over the network, so they get
// 120s each.
const (
	gfTimeout        = 60 * time.Second
	unfurlTimeout    = 60 * time.Second
	mapcidrTimeout   = 60 * time.Second
	asnmapTimeout    = 120 * time.Second
	uncoverTimeout   = 120 * time.Second
	cloudlistTimeout = 120 * time.Second
)

// Caps. Stored lists are capped so a huge inventory cannot bloat
// a summary file; Counts always reflect the full (pre-cap) total.
const (
	maxReconInputURLs = 10000 // inventory URLs fed to gf/unfurl on stdin
	maxGFStored       = 50    // matched URLs stored per gf pattern
	maxUnfurlStored   = 500   // values stored per unfurl variant
	maxUncoverHosts   = 100   // uncover's own default result limit
	maxCloudAssets    = 500   // cloud assets stored in cloudlist.json
	maxMapCIDRIPs     = 10000 // expanded IPs stored in mapcidr.json
)

// gfPatterns are the four pipelines.json gf variants, in wiring
// order. One run per pattern, inventory URLs on stdin.
var gfPatterns = []string{"xss", "sqli", "ssrf", "redirect"}

// runRecon runs one recon binary with an optional stdin payload
// and returns stdout, the exit code, whether it timed out, and
// the run error. toleratedExit is an exit code that counts as
// success (grep-family tools exit 1 for "no match", which is a
// result, not a failure); -1 means no tolerated exit. The
// timeout is read BEFORE cancel() — cancel() itself makes
// ctx.Err() non-nil, so checking after it would report every
// completed run as a timeout (same trap as RunDalfox).
func runRecon(stdin string, timeout time.Duration, toleratedExit int, argv ...string) (out []byte, exit int, timedOut bool, err error) {
	return runReconEnv(stdin, timeout, toleratedExit, nil, argv...)
}

// progressWriter is the shared toolwatch CountingWriter:
// progress is noted ONLY when bytes actually arrive (output
// growth). It replaced the old startToolProgressHeartbeat
// ticker, which called events.NoteProgress every 20s
// unconditionally — a hung tool looked healthy forever.
// Lane C: the same writer now also feeds the toolwatch
// watcher (bytes + output-file growth + child CPU), so a
// silent-but-working tool (arjun) earns extension on
// evidence and a hung tool is stall-killed by name.
type progressWriter = toolwatch.CountingWriter

func newProgressWriter() *progressWriter { return &toolwatch.CountingWriter{} }

// runReconWithStrategy is runRecon with a Brain v2 strategy
// (Phase C H1): the strategy's argv fragments are merged into
// the runner's argv before exec (strategy.ApplyFragments — the
// runner's explicit argv wins on collision; nil strat = fixed
// baseline, byte-identical).
func runReconWithStrategy(stdin string, timeout time.Duration, toleratedExit int, strat *strategy.Strategy, argv ...string) (out []byte, exit int, timedOut bool, err error) {
	return runReconEnvWithStrategy(stdin, timeout, toleratedExit, nil, strat, argv...)
}

// runReconWithStrategyParsed is runReconWithStrategy for a
// runner whose output channel is NOT stdout (gitleaks findings
// land in --report-path; stdout is empty by design). parseFn
// runs after a successful/tolerated exit, reads that channel,
// and returns the parsed record count, which is journalled as
// parsed proof: a clean scan records done (never
// degraded-empty) and a findings exit records done (never
// failed). parseFn must not return a negative count.
func runReconWithStrategyParsed(stdin string, timeout time.Duration, toleratedExit int, strat *strategy.Strategy, parseFn func(out []byte, exit int) int, argv ...string) (out []byte, exit int, timedOut bool, err error) {
	return runReconEnvWithStrategyParsed(stdin, timeout, toleratedExit, nil, strat, parseFn, argv...)
}

// runReconEnv is runRecon with child-process env assignments
// ("VAR=value") added on top of the inherited environment
// (see credentials.go — tokens reach tools via the child env
// only, never argv). Assignments override inherited vars of
// the same name, so a stored value wins over a stale env var.
func runReconEnv(stdin string, timeout time.Duration, toleratedExit int, env []string, argv ...string) (out []byte, exit int, timedOut bool, err error) {
	return runReconEnvWithStrategy(stdin, timeout, toleratedExit, env, nil, argv...)
}

// runReconEnvWithStrategy is runReconEnv with a Brain v2 strategy
// (Phase C H1). Fragments are applied to the caller's argv only
// (argv[0] is the resolved binary path, never a fragment target).
func runReconEnvWithStrategy(stdin string, timeout time.Duration, toleratedExit int, env []string, strat *strategy.Strategy, argv ...string) (out []byte, exit int, timedOut bool, err error) {
	return runReconEnvWithStrategyParsed(stdin, timeout, toleratedExit, env, strat, nil, argv...)
}

func runReconEnvWithStrategyParsed(stdin string, timeout time.Duration, toleratedExit int, env []string, strat *strategy.Strategy, parseFn func(out []byte, exit int) int, argv ...string) (out []byte, exit int, timedOut bool, err error) {
	argv = strategy.ApplyFragments(argv, strat)
	// Root-cause lane B: aggregate rate lease + journal at this
	// choke point (ffuf/arjun/dirsearch/secrets/recon all pass
	// through here; only nuclei/dalfox had either before).
	tool := core.ToolNameFromArgv0(argv[0])
	lease, leaseHosts, fairArgv, leaseErr := core.AcquireArgvLeaseFair(argv, stdin, 2*time.Minute)
	argv = fairArgv
	if leaseErr != nil {
		core.JournalToolRun(tool, argv, -1, 0, nil, nil, "skipped: "+leaseErr.Error())
		return nil, -1, false, leaseErr
	}
	if lease != nil {
		defer lease.Release()
	}
	// Lane C toolwatch: soft=timeout is the extension
	// judgement time, not a flat kill. Arjun's timeout is
	// its REMAINING total budget, so its hard cap is the
	// soft bound itself (extension must never outlive the
	// budget the step watchdog was aligned to).
	ctx, cancel := context.WithCancel(core.HuntContext())
	events.Emit(events.ToolStart(argv))
	start := time.Now()
	cmd := boundToolCmd(exec.CommandContext(ctx, argv[0], argv[1:]...))
	if len(env) > 0 {
		cmd.Env = append(os.Environ(), env...)
	}
	if stdin != "" {
		cmd.Stdin = strings.NewReader(stdin)
	}
	stdoutW := newProgressWriter()
	stderr := newProgressWriter()
	cmd.Stdout = stdoutW
	cmd.Stderr = stderr
	hardCap := time.Duration(0) // default 1.5x soft on progress
	if tool == "arjun" {
		hardCap = timeout
	}
	watched := runWatchedCmd(ctx, cancel, cmd, tool, argv, timeout, hardCap, nil)
	runErr := watched.Err
	out = stdoutW.Bytes()
	timedOut = watched.TimedOut() || ctx.Err() != nil
	cancel()
	ms := time.Since(start).Milliseconds()
	exit = -1
	if cmd.ProcessState != nil {
		exit = cmd.ProcessState.ExitCode()
	}
	journal := func(errStr string) {
		core.JournalToolRun(tool, argv, exit, ms, out, []byte(stderr.String()), errStr)
		if lease != nil {
			core.ReportSubprocessOutcome(leaseHosts, string(out)+" "+stderr.String())
			core.AddToolRequestsEstimate(int64(lease.Rate) * ms / 1000)
		}
	}
	if timedOut {
		note := argv[0] + " timed out after " + timeout.String()
		if watched.Verdict.Killed() {
			note = watchNote(tool, timeout, watched.Verdict)
		}
		events.Emit(events.ToolDone(argv, -1, ms, note))
		exit = -1
		journal(note)
		return out, -1, true, nil
	}
	if runErr != nil && exit != toleratedExit {
		note := fmt.Sprintf("%s failed (exit %d): %s", argv[0], exit, tailString(string(out), 200))
		if stderr.Len() > 0 && !core.SensitiveToolOutput(tool) {
			note += " | stderr: " + tailString(stderr.String(), 200)
		}
		events.Emit(events.ToolDone(argv, exit, ms, note))
		journal(note)
		return out, exit, false, runErr
	}
	note := fmt.Sprintf("%s: %d byte(s) output", argv[0], len(out))
	if len(out) == 0 && parseFn == nil {
		note += " (DEGRADED-EMPTY: not proof of a clean scan)"
	}
	if exit == toleratedExit {
		note = fmt.Sprintf("%s: tolerated exit %d (result, not failure)", argv[0], exit)
	}
	events.Emit(events.ToolDone(argv, exit, ms, note))
	if parseFn != nil {
		parsed := parseFn(out, exit)
		journalOut := out
		if len(journalOut) == 0 && parsed > 0 {
			// Capture tee: output dusre channel (file/native
			// fallback) se aaya; excerpt me summary named hai,
			// blank nahi (gf native-match / gitleaks report).
			journalOut = []byte(fmt.Sprintf("[%s output on parsed channel: %d record(s); process stdout 0 bytes]", tool, parsed))
		}
		if parsed < 0 {
			parsed = 0
		}
		core.JournalToolRunParsed(tool, argv, exit, ms, journalOut, []byte(stderr.String()), "", &parsed, "parsed output channel (stdout empty by design): "+fmt.Sprint(parsed)+" record(s) parsed")
		if lease != nil {
			core.ReportSubprocessOutcome(leaseHosts, string(out)+" "+stderr.String())
			core.AddToolRequestsEstimate(int64(lease.Rate) * ms / 1000)
		}
	} else if toleratedExit >= 0 && exit == toleratedExit {
		core.JournalToolRunTolerated(tool, argv, exit, ms, out, []byte(stderr.String()), note)
		if lease != nil {
			core.ReportSubprocessOutcome(leaseHosts, string(out)+" "+stderr.String())
			core.AddToolRequestsEstimate(int64(lease.Rate) * ms / 1000)
		}
	} else {
		journal("")
	}
	return out, exit, false, nil
}

// inventoryURLs returns the inventory's URLs, deduplicated in
// first-seen order, in-scope hosts only (an inventory can hold
// out-of-scope rows — deep-page extracts external links — and a
// recon tool must never see them), capped at maxReconInputURLs.
func inventoryURLs(inv discovery.Inventory, s *core.Scope) []string {
	seen := map[string]bool{}
	var out []string
	for _, ep := range inv.Endpoints {
		if len(out) >= maxReconInputURLs {
			break
		}
		if ep.URL == "" || seen[ep.URL] {
			continue
		}
		u, err := url.Parse(ep.URL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			continue
		}
		if !s.HostAllowed(u.Hostname()) {
			continue
		}
		seen[ep.URL] = true
		out = append(out, ep.URL)
	}
	return out
}

// dedupeLines trims, drops empties and dedupes lines in
// first-seen order.
func dedupeLines(lines []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || seen[l] {
			continue
		}
		seen[l] = true
		out = append(out, l)
	}
	return out
}

// splitLines is dedupeLines over raw tool output.
func splitLines(out []byte) []string {
	return dedupeLines(strings.Split(string(out), "\n"))
}

// capStored caps a stored list and reports whether it was cut.
func capStored(in []string, capN int) ([]string, bool) {
	if len(in) <= capN {
		return in, false
	}
	return in[:capN], true
}

// writeReconSummary writes a <tool>.json summary under outDir.
// A write failure is returned so the caller can say so instead
// of claiming a summary exists.
func writeReconSummary(outDir, file string, v any) error {
	return discovery.WriteJSON(outDir, file, v)
}

// ---------------------------------------------------------------- gf

// GFSummary is gf.json: matched inventory URLs per pattern.
// These are ROUTING HINTS, not findings — no candidate is ever
// created from a gf match alone (see RunGF).
type GFSummary struct {
	Tool            string              `json:"tool"`
	Found           bool                `json:"found"`
	Ran             bool                `json:"ran"`
	Note            string              `json:"note,omitempty"`
	InputURLs       int                 `json:"input_urls"`
	Patterns        map[string][]string `json:"patterns"`
	Counts          map[string]int      `json:"counts"`
	MissingPatterns []string            `json:"missing_patterns,omitempty"`
}

// Count returns the full (pre-cap) match count for a pattern.
func (s GFSummary) Count(pattern string) int { return s.Counts[pattern] }

// Total returns the full match count across all patterns.
func (s GFSummary) Total() int {
	n := 0
	for _, c := range s.Counts {
		n += c
	}
	return n
}

// gfPatternFile returns the installed pattern file for a pattern
// (gf checks ~/.config/gf/ first, then ~/.gf/ — mirrored here)
// or false when neither exists. A pattern with no file cannot
// run: gf would fail, so the caller skips the pattern instead.
func gfPatternFile(pattern string) (string, bool) {
	// Hunt-next7: gf reads the passwd home, not $HOME
	// (tools.GFPatternDirs); bundled SHIKARI patterns
	// install when absent, operator files win.
	tools.GFEnsureBundledPattern(pattern)
	for _, dir := range tools.GFPatternDirs() {
		p := filepath.Join(dir, pattern+".json")
		if st, err := os.Stat(p); err == nil && !st.IsDir() && st.Size() > 0 {
			return p, true
		}
	}
	return "", false
}

// parseGF parses gf output (one matched URL per line) into
// deduped URLs. Pattern files that carry grep -H/-n flags
// prefix each line ("(standard input):<url>" or "<n>:<url>"),
// so a line is reduced to its first http(s):// substring when
// one appears after a prefix; lines with no URL are kept as-is
// only when they look like a bare URL already.
func parseGF(out []byte) []string {
	var urls []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if i := strings.Index(line, "http://"); i > 0 {
			line = line[i:]
		} else if i := strings.Index(line, "https://"); i > 0 {
			line = line[i:]
		}
		// batch09: drop non-URL noise lines (grep prefixes,
		// banners) instead of storing them as matched URLs.
		if !strings.HasPrefix(line, "http://") && !strings.HasPrefix(line, "https://") {
			continue
		}
		line = strings.Fields(line)[0]
		if line == "" || seen[line] {
			continue
		}
		seen[line] = true
		urls = append(urls, line)
	}
	return urls
}

// runGFPattern runs `gf <pattern>` once over urls (stdin) and
// returns the matched URLs. Exit 1 is grep's "no match" and
// returns an empty list, not an error. A missing pattern file
// returns a skip string (the pattern cannot run at all).
func runGFPattern(pattern string, urls []string) ([]string, string, error) {
	path, _, ok := tools.Resolve("gf")
	if !ok {
		return nil, "", fmt.Errorf("gf not installed - run `shikari tools install gf`")
	}
	if _, ok := gfPatternFile(pattern); !ok {
		return nil, "gf pattern " + pattern + " not installed (~/.config/gf/" + pattern + ".json or ~/.gf/" + pattern + ".json missing)", nil
	}
	argv := []string{path, pattern}
	// Parsed journal: gf execs an external `grep`; with no grep
	// on PATH (stock Windows) it exits 0 with empty stdout and
	// the native fallback below does the matching. Journal the
	// final matched count (binary + fallback) as parsed proof
	// instead of degraded-empty for a lane that actually ran.
	var matched []string
	parseFn := func(out []byte, exit int) int {
		matched = parseGF(out)
		if len(matched) == 0 {
			if native, nerr := gfNativeMatch(pattern, urls); nerr == nil {
				matched = native
			}
		}
		return len(matched)
	}
	_, _, timedOut, runErr := runReconWithStrategyParsed(strings.Join(urls, "\n")+"\n", gfTimeout, 1, nil, parseFn, argv...)
	if timedOut {
		return nil, "", fmt.Errorf("gf %s timed out after %s", pattern, gfTimeout)
	}
	if runErr != nil {
		return nil, "", fmt.Errorf("gf %s failed: %v", pattern, runErr)
	}
	return matched, "", nil
}

// gfNativeMatch matches urls against the installed gf pattern
// file natively (batch09). Pattern JSON dono shape:
// {"flags":"-iE","patterns":[...]} ya gf upstream/bundled
// {"flags":"-iE","pattern":"..."}; gf grep -iE chalata hai.
func gfNativeMatch(pattern string, urls []string) ([]string, error) {
	file, ok := gfPatternFile(pattern)
	if !ok {
		return nil, fmt.Errorf("gf pattern %s not installed", pattern)
	}
	data, err := os.ReadFile(file)
	if err != nil {
		return nil, err
	}
	var pf struct {
		Flags    string   `json:"flags"`
		Pattern  string   `json:"pattern"`
		Patterns []string `json:"patterns"`
	}
	if err := json.Unmarshal(data, &pf); err != nil ||
		(len(pf.Patterns) == 0 && pf.Pattern == "") {
		return nil, fmt.Errorf("gf pattern %s: unparseable pattern file", pattern)
	}
	if pf.Pattern != "" {
		pf.Patterns = append([]string{pf.Pattern}, pf.Patterns...)
	}
	expr := "(" + strings.Join(pf.Patterns, "|") + ")"
	if strings.Contains(pf.Flags, "i") {
		expr = "(?i)" + expr
	}
	re, err := regexp.Compile(expr)
	if err != nil {
		return nil, err
	}
	var out []string
	seen := map[string]bool{}
	for _, u := range urls {
		if re.MatchString(u) && !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	return out, nil
}

// RunGF pattern-matches the inventory URLs with gf (xss, sqli,
// ssrf, redirect — one run per pattern) and writes gf.json under
// outDir (the hunt run dir: gf.json sits next to
// candidates.json). The summary is ROUTING HINTS ONLY: counts +
// matched URLs per pattern, capped at maxGFStored. No candidate
// is created from a gf match alone; hunt reorders inventory by gf pattern (wave9 GFRouteOrder) — a match only says "this URL
// has a parameter of this shape", and the deep runners decide
// whether it is injectable. skip is non-empty when the run did
// not happen (missing binary, no URLs, no pattern files at all,
// or a run error); the summary is still returned when at least
// one pattern ran, so the caller can report partial counts.
func RunGF(inv discovery.Inventory, s *core.Scope, outDir string) (GFSummary, string) {
	sum := GFSummary{Tool: "gf", Patterns: map[string][]string{}, Counts: map[string]int{}}
	urls := inventoryURLs(inv, s)
	if len(urls) == 0 {
		return sum, "gf: no inventory URLs to match"
	}
	if _, _, ok := tools.Resolve("gf"); !ok {
		return sum, "gf not installed - run `shikari tools install gf`"
	}
	sum.Found = true
	sum.InputURLs = len(urls)
	ran := 0
	for _, p := range gfPatterns {
		matched, skip, err := runGFPattern(p, urls)
		if err != nil {
			return sum, "gf: " + err.Error()
		}
		if skip != "" {
			sum.MissingPatterns = append(sum.MissingPatterns, p)
			continue
		}
		ran++
		sum.Counts[p] = len(matched)
		stored, _ := capStored(matched, maxGFStored)
		sum.Patterns[p] = stored
	}
	if ran == 0 {
		return sum, "gf: no pattern files installed (~/.config/gf/*.json or ~/.gf/*.json missing — copy the Gf-Patterns files there)"
	}
	sum.Ran = true
	sum.Note = fmt.Sprintf("gf: %d input URL(s), %d total match(es) across %d pattern(s)", len(urls), sum.Total(), ran)
	if sum.Total() == 0 {
		// Zero matches over a real corpus is a ran result, not
		// degraded-empty -- but say so plainly so an empty gf
		// never reads as "gf did not run" (tools-run lane D).
		sum.Note += " -- ran OK, 0 pattern matches in corpus (routing hints empty, hunters use full inventory)"
	}
	if len(sum.MissingPatterns) > 0 {
		sum.Note += "; missing patterns: " + strings.Join(sum.MissingPatterns, ", ")
	}
	if err := writeReconSummary(outDir, "gf.json", sum); err != nil {
		return sum, "gf: cannot write gf.json: " + err.Error()
	}
	return sum, ""
}

// ------------------------------------------------------------- unfurl

// UnfurlSummary is unfurl.json: distinct query keys, paths,
// apex domains and scheme://domain/path forms over the
// inventory URLs. Pure transform — no requests, no findings.
type UnfurlSummary struct {
	Tool      string   `json:"tool"`
	Found     bool     `json:"found"`
	Ran       bool     `json:"ran"`
	Note      string   `json:"note,omitempty"`
	InputURLs int      `json:"input_urls"`
	Keys      []string `json:"keys"`
	Paths     []string `json:"paths"`
	Apexes    []string `json:"apexes"`
	Formatted []string `json:"formatted"`
}

// unfurlVariants are the unfurl modes run per inventory, in
// pipelines.json order, plus `apexes` (README-documented, see
// the package drift note). Each takes the inventory URLs on
// stdin; `format` takes the pipelines.json format string.
var unfurlVariants = []struct {
	name string
	argv []string
}{
	{"keys", []string{"keys"}},
	{"paths", []string{"paths"}},
	{"apexes", []string{"apexes"}},
	{"format", []string{"format", "%s://%d%p"}},
}

// runUnfurlVariant runs one unfurl mode over urls (stdin).
// Unfurl exits 0 even with unparseable input lines (they are
// skipped, or reported with -v, which is not passed), so any
// non-zero exit is a real failure.
func runUnfurlVariant(mode string, modeArgv []string, urls []string, strat *strategy.Strategy) ([]string, error) {
	path, _, ok := tools.Resolve("unfurl")
	if !ok {
		return nil, fmt.Errorf("unfurl not installed - run `shikari tools install unfurl`")
	}
	argv := append([]string{path}, modeArgv...)
	out, _, timedOut, runErr := runReconWithStrategy(strings.Join(urls, "\n")+"\n", unfurlTimeout, -1, strat, argv...)
	if timedOut {
		return nil, fmt.Errorf("unfurl %s timed out after %s", mode, unfurlTimeout)
	}
	if runErr != nil {
		return nil, fmt.Errorf("unfurl %s failed: %v", mode, runErr)
	}
	return splitLines(out), nil
}

// RunUnfurl parses the inventory URLs with unfurl (keys, paths,
// apexes, format %s://%d%p) and writes unfurl.json under outDir
// (the discovery dir). Pure transform: the summary feeds param
// + path analysis downstream, never a request. Returns a
// discovery.ToolStatus so cmdDiscover can fold it into the
// tools list like every other discovery step.
func RunUnfurl(inv discovery.Inventory, s *core.Scope, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	if _, _, ok := tools.Resolve("unfurl"); !ok {
		return discovery.ToolStatus{Tool: "unfurl", Found: false, Ran: false,
			Note: "unfurl not installed - run `shikari tools install unfurl`"}
	}
	urls := inventoryURLs(inv, s)
	if len(urls) == 0 {
		return discovery.ToolStatus{Tool: "unfurl", Found: true, Ran: false,
			Note: "unfurl: no inventory URLs to parse"}
	}
	sum := UnfurlSummary{Tool: "unfurl", Found: true, InputURLs: len(urls)}
	var failures []string
	for _, v := range unfurlVariants {
		vals, err := runUnfurlVariant(v.name, v.argv, urls, strat)
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		if v.name == "apexes" {
			// batch09 live lab: unfurl apexes turns 127.0.0.1
			// into "0.1". Drop IP fragments (no alpha TLD).
			var kept []string
			for _, a := range vals {
				if i := strings.LastIndex(a, "."); i >= 0 && i < len(a)-1 {
					tld := a[i+1:]
					alpha := true
					for _, r := range tld {
						if (r < 'a' || r > 'z') && (r < 'A' || r > 'Z') {
							alpha = false
						}
					}
					if alpha {
						kept = append(kept, a)
					}
				}
			}
			vals = kept
		}
		stored, _ := capStored(vals, maxUnfurlStored)
		switch v.name {
		case "keys":
			sum.Keys = stored
		case "paths":
			sum.Paths = stored
		case "apexes":
			sum.Apexes = stored
		case "format":
			sum.Formatted = stored
		}
	}
	if len(failures) == len(unfurlVariants) {
		return discovery.ToolStatus{Tool: "unfurl", Found: true, Ran: false,
			Note: "unfurl: every variant failed: " + strings.Join(failures, "; ")}
	}
	sum.Ran = true
	// batch09: counts are the stored (capped) lists; say so
	// when the cap bit instead of understating distinct totals.
	sum.Note = fmt.Sprintf("unfurl: %d input URL(s), %d distinct key(s), %d distinct path(s), %d apex(es), %d formatted (stored, cap %d/variant)",
		len(urls), len(sum.Keys), len(sum.Paths), len(sum.Apexes), len(sum.Formatted), maxUnfurlStored)
	if len(failures) > 0 {
		sum.Note += "; failed variants: " + strings.Join(failures, "; ")
	}
	if err := writeReconSummary(outDir, "unfurl.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "unfurl", Found: true, Ran: true,
			Note: "unfurl: cannot write unfurl.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "unfurl", Found: true, Ran: true, Note: sum.Note}
}

// --------------------------------------------------------------- unew

// RunUnew appends lines to file, but only lines not already in
// it, and returns the lines that were added. Lane N4 twin
// (2026-12-21): dwisiswant0/unew is a URL-parameter deduper
// (stdin/file in, deduped URLs out; no append-to-file mode, no
// -t flag), so the append-dedup contract is implemented
// natively (native-dedup) instead of shelling to a tool whose
// semantics do not match. skip is non-empty when nothing ran
// (no lines); err is non-nil only on file IO failure.
func RunUnew(lines []string, file string) (added []string, skip string, err error) {
	if len(lines) == 0 {
		return nil, "unew: no lines to dedupe", nil
	}
	seen := map[string]bool{}
	if data, rerr := os.ReadFile(file); rerr == nil {
		for _, l := range splitLines(data) {
			seen[strings.TrimSpace(l)] = true
		}
	} else if !os.IsNotExist(rerr) {
		return nil, "", fmt.Errorf("unew: read %s: %w", file, rerr)
	}
	for _, l := range lines {
		t := strings.TrimSpace(l)
		if t == "" || seen[t] {
			continue
		}
		seen[t] = true
		added = append(added, t)
	}
	if len(added) == 0 {
		return nil, "", nil
	}
	f, oerr := os.OpenFile(file, os.O_APPEND|os.O_CREATE|os.O_WRONLY, 0o644)
	if oerr != nil {
		return nil, "", fmt.Errorf("unew: open %s: %w", file, oerr)
	}
	defer f.Close()
	for _, l := range added {
		if _, werr := f.WriteString(l + "\n"); werr != nil {
			return nil, "", fmt.Errorf("unew: write %s: %w", file, werr)
		}
	}
	return added, "", nil
}

// ------------------------------------------------------------ mapcidr

// MapCIDRSummary is mapcidr.json: the CIDRs expanded and the
// IPs produced (capped). IPs are an inventory for the
// port/subdomain phases, never a probe list by themselves.
type MapCIDRSummary struct {
	Tool    string   `json:"tool"`
	Found   bool     `json:"found"`
	Ran     bool     `json:"ran"`
	Note    string   `json:"note,omitempty"`
	CIDRs   []string `json:"cidrs"`
	IPs     []string `json:"ips"`
	IPCount int      `json:"ip_count"`
	Capped  bool     `json:"capped"`
	Invalid []string `json:"invalid_cidrs,omitempty"`
}

// ScopeCIDRs returns the CIDR entries the scope carries. Today
// it always returns nil: core.Scope has NO CIDR concept — the
// Scope struct (core/scope.go) holds target/in_scope/
// out_of_scope hostnames only, and LoadScope ignores unknown
// keys, so even a `cidrs:` list in scope.yaml would not parse.
// No scope field is invented here. When scope gains a CIDR list
// (a scope.yaml `cidrs:` key + a Scope field + a LoadScope
// case), this function returns it and RunMapCIDR activates
// with no other change.
func ScopeCIDRs(s *core.Scope) []string {
	_ = s
	return nil
}

// parseMapCIDR parses mapcidr stdout (one IP per line) into
// deduped, valid IPs. Non-IP lines (warnings, banners that
// slipped past -silent) are dropped, never trusted.
func parseMapCIDR(out []byte) []string {
	var ips []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || seen[line] {
			continue
		}
		if net.ParseIP(line) == nil {
			continue
		}
		seen[line] = true
		ips = append(ips, line)
	}
	return ips
}

// ExpandCIDRs expands CIDRs to IPs with `mapcidr -cl <file>
// -silent` (pipelines.json argv, exact) and writes
// mapcidr.json under outDir. Invalid CIDRs are reported in the
// summary and skipped, never passed to the binary. The IP list
// is capped at maxMapCIDRIPs — a /8 would otherwise expand to
// 16M lines. skip is non-empty when nothing expanded (no valid
// CIDRs, missing binary is an error instead — see below); err
// is non-nil only when the run itself failed. A missing mapcidr
// binary is an ERROR here (unlike the skips elsewhere) because
// ExpandCIDRs is called only after the caller decided CIDRs
// exist to expand; the caller (RunMapCIDR) converts it to a
// skip. Keep that distinction: a caller that asked for an
// expansion and has no binary has a real gap, not a no-op.
func ExpandCIDRs(cidrs []string, outDir string, strat *strategy.Strategy) ([]string, string, error) {
	var valid, invalid []string
	for _, c := range cidrs {
		c = strings.TrimSpace(c)
		if c == "" {
			continue
		}
		_, ipnet, err := net.ParseCIDR(c)
		if err != nil {
			invalid = append(invalid, c)
			continue
		}
		// phase374 B5: count gate BEFORE expansion (max /16).
		if ones, bits := ipnet.Mask.Size(); bits-ones > 16 {
			invalid = append(invalid, c+" (too large: >65536 addresses, refused before expansion)")
			continue
		}
		valid = append(valid, c)
	}
	{ // batch10: total-expansion budget (many /16s each pass the
		// per-CIDR gate and would expand to millions of lines).
		total := 0
		var kept []string
		for _, c := range valid {
			_, ipnet, _ := net.ParseCIDR(c)
			ones, bits := ipnet.Mask.Size()
			n := 1 << uint(bits-ones)
			if total+n > 262144 {
				invalid = append(invalid, c+" (total expansion budget 262144 addresses exceeded, refused)")
				continue
			}
			total += n
			kept = append(kept, c)
		}
		valid = kept
	}
	if len(valid) == 0 {
		return nil, "mapcidr: no valid CIDRs to expand", nil
	}
	path, _, ok := tools.Resolve("mapcidr")
	if !ok {
		return nil, "", fmt.Errorf("mapcidr not installed - run `shikari tools install mapcidr`")
	}
	tmp, err := os.CreateTemp("", "shikari-mapcidr-*.txt")
	if err != nil {
		return nil, "", fmt.Errorf("mapcidr: cannot make CIDR file: %w", err)
	}
	tmpName := tmp.Name()
	defer os.Remove(tmpName)
	if _, err := tmp.WriteString(strings.Join(valid, "\n") + "\n"); err != nil {
		_ = tmp.Close()
		return nil, "", fmt.Errorf("mapcidr: cannot write CIDR file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return nil, "", fmt.Errorf("mapcidr: cannot write CIDR file: %w", err)
	}
	out, _, timedOut, runErr := runReconWithStrategy("", mapcidrTimeout, -1, strat, path, "-cl", tmpName, "-silent", "-duc") // batch10: no update phone-home; stdin-empty lab expands /30 in 170ms
	if timedOut {
		return nil, "", fmt.Errorf("mapcidr timed out after %s", mapcidrTimeout)
	}
	if runErr != nil {
		return nil, "", fmt.Errorf("mapcidr failed: %v", runErr)
	}
	ips := parseMapCIDR(out)
	stored, capped := capStored(ips, maxMapCIDRIPs)
	sum := MapCIDRSummary{Tool: "mapcidr", Found: true, Ran: true, CIDRs: valid,
		IPs: stored, IPCount: len(ips), Capped: capped, Invalid: invalid}
	sum.Note = fmt.Sprintf("mapcidr: %d CIDR(s) expanded to %d IP(s)", len(valid), len(ips))
	if capped {
		sum.Note += fmt.Sprintf(" (stored capped at %d)", maxMapCIDRIPs)
	}
	if len(invalid) > 0 {
		sum.Note += "; invalid CIDRs skipped: " + strings.Join(invalid, ", ")
	}
	if err := writeReconSummary(outDir, "mapcidr.json", sum); err != nil {
		return ips, "", fmt.Errorf("mapcidr: cannot write mapcidr.json: %w", err)
	}
	return ips, "", nil
}

// RunMapCIDR expands the scope's CIDR entries (ScopeCIDRs) and
// writes mapcidr.json. Gated on CIDR entries: a hostname-only
// scope (hostinger.com today) skips with "no CIDR entries in
// scope". The expanded IPs feed the port/subdomain phases as an
// inventory — they are NOT probed by this runner.
func RunMapCIDR(s *core.Scope, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	_, _, found := tools.Resolve("mapcidr")
	cidrs := ScopeCIDRs(s)
	if len(cidrs) == 0 {
		return discovery.ToolStatus{Tool: "mapcidr", Found: found, Ran: false,
			Note: "mapcidr: no CIDR entries in scope — scope.yaml carries hostnames only (core.Scope has no CIDR concept)"}
	}
	_, skip, err := ExpandCIDRs(cidrs, outDir, strat)
	if err != nil {
		return discovery.ToolStatus{Tool: "mapcidr", Found: true, Ran: false,
			Note: "mapcidr: " + err.Error()}
	}
	if skip != "" {
		return discovery.ToolStatus{Tool: "mapcidr", Found: true, Ran: false, Note: skip}
	}
	return discovery.ToolStatus{Tool: "mapcidr", Found: true, Ran: true,
		Note: fmt.Sprintf("mapcidr: expanded %d CIDR(s), see mapcidr.json", len(cidrs))}
}

// ------------------------------------------------------------- asnmap

// ASNMapSummary is asnmap.json: the ASN data for the target and
// the CIDR ranges it announces. Ranges are SCOPE-DEFINITION
// hints (what could be in scope) — this runner never feeds them
// into any prober, and neither does any other Batch 2 code.
type ASNMapSummary struct {
	Tool      string   `json:"tool"`
	Found     bool     `json:"found"`
	Ran       bool     `json:"ran"`
	Note      string   `json:"note,omitempty"`
	Target    string   `json:"target"`
	ASN       string   `json:"asn,omitempty"`
	ASName    string   `json:"as_name,omitempty"`
	ASCountry string   `json:"as_country,omitempty"`
	Ranges    []string `json:"ranges"`
}

// hasPDCPKey reports whether a ProjectDiscovery Cloud Platform
// token is configured, presence-only, through the §3.1 chain:
// stored keys.yaml value, then PDCP_API_KEY (or the legacy
// PD_API_KEY), then the api-key in
// ~/.config/projectdiscovery/pdcp.yaml (the file interactive
// `asnmap -auth` writes). The value is never read into a
// variable that leaves this function — only the boolean is
// kept; the value itself reaches asnmap via the child env
// (pdcpChildEnv).
func hasPDCPKey() bool {
	return resolvePresent("pdcp")
}

// parseASNMap parses `asnmap -d <target> -silent -json` output:
// one JSON object per line ({timestamp, input, asn, as_name,
// as_country, as_range: [...]} — the as_range key name comes
// from the CSV field list timestamp|input|as_number|as_name|
// as_country|as_range). Tolerant by design: alternate range
// keys (as_ranges, cidr_ranges, ranges, prefixes, ip_ranges)
// and bare CIDR lines (plain-text fallback) are accepted, and
// every range must parse as a CIDR. ASN/name/country come from
// the first object that carries them.
func parseASNMap(out []byte) (asn, asName, asCountry string, ranges []string) {
	seen := map[string]bool{}
	addRange := func(r string) {
		r = strings.TrimSpace(r)
		if r == "" || seen[r] {
			return
		}
		if _, _, err := net.ParseCIDR(r); err != nil {
			return
		}
		seen[r] = true
		ranges = append(ranges, r)
	}
	strVal := func(m map[string]any, keys ...string) string {
		for _, k := range keys {
			if v, ok := m[k]; ok {
				if s, ok := v.(string); ok && strings.TrimSpace(s) != "" {
					return strings.TrimSpace(s)
				}
			}
		}
		return ""
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "{") {
			var m map[string]any
			if err := json.Unmarshal([]byte(line), &m); err != nil {
				continue
			}
			if asn == "" {
				asn = strVal(m, "asn", "as_number", "as-number")
			}
			if asName == "" {
				asName = strVal(m, "as_name", "as-name", "org", "organization")
			}
			if asCountry == "" {
				asCountry = strVal(m, "as_country", "as-country", "country")
			}
			for _, k := range []string{"as_range", "as_ranges", "cidr_ranges", "ranges", "prefixes", "ip_ranges"} {
				switch v := m[k].(type) {
				case []any:
					for _, item := range v {
						if s, ok := item.(string); ok {
							addRange(s)
						}
					}
				case string:
					addRange(v)
				}
			}
			continue
		}
		// Plain-text fallback: one CIDR per line.
		addRange(line)
	}
	sort.Strings(ranges)
	return asn, asName, asCountry, ranges
}

// RunASNMap maps the scope target to its ASN's CIDR ranges with
// `asnmap -d <target> -silent -json` (pipelines.json argv,
// exact) and writes asnmap.json under outDir. Once per target,
// in cmdDiscover. DRIFT (see package comment): current asnmap
// requires a PDCP token, so the run is gated on hasPDCPKey()
// (store → env → pdcp.yaml) and skips with that reason when
// absent — it never runs unauthenticated and never fails a
// discover for lack of a key. The resolved key reaches asnmap
// as PDCP_API_KEY on the child env only, never on argv.
// Ranges are hints only; nothing here feeds them to a
// prober (mapcidr expands only scope CIDRs, and scope carries
// none — see ScopeCIDRs).
func RunASNMap(s *core.Scope, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	if s == nil || strings.TrimSpace(s.Target) == "" {
		return discovery.ToolStatus{Tool: "asnmap", Found: false, Ran: false,
			Note: "asnmap: no scope target"}
	}
	if _, _, ok := tools.Resolve("asnmap"); !ok {
		return discovery.ToolStatus{Tool: "asnmap", Found: false, Ran: false,
			Note: "asnmap not installed - run `shikari tools install asnmap`"}
	}
	if !hasPDCPKey() {
		return discovery.ToolStatus{Tool: "asnmap", Found: true, Ran: false,
			Note: "asnmap: no PDCP API key configured (set PDCP_API_KEY) — current asnmap requires a ProjectDiscovery Cloud Platform token and returns 401 without one"}
	}
	// batch07: IP targets map by -i (asnmapArgv), domain by -d.
	path, _, _ := tools.Resolve("asnmap")
	argv := asnmapArgv(path, s.Target)
	out, _, timedOut, runErr := runReconEnvWithStrategy("", asnmapTimeout, -1, pdcpChildEnv(), strat, argv...)
	if timedOut {
		return discovery.ToolStatus{Tool: "asnmap", Found: true, Ran: true,
			Note: "asnmap timed out after " + asnmapTimeout.String() + " on " + s.Target}
	}
	if runErr != nil {
		return discovery.ToolStatus{Tool: "asnmap", Found: true, Ran: true,
			Note: fmt.Sprintf("asnmap failed on %s: %v (check the PDCP key is valid)", s.Target, runErr)}
	}
	asn, asName, asCountry, ranges := parseASNMap(out)
	rangeTotal := len(ranges)
	if len(ranges) > 500 {
		ranges = ranges[:500] // batch07: summary cap; count in note
	}
	sum := ASNMapSummary{Tool: "asnmap", Found: true, Ran: true, Target: s.Target,
		ASN: asn, ASName: asName, ASCountry: asCountry, Ranges: ranges}
	if len(ranges) == 0 {
		sum.Note = "asnmap: 0 ranges for " + s.Target
	} else {
		sum.Note = fmt.Sprintf("asnmap: %s (%s) announces %d range(s) for %s — scope-definition hints only, never auto-probed",
			asn, asName, rangeTotal, s.Target)
	}
	if err := writeReconSummary(outDir, "asnmap.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "asnmap", Found: true, Ran: true,
			Note: "asnmap: cannot write asnmap.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "asnmap", Found: true, Ran: true, Note: sum.Note}
}

// ------------------------------------------------------------- uncover

// UncoverHost is one scope-checked uncover result. InScope is
// the HostAllowed verdict at parse time; an out-of-scope host
// is recorded (so the operator sees what the engines returned)
// and NEVER followed up — no probe, no inventory merge.
type UncoverHost struct {
	Host    string `json:"host"`
	IP      string `json:"ip,omitempty"`
	Port    int    `json:"port,omitempty"`
	Source  string `json:"source,omitempty"`
	InScope bool   `json:"in_scope"`
}

// UncoverSummary is uncover.json: live-host seeds from search
// engines, scope-filtered. Recon hints only.
type UncoverSummary struct {
	Tool       string        `json:"tool"`
	Found      bool          `json:"found"`
	Ran        bool          `json:"ran"`
	Note       string        `json:"note,omitempty"`
	Target     string        `json:"target"`
	Query      string        `json:"query"`
	Hosts      []UncoverHost `json:"hosts"`
	InScope    int           `json:"in_scope_count"`
	OutOfScope int           `json:"out_of_scope_count"`
	// phase374 provenance: total before cap, truncation, per-source.
	TotalBeforeCap int            `json:"total_before_cap,omitempty"`
	Truncated      bool           `json:"truncated,omitempty"`
	BySource       map[string]int `json:"by_source,omitempty"`
	Engines        []string       `json:"engines,omitempty"`
}

// uncoverEnvKeys are the search-engine API key env vars uncover
// honours (per the ProjectDiscovery docs: SHODAN_API_KEY,
// CENSYS_API_ID/CENSYS_API_SECRET, FOFA_EMAIL/FOFA_KEY, ...).
// Presence-only: only non-emptiness is tested.
var uncoverEnvKeys = []string{
	"SHODAN_API_KEY",
	"CENSYS_API_ID", "CENSYS_API_SECRET",
	"FOFA_EMAIL", "FOFA_KEY",
	"ZOOMEYE_API_KEY", "HUNTER_API_KEY", "NETLAS_API_KEY",
	"QUAKE_API_KEY", "CRIMINALIP_API_KEY",
}

// hasUncoverKeys reports whether at least one search-engine API
// key is configured, through the §3.1 chain per provider:
// stored value, then the provider env var, then the uncover
// provider-config.yaml entry (keys.ToolConfigResolver — see
// credentials.go). shodan-internetdb needs no key, so it never
// counts — the pipelines query (ssl.cert.subject.cn) runs
// against the keyed engines, not internetdb. One behaviour
// change from the old check: an entry under an unknown section
// (not one of the 8 providers) no longer counts — only a real
// provider's key unlocks its engine.
func hasUncoverKeys() bool {
	for _, id := range uncoverProviderIDs {
		if resolvePresent(id) {
			return true
		}
	}
	return false
}

// parseUncover parses `uncover -json` output (one JSON object
// per line: {host, ip, port, source, ...}) into hosts. A
// plain-text line (ip:port, or a bare host — the default
// non-JSON shape) is accepted as a fallback so a version that
// ignores -json still yields parseable seeds. Deduplicated by
// host+port, first-seen order kept.
func parseUncover(out []byte) []UncoverHost {
	var hosts []UncoverHost
	seen := map[string]bool{}
	add := func(host, ip string, port int, source string) {
		host = strings.ToLower(strings.TrimSpace(host))
		if host == "" {
			return
		}
		// Strip a scheme if one slipped in (field-format output).
		if u, err := url.Parse(host); err == nil && u.Hostname() != "" {
			host = u.Hostname()
		}
		host = strings.TrimSuffix(host, ".")
		key := fmt.Sprintf("%s:%d", host, port)
		if seen[key] {
			return
		}
		seen[key] = true
		hosts = append(hosts, UncoverHost{Host: host, IP: strings.TrimSpace(ip), Port: port, Source: strings.TrimSpace(source)})
	}
	for _, line := range strings.Split(string(out), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		if strings.HasPrefix(line, "{") {
			var h struct {
				Host   string `json:"host"`
				IP     string `json:"ip"`
				Port   int    `json:"port"`
				Source string `json:"source"`
				URL    string `json:"url"`
			}
			if err := json.Unmarshal([]byte(line), &h); err != nil {
				continue
			}
			host := h.Host
			if host == "" && h.URL != "" {
				if u, err := url.Parse(h.URL); err == nil {
					host = u.Hostname()
				}
			}
			if host == "" {
				host = h.IP
			}
			add(host, h.IP, h.Port, h.Source)
			continue
		}
		// Plain line: "ip:port", "host:port" or a bare host.
		host, port := line, 0
		if h, p, err := net.SplitHostPort(line); err == nil {
			host = h
			fmt.Sscanf(p, "%d", &port)
		}
		add(host, "", port, "")
	}
	return hosts
}

// RunUncover queries search engines for hosts whose TLS cert
// CN matches the target (`uncover -q
// 'ssl.cert.subject.cn:<target>' -silent -json -duc`) and writes
// uncover.json under outDir. Gated on configured API keys
// (hasUncoverKeys): without a key the engines return errors,
// so the run skips with that reason instead of burning a
// failed call. Results are recon hints (live-host seeds):
// every host is scope-filtered (HostAllowed) at parse time and
// marked InScope; out-of-scope hosts are recorded only and
// never probed or merged. The query is a cert-CN search, so an
// IP target has no meaningful query and skips.
func RunUncover(s *core.Scope, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	if s == nil || strings.TrimSpace(s.Target) == "" {
		return discovery.ToolStatus{Tool: "uncover", Found: false, Ran: false,
			Note: "uncover: no scope target"}
	}
	if net.ParseIP(s.Target) != nil {
		return discovery.ToolStatus{Tool: "uncover", Found: false, Ran: false,
			Note: "uncover: IP target — the cert-CN query needs a domain"}
	}
	if !hasUncoverKeys() {
		return discovery.ToolStatus{Tool: "uncover", Found: false, Ran: false,
			Note: "uncover: no search-engine API keys configured (set SHODAN_API_KEY / CENSYS_API_ID / FOFA_KEY, or add a key to ~/.config/uncover/provider-config.yaml)"}
	}
	path, _, ok := tools.Resolve("uncover")
	if !ok {
		return discovery.ToolStatus{Tool: "uncover", Found: false, Ran: false,
			Note: "uncover not installed - run `shikari tools install uncover`"}
	}
	query := "ssl.cert.subject.cn:" + s.Target
	argv := uncoverArgv(path, query)
	out, _, timedOut, runErr := runReconEnvWithStrategy("", uncoverTimeout, -1, uncoverChildEnv(), strat, argv...)
	hosts := parseUncover(out) // partial output counts on timeout/error
	if len(hosts) == 0 && (timedOut || runErr != nil) {
		note := fmt.Sprintf("uncover failed on %s: %v (check the configured API keys are valid)", s.Target, runErr)
		if timedOut {
			note = "uncover timed out after " + uncoverTimeout.String() + " on " + s.Target + " (0 hosts parsed - degraded, not negative)"
		}
		return discovery.ToolStatus{Tool: "uncover", Found: true, Ran: true, Note: note}
	}
	sum := UncoverSummary{Tool: "uncover", Found: true, Ran: true, Target: s.Target, Query: query,
		TotalBeforeCap: len(hosts), BySource: map[string]int{}, Engines: uncoverEngines()}
	// Scope-flag BEFORE cap, in-scope first, so the cap never
	// discards in-scope hosts behind out-of-scope noise.
	for i := range hosts {
		hosts[i].InScope = s.HostAllowed(hosts[i].Host)
		src := hosts[i].Source
		if src == "" {
			src = "unknown"
		}
		sum.BySource[src]++
	}
	sort.SliceStable(hosts, func(i, j int) bool { return hosts[i].InScope && !hosts[j].InScope })
	if len(hosts) > maxUncoverHosts {
		sum.Truncated = true
		hosts = hosts[:maxUncoverHosts]
	}
	for i := range hosts {
		if hosts[i].InScope {
			sum.InScope++
		} else {
			sum.OutOfScope++
		}
	}
	sum.Hosts = hosts
	if len(hosts) == 0 {
		sum.Note = "uncover: 0 hosts for " + query
	} else {
		sum.Note = fmt.Sprintf("uncover: %d host(s) for %s (%d in scope, %d out of scope — out-of-scope hosts are recorded only, never probed)",
			len(hosts), query, sum.InScope, sum.OutOfScope)
	}
	if err := writeReconSummary(outDir, "uncover.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "uncover", Found: true, Ran: true,
			Note: "uncover: cannot write uncover.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "uncover", Found: true, Ran: true, Note: sum.Note}
}

// ------------------------------------------------------------ cloudlist

// CloudAsset is one cloudlist resource, scope-flagged. An asset
// with no DNS name (IP-only) cannot pass a hostname scope check,
// so it is recorded with InScope=false and never followed up.
// Provider credentials are never in this struct — only the
// asset's own public fields.
type CloudAsset struct {
	Provider   string `json:"provider"`
	Service    string `json:"service,omitempty"`
	ID         string `json:"id,omitempty"`
	DNSName    string `json:"dns_name,omitempty"`
	PublicIPv4 string `json:"public_ipv4,omitempty"`
	PublicIPv6 string `json:"public_ipv6,omitempty"`
	Public     bool   `json:"public"`
	InScope    bool   `json:"in_scope"`
}

// CloudlistSummary is cloudlist.json: the researcher's own cloud
// assets, scope-flagged. Recon hints only — cloudlist lists
// what the provider accounts already hold; it never
// brute-forces and never touches the target.
type CloudlistSummary struct {
	Tool       string       `json:"tool"`
	Found      bool         `json:"found"`
	Ran        bool         `json:"ran"`
	Note       string       `json:"note,omitempty"`
	Assets     []CloudAsset `json:"assets"`
	InScope    int          `json:"in_scope_count"`
	OutOfScope int          `json:"out_of_scope_count"`
	// phase374 provenance.
	TotalBeforeCap int  `json:"total_before_cap,omitempty"`
	Capped         bool `json:"capped,omitempty"`
	SkippedLines   int  `json:"skipped_lines,omitempty"`
}

// hasCloudlistKeys reports whether at least one cloud provider
// is configured, through the §3.1 chain: a stored cloud entry,
// then the provider config file holding a `- provider:
// <name>` block AND a credential-shaped, non-placeholder line
// (keys.ToolConfigResolver — see credentials.go).
// Presence-only — values are never captured. LIMIT: keyless
// auth (AWS instance roles, GCP workload identity) is real
// cloudlist auth that this check cannot see from the
// filesystem; such a setup skips with a reason naming this,
// instead of being silently treated as unconfigured-forever.
// The shipped template file (all lines commented, or
// placeholder values) does NOT count.
// NOTE: a stored-only cloud value makes this true, but
// cloudlist itself can only read provider-config.yaml —
// there is no env channel to inject a stored value through
// — so the run may still come back empty; the tool call
// itself is the validator for that case (same rule as the
// Batch 2 pre-flight decision for no-verifier identities).
func hasCloudlistKeys() bool {
	return resolvePresent("cloud")
}

// parseCloudlist parses `cloudlist -json` output: one
// schema.Resource JSON object per line (public, provider,
// service, id, public_ipv4, public_ipv6, dns_name, ...).
// Deduplicated by provider+service+id+host.
func parseCloudlist(data []byte) []CloudAsset {
	var assets []CloudAsset
	seen := map[string]bool{}
	for _, line := range strings.Split(string(data), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var r struct {
			Public     bool   `json:"public"`
			Provider   string `json:"provider"`
			Service    string `json:"service"`
			ID         string `json:"id"`
			PublicIPv4 string `json:"public_ipv4"`
			PublicIPv6 string `json:"public_ipv6"`
			PrivateIP4 string `json:"private_ipv4"`
			DNSName    string `json:"dns_name"`
			IP         string `json:"ip"`
		}
		if err := json.Unmarshal([]byte(line), &r); err != nil {
			continue
		}
		if r.Provider == "" && r.DNSName == "" && r.PublicIPv4 == "" && r.IP == "" {
			continue
		}
		ip := r.PublicIPv4
		if ip == "" {
			ip = r.IP
		}
		key := strings.Join([]string{r.Provider, r.Service, r.ID, r.DNSName, ip}, "\n")
		if seen[key] {
			continue
		}
		seen[key] = true
		assets = append(assets, CloudAsset{
			Provider: r.Provider, Service: r.Service, ID: r.ID,
			DNSName:    strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.DNSName), ".")),
			PublicIPv4: ip, PublicIPv6: strings.TrimSpace(r.PublicIPv6), Public: r.Public,
		})
	}
	return assets
}

// RunCloudlist lists the researcher's own cloud-provider assets
// with `cloudlist -silent -json -o <file>` (pipelines.json argv,
// exact) and writes cloudlist.json under outDir. Gated on
// configured provider credentials (hasCloudlistKeys): without
// any provider configured the tool lists nothing, so the run
// skips with that reason instead of running empty. Assets are
// scope-flagged by DNS name (HostAllowed); IP-only assets and
// out-of-scope names are recorded only, never probed or merged.
// cloudlist queries provider APIs, never the target, and never
// brute-forces — it lists what the accounts already hold.
//
// Batch 9 (cloud injection channel, DESIGN.md §3.1): a stored
// cloud entry reaches cloudlist through a GENERATED
// provider-config.yaml (temp file, 0600, deleted after the
// run) passed with -pc — see cloudlistConfigChannel in
// cloud.go. The user's own provider-config.yaml is never
// written; when it already has the stored provider's block it
// is used as-is and the stored value is not injected.
func RunCloudlist(s *core.Scope, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	if !hasCloudlistKeys() {
		return discovery.ToolStatus{Tool: "cloudlist", Found: false, Ran: false,
			Note: "cloudlist: no cloud provider credentials configured (add a provider block with credentials to ~/.config/cloudlist/provider-config.yaml; keyless/IAM-role auth is not detected — see recon.go)"}
	}
	path, _, ok := tools.Resolve("cloudlist")
	if !ok {
		return discovery.ToolStatus{Tool: "cloudlist", Found: false, Ran: false,
			Note: "cloudlist not installed - run `shikari tools install cloudlist`"}
	}
	tmp, err := os.CreateTemp("", "shikari-cloudlist-*.json")
	if err != nil {
		return discovery.ToolStatus{Tool: "cloudlist", Found: true, Ran: false,
			Note: "cloudlist: cannot make output file: " + err.Error()}
	}
	tmpName := tmp.Name()
	_ = tmp.Close()
	defer os.Remove(tmpName)
	// Batch 9 (cloud injection channel, DESIGN.md §3.1):
	// cloudlist reads ONLY its provider-config.yaml. A
	// stored cloud entry is exported into the channel it
	// reads: cloudlistConfigChannel generates a temp
	// provider-config (user content verbatim + the stored
	// provider block appended) and returns its -pc path,
	// or the user's own file when it already has this
	// provider's block. The generated file is 0600 and
	// removed after the run (defer); the user's own file
	// is never written.
	configPath, cleanupConfig, configChannel, configNote := cloudlistConfigChannel()
	defer cleanupConfig()
	argv := cloudlistArgvWithConfig(path, tmpName, configPath)
	out, _, timedOut, runErr := runReconEnvWithStrategy("", cloudlistTimeout, -1, nil, strat, argv...)
	// batch11 lab: empty/invalid provider-config exits FTL
	// "invalid provider configuration file" -- the old shape
	// ignored runErr and claimed "0 assets listed". Failure
	// with no parsed assets is a failed run, never clean 0.
	_ = timedOut
	// -o writes the file; stdout is the fallback when the file
	// is missing/empty (older builds print results anyway).
	data, err := os.ReadFile(tmpName)
	if err != nil || len(data) == 0 {
		data = out
	}
	assets := parseCloudlist(data)
	if runErr != nil && len(assets) == 0 {
		return discovery.ToolStatus{Tool: "cloudlist", Found: true, Ran: false,
			Note: "cloudlist failed (0 assets is not claimed): " + runErr.Error()}
	}
	if timedOut && len(assets) == 0 {
		return discovery.ToolStatus{Tool: "cloudlist", Found: true, Ran: false,
			Note: "cloudlist timed out (0 assets is not claimed)"}
	}
	sum := CloudlistSummary{Tool: "cloudlist", Found: true, Ran: true, TotalBeforeCap: len(assets)}
	if len(assets) > maxCloudAssets {
		sum.Capped = true
		assets = assets[:maxCloudAssets]
	}
	for i := range assets {
		if s != nil && assets[i].DNSName != "" && s.HostAllowed(assets[i].DNSName) {
			assets[i].InScope = true
			sum.InScope++
		} else {
			sum.OutOfScope++
		}
	}
	sum.Assets = assets
	if len(assets) == 0 {
		sum.Note = "cloudlist: 0 cloud assets listed (providers configured, nothing returned)"
	} else {
		sum.Note = fmt.Sprintf("cloudlist: %d asset(s) listed (%d in scope, %d out of scope — recorded only, never probed)",
			len(assets), sum.InScope, sum.OutOfScope)
	}
	// Record which provider-config channel the run used, so
	// the operator can see whether the stored cloud value
	// was injected (generated), the user's own file was used
	// (user-config), or no config existed (none). A
	// gate-only stored value (no provider/key names) is
	// reported here too, via configNote.
	sum.Note += " [config: " + configChannel + "]"
	if configNote != "" {
		sum.Note += " — " + configNote
	}
	if err := writeReconSummary(outDir, "cloudlist.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "cloudlist", Found: true, Ran: true,
			Note: "cloudlist: cannot write cloudlist.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "cloudlist", Found: true, Ran: true, Note: sum.Note}
}
