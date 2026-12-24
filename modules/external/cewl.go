// cewl wordlist runner, Batch 3 (wire-all Phase 2, 2026-11-28).
//
// RunCewl spiders each in-scope crawl base with CeWL and writes
// the merged wordlist to <outDir>/cewl-wordlist.txt plus a
// cewl.json summary. It is the only wordlist generator in the
// catalog that takes a TARGET as input (crunch/maskprocessor/
// pack/pipal/rsmangler are offline generators with no target
// input — class (c), manual), so its wordlist is the one a
// content-discovery run can actually use: the follow-up is
// dirsearch -w cewl-wordlist.txt (RunDirsearch uses the bundled
// default wordlist today and takes no -w; see REPORT.md).
//
// CeWL is a Linux-only apt tool, so this runner lives in package
// external (the WSL layer — resolveLinuxTool / runResolvedTool —
// lives here; discovery has no WSL runner) and is called from
// cmdDiscover --deep alongside the Batch 4 WSL tools. It is NOT
// in discovery.DiscoveryTools (same as whatweb/testssl/nikto).
//
// DRIFT: cewl has NO invocation in tools/pipelines.json at all —
// it sits in non_web_excluded as "offline analysis of
// already-captured artifacts", which is wrong: CeWL spiders a
// live target. The argv below (cewl -d 2 -m 3 -w <file> <url>)
// is the standard CeWL invocation from its README and is
// UNVERIFIED against a live --help (the binary is not installed
// anywhere in this lane); the laptop first-run check is
// `cewl --help` and the run carries a PIPELINE DRIFT note in
// the summary when the argv does not match pipelines.json.
// pipelines.json is left UNCHANGED per lane convention.
//
// Scope: the bases are s.CrawlBases(), in-scope by construction.
// CeWL spiders links on the target host (depth 2); the output
// is WORDS, not URLs, so there is no inventory merge and no
// merge gate to bypass — the wordlist cannot leak a URL into
// the inventory. The run is read-only (GETs only).
package external

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/strategy"
	"shikari/discovery"
)

// Timeouts and caps for the cewl run. Depth 2 with a 300s cap
// per base matches the crawl tools' budget (katana uses 300);
// the wordlist itself is capped so a wordy target cannot bloat
// the run dir.
const (
	cewlTimeout  = 300 * time.Second
	maxCewlBases = 4
	maxCewlWords = 20000
	cewlDepth    = "2" // spider depth
	cewlMinLen   = "5" // batch05: min 5 (3 floods with fragments)
)

// CewlSummary is cewl.json: the bases spidered and the wordlist
// that came out of them. WordsStored is the count in
// cewl-wordlist.txt; WordsTotal is the pre-cap total.
type CewlSummary struct {
	Tool         string   `json:"tool"`
	Found        bool     `json:"found"`
	Ran          bool     `json:"ran"`
	Note         string   `json:"note,omitempty"`
	Bases        []string `json:"bases"`
	WordsTotal   int      `json:"words_total"`
	WordsStored  int      `json:"words_stored"`
	Capped       bool     `json:"capped"`
	WordlistFile string   `json:"wordlist_file"`
	Generated    string   `json:"generated"`
}

// parseCewlWords parses a CeWL -w wordlist: one word per line,
// blank lines dropped, duplicates dropped, first-seen order kept.
func parseCewlWords(data []byte) []string {
	return splitLines(data)
}

// runCewlBase runs `cewl -d 2 -m 3 -w <outFile> <base>` once and
// returns the wordlist file's words. The -w file is the parse
// source — CeWL writes the wordlist there, not to stdout — so a
// non-zero exit with a parseable file still returns the words
// (the findings matter more than the exit code, same rule as
// trufflehog/arjun). A missing/empty file is an error, never an
// empty success.
func runCewlBase(lt linuxTool, base, outFile string, strat *strategy.Strategy) ([]string, error) {
	argv := []string{"-d", cewlDepth, "-m", cewlMinLen, "--lowercase", "-w", lt.path(outFile), base}
	_, _, timedOut, runErr := runResolvedToolStrat(lt, cewlTimeout, -1, strat, argv...)
	if timedOut {
		return nil, fmt.Errorf("cewl timed out after %s on %s", cewlTimeout, base)
	}
	data, err := os.ReadFile(outFile)
	if err != nil || len(data) == 0 {
		if runErr != nil {
			return nil, fmt.Errorf("cewl failed on %s: %v", base, runErr)
		}
		return nil, fmt.Errorf("cewl wrote no wordlist for %s", base)
	}
	return parseCewlWords(data), nil
}

// RunCewl spiders each in-scope crawl base with CeWL and writes
// the merged, deduplicated wordlist to <outDir>/cewl-wordlist.txt
// plus cewl.json. Returns a discovery.ToolStatus so cmdDiscover
// folds it into the tools list like the other Batch 4 WSL tools.
// Check order is input first, binary second (the Batch 3
// most-specific-reason rule): a no-bases run reports "no bases",
// not "not installed".
func RunCewl(s *core.Scope, bases []string, outDir string, strat *strategy.Strategy) discovery.ToolStatus {
	var inScope []string
	for _, b := range bases {
		b = strings.TrimSpace(b)
		if b == "" {
			continue
		}
		// Batch05: unparseable/hostless bases were appended
		// anyway and spidered. Require http(s) + in-scope host.
		u, err := url.Parse(b)
		if err != nil || u.Host == "" ||
			(u.Scheme != "http" && u.Scheme != "https") {
			continue
		}
		if !s.HostAllowed(u.Hostname()) {
			continue
		}
		inScope = append(inScope, b)
		if len(inScope) >= maxCewlBases {
			break
		}
	}
	if len(inScope) == 0 {
		return discovery.ToolStatus{Tool: "cewl", Found: false, Ran: false, Note: "cewl: no in-scope bases to spider"}
	}
	lt, skip := resolveLinuxTool("cewl")
	if skip != "" {
		return discovery.ToolStatus{Tool: "cewl", Found: false, Ran: false, Note: "cewl: " + skip}
	}
	sum := CewlSummary{Tool: "cewl", Found: true, Bases: inScope, WordlistFile: "cewl-wordlist.txt"}
	seen := map[string]bool{}
	var words []string
	var failures []string
	for _, base := range inScope {
		tmp, err := os.CreateTemp("", "shikari-cewl-*.txt")
		if err != nil {
			failures = append(failures, "cewl: cannot make output file: "+err.Error())
			continue
		}
		tmpName := tmp.Name()
		_ = tmp.Close()
		defer os.Remove(tmpName)
		got, err := runCewlBase(lt, base, tmpName, strat)
		if err != nil {
			failures = append(failures, err.Error())
			continue
		}
		for _, w := range got {
			if seen[w] {
				continue
			}
			seen[w] = true
			words = append(words, w)
		}
	}
	if len(words) == 0 {
		return discovery.ToolStatus{Tool: "cewl", Found: true, Ran: false,
			Note: "cewl: every base failed: " + strings.Join(failures, "; ")}
	}
	sum.WordsTotal = len(words)
	if len(words) > maxCewlWords {
		words = words[:maxCewlWords]
		sum.Capped = true
	}
	sum.WordsStored = len(words)
	content := strings.Join(words, "\n") + "\n"
	if err := os.WriteFile(filepath.Join(outDir, "cewl-wordlist.txt"), []byte(content), 0o644); err != nil {
		return discovery.ToolStatus{Tool: "cewl", Found: true, Ran: false,
			Note: "cewl: cannot write cewl-wordlist.txt: " + err.Error()}
	}
	sum.Ran = true
	sum.Note = fmt.Sprintf("cewl: %d base(s) spidered, %d word(s) in cewl-wordlist.txt (consumed by dirsearch as capped supplement when --payloads approved)", len(inScope), sum.WordsStored)
	if sum.Capped {
		sum.Note += fmt.Sprintf(" (capped at %d words; %d total)", maxCewlWords, sum.WordsTotal)
	}
	if len(failures) > 0 {
		sum.Note += "; failed bases: " + strings.Join(failures, "; ")
	}
	// PIPELINE DRIFT (see the package comment): cewl has no
	// invocation in tools/pipelines.json — the argv above is
	// the standard CeWL invocation, unverified against a live
	// --help. Record the drift in the note so it stays visible
	// instead of silently passing the drift check.
	sum.Note += " — argv cewl -d 2 -m 5 --lowercase -w <file> <base> (upstream README; binary not installed, first run verifies --help)"
	sum.Generated = time.Now().UTC().Format(time.RFC3339)
	if err := writeReconSummary(outDir, "cewl.json", sum); err != nil {
		return discovery.ToolStatus{Tool: "cewl", Found: true, Ran: true,
			Note: "cewl: cannot write cewl.json: " + err.Error()}
	}
	return discovery.ToolStatus{Tool: "cewl", Found: true, Ran: true, Note: sum.Note}
}
