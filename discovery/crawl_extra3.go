// Crawl / JS enrichment, Batch 3 (wire-all Phase 2, 2026-11-28):
// page-fetch + sourcemapper + urlfinder + uro run in discover
// --deep, after urlfinder's archive URLs exist and before
// RunDeepJS, and merge into the inventory the same way katana /
// gospider / hakrawler / cariddi do (scope-guarded addURL +
// a <tool>.json summary).
//
// Order inside cmdDiscover (see main_patch_spec.md): urlfinder
// first (passive archive URLs), then page-fetch (fetch inventory
// pages, extract linked JS), then sourcemapper (source maps for
// the JS corpus), then uro LAST (normalise everything merged so
// far, so the hunters consume the cleaned list). cewl runs in the
// same block but lives in package external: it is a Linux-only
// apt tool, and only the external package has the WSL layer
// (resolveLinuxTool); discovery has no WSL runner.
//
// Scope safety: every URL a binary sees is pre-filtered with
// HostAllowed (the inventory can hold out-of-scope rows —
// deep-page extracts external links — and a tool must never see
// them), and mergeCrawlURLs/addURL gates what enters the
// inventory. Two tools fetch with their OWN HTTP client, not the
// scope-guarded Go client, so the pre-filter is the only gate on
// what they request — the input lists are built from in-scope
// inventory rows or crawl bases only, never from tool output:
//   - page-fetch reads inventory page URLs on stdin and fetches
//     exactly those pages (--no-third-party drops third-party
//     responses inside the tool as well).
//   - sourcemapper fetches one in-scope JS URL per run plus the
//     source map it points at (sourceMappingURL, same-origin by
//     construction; an absolute map URL to another host WOULD be
//     fetched by the tool — the merge gate still protects the
//     inventory, same caveat class as cariddi -intensive).
//   - urlfinder is passive (Wayback/CommonCrawl); -d takes a
//     domain, never a URL list.
//   - uro is a local stdin->stdout transform; it sends no
//     requests at all.
//
// DRIFT NOTES (pipelines.json vs reality):
//   - page-fetch: pipelines argv (-o {output_file}
//     --no-third-party, stdin urls) is used exactly. The -o
//     layout is NOT documented there: the runner walks the
//     output dir recursively and extracts absolute JS URLs from
//     whatever files the tool wrote (see RunPageFetch). A
//     relative <script src> in a fetched page is NOT resolved
//     here — the file's source URL is not recorded in the
//     output — and is dropped with a note; RunDeepJS already
//     extracts relative script srcs from the same pages via the
//     Go client, so nothing is lost.
//   - sourcemapper: pipelines argv (-url {input_file} -output
//     {output_file}) is used exactly, one run per JS URL. The
//     -url value is the .js URL itself (the tool fetches it and
//     follows its sourceMappingURL); -output is a directory.
//     Unpacked sources are kept under
//     <outDir>/sourcemapper/<sha256(jsURL)[:12]>/.
//   - urlfinder: pipelines argv (-d {target} -silent) is used
//     exactly, one run per in-scope base host.
//   - uro: pipelines argv is [] (stdin-only, no flags) — used
//     exactly. Dedup is covered in-memory elsewhere, but
//     normalisation is NOT (the unew precedent covers dedup
//     only); uro runs as the hygiene stage before hunters.
package discovery

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io/fs"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"

	"shikari/core"
	"shikari/tools"
)

// Timeouts per run. page-fetch and urlfinder do the network work
// (one bulk run each); sourcemapper is per-JS-URL, so its timeout
// is per file; uro is a local transform (60s is generous).
const (
	pageFetchTimeoutSec = 180
	sourcemapperTimeout = 120
	urlfinderTimeoutSec = 180
	uroTimeoutSec       = 60
)

// Caps. A pathological inventory must not turn a --deep run into
// an unbounded fetch loop; the caps are named in the summary
// note when hit.
const (
	maxPageFetchURLs    = 20              // inventory pages page-fetch fetches per discover
	maxSourcemapperJS   = 10              // JS files sourcemapper unpacks per discover
	maxURLFinderDomains = 10              // batch09: was 3 (silent truncation of live-subdomain surface); cap is named in the note when hit
	maxUroURLs          = 5000            // inventory URLs fed to uro
	maxWalkFileBytes    = 4 * 1024 * 1024 // per-file read cap when walking tool output dirs
)

// absURLRe finds absolute http(s) URLs embedded in arbitrary text
// (fetched page bodies, unpacked source-map sources). The trailing
// character class is trimmed by the caller (firstURLToken does
// the same job per line; this regex works inside a line).
var absURLRe = regexp.MustCompile(`https?://[^\s"'<>` + "`" + `\\]+`)

// extractAbsoluteURLs returns every absolute http(s) URL in data,
// first-seen order, duplicates dropped, trailing punctuation and
// brackets stripped. It is the tolerant extractor for tool output
// dirs whose file layout is the tool's own (page-fetch -o,
// sourcemapper -output): the files are content, not a URL list.
func extractAbsoluteURLs(data []byte) []string {
	var out []string
	seen := map[string]bool{}
	for _, m := range absURLRe.FindAllString(string(data), -1) {
		m = strings.TrimRight(m, "]})\"'.,;")
		if m == "http://" || m == "https://" || seen[m] {
			continue
		}
		seen[m] = true
		out = append(out, m)
	}
	return out
}

// ParseAbsoluteJSURLs parses arbitrary tool-output text and keeps
// only the absolute JavaScript URLs in it (.js/.mjs, query string
// ignored for the suffix check). A CDN-hosted JS URL is KEPT: the
// scope gate is merge-time (addURL), not parse-time.
func ParseAbsoluteJSURLs(data []byte) []string {
	var out []string
	for _, u := range extractAbsoluteURLs(data) {
		if isJSURL(u) {
			out = append(out, u)
		}
	}
	return out
}

// collectInventoryJS returns the inventory's JavaScript file URLs:
// path suffix .js/.mjs, in-scope hosts only, first-seen order,
// capped at max. Same filter as the trufflehog collector
// (external.collectTrufflehogJS), restated here because discovery
// cannot import external.
func collectInventoryJS(inv *Inventory, s *core.Scope, max int) []string {
	var out []string
	seen := map[string]bool{}
	for _, ep := range inv.Endpoints {
		if len(out) >= max {
			break
		}
		if !isJSURL(ep.URL) {
			continue
		}
		if ep.URL == "" || seen[ep.URL] {
			continue
		}
		seen[ep.URL] = true
		u, err := url.Parse(ep.URL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			continue
		}
		if !s.HostAllowed(u.Hostname()) {
			continue
		}
		out = append(out, ep.URL)
	}
	return out
}

// collectInventoryPages returns the inventory's fetchable HTML
// pages for page-fetch: GET rows that are not static assets
// (Kind "static" covers bundles, images, fonts, robots.txt),
// in-scope hosts only, first-seen order, capped at max.
func collectInventoryPages(inv *Inventory, s *core.Scope, max int) []string {
	var out []string
	seen := map[string]bool{}
	for _, ep := range inv.Endpoints {
		if len(out) >= max {
			break
		}
		if ep.Method != "GET" || ep.Kind == "static" || ep.URL == "" {
			continue
		}
		if seen[ep.URL] {
			continue
		}
		seen[ep.URL] = true
		u, err := url.Parse(ep.URL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			continue
		}
		if !s.HostAllowed(u.Hostname()) {
			continue
		}
		out = append(out, ep.URL)
	}
	return out
}

// collectInventoryURLs returns every inventory URL, in-scope
// hosts only, deduplicated first-seen, capped at max — the uro
// input list. (The external package has its own inventoryURLs;
// discovery cannot import external.)
func collectInventoryURLs(inv *Inventory, s *core.Scope, max int) []string {
	var out []string
	seen := map[string]bool{}
	for _, ep := range inv.Endpoints {
		if len(out) >= max {
			break
		}
		if ep.URL == "" || seen[ep.URL] {
			continue
		}
		seen[ep.URL] = true
		u, err := url.Parse(ep.URL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			continue
		}
		if !s.HostAllowed(u.Hostname()) {
			continue
		}
		out = append(out, ep.URL)
	}
	return out
}

// collectURLFinderDomains returns the distinct in-scope hosts of
// the crawl bases, capped at max — urlfinder's -d inputs. A base
// whose host is out of scope is dropped, never queried.
func collectURLFinderDomains(s *core.Scope, bases []string, max int) []string {
	var out []string
	seen := map[string]bool{}
	for _, b := range bases {
		if len(out) >= max {
			break
		}
		u, err := url.Parse(strings.TrimSpace(b))
		if err != nil || u.Host == "" {
			continue
		}
		if !s.HostAllowed(u.Hostname()) {
			continue
		}
		if seen[u.Hostname()] {
			continue
		}
		seen[u.Hostname()] = true
		out = append(out, u.Hostname())
	}
	return out
}

// walkToolOutputFiles walks dir and returns the contents of every
// regular file under it (each capped at maxWalkFileBytes), in
// lexical path order so runs are deterministic. Directories are
// skipped; a file that cannot be read is skipped, not fatal.
func walkToolOutputFiles(dir string) [][]byte {
	var out [][]byte
	_ = filepath.WalkDir(dir, func(p string, d fs.DirEntry, err error) error {
		if err != nil || d.IsDir() {
			return nil
		}
		if d.Type()&fs.ModeSymlink != 0 {
			return nil // containment: never follow tool-output symlinks out of the tree
		}
		st, err := d.Info()
		if err != nil || st.Size() > maxWalkFileBytes {
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			return nil
		}
		out = append(out, data)
		return nil
	})
	return out
}

// moveDir moves src to dst, falling back to a copy when a rename
// cannot cross devices. The caller removes src on either path.
// moveDir moves src to dst, copy fallback for cross-device
// (laptop: temp on C:, session on D: -- rename always fails
// there). Deepwave: the fallback never created nested dirs,
// so every nested evidence file failed WriteFile silently
// and the deferred RemoveAll then deleted the only copy.
// Errors are returned and counted, never swallowed.
func moveDir(src, dst string) error {
	if err := os.Rename(src, dst); err == nil {
		return nil
	}
	if err := os.MkdirAll(dst, 0o755); err != nil {
		return err
	}
	var firstErr error
	failed := 0
	_ = filepath.WalkDir(src, func(p string, d fs.DirEntry, err error) error {
		if err != nil {
			failed++
			if firstErr == nil {
				firstErr = err
			}
			return nil
		}
		rel, err := filepath.Rel(src, p)
		if err != nil {
			failed++
			return nil
		}
		if d.IsDir() {
			if err := os.MkdirAll(filepath.Join(dst, rel), 0o755); err != nil {
				failed++
				if firstErr == nil {
					firstErr = err
				}
			}
			return nil
		}
		data, err := os.ReadFile(p)
		if err != nil {
			failed++
			if firstErr == nil {
				firstErr = err
			}
			return nil
		}
		if err := os.WriteFile(filepath.Join(dst, rel), data, 0o644); err != nil {
			failed++
			if firstErr == nil {
				firstErr = err
			}
		}
		return nil
	})
	if failed > 0 {
		return fmt.Errorf("moveDir %s -> %s: %d entr(ies) failed, first: %w", src, dst, failed, firstErr)
	}
	return nil
}

// RunPageFetch runs `page-fetch -o <outdir> --no-third-party`
// once over the inventory's HTML pages (stdin, one URL per line)
// and merges the absolute JS URLs found in the fetched pages into
// the inventory. Missing page-fetch is logged with a summary, not
// faked — the same contract as RunKatana. The fetched pages are
// kept under <outDir>/page-fetch/ as evidence.
//
// LIMIT (see the package comment): only ABSOLUTE script URLs are
// extracted — a relative <script src> cannot be resolved because
// the output files do not record their source URL. RunDeepJS
// already extracts relative srcs from the same pages, so nothing
// is lost.
// parsePageFetchStdout extracts JS URLs from page-fetch stdout
// "GET <url> <status> <content-type>" lines (batch10 lab shape).
// parsePageFetchAPIURLs extracts non-JS GET URLs (API/page
// fetches headless Chrome made) from page-fetch stdout; the
// merge scope-gates them like every crawl URL.
func parsePageFetchAPIURLs(out []byte) []string {
	var urls []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) < 2 || f[0] != "GET" {
			continue
		}
		u := f[1]
		if !strings.HasPrefix(u, "http://") && !strings.HasPrefix(u, "https://") {
			continue
		}
		if seen[u] {
			continue
		}
		seen[u] = true
		urls = append(urls, u)
	}
	return urls
}

func parsePageFetchStdout(out []byte) []string {
	var urls []string
	seen := map[string]bool{}
	for _, line := range strings.Split(string(out), "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) < 2 || f[0] != "GET" {
			continue
		}
		u := f[1]
		lu := strings.ToLower(u)
		if !strings.Contains(lu, ".js") {
			continue
		}
		if seen[u] {
			continue
		}
		seen[u] = true
		urls = append(urls, u)
	}
	return urls
}

func RunPageFetch(s *core.Scope, bus *core.Bus, inv *Inventory, outDir string, frags []string) ToolStatus {
	pages := collectInventoryPages(inv, s, maxPageFetchURLs)
	if len(pages) == 0 {
		st := ToolStatus{Tool: "page-fetch", Found: false, Ran: false, Note: "no HTML pages in the inventory — page-fetch skipped"}
		writeCrawlSummary(outDir, "page-fetch.json", KatanaSummary{Tool: "page-fetch", Found: false, Ran: false, Note: st.Note})
		bus.Publish(core.Event{Kind: "discovery.page-fetch", Summary: st.Note})
		return st
	}
	tmpOut, err := os.MkdirTemp("", "shikari-pagefetch-*")
	if err != nil {
		st := ToolStatus{Tool: "page-fetch", Found: true, Ran: false, Note: "could not make output dir: " + err.Error()}
		writeCrawlSummary(outDir, "page-fetch.json", KatanaSummary{Tool: "page-fetch", Found: true, Ran: false, Note: st.Note})
		bus.Publish(core.Event{Kind: "discovery.page-fetch", Summary: st.Note})
		return st
	}
	defer os.RemoveAll(tmpOut)
	// batch10 lab: --no-third-party only limits SAVING; third-party
	// resources are still FETCHED (other-host script+pixel hit).
	// Pin -c 1 -d 200 (vendor 2/0). Headless Chrome executes page JS.
	out, st := runToolStdinStrat(outDir, "page-fetch", pageFetchTimeoutSec, strings.Join(pages, "\n")+"\n", frags, "-o", tmpOut, "--no-third-party", "-c", "1", "-d", "200")
	if !st.Found {
		writeCrawlSummary(outDir, "page-fetch.json", KatanaSummary{Tool: "page-fetch", Found: false, Ran: false, Note: st.Note})
		bus.Publish(core.Event{Kind: "discovery.page-fetch", Summary: "page-fetch not on PATH; step skipped"})
		return st
	}
	var jsURLs []string
	// batch10 lab: the -o dir stayed EMPTY in every variant
	// (plain/--no-third-party/-i .js); stdout "GET <url> <status>
	// <ctype>" lines are the real record. Parse JS URLs from
	// stdout too, else this runner always finds 0.
	for _, u := range parsePageFetchStdout(out) {
		jsURLs = append(jsURLs, u)
	}
	seen := map[string]bool{}
	for _, u := range jsURLs {
		seen[u] = true
	}
	for _, data := range walkToolOutputFiles(tmpOut) {
		for _, u := range ParseAbsoluteJSURLs(data) {
			if seen[u] {
				continue
			}
			seen[u] = true
			jsURLs = append(jsURLs, u)
		}
	}
	apiURLs := parsePageFetchAPIURLs(out)
	added := mergeCrawlURLs(s, inv, "page-fetch", append(append([]string{}, jsURLs...), apiURLs...))
	// Keep the fetched pages as evidence next to the summary.
	keepDir := filepath.Join(outDir, "page-fetch")
	_ = os.RemoveAll(keepDir)
	if merr := moveDir(tmpOut, keepDir); merr != nil {
		// Evidence copy incomplete: name it in the summary
		// note below instead of claiming kept evidence.
		st.Note = "page-fetch evidence move incomplete: " + merr.Error()
	}
	failed := strings.Contains(st.Note, "exited with error")
	status := "ran OK"
	if failed {
		status = "PARTIAL (tool exited with error; partial corpus merged)"
	}
	note := fmt.Sprintf("%s, %d page(s) fetched (cap %d), %d JS URL(s), %d fetched URL(s) total, %d new endpoints (headless Chrome executes page JS; --no-third-party limits saving, third-party resources are still fetched and scope-dropped at merge)", status, len(pages), maxPageFetchURLs, len(jsURLs), len(apiURLs), added)
	writeCrawlSummary(outDir, "page-fetch.json", KatanaSummary{Tool: "page-fetch", Found: true, Ran: true, Note: note,
		URLsCrawled: len(pages), EndpointsAdded: added, URLs: jsURLs})
	bus.Publish(core.Event{Kind: "discovery.page-fetch",
		Summary: fmt.Sprintf("page-fetch: %d pages, %d JS URLs, %d new endpoints", len(pages), len(jsURLs), added)})
	st.Ran = true
	st.Note = note
	return st
}

// RunSourceMapper runs `sourcemapper -jsurl <jsURL> -output <dir>`
// (batch10: -url expects a .map URL; passing a JS URL there made
// the tool parse JS as JSON and fail every time. Direct .map
// inventory URLs use -url.)
// once per in-scope JS URL (capped) and merges the URLs found in
// the unpacked sources into the inventory: absolute http(s) URLs
// plus the API paths ExtractJSAPIs finds in each source file
// (resolved against the JS URL's own origin). Missing
// sourcemapper is logged with a summary, not faked — the same
// contract as RunKatana. The unpacked sources are kept under
// <outDir>/sourcemapper/<sha256(jsURL)[:12]>/ — they are the
// feed for the JS secret scanners (jsluice/jsleak) and for gf
// and arjun on the next run; this batch does not re-stage them
// into the hunt (see REPORT.md).
func RunSourceMapper(s *core.Scope, bus *core.Bus, inv *Inventory, outDir string, frags []string) ToolStatus {
	jsURLs := collectInventoryJS(inv, s, maxSourcemapperJS*3)
	// Rank first-party non-vendor bundles first (vendor maps
	// rarely leak app endpoints), then cap.
	sort.SliceStable(jsURLs, func(i, j int) bool {
		vi := strings.Contains(strings.ToLower(jsURLs[i]), "vendor") || strings.Contains(strings.ToLower(jsURLs[i]), "node_modules")
		vj := strings.Contains(strings.ToLower(jsURLs[j]), "vendor") || strings.Contains(strings.ToLower(jsURLs[j]), "node_modules")
		return !vi && vj
	})
	if len(jsURLs) > maxSourcemapperJS {
		jsURLs = jsURLs[:maxSourcemapperJS]
	}
	if len(jsURLs) == 0 {
		st := ToolStatus{Tool: "sourcemapper", Found: false, Ran: false, Note: "no JavaScript files in the inventory — sourcemapper skipped"}
		writeCrawlSummary(outDir, "sourcemapper.json", KatanaSummary{Tool: "sourcemapper", Found: false, Ran: false, Note: st.Note})
		bus.Publish(core.Event{Kind: "discovery.sourcemapper", Summary: st.Note})
		return st
	}
	// Tools-run lane D: same JS over http+https is one file;
	// prefer https (inventory minted http rows from the http
	// crawl base, sourcemapper then fetched maps over http).
	{
		byPath := map[string]string{}
		var deduped []string
		for _, u := range jsURLs {
			key := u
			if pu, err := url.Parse(u); err == nil {
				key = strings.ToLower(pu.Hostname()) + pu.Path
			}
			if prev, ok := byPath[key]; ok {
				if strings.HasPrefix(prev, "http://") && strings.HasPrefix(u, "https://") {
					for i, d := range deduped {
						if d == prev {
							deduped[i] = u
						}
					}
					byPath[key] = u
				}
				continue
			}
			byPath[key] = u
			deduped = append(deduped, u)
		}
		jsURLs = deduped
	}
	// Lane C preflight: binary presence is checked ONCE
	// before the per-JS loop, with a named blocked reason --
	// not discovered as N identical exit-1 invocations.
	// (The 2-consecutive-fail circuit breaker below already
	// existed in fresh source; preflight was the gap.)
	if _, ok := ResolveToolPath("sourcemapper"); !ok {
		st := ToolStatus{Tool: "sourcemapper", Found: false, Ran: false,
			Status: "skipped", ExitCode: -1,
			Note: "BLOCKED:tool-missing (sourcemapper binary not found; " + toolsMissingHint() + ")"}
		writeCrawlSummary(outDir, "sourcemapper.json", KatanaSummary{Tool: "sourcemapper", Found: false, Ran: false, Note: st.Note})
		bus.Publish(core.Event{Kind: "discovery.sourcemapper", Summary: st.Note})
		return st
	}
	var allURLs []string
	seen := map[string]bool{}
	added := 0
	processed := 0
	var firstSt ToolStatus
	var notes []string
	keepRoot := filepath.Join(outDir, "sourcemapper")
	consecutiveFails := 0
	for idx, jsURL := range jsURLs {
		// Circuit breaker: 2 consecutive failures with no unpacked
		// sources means the same root cause (map 404/redirect/
		// parse) will fail the rest identically -- the 19 Dec run
		// burned 10/10 identical exit-1 invocations. Stop, name
		// the remaining count, never fake the rest as processed.
		if consecutiveFails >= 2 {
			notes = append(notes, fmt.Sprintf("sourcemapper circuit-breaker: %d consecutive failures, remaining %d JS file(s) not attempted", consecutiveFails, len(jsURLs)-idx))
			break
		}
		tmpOut, err := os.MkdirTemp("", "shikari-sourcemapper-*")
		if err != nil {
			notes = append(notes, "js "+jsURL+": could not make output dir: "+err.Error())
			continue
		}
		flag := "-jsurl"
		if strings.Contains(strings.ToLower(jsURL), ".map") {
			flag = "-url"
		}
		_, st := runToolStrat(outDir, "sourcemapper", sourcemapperTimeout, frags, flag, jsURL, "-output", tmpOut)
		if firstSt.Tool == "" {
			firstSt = st
		}
		if !st.Found {
			// Missing binary: on the first file this is the
			// plain missing-tool summary (same contract as
			// RunURLFinder); mid-run it is a note and a stop.
			_ = os.RemoveAll(tmpOut)
			if processed == 0 {
				writeCrawlSummary(outDir, "sourcemapper.json", KatanaSummary{Tool: "sourcemapper", Found: false, Ran: false, Note: st.Note})
				bus.Publish(core.Event{Kind: "discovery.sourcemapper", Summary: "sourcemapper not on PATH; step skipped"})
				return st
			}
			notes = append(notes, "sourcemapper disappeared mid-run")
			break
		}
		processed++
		if st.Status == "failed" || st.Status == "timeout" {
			consecutiveFails++
			notes = append(notes, "js "+jsURL+": "+st.Note)
		} else {
			consecutiveFails = 0
		}
		var found []string
		fseen := map[string]bool{}
		for _, data := range walkToolOutputFiles(tmpOut) {
			for _, u := range extractAbsoluteURLs(data) {
				if !fseen[u] {
					fseen[u] = true
					found = append(found, u)
				}
			}
			// API paths inside the unpacked sources, resolved
			// against the JS file's own origin (the same
			// extraction RunDeepJS runs on the bundle itself).
			for _, u := range ExtractJSAPIs(string(data), jsURL) {
				if !fseen[u] {
					fseen[u] = true
					found = append(found, u)
				}
			}
		}
		// Keep the unpacked sources as evidence.
		sum := sha256.Sum256([]byte(jsURL))
		keepDir := filepath.Join(keepRoot, hex.EncodeToString(sum[:])[:12])
		_ = os.MkdirAll(keepRoot, 0o755)
		_ = os.RemoveAll(keepDir)
		if merr := moveDir(tmpOut, keepDir); merr != nil {
			notes = append(notes, "sourcemapper evidence move incomplete: "+merr.Error())
		}
		_ = os.RemoveAll(tmpOut)
		for _, u := range found {
			if seen[u] {
				continue
			}
			seen[u] = true
			allURLs = append(allURLs, u)
		}
		added += mergeCrawlURLs(s, inv, "sourcemapper", found)
	}
	fin := finishCrawlSummary(outDir, "sourcemapper", "sourcemapper.json", bus, jsURLs, allURLs, added, added >= maxCrawlAdded, notes, firstSt)
	fin.Funnel = honestCrawlFunnel(s, jsURLs, allURLs, added)
	return fin
}

// RunURLFinder runs `urlfinder -d <domain> -silent` once per
// in-scope base host (capped) and merges the archived URLs into
// the inventory. It is passive (Wayback Machine / Common Crawl /
// AlienVault) — it sends no requests to the target itself.
// Missing urlfinder is logged with a summary, not faked — the
// same contract as RunKatana.
func RunURLFinder(s *core.Scope, bus *core.Bus, inv *Inventory, outDir string, bases []string, frags []string) ToolStatus {
	domains := collectURLFinderDomains(s, bases, maxURLFinderDomains)
	if len(domains) == 0 {
		st := ToolStatus{Tool: "urlfinder", Found: false, Ran: false, Note: "no in-scope base hosts — urlfinder skipped"}
		writeCrawlSummary(outDir, "urlfinder.json", KatanaSummary{Tool: "urlfinder", Found: false, Ran: false, Note: st.Note})
		bus.Publish(core.Event{Kind: "discovery.urlfinder", Summary: st.Note})
		return st
	}
	var allURLs []string
	seen := map[string]bool{}
	added := 0
	capped := false
	var firstSt ToolStatus
	var notes []string
	for _, d := range domains {
		// batch09 pins: -duc (no update phone-home), -rl budget,
		// -fs fqdn (vendor rdn returns sibling subdomains from
		// one base; every live base is queried separately),
		// keyless sources only (urlscan/virustotal need keys and
		// quota), timeout/max-time bounded.
		out, st := runToolStrat(outDir, "urlfinder", urlfinderTimeoutSec, frags, "-d", d, "-silent", "-duc", "-rl", fmt.Sprint(SubprocessRate(s)), "-timeout", "15", "-max-time", "2", "-fs", "fqdn", "-s", "alienvault,commoncrawl,waybackarchive")
		if firstSt.Tool == "" {
			firstSt = st
		}
		if !st.Found {
			writeCrawlSummary(outDir, "urlfinder.json", KatanaSummary{Tool: "urlfinder", Found: false, Ran: false, Note: st.Note})
			bus.Publish(core.Event{Kind: "discovery.urlfinder", Summary: "urlfinder not on PATH; step skipped"})
			return st
		}
		urls, err := ParseCrawlLines(out)
		if err != nil {
			notes = append(notes, "domain "+d+": parse failed: "+err.Error())
			continue
		}
		for _, u := range urls {
			if seen[u] {
				continue
			}
			seen[u] = true
			allURLs = append(allURLs, u)
		}
		added += mergeCrawlURLs(s, inv, "urlfinder", urls)
		if added >= maxCrawlAdded {
			capped = true
		}
	}
	if len(bases) > len(domains) {
		notes = append(notes, fmt.Sprintf("urlfinder queried %d of %d base host(s) (cap %d; remaining hosts not archive-queried)", len(domains), len(bases), maxURLFinderDomains))
	}
	st := finishCrawlSummary(outDir, "urlfinder", "urlfinder.json", bus, domains, allURLs, added, capped, notes, firstSt)
	st.Funnel = honestCrawlFunnel(s, domains, allURLs, added)
	return st
}

// RunUro runs `uro` (stdin URLs, no flags) once over the
// inventory's in-scope URLs and merges the normalised output
// back into the inventory. uro sends no requests — it is a local
// dedup + normalisation transform — so this is the hygiene stage
// before hunters consume URLs: two inventory rows that differ
// only by parameter order or a trailing slash collapse to one
// normalised row (addURL merges the params of the variant it
// already knows). Missing uro is logged with a summary, not
// faked — the same contract as RunKatana.
func RunUro(s *core.Scope, bus *core.Bus, inv *Inventory, outDir string, frags []string) ToolStatus {
	urls := collectInventoryURLs(inv, s, maxUroURLs)
	if len(urls) == 0 {
		st := ToolStatus{Tool: "uro", Found: false, Ran: false, Note: "no inventory URLs — uro skipped"}
		writeCrawlSummary(outDir, "uro.json", KatanaSummary{Tool: "uro", Found: false, Ran: false, Note: st.Note})
		bus.Publish(core.Event{Kind: "discovery.uro", Summary: st.Note})
		return st
	}
	// Lane C preflight: uro is a pip launcher; a broken
	// pylibs ACL surfaced as a mid-run python traceback
	// (19 Dec). Resolve first, named blocked reason, and
	// the failure classification at the choke point names
	// the pylibs/import class if it still dies.
	if _, ok := ResolveToolPath("uro"); !ok {
		st := ToolStatus{Tool: "uro", Found: false, Ran: false,
			Status: "skipped", ExitCode: -1,
			Note: "BLOCKED:tool-missing (uro launcher not found; " + toolsMissingHint() + ")"}
		writeCrawlSummary(outDir, "uro.json", KatanaSummary{Tool: "uro", Found: false, Ran: false, Note: st.Note})
		bus.Publish(core.Event{Kind: "discovery.uro", Summary: st.Note})
		return st
	}
	out, st := runToolStdinStrat(outDir, "uro", uroTimeoutSec, strings.Join(urls, "\n")+"\n", frags)
	if !st.Found {
		writeCrawlSummary(outDir, "uro.json", KatanaSummary{Tool: "uro", Found: false, Ran: false, Note: st.Note})
		bus.Publish(core.Event{Kind: "discovery.uro", Summary: "uro not on PATH; step skipped"})
		return st
	}
	clean, err := ParseCrawlLines(out)
	if err != nil {
		note := "parse failed: " + err.Error() + " — raw output streamed to raw/uro.out"
		writeCrawlSummary(outDir, "uro.json", KatanaSummary{Tool: "uro", Found: true, Ran: true, Note: note})
		bus.Publish(core.Event{Kind: "discovery.uro", Summary: "uro: " + note})
		st.Ran = true
		st.Note = note
		return st
	}
	// The normalisation delta: outputs that were not inputs are
	// the rows uro actually changed (the rest is dedup).
	inSet := map[string]bool{}
	for _, u := range urls {
		inSet[u] = true
	}
	changed := 0
	for _, u := range clean {
		if !inSet[u] {
			changed++
		}
	}
	added := mergeCrawlURLs(s, inv, "uro", clean)
	capped := added >= maxCrawlAdded
	// Lane C: a failed/timed-out uro must never read
	// "ran OK" (the old note overwrote the failure). The
	// choke-point BLOCKED class rides in st.Note.
	note := fmt.Sprintf("ran OK, %d input URL(s) -> %d normalised URL(s) (%d changed by normalisation), %d new endpoints", len(urls), len(clean), changed, added)
	if st.Status == "failed" || st.Status == "timeout" {
		note = fmt.Sprintf("PARTIAL (%s): %d input URL(s) -> %d normalised URL(s) merged from partial output - %s", st.Status, len(urls), len(clean), st.Note)
	}
	if capped {
		note += fmt.Sprintf(" (capped at %d new endpoints)", maxCrawlAdded)
	}
	writeCrawlSummary(outDir, "uro.json", KatanaSummary{Tool: "uro", Found: true, Ran: true, Note: note,
		URLsCrawled: len(clean), EndpointsAdded: added, URLs: clean})
	bus.Publish(core.Event{Kind: "discovery.uro",
		Summary: fmt.Sprintf("uro: %d in, %d normalised, %d new endpoints", len(urls), len(clean), added)})
	st.Ran = true
	st.Note = note
	return st
}

// toolsMissingHint is the shared install hint for preflight
// blocked notes in this file.
func toolsMissingHint() string {
	return tools.MissingNote()
}
