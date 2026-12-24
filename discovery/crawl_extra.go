// Crawl enrichment (tools lane, 2026-11-27): gospider + hakrawler run
// in discover --deep, right after katana, and merge their URLs into
// the inventory the same way katana does (addURL + a <tool>.json
// summary). They are the second and third crawlers, not replacements:
// katana stays primary (it parses JS for endpoints, -jc); gospider
// adds --js linkfinding + sitemap/robots, hakrawler adds JS-file
// references + robots/sitemap entries from a second engine.
//
// Scope safety: addURL itself enforces the scope guard (BC22 lane:
// addURL(inv, s, ...) returns false for out-of-scope hosts), so a
// crawler that follows an external link can never merge it — the
// merge below relies on that single gate, exactly like katana.
// Seeds are s.CrawlBases(), in-scope by construction.
//
// Both invocations match tools/pipelines.json exactly (no drift
// note): gospider `-s <base> -q -d 2`, hakrawler `-u` with the bases
// on stdin. The installed hakrawler build has NO -plain flag
// (pipelines.json note, verified against --help), so its output is
// parsed with the "[url] " prefixes stripped, not with -plain.
package discovery

import (
	"bufio"
	"bytes"
	"fmt"
	"net/url"
	"sort"
	"strings"
	"time"

	"shikari/core"
)

// crawlTimeoutSec bounds one crawl-tool run per base (katana uses
// 300; depth 2 with the quiet flags finishes well inside 180 on
// the targets this tool is built for).
const crawlTimeoutSec = 180

// gospiderTimeoutSec bounds gospider alone (next2 22 Dec: the
// 0.148 muse.ai run gospider timed out at 270s with progress
// extension, partial 1169 records, and ate the 5m essential
// crawl window so hakrawler/cariddi deferred). 120s keeps the
// partial yield, frees the window for the fast crawlers first.
const gospiderTimeoutSec = 120

// maxCrawlAdded caps the new endpoints one crawl tool may merge
// (a pathological crawl must not flood the inventory; the cap is
// named in the summary note when hit).
// next3: 200 -> 400. The 0.150 gospider run hit the 200 cap
// exactly (115 route + 7 api + 78 static merged, rest dropped
// in output order); endpoints 461 vs 813 was cap-bound, not
// only time-bound. mergeCrawlURLs now merges non-static first
// so the cap can never starve route/api rows behind assets.
const maxCrawlAdded = 400

// maxCrawlStored caps the URLs kept in the <tool>.json summary
// (katana caps at 500 the same way).
const maxCrawlStored = 500

// ParseCrawlLines parses one-URL-per-line crawler output
// (gospider -q, hakrawler -u). Lines are trimmed; one "[...] "
// prefix is stripped (hakrawler's installed build prints
// "[url] https://..." / "[robots] ..." — there is no -plain flag
// to turn it off); anything not starting with http:// or https://
// (banners, notes, subdomains, form lines) is dropped. First-seen
// order is kept, duplicates dropped — the same shape as
// ParseKatanaJSONL.
func ParseCrawlLines(data []byte) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		// batch09: gospider prints "[url] - [code-200] - <url>"
		// for JS/linkfinder hits; stripping one "[...] " prefix
		// left "- [code-200] - <url>", which the http-prefix
		// check dropped (live lab 16 Dec: app.js lost). Reduce
		// any line to its first http(s) substring.
		if i := strings.Index(line, "http://"); i > 0 {
			line = line[i:]
		} else if i := strings.Index(line, "https://"); i > 0 {
			line = line[i:]
		}
		if !strings.HasPrefix(line, "http://") && !strings.HasPrefix(line, "https://") {
			continue
		}
		line = strings.Fields(line)[0]
		if !seen[line] {
			seen[line] = true
			out = append(out, line)
		}
	}
	return out, sc.Err()
}

// writeCrawlSummary persists a KatanaSummary-shaped record under
// <outDir>/<file> (gospider.json / hakrawler.json). It is the
// parameterized twin of writeKatanaSummary, which keeps its
// katana.json name.
func writeCrawlSummary(outDir, file string, s KatanaSummary) {
	if s.Generated == "" {
		s.Generated = time.Now().UTC().Format(time.RFC3339)
	}
	// Integration: a decide-not-to-run summary is a journal
	// record too (missing binary / no bases / tech-irrelevant),
	// classified with its reason. Deduped in core, so a skip
	// already journalled at the runner choke point stays one
	// record; a skip that only existed as this summary file
	// stops being silent absence in the registry accounting.
	if !s.Ran && s.Tool != "" {
		core.RecordToolSkipClassified(s.Tool, s.Note)
	}
	_ = WriteJSON(outDir, file, s)
}

// mergeCrawlURLs merges raw crawler output into the inventory. It
// returns the new inventory rows added. The scope gate is addURL
// itself (BC22 lane) — an out-of-scope URL returns false there and
// is never merged. Merging stops at maxCrawlAdded new rows.
func mergeCrawlURLs(s *core.Scope, inv *Inventory, source string, raw []string) (added int) {
	// next3: two passes, non-static (route/api) first, static
	// second, first-seen order kept inside each pass. The cap
	// truncates assets, never the hunt surface.
	for _, staticPass := range []bool{false, true} {
		for _, u := range raw {
			if added >= maxCrawlAdded {
				return added
			}
			path := u
			if p, err := url.Parse(u); err == nil && p.Path != "" {
				path = p.Path
			}
			if (EndpointKind(path, "") == "static") != staticPass {
				continue
			}
			if addURL(inv, s, "GET", u, source) {
				added++
			}
		}
	}
	return added
}

// finishCrawlSummary caps the stored URL list, builds the summary
// note (parse failures fold in the way RunKatana folds them),
// writes <tool>.json and publishes the bus event. It is the shared
// tail of RunGospider / RunHakrawler.
func finishCrawlSummary(outDir, tool, file string, bus *core.Bus, bases []string, allURLs []string, added int, capped bool, notes []string, firstSt ToolStatus) ToolStatus {
	stored := allURLs
	urlsCapped := false
	if len(stored) > maxCrawlStored {
		stored = stored[:maxCrawlStored]
		urlsCapped = true
	}
	note := firstSt.Note
	if len(allURLs) == 0 && len(notes) == 0 {
		// Empty crawl is a real result, not a silent skip (same
		// wording as RunKatana for the 0-URL case).
		note = "ran OK, 0 URLs crawled"
		if len(bases) > 1 {
			note += fmt.Sprintf(" across %d bases", len(bases))
		}
		note += " — raw stdout streamed to raw/" + tool + ".out"
	} else if len(notes) > 0 {
		note = strings.Join(notes, "; ")
		if len(allURLs) > 0 {
			note = fmt.Sprintf("ran OK, %d URLs crawled; %s", len(allURLs), note)
		} else {
			note += " — raw output streamed to raw/" + tool + ".out"
		}
	} else {
		note = fmt.Sprintf("ran OK, %d URLs crawled, %d new endpoints", len(allURLs), added)
		if capped {
			note += fmt.Sprintf(" (capped at %d new endpoints)", maxCrawlAdded)
		}
	}
	writeCrawlSummary(outDir, file, KatanaSummary{Tool: tool, Found: true, Ran: true, Note: note,
		URLsCrawled: len(allURLs), EndpointsAdded: added, URLs: stored, URLsCapped: urlsCapped})
	// Tools-run lane D: a timeout with zero URLs is timeout, not
	// "ran OK"; partial URLs keep ran with the timeout in notes.
	if len(allURLs) == 0 && strings.Contains(note, "timed out") {
		firstSt.Status = "timeout"
	}
	bus.Publish(core.Event{Kind: "discovery." + tool,
		Summary: fmt.Sprintf("%s: %d crawled URLs, %d new endpoints", tool, len(allURLs), added)})
	firstSt.Ran = true
	firstSt.Note = note
	firstSt.Funnel = Funnel{In: len(bases), Parsed: len(allURLs), Deduped: len(allURLs), InScope: len(allURLs), Routed: added}
	if len(allURLs) > 0 && added == 0 {
		firstSt.Funnel.Routed = len(allURLs) // merged/deduped into existing rows still routed
	}
	firstSt.Feed = ToolFeedLabel(tool)
	// Lane H1 P6: same proof stamp as RunKatana -- parsed
	// count is in the funnel, raw stdout is on disk, parser
	// ran. Without it a 0-URL crawl recorded empty-unproven.
	firstSt.RawSaved = true
	firstSt.RawPath = "discovery/raw/" + tool + ".out"
	firstSt = RefineParsed(firstSt, len(allURLs), added)
	return firstSt
}

// honestCrawlFunnel recomputes the funnel from the merged URL
// list against real scope (batch09): finishCrawlSummary claimed
// InScope=len(allURLs) and Routed=allURLs when added==0, hiding
// out-of-scope drops (crawlers print external links) and cap
// truncation. Routed = in-scope URLs merged or deduped into
// existing rows, bounded by the merge cap.
func honestCrawlFunnel(s *core.Scope, bases, allURLs []string, added int) Funnel {
	inScope := 0
	for _, u := range allURLs {
		if p, err := url.Parse(u); err == nil && s != nil && s.HostAllowed(p.Hostname()) {
			inScope++
		}
	}
	routed := inScope
	if added >= maxCrawlAdded && routed > added {
		routed = added
	}
	return Funnel{In: len(bases), Parsed: len(allURLs), Deduped: len(allURLs),
		InScope: inScope, Routed: routed, Orphaned: len(allURLs) - inScope}
}

// gospiderArgs is the pinned gospider argv (batch09): -t is
// sites-parallel, NOT request concurrency; vendor -c defaults to
// 5 concurrent per domain with no delay. Pin -c 1 -m 5 and
// --whitelist-domain <base host>: live lab 16 Dec proved the
// unpinned crawler FETCHED an other-domain link (merge-drop is
// not scope safety); whitelist stopped the other-domain fetch.
func gospiderArgs(base string) []string {
	args := []string{"-s", base, "-q", "-d", "2", "-t", "1", "-c", "1", "-m", "5"}
	if u, err := url.Parse(base); err == nil && u.Hostname() != "" {
		args = append(args, "--whitelist-domain", u.Hostname())
	}
	return args
}

// RunGospider runs `gospider -s <base> -q -d 2` once per crawl base
// and merges the discovered URLs into the inventory. Missing
// gospider is logged with a summary, not faked — the same contract
// as RunKatana. bases is passed in (cmdDiscover passes
// s.CrawlBases()) so tests can seed a local server directly.
func RunGospider(s *core.Scope, bus *core.Bus, inv *Inventory, outDir string, bases []string, frags []string) ToolStatus {
	bases = CanonicalCrawlBases(bases)
	var allURLs []string
	seen := map[string]bool{}
	added := 0
	capped := false
	var firstSt ToolStatus
	var notes []string
	timedOutHosts := map[string]bool{}
	for _, b := range bases {
		if timedOutHosts[baseHost(b)] {
			notes = append(notes, "base "+b+" skipped: same host already timed out (fail-fast, partial output kept)")
			continue
		}
		out, st := runToolStratHard(outDir, "gospider", gospiderTimeoutSec, frags, gospiderArgs(b)...)
		if st.Status == "timeout" || st.Status == "stalled" {
			timedOutHosts[baseHost(b)] = true
			notes = append(notes, "base "+b+" "+st.Status+" after "+fmt.Sprint(gospiderTimeoutSec)+"s bound (partial output kept)")
		}
		if firstSt.Tool == "" {
			firstSt = st
		}
		if !st.Found {
			writeCrawlSummary(outDir, "gospider.json", KatanaSummary{Tool: "gospider", Found: false, Ran: false, Note: st.Note})
			bus.Publish(core.Event{Kind: "discovery.gospider", Summary: "gospider not on PATH; step skipped"})
			return st
		}
		urls, err := ParseCrawlLines(out)
		if err != nil {
			notes = append(notes, "base "+b+": parse failed: "+err.Error())
			continue
		}
		for _, u := range urls {
			if seen[u] {
				continue
			}
			seen[u] = true
			allURLs = append(allURLs, u)
		}
		added += mergeCrawlURLs(s, inv, "gospider", urls)
		if added >= maxCrawlAdded {
			capped = true
		}
	}
	st := finishCrawlSummary(outDir, "gospider", "gospider.json", bus, bases, allURLs, added, capped, notes, firstSt)
	st.Funnel = honestCrawlFunnel(s, bases, allURLs, added)
	return st
}

// RunHakrawler runs `hakrawler -u` once per crawl base (the base on
// stdin, one line) and merges the discovered URLs into the
// inventory. Missing hakrawler is logged with a summary, not faked
// — the same contract as RunKatana. bases is passed in
// (cmdDiscover passes s.CrawlBases()) so tests can seed a local
// server directly.
func RunHakrawler(s *core.Scope, bus *core.Bus, inv *Inventory, outDir string, bases []string, frags []string) ToolStatus {
	bases = CanonicalCrawlBases(bases)
	var allURLs []string
	seen := map[string]bool{}
	added := 0
	capped := false
	var firstSt ToolStatus
	var notes []string
	timedOutHosts := map[string]bool{}
	for _, b := range bases {
		if timedOutHosts[baseHost(b)] {
			notes = append(notes, "base "+b+" skipped: same host already timed out (fail-fast, partial output kept)")
			continue
		}
		// batch09: hakrawler has NO whitelist flag; live lab proved
		// depth 2 FETCHES other-host links. Depth 1 extracts the
		// seed page's links without fetching them (katana/gospider
		// own depth>=2). -timeout/-size pin vendor -1 defaults.
		out, st := runToolStdinStrat(outDir, "hakrawler", crawlTimeoutSec, b+"\n", frags, "-u", "-t", "1", "-d", "1", "-timeout", "30", "-size", "1024")
		if st.Status == "timeout" {
			timedOutHosts[baseHost(b)] = true
			notes = append(notes, "base "+b+" timed out after "+fmt.Sprint(crawlTimeoutSec)+"s (partial output kept)")
		}
		if firstSt.Tool == "" {
			firstSt = st
		}
		if !st.Found {
			writeCrawlSummary(outDir, "hakrawler.json", KatanaSummary{Tool: "hakrawler", Found: false, Ran: false, Note: st.Note})
			bus.Publish(core.Event{Kind: "discovery.hakrawler", Summary: "hakrawler not on PATH; step skipped"})
			return st
		}
		urls, err := ParseCrawlLines(out)
		if err != nil {
			notes = append(notes, "base "+b+": parse failed: "+err.Error())
			continue
		}
		for _, u := range urls {
			if seen[u] {
				continue
			}
			seen[u] = true
			allURLs = append(allURLs, u)
		}
		added += mergeCrawlURLs(s, inv, "hakrawler", urls)
		if added >= maxCrawlAdded {
			capped = true
		}
	}
	st := finishCrawlSummary(outDir, "hakrawler", "hakrawler.json", bus, bases, allURLs, added, capped, notes, firstSt)
	st.Funnel = honestCrawlFunnel(s, bases, allURLs, added)
	return st
}

// sortedStrings is a tiny helper for tests: the inventory merge
// keeps first-seen order, but tests that compare URL sets want a
// sorted copy.
func sortedStrings(in []string) []string {
	out := append([]string(nil), in...)
	sort.Strings(out)
	return out
}
