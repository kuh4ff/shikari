// Crawl enrichment, Batch 1 (tools lane, 2026-11-27): cariddi +
// subjs + getJS run in discover --deep, right after hakrawler, and
// merge into the inventory the same way katana/gospider/hakrawler
// do (addURL + a <tool>.json summary). They are the fourth, fifth
// and sixth crawlers, not replacements: katana stays primary,
// gospider/hakrawler add second-engine coverage, and this batch
// adds cariddi's endpoint crawl plus the JS corpus (subjs, with
// getJS as its fallback).
//
// Scope safety: addURL itself enforces the scope guard (BC22 lane),
// so a URL from any of these tools can never merge when its host
// is out of scope — the merge below relies on that single gate,
// exactly like katana. Seeds are s.CrawlBases(), in-scope by
// construction; the subjs/getJS input files contain those bases
// only, never a target list of our own.
//
// cariddi drift (read the README, don't trust pipelines.json
// here): cariddi takes NO positional target — it reads targets
// from stdin, one URL per line ("echo https://x/ | cariddi").
// pipelines.json documents ["-intensive", "{base_url}"], which as
// written would pass the base as a positional argument cariddi
// ignores (and with empty stdin it would crawl nothing). So
// RunCariddi passes the base on stdin via runToolStdin with argv
// ["-intensive"] only. The flag set matches pipelines; the
// transport does not, so runTool's drift check will annotate the
// status note with PIPELINE DRIFT — that is the honest visible
// signal, and pipelines.json should be corrected to stdin, not
// the runner bent to match a wrong template.
//
// cariddi -intensive scope caveat: -intensive widens the crawl to
// the target's 2nd-level subdomains (*.target.com). addURL gates
// what enters the INVENTORY, but it cannot gate what the tool
// itself REQUESTS — cariddi will fetch subdomains that are not
// in scope.yaml's in_scope list. If subdomain scope is not
// granted, drop -intensive (the runner still works: plain crawl
// of the seeded base). This is left as a decision for the
// reviewer, not silently papered over.
//
// getJS role (evidence, not assumption): getJS extracts <script
// src> URLs from a page and --complete absolutises them; subjs
// does the same job from the same pages (regex over the fetched
// page), and RunDeepJS (the scope-guarded Go client, which runs
// right after this batch) already extracts script srcs from the
// homepage and every inventoried .js endpoint. getJS adds no new
// JS source on that evidence — its only delta is a second,
// HTML-parser-based extraction engine. So it is wired as the
// FALLBACK when subjs is missing, not as a third parallel crawl:
// main.go calls RunGetJS with skip=true whenever subjs ran, and
// RunGetJS then writes a skipped summary instead of crawling.
// The 0-JS-found case needs no getJS either: RunDeepJS is the
// fallback for that. Do NOT "fix" this by running all three in
// parallel — that would triple-fetch every base for the same list.
//
// Secret safety (same rule as trufflehog): cariddi is run WITHOUT
// -e/-s/-err, so no secret-hunt output is ever produced, and no
// secret VALUE is ever stored — the parsers below keep URLs only.
// The JS URLs themselves are merged as inventory endpoints AND
// recorded in subjs.json/getjs.json so the trufflehog file list
// (which fetches bodies via the scope-guarded Go client) can
// reuse them; the JS BODIES are never fetched here.
package discovery

import (
	"bufio"
	"bytes"
	"fmt"
	"net/url"
	"os"
	"strings"

	"shikari/core"
)

// firstURLToken extracts the first http:// or https:// token on a
// line: everything from the scheme up to the first whitespace,
// with trailing punctuation/brackets stripped (cariddi prints
// annotations after a URL, e.g. "https://x/a [200]", and getJS
// output can carry a trailing comma/quote). Returns false when
// the line holds no URL at all (banners, notes, subdomains).
// The parsers below share this instead of each re-implementing
// the "find a URL in a noisy line" step.
func firstURLToken(line string) (string, bool) {
	i := strings.Index(line, "https://")
	if i < 0 {
		i = strings.Index(line, "http://")
	}
	if i < 0 {
		return "", false
	}
	tok := line[i:]
	if j := strings.IndexAny(tok, " \t\r\n"); j >= 0 {
		tok = tok[:j]
	}
	tok = strings.TrimRight(tok, "]})\"'.,;")
	if tok == "http://" || tok == "https://" {
		return "", false
	}
	return tok, true
}

// ParseCariddiLines parses cariddi plain-text crawl output: one
// crawled URL per line, plus a banner and (without -plain, which
// we deliberately do not pass — see the file header) annotation
// text after some URLs. Each line contributes its first URL
// token, if any; anything without a URL is dropped. First-seen
// order is kept, duplicates dropped — the same shape as
// ParseCrawlLines, but tolerant of trailing annotations, which
// ParseCrawlLines would keep verbatim and hand to addURL as a
// malformed URL.
func ParseCariddiLines(data []byte) ([]string, error) {
	var out []string
	seen := map[string]bool{}
	sc := bufio.NewScanner(bytes.NewReader(data))
	sc.Buffer(make([]byte, 1024*1024), 1024*1024)
	for sc.Scan() {
		line := strings.TrimSpace(sc.Text())
		if line == "" {
			continue
		}
		u, ok := firstURLToken(line)
		if !ok {
			continue
		}
		if !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	return out, sc.Err()
}

// isJSURL reports whether u points at a JavaScript file: the path
// (query string ignored) ends in .js or .mjs, case-insensitive.
// subjs/getJS only ever emit JS URLs by design, but the filter
// documents the corpus contract and drops any stray non-JS line
// instead of inventing a JS endpoint from it.
func isJSURL(u string) bool {
	parsed, err := url.Parse(u)
	if err != nil || parsed.Host == "" {
		return false
	}
	p := strings.ToLower(parsed.Path)
	return strings.HasSuffix(p, ".js") || strings.HasSuffix(p, ".mjs")
}

// ParseJSURLs parses subjs / getJS --complete output: one JS URL
// per line (getJS writes the same lines to its --output file).
// It reuses ParseCrawlLines for the line shape (trim, one "[...] "
// prefix stripped, http(s) only, deduped) and then keeps only
// the .js/.mjs URLs — the JS corpus, not the general crawl. A
// CDN-hosted JS URL is KEPT here: the scope gate is merge-time
// (addURL), not parse-time, so the summary records what the tool
// actually found and the inventory records only what is in scope.
func ParseJSURLs(data []byte) ([]string, error) {
	raw, err := ParseCrawlLines(data)
	if err != nil {
		return nil, err
	}
	var out []string
	for _, u := range raw {
		if isJSURL(u) {
			out = append(out, u)
		}
	}
	return out, nil
}

// writeHostsFile writes one in-scope base per line to a temp file
// and returns its path. The caller removes it (defer os.Remove).
// subjs and getJS both take their targets as an input FILE, and
// the file must hold bases only — s.CrawlBases() by construction,
// never inventory URLs (a JS URL fed back in as a "host" would
// make the tool fetch a script as if it were a page).
func writeHostsFile(bases []string) (string, error) {
	f, err := os.CreateTemp("", "shikari-hosts-*.txt")
	if err != nil {
		return "", err
	}
	defer f.Close()
	for _, b := range bases {
		if _, err := fmt.Fprintln(f, b); err != nil {
			_ = os.Remove(f.Name())
			return "", err
		}
	}
	return f.Name(), nil
}

// cariddiTimeoutSec (Lane Q 120, next3 90 hard): cariddi
// -intensive/JS crawl slow hai; 0.150 run stall-killed 181s
// (120+stall window), yield 50 me 49 static 1 route. 90s
// hard-capped (runToolStdinStratHard, no extension), partial
// harvest + same-host fail-fast (timeout/stalled) barkarar.
const cariddiTimeoutSec = 90

// RunCariddi runs `cariddi -intensive` once per crawl base (the
// base on stdin — cariddi reads targets from stdin only, see the
// file header) and merges the discovered URLs into the inventory.
// Missing cariddi is logged with a summary, not faked — the same
// contract as RunKatana. bases is passed in (cmdDiscover passes
// s.CrawlBases()) so tests can seed a local server directly.
func RunCariddi(s *core.Scope, bus *core.Bus, inv *Inventory, outDir string, bases []string, frags []string) ToolStatus {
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
		// phase374: -intensive widens crawl to *.target; only on an
		// explicit wildcard scope grant. Apex-only = plain crawl.
		cariddiArgs := []string{"-c", "1", "-d", "1"}
		if s.HasWildcard() {
			cariddiArgs = append([]string{"-intensive"}, cariddiArgs...)
		}
		out, st := runToolStdinStratHard(outDir, "cariddi", cariddiTimeoutSec, b+"\n", frags, cariddiArgs...)
		if st.Status == "timeout" || st.Status == "stalled" {
			timedOutHosts[baseHost(b)] = true
			notes = append(notes, "base "+b+" "+st.Status+" after "+fmt.Sprint(cariddiTimeoutSec)+"s bound (partial output kept)")
		}
		if firstSt.Tool == "" {
			firstSt = st
		}
		if !st.Found {
			writeCrawlSummary(outDir, "cariddi.json", KatanaSummary{Tool: "cariddi", Found: false, Ran: false, Note: st.Note})
			bus.Publish(core.Event{Kind: "discovery.cariddi", Summary: "cariddi not on PATH; step skipped"})
			return st
		}
		urls, err := ParseCariddiLines(out)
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
		added += mergeCrawlURLs(s, inv, "cariddi", urls)
		if added >= maxCrawlAdded {
			capped = true
		}
	}
	return finishCrawlSummary(outDir, "cariddi", "cariddi.json", bus, bases, allURLs, added, capped, notes, firstSt)
}

// RunSubjs runs `subjs -i <hosts file>` once over all crawl bases
// (one file, not one run per base — subjs is built for a host
// list) and merges the JS URLs into the inventory as endpoints.
// The same list is recorded in subjs.json for the trufflehog file
// list; the JS bodies are NOT fetched here. Missing subjs is
// logged with a summary, not faked — the same contract as
// RunKatana. bases is passed in (cmdDiscover passes
// s.CrawlBases()) so tests can seed a local server directly.
func RunSubjs(s *core.Scope, bus *core.Bus, inv *Inventory, outDir string, bases []string, frags []string) ToolStatus {
	if len(bases) == 0 {
		st := ToolStatus{Tool: "subjs", Found: false, Ran: false, Note: "no crawl bases — subjs skipped"}
		writeCrawlSummary(outDir, "subjs.json", KatanaSummary{Tool: "subjs", Found: false, Ran: false, Note: st.Note})
		bus.Publish(core.Event{Kind: "discovery.subjs", Summary: st.Note})
		return st
	}
	// phase374 B6: bases only missed JS on deep/auth pages.
	// Feed in-scope inventory URLs too (capped, deduped).
	input := append([]string{}, bases...)
	{
		seen := map[string]bool{}
		for _, b := range bases {
			seen[b] = true
		}
		if inv != nil {
			for _, ep := range inv.Endpoints {
				if len(input) >= 200 {
					break
				}
				if ep.URL == "" || seen[ep.URL] {
					continue
				}
				if u, err := url.Parse(ep.URL); err == nil && !s.HostAllowed(u.Hostname()) {
					continue
				}
				seen[ep.URL] = true
				input = append(input, ep.URL)
			}
		}
	}
	hostsFile, err := writeHostsFile(input)
	if err != nil {
		st := ToolStatus{Tool: "subjs", Found: true, Ran: false, Note: "could not write hosts file: " + err.Error()}
		writeCrawlSummary(outDir, "subjs.json", KatanaSummary{Tool: "subjs", Found: true, Ran: false, Note: st.Note})
		bus.Publish(core.Event{Kind: "discovery.subjs", Summary: st.Note})
		return st
	}
	defer os.Remove(hostsFile)
	// batch10: vendor -c defaults 10 workers, -t 15s; pin both.
	out, st := runToolStrat(outDir, "subjs", crawlTimeoutSec, frags, "-i", hostsFile, "-c", "2", "-t", "10")
	if !st.Found {
		writeCrawlSummary(outDir, "subjs.json", KatanaSummary{Tool: "subjs", Found: false, Ran: false, Note: st.Note})
		bus.Publish(core.Event{Kind: "discovery.subjs", Summary: "subjs not on PATH; step skipped"})
		return st
	}
	urls, err := ParseJSURLs(out)
	if err != nil {
		note := "parse failed: " + err.Error() + " — raw output streamed to raw/subjs.out"
		writeCrawlSummary(outDir, "subjs.json", KatanaSummary{Tool: "subjs", Found: true, Ran: true, Note: note})
		bus.Publish(core.Event{Kind: "discovery.subjs", Summary: "subjs: " + note})
		st.Ran = true
		st.Note = note
		return st
	}
	added := mergeCrawlURLs(s, inv, "subjs", urls)
	capped := added >= maxCrawlAdded
	fin := finishCrawlSummary(outDir, "subjs", "subjs.json", bus, bases, urls, added, capped, nil, st)
	fin.Funnel = honestCrawlFunnel(s, input, urls, added) // batch10: other-host JS is orphaned, not routed
	return fin
}

// RunGetJS runs `getJS --input <hosts file> --complete --output
// <file>` once over all crawl bases and merges the JS URLs from
// the --output file into the inventory as endpoints. It is the
// FALLBACK for subjs, not a parallel crawl (see the file header):
// pass skip=true when subjs already ran and RunGetJS writes a
// skipped summary and runs nothing. With skip=false it is a full
// standalone runner with the same missing-binary contract as
// RunKatana. The --output file is a temp file, read after the run
// and removed; the JS list itself lives on in getjs.json. When
// the --output file is missing or empty the run falls back to
// parsing stdout (some builds print the URLs there too) rather
// than reporting a phantom 0.
func RunGetJS(s *core.Scope, bus *core.Bus, inv *Inventory, outDir string, bases []string, skip bool, frags []string) ToolStatus {
	if skip {
		// Skipped, not failed: subjs already supplied the JS
		// corpus. Found is still resolved so the preflight
		// picture stays honest (a skipped-but-installed tool
		// is not a missing tool).
		_, found := ResolveToolPath("getJS")
		note := "skipped — subjs already supplied the JS corpus (getJS is the fallback when subjs is missing)"
		writeCrawlSummary(outDir, "getjs.json", KatanaSummary{Tool: "getJS", Found: found, Ran: false, Note: note})
		bus.Publish(core.Event{Kind: "discovery.getjs", Summary: "getJS skipped — subjs already ran"})
		return ToolStatus{Tool: "getJS", Found: found, Ran: false, Note: note}
	}
	if len(bases) == 0 {
		st := ToolStatus{Tool: "getJS", Found: false, Ran: false, Note: "no crawl bases — getJS skipped"}
		writeCrawlSummary(outDir, "getjs.json", KatanaSummary{Tool: "getJS", Found: false, Ran: false, Note: st.Note})
		bus.Publish(core.Event{Kind: "discovery.getjs", Summary: st.Note})
		return st
	}
	hostsFile, err := writeHostsFile(bases)
	if err != nil {
		st := ToolStatus{Tool: "getJS", Found: true, Ran: false, Note: "could not write hosts file: " + err.Error()}
		writeCrawlSummary(outDir, "getjs.json", KatanaSummary{Tool: "getJS", Found: true, Ran: false, Note: st.Note})
		bus.Publish(core.Event{Kind: "discovery.getjs", Summary: st.Note})
		return st
	}
	defer os.Remove(hostsFile)
	outFile, err := os.CreateTemp("", "shikari-getjs-*.txt")
	if err != nil {
		st := ToolStatus{Tool: "getJS", Found: true, Ran: false, Note: "could not create output file: " + err.Error()}
		writeCrawlSummary(outDir, "getjs.json", KatanaSummary{Tool: "getJS", Found: true, Ran: false, Note: st.Note})
		bus.Publish(core.Event{Kind: "discovery.getjs", Summary: st.Note})
		return st
	}
	outPath := outFile.Name()
	_ = outFile.Close()
	defer os.Remove(outPath)
	out, st := runToolStrat(outDir, "getJS", crawlTimeoutSec, frags, "--input", hostsFile, "--complete", "--output", outPath)
	if !st.Found {
		writeCrawlSummary(outDir, "getjs.json", KatanaSummary{Tool: "getJS", Found: false, Ran: false, Note: st.Note})
		bus.Publish(core.Event{Kind: "discovery.getjs", Summary: "getJS not on PATH; step skipped"})
		return st
	}
	// The --output file is the artifact; stdout is the fallback
	// when a build writes there instead of (or as well as) the
	// file. Either way the same parser runs — one URL per line.
	raw := out
	if data, err := os.ReadFile(outPath); err == nil && len(data) > 0 {
		raw = data
	}
	urls, err := ParseJSURLs(raw)
	if err != nil {
		note := "parse failed: " + err.Error() + " — raw output streamed to raw/getJS.out"
		writeCrawlSummary(outDir, "getjs.json", KatanaSummary{Tool: "getJS", Found: true, Ran: true, Note: note})
		bus.Publish(core.Event{Kind: "discovery.getjs", Summary: "getJS: " + note})
		st.Ran = true
		st.Note = note
		return st
	}
	added := mergeCrawlURLs(s, inv, "getJS", urls)
	capped := added >= maxCrawlAdded
	return finishCrawlSummary(outDir, "getJS", "getjs.json", bus, bases, urls, added, capped, nil, st)
}
