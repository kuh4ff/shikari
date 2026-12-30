package discovery

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"
	"time"

	"shikari/core"
)

var (
	hrefRe = regexp.MustCompile(`(?i)(?:href|src|action)\s*=\s*["']([^"']+)["']`)
	// apiRe finds quoted API path literals in a chunk: /api/ and
	// /rest/ (Juice Shop's API lives under /rest/, which the old
	// /api/-only pattern missed entirely). Quotes are single,
	// double or backtick; there is NO closing-quote anchor, so a
	// template literal `/rest/products/search?q=${q}` matches up to
	// the ${ interpolation. A path inside a longer word cannot
	// match: the /api/ or /rest/ must start right after the quote.
	apiRe = regexp.MustCompile("(?i)[\"'`](/(?:api|rest)/[A-Za-z0-9/_\\-?=&.${}:]+)")
	// apiTemplateRe finds API paths inside backtick template
	// literals: `${host}/rest/products/search?q=${v}` — the path
	// follows an interpolation, so no quote precedes it and apiRe
	// cannot see it. The match stops at the next ${ or the closing
	// backtick.
	apiTemplateRe = regexp.MustCompile("`[^`]*?\\$\\{[^}]*\\}(/(?:api|rest)/[A-Za-z0-9/_\\-?=&.${}:]+)")
	// paramRe extracts query param NAMES from a RawQuery string.
	// The (?:^|[?&]) anchor matters: RawQuery has no leading "?",
	// so without the ^ alternative the FIRST param of every URL
	// was silently dropped (found by the Wave 7 JS-param work).
	paramRe = regexp.MustCompile(`(?:^|[?&])([A-Za-z0-9_]+)=`)
)

var sitemapLocRe = regexp.MustCompile(`(?is)<loc>\s*([^<\s]+)\s*</loc>`)

// ExtractRobotsSitemapURLs pulls URLs from robots.txt and
// sitemap.xml bodies: sitemap <loc> entries (the old line scan
// only kept lines STARTING with http, so every <loc>https://...
// row was dropped), robots Sitemap:/Disallow:/Allow: paths, and
// bare http lines. Relative paths resolve against base.
func ExtractRobotsSitemapURLs(base, body string) []string {
	var out []string
	seen := map[string]bool{}
	add := func(u string) {
		u = strings.TrimSpace(u)
		if u == "" || strings.Contains(u, "*") {
			return
		}
		if !strings.HasPrefix(u, "http") {
			u = resolve(base, u)
		}
		if !seen[u] {
			seen[u] = true
			out = append(out, u)
		}
	}
	for _, m := range sitemapLocRe.FindAllStringSubmatch(body, -1) {
		add(m[1])
	}
	for _, line := range strings.Split(body, "\n") {
		line = strings.TrimSpace(line)
		lower := strings.ToLower(line)
		switch {
		case strings.HasPrefix(line, "http"):
			add(line)
		case strings.HasPrefix(lower, "sitemap:"):
			add(strings.TrimSpace(line[len("sitemap:"):]))
		case strings.HasPrefix(lower, "disallow:"):
			add(strings.TrimSpace(line[len("disallow:"):]))
		case strings.HasPrefix(lower, "allow:"):
			add(strings.TrimSpace(line[len("allow:"):]))
		}
	}
	return out
}

// RunEndpoints fetches the in-scope homepage (and robots.txt /
// sitemap.xml when present) through the Scope Guard and extracts links
// and /api/ strings into inventory.json. This is a real, safe,
// read-only crawl of the user's own site — no other host is fetched.
func RunEndpoints(c *core.Client, s *core.Scope, bus *core.Bus, outDir string) (Inventory, error) {
	inv := Inventory{Target: s.Target}
	seen := map[string]int{} // "METHOD path" -> index into inv.Endpoints
	add := func(method, rawURL, source string) {
		u, err := url.Parse(rawURL)
		if err != nil || u.Host == "" {
			return
		}
		if !s.HostAllowed(u.Hostname()) {
			return
		}
		key := endpointOrigin(rawURL) + " " + method + " " + u.Path // wave9 host-aware + NEXT125 origin-aware dedup
		var params []string
		for _, m := range paramRe.FindAllStringSubmatch(u.RawQuery, -1) {
			params = append(params, m[1])
		}
		if idx, ok := seen[key]; ok {
			inv.Endpoints[idx].Params = MergeParams(inv.Endpoints[idx].Params, params)
			inv.Endpoints[idx].Sources = mergeStrs(inv.Endpoints[idx].Sources, source)
			return
		}
		fullURL := u.Scheme + "://" + u.Host + u.Path
		if u.RawQuery != "" {
			fullURL += "?" + u.RawQuery
		}
		seen[key] = len(inv.Endpoints)
		proto := DetectProtocol(u.Path, "")
		inv.Endpoints = append(inv.Endpoints, Endpoint{
			Subdomain: u.Hostname(), Method: method, Path: u.Path,
			URL: fullURL, Params: params,
			Auth: false, Source: source, Sources: []string{source}, FirstSeen: "phase0",
			Protocol: proto, Kind: EndpointKind(u.Path, proto),
		})
	}
	// attachForms records forms found on a page onto its endpoint row.
	attachForms := func(rawURL string, forms []Form) {
		u, err := url.Parse(rawURL)
		if err != nil || u.Host == "" || len(forms) == 0 {
			return
		}
		if idx, ok := seen[endpointOrigin(rawURL)+" GET "+u.Path]; ok {
			inv.Endpoints[idx].Forms = append(inv.Endpoints[idx].Forms, forms...)
		}
	}

	for _, b := range s.CrawlBases() {
		base := strings.TrimSuffix(b, "/") + "/"
		// GetFull, not Get: a modern homepage exceeds the
		// 64 KiB evidence cap and link/script extraction past
		// the cut was silently lost (surface collapse class,
		// same truncation h16 fixed for JS chunks).
		res, err := c.GetFull(base)
		if err != nil {
			bus.Publish(core.Event{Kind: "discovery.endpoints",
				Summary: "homepage fetch failed: " + core.Redact(err.Error())})
		} else {
			if res.Status != 200 || core.IsBlocked(res) {
				// Named degraded seed: links below come from a
				// non-200/blocked page, never a silent thin crawl.
				bus.Publish(core.Event{Kind: "discovery.endpoints",
					Summary: fmt.Sprintf("homepage %s status %d blocked=%v truncated=%v: seed surface degraded, links extracted from this response only", base, res.Status, core.IsBlocked(res), res.Truncated)})
			}
			add("GET", base, "crawl-homepage")
			attachForms(base, ExtractForms(res.Body))
			for _, m := range hrefRe.FindAllStringSubmatch(res.Body, -1) {
				add("GET", resolve(base, m[1]), "crawl-link")
			}
			for _, m := range apiRe.FindAllStringSubmatch(res.Body, -1) {
				add("GET", strings.TrimSuffix(base, "/")+m[1], "js-api-string")
			}
		}
		for _, extra := range []string{"robots.txt", "sitemap.xml"} {
			if r, err := c.GetFull(base + extra); err == nil && r.Status == 200 {
				// The file itself is a real endpoint: record it, not
				// just the links inside it (plan/50 — robots.txt was
				// fetched 200 on kuashal.tech but never inventoried).
				add("GET", base+extra, extra)
				for _, m := range hrefRe.FindAllStringSubmatch(r.Body, -1) {
					add("GET", resolve(base, m[1]), extra)
				}
				for _, u := range ExtractRobotsSitemapURLs(base, r.Body) {
					add("GET", u, extra)
				}
			}
		}
	}
	bus.Publish(core.Event{Kind: "discovery.endpoints",
		Summary: fmt.Sprintf("endpoints: %d unique in inventory", len(inv.Endpoints))})
	// Final-test F2: never clobber a good inventory with an empty
	// one. A manual `discover` inside a twin dir probes
	// https://127.0.0.1:443 (the twin serves on its own port), finds
	// 0 endpoints, and used to overwrite the seeded inventory.json
	// with []. cmdDiscover still fails loudly on 0 endpoints via
	// the empty-inventory self-heal — the previous file simply stays.
	if len(inv.Endpoints) > 0 {
		// Lane B: this is the SEED inventory (before crawl/JS
		// merges); stage+generation say so on disk.
		written, err := WriteInventoryGen(outDir, inv, "seed")
		if err != nil {
			return inv, err
		}
		inv = written
	} else {
		fmt.Println("discover: 0 endpoints found — keeping previous inventory.json (if any)")
	}
	return inv, nil
}

var (
	scriptRe = regexp.MustCompile(`(?i)<script[^>]+src\s*=\s*["']([^"']+)["']`)
	// fetchRe finds fetch/axios/Angular-HttpClient call sites with
	// a string-literal URL: fetch("..."), axios.get("..."),
	// this.http.get('...') — Angular services call the API through
	// HttpClient, which the old fetch/axios-only pattern missed.
	// Backtick template literals count too (the literal path part
	// is captured; ${...} slots are cut by the caller). Double
	// quotes, not backticks, delimit the pattern: the character
	// class itself contains a backtick, which would end a raw
	// string literal.
	fetchRe = regexp.MustCompile("(?i)(?:fetch|(?:axios|http)\\.(?:get|post|put|patch|delete))\\s*\\(\\s*[\"'`]([^\"'`]+)[\"'`]")
)

// KatanaSummary is the persisted proof that a katana run happened
// (plan/23 §4.2 + plan/26 §2). Before this, katana's run left no
// artifact — no katana.out, no source:katana endpoint, no bus event
// on disk — so it was UNVERIFIED. The summary is written to
// <outDir>/katana.json in every case: tool missing, parse failure,
// or success. URLs stored are capped at 500 (file stays readable);
// URLsCrawled is the true count.
type KatanaSummary struct {
	Tool           string   `json:"tool"`
	Found          bool     `json:"found"`
	Ran            bool     `json:"ran"`
	Note           string   `json:"note"`
	URLsCrawled    int      `json:"urls_crawled"`
	EndpointsAdded int      `json:"endpoints_added"`
	URLs           []string `json:"urls,omitempty"`
	URLsCapped     bool     `json:"urls_capped"`
	Generated      string   `json:"generated"`
}

func writeKatanaSummary(outDir string, s KatanaSummary) {
	if s.Generated == "" {
		s.Generated = time.Now().UTC().Format(time.RFC3339)
	}
	if !s.Ran && s.Tool != "" {
		core.RecordToolSkipClassified(s.Tool, s.Note)
	}
	_ = WriteJSON(outDir, "katana.json", s)
}

// RunKatana runs katana -jsonl when present and adds crawled URLs to
// the inventory. Missing katana is logged, not faked. The run is
// always recorded in <outDir>/katana.json (see KatanaSummary).
// It returns the tool status so cmdDiscover can count katana in
// coverage (plan/50: it used to run but never counted).
// RunKatana runs katana -jsonl when present and adds crawled URLs to
// the inventory. Missing katana is logged, not faked. The run is
// always recorded in <outDir>/katana.json (see KatanaSummary).
// It returns the tool status so cmdDiscover can count katana in
// coverage (plan/50: it used to run but never counted).
// Plan/90: katana runs once per crawl base (s.CrawlBases()) — a
// custom-port target is crawled on its own port, not on 443.
// The summary is written once for all bases, with the totals;
// with several bases the raw file holds only the last base's
// stream, and the merged URLs live in katana.json.
// KatanaArgs builds the pinned katana argv (batch08): -rl is
// the global budget (vendor default 150/s), -c 2/-p 1 (defaults
// 10/10), -duc, -timeout 5, -retry 0, -fs fqdn (vendor rdn
// crawls the whole registrable domain from one base; every live
// base is crawled separately, so fqdn is the honest scope),
// -or/-ob omit raw request/response + body from JSONL (the
// 887 MB raw-output incident), -mdp caps pages per domain.
func KatanaArgs(base string, budget int) []string {
	if budget <= 0 {
		budget = 5
	}
	return []string{"-u", base, "-jsonl", "-silent", "-d", "3", "-jc",
		"-rl", fmt.Sprint(budget), "-c", "2", "-p", "1", "-duc",
		"-timeout", "5", "-retry", "0", "-fs", "fqdn", "-or", "-ob",
		"-mdp", "500"}
}

func RunKatana(c *core.Client, s *core.Scope, bus *core.Bus, inv *Inventory, outDir string, frags []string) ToolStatus {
	_ = c
	bases := CanonicalCrawlBases(s.CrawlBases())
	var allURLs []string
	seen := map[string]bool{}
	added := 0
	var firstSt ToolStatus
	var notes []string
	// Lane C: per-base timeout is a share of one aggregate
	// katana budget, not 300s x N bases sequential (tail hosts
	// starved behind apex timeouts). Bases arrive priority
	// ordered; every live in-scope base still gets a run.
	perBaseTimeout := 300
	if len(bases) > 1 {
		perBaseTimeout = 900 / len(bases)
		if perBaseTimeout < 60 {
			perBaseTimeout = 60
		}
		if perBaseTimeout > 300 {
			perBaseTimeout = 300
		}
	}
	baseCounts := map[string]int{}
	timedOutHosts := map[string]bool{}
	totalStdout := 0
	var totalDuration int64
	for _, b := range bases {
		if timedOutHosts[baseHost(b)] {
			notes = append(notes, "base "+b+" skipped: same host already timed out (fail-fast, partial output kept)")
			continue
		}
		out, st := runToolStrat(outDir, "katana", perBaseTimeout, frags, KatanaArgs(b, SubprocessRate(s))...)
		if st.Status == "timeout" {
			timedOutHosts[baseHost(b)] = true
			notes = append(notes, "base "+b+" timed out (partial output kept)")
		}
		if firstSt.Tool == "" {
			firstSt = st
		}
		totalStdout += st.StdoutBytes
		totalDuration += st.DurationMS
		if !st.Found {
			writeKatanaSummary(outDir, KatanaSummary{Tool: "katana", Found: false, Ran: false, Note: st.Note})
			bus.Publish(core.Event{Kind: "discovery.katana", Summary: "katana not on PATH; step skipped"})
			return st
		}
		recs, err := ParseKatanaRecords(out)
		var urls []string
		for _, rc := range recs {
			urls = append(urls, rc.URL)
		}
		if err != nil {
			// Raw output was already streamed to
			// <outDir>/raw/katana.out while the tool ran.
			notes = append(notes, "base "+b+": parse failed: "+err.Error())
			continue
		}
		baseCounts[b] = len(recs)
		for _, rc := range recs {
			u := rc.URL
			if seen[rc.Method+" "+u] {
				continue
			}
			seen[rc.Method+" "+u] = true
			allURLs = append(allURLs, u)
			if addURL(inv, s, rc.Method, u, "katana") {
				added++
			}
		}
	}
	stored := allURLs
	capped := false
	if len(stored) > 500 {
		stored = stored[:500]
		capped = true
	}
	note := firstSt.Note
	if len(bases) > 1 {
		parts := make([]string, 0, len(bases))
		for _, b := range bases {
			parts = append(parts, fmt.Sprintf("%s=%d", b, baseCounts[b]))
		}
		note += fmt.Sprintf(" [per-base URLs across %d live in-scope base(s), priority order, %ds/base: %s]",
			len(bases), perBaseTimeout, strings.Join(parts, " "))
	}
	if len(allURLs) == 0 && len(notes) == 0 {
		// Empty crawl is a real result, not a silent skip: the
		// (empty) raw stdout was already streamed to
		// <outDir>/raw/katana.out, so the 0-URL outcome stays
		// auditable.
		note = "ran OK, 0 URLs crawled"
		if len(bases) > 1 {
			note += fmt.Sprintf(" across %d bases", len(bases))
		}
		note += " — raw stdout streamed to raw/katana.out (JS-heavy/protected target; deep-JS + deep-pages are the working discovery path)"
	} else if len(notes) > 0 {
		note = strings.Join(notes, "; ")
		if len(allURLs) > 0 {
			note = fmt.Sprintf("ran OK, %d URLs crawled; %s", len(allURLs), note)
		} else {
			note += " — raw output streamed to raw/katana.out"
		}
	}
	writeKatanaSummary(outDir, KatanaSummary{Tool: "katana", Found: true, Ran: true, Note: note,
		URLsCrawled: len(allURLs), EndpointsAdded: added, URLs: stored, URLsCapped: capped})
	bus.Publish(core.Event{Kind: "discovery.katana",
		Summary: fmt.Sprintf("katana: %d crawled URLs, %d new endpoints", len(allURLs), added)})
	firstSt.Ran = true
	firstSt.Note = note
	// Lane H1 P6: stamp the proof this runner actually has.
	// Katana parsed len(allURLs) records and merged `added`
	// endpoints, raw stdout streamed to raw/katana.out -- but
	// the returned status carried none of it, so the strategy
	// funnel recorded degraded empty-unproven
	// raw-not-saved/parser-not-run over a 526KB productive
	// crawl. Aggregate channel bytes across bases too.
	if totalStdout > firstSt.StdoutBytes {
		firstSt.StdoutBytes = totalStdout
	}
	if totalDuration > firstSt.DurationMS {
		firstSt.DurationMS = totalDuration
	}
	firstSt.RawSaved = true
	firstSt.RawPath = "discovery/raw/katana.out"
	firstSt = RefineParsed(firstSt, len(allURLs), added)
	return firstSt
}

// RunDeepJS fetches same-host JS chunks (from the homepage and from
// inventory .js endpoints) and extracts API strings — Bundle Miner
// step 1 (H02). Only same-host JS is fetched, through the Scope Guard.
func RunDeepJS(c *core.Client, s *core.Scope, bus *core.Bus, inv *Inventory) {
	jsURLs := map[string]bool{}
	for _, ep := range inv.Endpoints {
		if strings.HasSuffix(strings.ToLower(ep.Path), ".js") {
			jsURLs[ep.URL] = true
		}
	}
	for _, b := range s.CrawlBases() {
		home := strings.TrimSuffix(b, "/") + "/"
		if res, err := c.GetFull(home); err == nil {
			for _, m := range scriptRe.FindAllStringSubmatch(res.Body, -1) {
				u := resolve(home, m[1])
				if isJSURL(u) {
					jsURLs[u] = true
				}
			}
		}
	}
	added := 0
	fetched, fetchFailed := 0, 0
	routeCands := map[string]bool{}
	for u := range jsURLs {
		// GetFull, not Get: chunks are fetched whole (4 MiB) so API
		// and param extraction is not cut at the 64 KiB evidence cap
		// (same truncation class h16 fixed in Wave 6).
		res, err := c.GetFull(u)
		if err != nil || res.Status != 200 {
			fetchFailed++
			continue
		}
		fetched++
		// NEXT144 SDL ingestion: pehle se fetched bundle
		// body par offline parse, naya request 0, approve
		// 0. Source graphql-sdl named rehta hai.
		beforeSDL := len(inv.Endpoints)
		if _, sdlNotes := IngestGraphQLSDL(inv, s, res.Body); len(sdlNotes) > 0 && bus != nil {
			for _, n := range sdlNotes {
				bus.Publish(core.Event{Kind: "discovery.graphql-sdl", Summary: n})
			}
		}
		if len(inv.Endpoints) > beforeSDL {
			added += len(inv.Endpoints) - beforeSDL
		}
		for _, apiURL := range ExtractJSAPIs(res.Body, u) {
			if addURL(inv, s, "GET", apiURL, "js-chunk") {
				added++
			}
		}
		// App-route candidates (plan/50): quoted page paths in
		// the chunk — collected here, verified live below.
		for _, p := range ExtractJSRoutes(res.Body) {
			routeCands[p] = true
		}
		// JS param discovery (Wave 7): query params the app's own
		// code reads or calls with. Only param NAMES are recorded.
		for _, jp := range ExtractJSParams(res.Body) {
			if jp.URL == "" {
				AttachPageParam(inv, jp.Param)
				continue
			}
			before := len(inv.Endpoints)
			AttachJSParam(inv, s, u, jp.URL, jp.Param)
			if len(inv.Endpoints) > before {
				added++
			}
		}
		// API route discovery (Wave 8, plan/25): axios/fetch call
		// sites in the same chunk, with JSON body field names as
		// injectable points. The base is resolved from the chunk's
		// own baseURL literal; routes on out-of-scope hosts are
		// still recorded (Scope Guard refuses every request to
		// them, and the POST prober skips them with a reason).
		base := ExtractAPIBase(res.Body)
		if base == "" {
			// No axios baseURL / /api/v1 literal in this chunk
			// (an Angular app whose API is same-origin, e.g.
			// Juice Shop: environment.host + '/api/...'). The
			// chunk's own origin is the API base — without it
			// every route ExtractAPIRoutes found is dropped by
			// AttachAPIRoute's empty-base guard.
			if cu, err := url.Parse(u); err == nil && cu.Host != "" {
				base = cu.Scheme + "://" + cu.Host
			}
		}
		for _, route := range ExtractAPIRoutes(res.Body) {
			before := len(inv.Endpoints)
			AttachAPIRoute(inv, base, route)
			if len(inv.Endpoints) > before {
				added++
			}
		}
		for _, ws := range ExtractWSRoutes(res.Body) {
			before := len(inv.Endpoints)
			AttachWSRoute(inv, base, ws)
			if len(inv.Endpoints) > before {
				added++
			}
		}
	}
	// App-route verification (plan/50): a quoted "/login" in a
	// chunk is a CANDIDATE, not a route — SDK chunks also carry
	// "/v1/projects", "/a/b" and other non-routes. Each candidate
	// is verified with a real same-host GET (rate-limited, Scope
	// Guard, redirects followed exactly like the homepage fetch)
	// and enters the inventory only on HTTP 200. Rejected
	// candidates are counted, never added, never probed again.
	routesOK, routesBad := verifyJSRoutes(c, s, inv, routeCands)
	added += routesOK
	bus.Publish(core.Event{Kind: "discovery.js",
		Summary: fmt.Sprintf("js chunks: %d fetched, %d fetch-failed/non-200, %d new endpoints; js routes: %d verified live (200), %d rejected (non-200)",
			fetched, fetchFailed, added, routesOK, routesBad)})
}

// verifyJSRoutes GETs each candidate route path and adds the ones
// that answer 200. Candidates already in the inventory are skipped
// without a request. Sorted order keeps the run deterministic and
// the log readable.
func verifyJSRoutes(c *core.Client, s *core.Scope, inv *Inventory, cands map[string]bool) (verified, rejected int) {
	paths := make([]string, 0, len(cands))
	for p := range cands {
		paths = append(paths, p)
	}
	sort.Strings(paths)
	for _, p := range paths {
		known := false
		for _, ep := range inv.Endpoints {
			if ep.Method == "GET" && ep.Path == p {
				known = true
				break
			}
		}
		if known {
			continue
		}
		hit := false
		for _, b := range s.CrawlBases() {
			u := strings.TrimSuffix(b, "/") + p
			res, err := c.Get(u)
			if err != nil || res.Status != 200 {
				continue
			}
			hit = true
			if addURL(inv, s, "GET", u, "js-route") {
				verified++
			}
			break
		}
		if !hit {
			rejected++
			continue
		}
	}
	return verified, rejected
}

// addURL adds a URL to the inventory if in scope and new. Returns true
// when added. When the path already exists, new query param names are
// merged into the existing row instead of dropping the variant.
// The scope check lives here once: every discovery add-path (crawl
// links, katana, JS chunks, JS routes, deep pages, OpenAPI) funnels
// through addURL, so an out-of-scope absolute URL from a crawled
// page — e.g. the https://fonts.googleapis.com stylesheet link a
// deep-page fetch extracted on Juice Shop — is dropped here instead
// of inventoried (and later handed to external tools).
// endpointOrigin is scheme://host:port lowercased (NEXT125):
// dedup identity must include origin -- https://host:9443/ is a
// different surface from http://host:8080/, and folding them
// erased the TLS surface from inventory (TLS tools starved).
func endpointOrigin(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return ""
	}
	return strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host)
}

func addURL(inv *Inventory, s *core.Scope, method, rawURL, source string) bool {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return false
	}
	if !s.HostAllowed(u.Hostname()) {
		return false
	}
	// Distinct-path dedup: "" and "/" are the same apex page
	// (0.160 inventory counted both: 4 rows, 3 distinct
	// paths). Trailing-colon artefact paths fold too.
	if u.Path == "" {
		u.Path = "/"
	}
	u.Path = strings.TrimSuffix(u.Path, ":")
	var params []string
	for _, m := range paramRe.FindAllStringSubmatch(u.RawQuery, -1) {
		params = append(params, m[1])
	}
	for i := range inv.Endpoints {
		if endpointHost(inv.Endpoints[i]) == strings.ToLower(u.Hostname()) && endpointOrigin(inv.Endpoints[i].URL) == endpointOrigin(rawURL) && inv.Endpoints[i].Method == method && (inv.Endpoints[i].Path == u.Path || (inv.Endpoints[i].Path == "" && u.Path == "/")) {
			inv.Endpoints[i].Params = MergeParams(inv.Endpoints[i].Params, params)
			inv.Endpoints[i].Sources = mergeStrs(inv.Endpoints[i].Sources, source)
			return false
		}
	}
	fullURL := u.Scheme + "://" + u.Host + u.Path
	if u.RawQuery != "" {
		fullURL += "?" + u.RawQuery
	}
	proto := DetectProtocol(u.Path, "")
	inv.Endpoints = append(inv.Endpoints, Endpoint{
		Subdomain: u.Hostname(), Method: method, Path: u.Path,
		URL: fullURL, Params: params,
		Auth: false, Source: source, Sources: []string{source}, FirstSeen: "wave1-deep",
		Protocol: proto, Kind: EndpointKind(u.Path, proto),
	})
	return true
}

var pageExtRe = regexp.MustCompile(`(?i)\.(js|css|json|xml|txt|png|jpg|jpeg|gif|svg|ico|webp|woff2?|ttf|map|mp4|webm)$`)

// RunDeepPages fetches the inventory's HTML pages (depth 1, cap 20)
// and extracts their links and forms into the inventory. This is what
// makes payload probing real: query params and GET-form inputs are the
// injectable points, and the shallow crawl finds none of them.
// Pages are fetched with GetFull (4 MiB) so link/form extraction is
// not cut at the 64 KiB evidence cap. POST forms are recorded, never
// probed. Only same-host, in-scope GETs, through the Scope Guard.
func RunDeepPages(c *core.Client, s *core.Scope, bus *core.Bus, inv *Inventory) {
	RunDeepPagesOpts(c, s, bus, inv, core.RunOptions{})
}

// RunDeepPagesOpts is RunDeepPages with a plumbed-through
// run-options value (cred-lane Batch 6): aggressive mode removes
// the 20-page cap (maxPages <= 0 means unbounded within scope —
// crawl depth and JS-chunk following unbounded within scope,
// DESIGN.md §4.1). The Scope Guard still applies to every fetch.
func RunDeepPagesOpts(c *core.Client, s *core.Scope, bus *core.Bus, inv *Inventory, opts core.RunOptions) {
	pages := 0
	fetchFailed := 0
	links, forms := 0, 0
	maxPages := opts.DeepPagesMax()
	// Lane C fair selection: round-robin per origin (host:port)
	// so the page cap covers every live in-scope host before
	// any host gets depth; first-come order was apex-first and
	// starved subdomains. Indices stay valid: inventory only
	// appends during the fetch loop.
	order := fairPageOrder(inv.Endpoints)
	for _, i := range order {
		if maxPages > 0 && pages >= maxPages {
			break
		}
		ep := inv.Endpoints[i]
		if ep.Method != "GET" || pageExtRe.MatchString(ep.Path) {
			continue
		}
		res, err := c.GetFull(ep.URL)
		if err != nil || res.Status != 200 {
			fetchFailed++
			continue
		}
		pages++
		// Effective base for this page's relative refs: a <base
		// href> wins (browser semantics — an SPA served at /about
		// links its assets from the site root), else the page URL
		// itself, resolved per RFC 3986 (see resolve).
		effBase := pageBase(res.Body, ep.URL)
		for _, m := range hrefRe.FindAllStringSubmatch(res.Body, -1) {
			if addURL(inv, s, "GET", resolve(effBase, m[1]), "deep-page") {
				links++
			}
		}
		found := ExtractForms(res.Body)
		if len(found) > 0 {
			inv.Endpoints[i].Forms = append(inv.Endpoints[i].Forms, found...)
			forms += len(found)
		}
	}
	points := 0
	for _, ep := range inv.Endpoints {
		points += InjectablePoints(ep)
	}
	bus.Publish(core.Event{Kind: "discovery.deep-pages",
		Summary: fmt.Sprintf("deep pages: %d fetched, %d fetch-failed/non-200, %d new links, %d forms, %d GET injectable points", pages, fetchFailed, links, forms, points)})
}

// resolve joins a base page URL and a link reference the way a
// browser does (RFC 3986 ResolveReference): a relative ref replaces
// the base's last path segment, an absolute path is host-rooted, and
// an absolute URL (or scheme-relative //host/path) passes through
// with the base's scheme. The old hand-rolled join appended the ref
// to the base verbatim, so a page at /10 linking to the relative
// asset "main.js" produced the malformed row "/10main.js" — 114
// such rows in the Juice Shop discover inventory (route and asset
// concatenated with no slash). Exactly one slash is guaranteed by
// construction: the merged path is built from the base's directory,
// never by string concatenation.
func resolve(base, ref string) string {
	if ref == "" {
		return base
	}
	bu, err := url.Parse(base)
	if err != nil {
		return slashJoin(base, ref)
	}
	ru, err := url.Parse(ref)
	if err != nil {
		return slashJoin(base, ref)
	}
	return bu.ResolveReference(ru).String()
}

// slashJoin is the fallback for unparseable inputs: base and ref
// joined with exactly one slash between them.
func slashJoin(base, ref string) string {
	return strings.TrimSuffix(base, "/") + "/" + strings.TrimPrefix(ref, "/")
}

var baseHrefRe = regexp.MustCompile(`(?i)<base[^>]+href\s*=\s*["']([^"']+)["']`)

// pageBase returns the effective base URL for resolving a page's
// relative links: the <base href> when the page declares one,
// else the page URL itself.
func pageBase(body, pageURL string) string {
	if m := baseHrefRe.FindStringSubmatch(body); m != nil {
		return resolve(pageURL, m[1])
	}
	return pageURL
}

// fairPageOrder returns endpoint indices round-robin per origin
// (hostname:port), origins in first-appearance order (callers
// pass priority-interleaved inventory, so first appearance is
// priority order). Non-page rows keep their slot in the order;
// the fetch loop still skips them.
func fairPageOrder(eps []Endpoint) []int {
	byOrigin := map[string][]int{}
	var origins []string
	for i, ep := range eps {
		origin := endpointHost(ep)
		if u, err := url.Parse(ep.URL); err == nil && u.Host != "" {
			origin = strings.ToLower(u.Host)
		}
		if _, ok := byOrigin[origin]; !ok {
			origins = append(origins, origin)
		}
		byOrigin[origin] = append(byOrigin[origin], i)
	}
	out := make([]int, 0, len(eps))
	for round := 0; len(out) < len(eps); round++ {
		progressed := false
		for _, origin := range origins {
			if round < len(byOrigin[origin]) {
				out = append(out, byOrigin[origin][round])
				progressed = true
			}
		}
		if !progressed {
			break
		}
	}
	return out
}
