package spec

import (
	"fmt"
	"net/url"
	"sort"
	"strings"
	"sync"

	"shikari/core"
	"shikari/core/events"
	"shikari/discovery"
)

// Batch15 shared helpers (P177-P188). The JS/HTML hunters in this
// batch all shared three defects: map iteration over JSChunks made
// candidate order (and which chunks survived a cap) nondeterministic,
// FirstEndpoints(n) starved real pages behind static/POST rows, and
// candidate URLs/proofs carried inventory query values (SAML
// assertions, codes, keys) verbatim.

// InScopeURL reports whether rawURL's host is in scope. A nil scope
// keeps the legacy behaviour (allowed); an unparseable URL with a
// scope is out.
func InScopeURL(scope *core.Scope, rawURL string) bool {
	if scope == nil {
		return true
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" {
		return false
	}
	return scope.HostAllowed(u.Hostname())
}

// HasPathSegment reports whether any slash segment equals a
// wanted word. Slash-only (extension stripped): hyphens do NOT
// split, so /graphql-docs and /blog/saml-guide are documentation
// slugs, not surfaces. (spec.PathSegments from Batch12 splits
// hyphens too, which is wrong for these hunters.)
func HasPathSegment(path string, wants ...string) bool {
	for _, seg := range strings.Split(strings.ToLower(path), "/") {
		if seg == "" {
			continue
		}
		if i := strings.Index(seg, "."); i > 0 {
			seg = seg[:i]
		}
		for _, w := range wants {
			if seg == w {
				return true
			}
		}
	}
	return false
}

func chunkRank(path string) int {
	p := strings.ToLower(path)
	for _, vendor := range []string{"vendor", "jquery", "react", "angular", "vue", "polyfill", "runtime", "webpack", "turbopack"} {
		if strings.Contains(p, vendor) {
			return 2
		}
	}
	for _, app := range []string{"app", "main", "index", "bundle", "chunk"} {
		if strings.Contains(p, app) {
			return 0
		}
	}
	return 1
}

// JSChunksRanked is JSChunks with app-code-first selection: the old
// first-N-in-inventory-order selection let vendor/runtime bundles
// consume the whole budget while the app chunk (where keys, sinks
// and params live) was never fetched. Selection is deduped by
// stripped URL, scope-filtered before fetch, and the returned map
// must be iterated via SortedChunkURLs for deterministic output.
// Skips name out-of-scope rows, fetch failures and budget
// truncation; skipped rows never consume the budget.
func JSChunksRanked(c *core.Client, inv discovery.Inventory, scope *core.Scope, maxChunks int) (map[string]string, []string) {
	type row struct {
		ep   discovery.Endpoint
		rank int
		idx  int
	}
	var rows []row
	var skips []string
	seen := map[string]bool{}
	oos := 0
	for i, ep := range inv.Endpoints {
		if !strings.HasSuffix(strings.ToLower(ep.Path), ".js") && ep.Source != "browse-js" {
			continue
		}
		key := strings.ToLower(StripQueryFrag(ep.URL))
		if ep.URL == "" || seen[key] {
			continue
		}
		seen[key] = true
		if !InScopeURL(scope, ep.URL) {
			oos++
			continue
		}
		rows = append(rows, row{ep, chunkRank(ep.Path), i})
	}
	sort.SliceStable(rows, func(a, b int) bool {
		if rows[a].rank != rows[b].rank {
			return rows[a].rank < rows[b].rank
		}
		return rows[a].idx < rows[b].idx
	})
	out := map[string]string{}
	failed := 0
	for _, r := range rows {
		if len(out) >= maxChunks {
			break
		}
		// laneN6: shared fetch cache - 9 hunters asked for the
		// same first 8 chunks 9 times while 174 chunks were
		// never fetched. One chunk body is fetched once per
		// process; the cap now bounds distinct coverage.
		if body, ok := jsChunkCacheGet(r.ep.URL); ok {
			out[r.ep.URL] = body
			continue
		}
		res, err := c.GetFull(r.ep.URL)
		if err != nil || res == nil {
			failed++
			continue
		}
		jsChunkCachePut(r.ep.URL, res.Body)
		out[r.ep.URL] = res.Body
	}
	if oos > 0 {
		skips = append(skips, fmt.Sprintf("js chunks: %d out-of-scope chunk(s) not fetched", oos))
	}
	if failed > 0 {
		skips = append(skips, fmt.Sprintf("js chunks: %d chunk fetch(es) failed", failed))
	}
	if len(rows) > maxChunks {
		skips = append(skips, fmt.Sprintf("js chunks: %d in-scope chunks, budget capped at %d (app-code first)", len(rows), maxChunks))
		// Lane D caps ledger: exact sampled (fetched) count,
		// e.g. 8 of 196 - structured, not only a skip string.
		events.RecordCap("js-chunks", maxChunks, len(rows), len(out), "js chunk budget capped, app-code first")
	}
	if len(rows) == 0 && oos == 0 {
		skips = append(skips, "js chunks: no JS chunk in inventory (no-surface)")
	}
	return out, skips
}

// PageEndpoints returns up to limit GET page endpoints from the
// WHOLE inventory (route kind, not static/API assets), deduped by
// stripped URL and scope-filtered, plus the eligible total and the
// out-of-scope count so truncation/exclusion is named. It replaces
// FirstEndpoints(n), which starved pages behind whatever static or
// POST rows happened to be first.
func PageEndpoints(inv discovery.Inventory, scope *core.Scope, limit int) (pages []discovery.Endpoint, eligible, oos int) {
	seen := map[string]bool{}
	for _, ep := range inv.Endpoints {
		if ep.URL == "" {
			continue
		}
		if ep.Method != "" && !strings.EqualFold(ep.Method, "GET") {
			continue
		}
		kind := ep.Kind
		if kind == "" {
			kind = discovery.EndpointKind(ep.Path, ep.Protocol)
		}
		if kind == "static" {
			continue
		}
		key := strings.ToLower(StripQueryFrag(ep.URL))
		if seen[key] {
			continue
		}
		seen[key] = true
		if !InScopeURL(scope, ep.URL) {
			oos++
			continue
		}
		eligible++
		if limit <= 0 || len(pages) < limit {
			pages = append(pages, ep)
		}
	}
	return pages, eligible, oos
}

// CapNote is the standard truncation skip: caps are named, never
// silent.
func CapNote(id string, total, shown int) string {
	// Lane D caps ledger: structured record beside the note.
	events.RecordCap(id, shown, total, shown, "notes capped")
	return fmt.Sprintf("%s: %d distinct surface(s), notes capped at %d", id, total, shown)
}

// laneN6 shared JS chunk fetch cache (process-wide).
var jsChunkCache = struct {
	sync.Mutex
	m map[string]string
}{m: map[string]string{}}

func jsChunkCacheGet(u string) (string, bool) {
	jsChunkCache.Lock()
	defer jsChunkCache.Unlock()
	b, ok := jsChunkCache.m[u]
	return b, ok
}

func jsChunkCachePut(u, body string) {
	jsChunkCache.Lock()
	defer jsChunkCache.Unlock()
	jsChunkCache.m[u] = body
}
