// Package domclobbering implements BC12: named elements (id/name)
// shadowing window properties used by scripts. Static surface
// only — an attacker still needs HTML injection to plant the
// element; that is never claimed here.
package domclobbering

import (
	"fmt"
	"regexp"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

type Hunter struct{}

func (Hunter) Meta() spec.Entry {
	return spec.Entry{ID: "BC12", Slug: "dom-clobbering", Name: "DOM Clobbering",
		CWE: "CWE-79", Ceiling: "Low", Mode: "probe",
		Summary: "Static JS analysis: named elements (id/name) shadowing window properties used by scripts."}
}

var (
	windowPropRe = regexp.MustCompile(`\bwindow\.([A-Za-z_$][A-Za-z0-9_$]*)`)
	// Attribute-shaped id/name only: the old \bid also matched
	// data-id= and JSON "id":"x" shapes.
	idAttrRe   = regexp.MustCompile(`(?i)[\s<]id\s*=\s*["']([^"'\s>]+)["']`)
	nameAttrRe = regexp.MustCompile(`(?i)[\s<]name\s*=\s*["']([^"'\s>]+)["']`)
)

// Own (non-shadowable) window properties a named element cannot
// override via named access.
var nonShadowable = map[string]bool{
	"location": true, "document": true, "window": true, "self": true,
	"top": true, "parent": true, "navigator": true, "history": true,
	"screen": true, "frames": true, "localStorage": true,
	"sessionStorage": true, "console": true, "event": true,
	"name": true, "status": true, "closed": true, "length": true,
	"origin": true, "isSecureContext": true, "crossOriginIsolated": true,
	"devicePixelRatio": true, "innerWidth": true, "innerHeight": true,
	"outerWidth": true, "outerHeight": true, "opener": true,
	"crypto": true, "performance": true, "customElements": true,
}

func findClobberPaths(chunk string) []string {
	named := map[string]bool{}
	for _, m := range idAttrRe.FindAllStringSubmatch(chunk, -1) {
		named[m[1]] = true
	}
	for _, m := range nameAttrRe.FindAllStringSubmatch(chunk, -1) {
		named[m[1]] = true
	}
	if len(named) == 0 {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, m := range windowPropRe.FindAllStringSubmatch(chunk, -1) {
		prop := m[1]
		if nonShadowable[prop] || seen[prop] || !named[prop] {
			continue
		}
		// If the script itself assigns window.<prop>, the own
		// property wins over named access — not clobberable.
		assignRe := regexp.MustCompile(`\bwindow\.` + regexp.QuoteMeta(prop) + `\s*=[^=]`)
		if assignRe.MatchString(chunk) {
			continue
		}
		seen[prop] = true
		out = append(out, "window."+prop+" shadowed by named element id/name \""+prop+"\"")
	}
	return out
}

// Run scans JS chunks AND HTML pages: named elements live in HTML,
// so the old JS-only scan was starved unless a chunk happened to
// contain an innerHTML string. Page bodies and chunk bodies are
// also cross-checked (element in page + window use in chunk).
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	chunks, skips := spec.JSChunksRanked(c, inv, scope, 256) // laneN6: was 8/182 coverage hole; shared cache keeps fetch cost bounded
	pages, eligible, _ := spec.PageEndpoints(inv, scope, 8)
	type doc struct{ url, body string }
	var docs []doc
	for _, u := range spec.SortedChunkURLs(chunks) {
		docs = append(docs, doc{u, chunks[u]})
	}
	fetched, failed := 0, 0
	var pageBodies []string
	for _, ep := range pages {
		res, err := c.Get(spec.StripQueryFrag(ep.URL))
		if err != nil || res == nil {
			failed++
			continue
		}
		fetched++
		pageBodies = append(pageBodies, res.Body)
		docs = append(docs, doc{ep.URL, res.Body})
	}
	var out []core.Candidate
	n, total := 0, 0
	seenProp := map[string]bool{}
	emit := func(path, rawURL string) {
		prop := strings.TrimPrefix(strings.Fields(path)[0], "window.")
		if seenProp[prop] {
			return
		}
		seenProp[prop] = true
		total++
		if n >= 10 {
			return
		}
		n++
		u := spec.StripQueryFrag(rawURL)
		out = append(out, spec.Cand(spec.IDFor("BC12", n), "bc_dom-clobbering",
			"DOM clobbering: "+path, u, "Low", "Low", "A03:2021-Injection", "CWE-79",
			"clobber path: "+path+"; source: "+u+"; static surface only — planting the element needs HTML injection, unproven"))
	}
	for _, d := range docs {
		for _, path := range findClobberPaths(d.body) {
			emit(path, d.url)
		}
	}
	// Cross-document: element in a page, window use in a chunk.
	if len(pageBodies) > 0 && len(chunks) > 0 {
		joinedPages := strings.Join(pageBodies, "\n")
		for _, u := range spec.SortedChunkURLs(chunks) {
			for _, path := range findClobberPaths(joinedPages + "\n" + chunks[u]) {
				emit(path, u)
			}
		}
	}
	if total > n {
		skips = append(skips, spec.CapNote("bc12", total, n))
	}
	if len(out) == 0 {
		if len(chunks) == 0 && fetched == 0 && failed > 0 {
			skips = append(skips, fmt.Sprintf("bc12: inconclusive — no chunk scanned and all %d page fetch(es) failed", failed))
		} else {
			skips = append(skips, fmt.Sprintf("bc12: no named element shadowing a used window property in %d chunk(s) + %d page(s) (%d eligible pages)", len(chunks), fetched, eligible))
		}
	}
	return out, skips
}

func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	res, err := c.GetFull(cd.URL)
	if err != nil || res == nil {
		return false, "re-probe request failed"
	}
	prop := ""
	if i := strings.Index(cd.Proof, "window."); i >= 0 {
		rest := cd.Proof[i+len("window."):]
		prop = strings.Fields(rest)[0]
	}
	for _, p := range findClobberPaths(res.Body) {
		if prop == "" || strings.HasPrefix(p, "window."+prop+" ") {
			return true, "reproduced: " + p
		}
	}
	// Cross-document candidates reconfirm only if the chunk still
	// uses the property; the element half lives in page HTML.
	if prop != "" && strings.Contains(res.Body, "window."+prop) {
		return true, "reproduced (chunk half): window." + prop + " still used; element half is in page HTML"
	}
	return false, "no clobber path in source on re-read"
}
