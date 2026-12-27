package discovery

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// ExtractJSAPIs returns absolute API URLs found in a JS body.
// Shared by discovery deep crawl and H02 Bundle Miner — one function,
// no duplicated code (see plan/13-WAVE2-PLAN.md §3). Absolute
// /api/ and /rest/ path literals (quoted or backticked, including
// template literals up to the first ${...}) and fetch/axios/
// HttpClient call-site URLs are returned; bare-relative api/... and
// rest/... refs are resolved host-rooted. Scope filtering is the
// caller's job (addURL drops out-of-scope hosts).
func ExtractJSAPIs(body, base string) []string {
	seen := map[string]bool{}
	var out []string
	add := func(ref string) {
		// NEXT27: ${id} mid-path becomes the {id} slot, suffix
		// kept — cutting here starved BOLA hunters of chat/file
		// object routes on SPA targets.
		ref = strings.ReplaceAll(normalizeTemplateSlots(ref), "={id}", "=")
		if ref == "" {
			return
		}
		var abs string
		switch {
		case strings.HasPrefix(ref, "http://") || strings.HasPrefix(ref, "https://"):
			abs = ref
		case strings.HasPrefix(ref, "/"):
			u, err := url.Parse(base)
			if err != nil {
				return
			}
			abs = u.Scheme + "://" + u.Host + ref
		case strings.HasPrefix(ref, "api/") || strings.HasPrefix(ref, "rest/"):
			// Bare-relative API ref (fetch("rest/products/search")):
			// API paths are host-rooted by convention, so resolve
			// against the chunk's host, not its directory.
			u, err := url.Parse(base)
			if err != nil {
				return
			}
			abs = u.Scheme + "://" + u.Host + "/" + ref
		default:
			return
		}
		if !seen[abs] {
			seen[abs] = true
			out = append(out, abs)
		}
	}
	for _, m := range apiRe.FindAllStringSubmatch(body, -1) {
		add(m[1])
	}
	for _, m := range apiTemplateRe.FindAllStringSubmatch(body, -1) {
		add(m[1])
	}
	for _, m := range fetchRe.FindAllStringSubmatch(body, -1) {
		add(m[1])
	}
	return out
}

// jsRouteRe finds quoted path literals in a JS chunk: "/login",
// href:"/dashboard", router.push('/register'). Template literals
// (backticks) count too — Next.js emits route strings in all three
// quote styles.
var jsRouteRe = regexp.MustCompile("[\"'`]((?:/(?:[A-Za-z0-9][A-Za-z0-9_-]*|\\$\\{[^}]+\\}))+/?)['\"`]")

// validJSRoute is the shape filter for a candidate app route.
// It rejects what is provably not a page route, before any live
// verification happens:
//   - /_next/*, /_head, /_tree, /_not-found: Next.js internals.
//   - /api/*: backend API routes — the API extractor owns those.
//   - paths with a dot: file paths (/x.woff2) and versioned URLs.
//   - one-letter segments: /a/b and /a/i are SDK/regex fragments
//     in the chunks, not routes (live-verified 2026-11-22).
//
// Anything that passes the filter is still VERIFIED live (GET 200)
// by RunDeepJS before it enters the inventory — the filter only
// keeps the verification list short.
func validJSRoute(p string) bool {
	if strings.HasPrefix(p, "/_") {
		return false
	}
	if strings.HasPrefix(p, "/api/") || p == "/api" {
		return false
	}
	if strings.Contains(p, ".") {
		return false
	}
	for _, seg := range strings.Split(strings.TrimPrefix(p, "/"), "/") {
		if len(seg) < 2 {
			return false
		}
	}
	return true
}

// ExtractJSRoutes returns deduplicated, sorted candidate app-route
// paths found as quoted literals in a JS chunk body. These are
// CANDIDATES: the caller must verify each one live before adding
// it to the inventory (see RunDeepJS). The guest homepage of a
// Next.js SPA links only to chunks, so without this step the real
// pages (/login, /dashboard, /about, ...) are never discovered —
// the 2026-11-22 real-user run found 0 of the 9 live page routes.
func ExtractJSRoutes(body string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range jsRouteRe.FindAllStringSubmatch(body, -1) {
		p := strings.TrimSuffix(normalizeTemplateSlots(m[1]), "/")
		if p == "" || p == "/" || seen[p] {
			continue
		}
		if !validJSRoute(p) {
			continue
		}
		seen[p] = true
		out = append(out, p)
	}
	sort.Strings(out)
	return out
}
