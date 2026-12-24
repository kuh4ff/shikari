package discovery

import (
	"net/url"
	"regexp"
	"strings"

	"shikari/core"
)

// JSParam is one query-param observation from a JS chunk: the literal
// URL it was seen in ("" = the current page, from searchParams.get)
// and the param name. Only the NAME is ever recorded — query values
// (which may be placeholders or secrets) are never stored.
type JSParam struct {
	URL   string
	Param string
}

var (
	searchParamsGetRe = regexp.MustCompile(`searchParams\.get\(\s*["']([A-Za-z0-9_\-]{1,64})["']`)
	jsLiteralRe       = regexp.MustCompile("`[^`]*`|'[^']*'|\"[^\"]*\"")
	jsTemplateRe      = regexp.MustCompile(`\$\{[^}]*\}`)
	// jsURLStartRe: a literal is only URL-like when it STARTS as a
	// URL (relative "/..." or absolute "scheme://..."). A long string
	// that merely CONTAINS "://" somewhere (e.g. an XML namespace
	// inside a React error message) is not a URL.
	jsURLStartRe = regexp.MustCompile(`^(?:/|[a-zA-Z][a-zA-Z0-9+.-]*://)`)
	// jsParamRe: param names must start with a letter/underscore —
	// single digits and code fragments ("8", "10") are not params.
	jsParamRe = regexp.MustCompile(`(?:^|[?&])([A-Za-z_][A-Za-z0-9_-]*)=`)
)

// maxJSLiteralLen caps a scanned literal. A real URL literal is
// short; a multi-kilobyte string is code or a message, never a URL.
const maxJSLiteralLen = 2048

// ExtractJSParams scans a JS chunk for query-param evidence:
//   - searchParams.get("name") — a param the page reads from its own URL.
//   - string/template literals that are URLs with a query string,
//     e.g. "/api/search?q=" or "https://host/path?x=".
//
// Ternary "?a:b" in code is not matched (only quoted literals are
// scanned), and literals that are not URLs (no leading "/" and no
// "://") are skipped. Results are deduped. The caller filters by
// scope — third-party URLs (e.g. a recaptcha script) are returned
// here and dropped there.
func ExtractJSParams(chunk string) []JSParam {
	seen := map[string]bool{}
	var out []JSParam
	add := func(u, p string) {
		key := u + "\x00" + p
		if !seen[key] {
			seen[key] = true
			out = append(out, JSParam{URL: u, Param: p})
		}
	}
	for _, m := range searchParamsGetRe.FindAllStringSubmatch(chunk, -1) {
		add("", m[1])
	}
	for _, lit := range jsLiteralRe.FindAllString(chunk, -1) {
		// Strip the quotes/backticks and neutralise ${...} template
		// slots so the literal parses as a URL.
		text := jsTemplateRe.ReplaceAllString(lit[1:len(lit)-1], "X")
		if len(text) > maxJSLiteralLen || !jsURLStartRe.MatchString(text) {
			continue
		}
		u, err := url.Parse(text)
		if err != nil || u.RawQuery == "" {
			continue
		}
		for _, pm := range jsParamRe.FindAllStringSubmatch(u.RawQuery, -1) {
			add(text, pm[1])
		}
	}
	return out
}

// AttachJSParam records one JS-observed (URL, param) pair in the
// inventory. The endpoint is found by path (or added, source
// "js-param"); only the param NAME is merged — the literal's query
// values are never stored. Out-of-scope hosts are dropped.
func AttachJSParam(inv *Inventory, s *core.Scope, chunkURL, literal, param string) {
	abs := literal
	if !strings.HasPrefix(literal, "http://") && !strings.HasPrefix(literal, "https://") {
		abs = resolve(chunkURL, literal)
	}
	u, err := url.Parse(abs)
	if err != nil || u.Host == "" {
		return
	}
	if !s.HostAllowed(u.Hostname()) {
		return
	}
	pathURL := u.Scheme + "://" + u.Host + u.Path
	for i := range inv.Endpoints {
		if inv.Endpoints[i].Method == "GET" && inv.Endpoints[i].Path == u.Path && inv.Endpoints[i].Subdomain == u.Hostname() {
			inv.Endpoints[i].Params = MergeParams(inv.Endpoints[i].Params, []string{param})
			return
		}
	}
	inv.Endpoints = append(inv.Endpoints, Endpoint{
		Subdomain: u.Hostname(), Method: "GET", Path: u.Path,
		URL: pathURL, Params: []string{param},
		Auth: false, Source: "js-param", FirstSeen: "wave1-deep",
		Protocol: DetectProtocol(u.Path, ""),
	})
}

// AttachPageParam records a searchParams.get() param on the homepage
// row: the chunk runs on a page, and the homepage is the page the
// inventory can name. No "/" row means no attachment.
func AttachPageParam(inv *Inventory, param string) {
	for i := range inv.Endpoints {
		if inv.Endpoints[i].Path == "/" {
			inv.Endpoints[i].Params = MergeParams(inv.Endpoints[i].Params, []string{param})
			return
		}
	}
}
