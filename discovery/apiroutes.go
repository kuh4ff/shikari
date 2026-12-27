// Package discovery — API route extraction (plan/25, Wave 8).
//
// ExtractAPIRoutes scans a JS chunk for API call sites the way
// ExtractJSParams scans it for query params: regex over the source,
// no JS parser in the stdlib. Two call shapes are recognised:
//
//   - axios-style: .post("/auth/login", {email: ..., password: ...})
//     (also .get/.put/.patch/.delete) — method + relative path, and
//     the object literal that follows the path is scanned for its
//     top-level keys, which are the JSON body field names.
//   - Angular HttpClient shapes (Juice Shop): host + '/path'
//     concatenation (.post(environment.host + '/rest/user/login',
//     user)), backtick templates (.get(`${host}/rest/products/
//     search?q=${q}`)), and bare-relative paths (.get(
//     'rest/products')) — the path literal is recovered from the
//     call site in each case, with query param names kept.
//   - fetch-style: fetch(urlVar, {method: "POST", body:
//     JSON.stringify({client_public_key: ...})}) — the method comes
//     from the options object and the fields from the JSON.stringify
//     object literal.
//
// Only the method, the path, and the FIELD NAMES are ever recorded —
// never a field value, a token, or a credential. A call whose data
// is a variable (not an object literal) yields a route with no
// fields, recorded as such.
//
// Routes are relative to the app's API base. ExtractAPIBase finds
// the axios baseURL literal in the same chunk (e.g. the backend
// origin + "/api/v1"); AttachAPIRoute resolves relative paths
// against it. Routes whose host is NOT in scope are still recorded
// (like the beacon row RunDeepJS already adds): the Scope Guard in
// core.Client refuses every request to them, and the POST prober
// skips them with an explicit reason. Nothing here sends a request.
package discovery

import (
	"net"
	"net/url"
	"regexp"
	"strings"
)

// APIRoute is one API call site found in a JS chunk.
type APIRoute struct {
	Method string   // GET, POST, PUT, PATCH, DELETE (upper case)
	Path   string   // relative path, e.g. "/auth/login"
	Fields []string // JSON body field names (POST/PUT/PATCH only)
	Params []string // query param names, e.g. ["q"] for /rest/products/search?q=
}

// WSRoute is one WebSocket endpoint pattern found in a JS chunk.
// Path keeps the {id} template slot; Param is the query param that
// carries the token (the only injectable point of a WS handshake).
type WSRoute struct {
	Path  string // e.g. "/api/v1/ws/{id}"
	Param string // e.g. "token"
}

var (
	// axios-style: .post("/auth/login", { ... }) — method + path.
	// The optional (?:... +)? group allows a host expression before
	// the literal (environment.host + '/rest/user/login'), and the
	// path may be a bare api/... or rest/... literal (normalised
	// to absolute by cleanAPIPath). Backticks count as quotes.
	apiCallRe = regexp.MustCompile("\\.(get|post|put|patch|delete)\\s*\\(\\s*(?:[^\"'`]{0,120}?\\+\\s*)?[\"'`](\\/[^\"'`]+|(?:rest|api)\\/[^\"'`]+)[\"'`]")
	// templateCallRe: Angular template-literal call sites —
	// .get(`${host}/rest/products/search?q=${q}`): the path is the
	// literal run after the first ${...} interpolation, up to the
	// next ${ or the closing backtick. No closing-backtick anchor:
	// the path may be followed by another interpolation.
	templateCallRe = regexp.MustCompile("\\.(get|post|put|patch|delete)\\s*\\(\\s*`[^`]*?\\$\\{[^}]*\\}(/[^`]+)")
	// JSON.stringify({...}) — the fields of a fetch POST body.
	jsonStringifyRe = regexp.MustCompile(`JSON\.stringify\s*\(\s*\{`)
	// axios baseURL literal: baseURL: "https://host/api/v1".
	apiBaseRe = regexp.MustCompile("baseURL\\s*:\\s*[\"'`](https?://[^\"'`]+)[\"'`]")
	// Any https://host/api/v1-style literal (the base is also built
	// inline in the handshake/WS modules, not only via baseURL).
	apiBaseLiteralRe = regexp.MustCompile("[\"'`](https?://[A-Za-z0-9.\\-]+(?:/api/v1)?)[\"'`]")
	// WS URL template: /ws/${...}?token= — the handshake URL pattern.
	wsTemplateRe = regexp.MustCompile(`/ws/\$\{[^}]+\}\?([A-Za-z0-9_]+)=`)
	// A top-level object key: `name:` at brace depth 1.
	objKeyRe = regexp.MustCompile(`^([A-Za-z_$][A-Za-z0-9_$]*)\s*:`)
)

// normalizeTemplateSlots rewrites JS template interpolations
// (${id}, ${chat.id}) and :param segments to the {id} slot the
// inventory already uses for WS/OpenAPI routes. NEXT27: the old
// code CUT the path at the first ${...}, so a chat SPA's
// /api/chats/${id}/messages entered the inventory as /api/chats/
// and the object suffix — the BOLA surface — never reached a
// hunter. The slot keeps the shape; no real id is substituted.
func normalizeTemplateSlots(raw string) string {
	var b strings.Builder
	for i := 0; i < len(raw); {
		if raw[i] == '$' && i+1 < len(raw) && raw[i+1] == '{' {
			depth := 0
			j := i + 1
			for j < len(raw) {
				if raw[j] == '{' {
					depth++
				} else if raw[j] == '}' {
					depth--
					if depth == 0 {
						break
					}
				}
				j++
			}
			if j >= len(raw) {
				break // unterminated interpolation: drop the tail
			}
			b.WriteString("{id}")
			i = j + 1
			continue
		}
		b.WriteByte(raw[i])
		i++
	}
	// :param whole segments -> {id} (Express-style route tables).
	parts := strings.Split(b.String(), "/")
	for i, p := range parts {
		if len(p) > 1 && p[0] == ':' {
			parts[i] = "{id}"
		}
	}
	return strings.Join(parts, "/")
}

// cleanAPIPath normalises a call-site path literal: template
// interpolations become {id} slots (suffix preserved), a query
// string is split off into param names, and a bare api/... or
// rest/... prefix is made absolute. It returns ("", nil) for a
// non-route ("/", "", a path with a space, or a literal that is
// not an API path at all).
func cleanAPIPath(raw string) (string, []string) {
	raw = normalizeTemplateSlots(raw)
	path := raw
	var params []string
	if i := strings.Index(raw, "?"); i >= 0 {
		path = raw[:i]
		for _, m := range paramRe.FindAllStringSubmatch(raw[i+1:], -1) {
			params = append(params, m[1])
		}
	}
	if !strings.HasPrefix(path, "/") {
		if strings.HasPrefix(path, "api/") || strings.HasPrefix(path, "rest/") {
			path = "/" + path
		} else {
			return "", nil
		}
	}
	if path == "/" || path == "" || strings.Contains(path, " ") {
		return "", nil
	}
	// A leading {id} segment is a host/base slot, not a route:
	// `${host}/${id}` is unrecoverable, never /{id} junk.
	if path == "/{id}" || strings.HasPrefix(path, "/{id}/") {
		return "", nil
	}
	return path, params
}

// topLevelKeys scans the object literal starting at s[0] == '{' and
// returns its top-level keys in order. Strings (single, double,
// template) are skipped so a ':' inside a value is never read as a
// key separator. Nested objects/arrays are descended, not read.
func topLevelKeys(s string) []string {
	if len(s) == 0 || s[0] != '{' {
		return nil
	}
	var keys []string
	seen := map[string]bool{}
	depth := 0
	i := 0
	for i < len(s) {
		c := s[i]
		switch c {
		case '"', '\'', '`':
			// Skip a string literal (no escapes inside template
			// literals are handled: a backslash skips the next byte).
			q := c
			i++
			for i < len(s) && s[i] != q {
				if s[i] == '\\' {
					i++
				}
				i++
			}
			if i < len(s) {
				i++
			}
		case '{', '[':
			depth++
			i++
		case '}', ']':
			depth--
			if depth <= 0 {
				return keys
			}
			i++
		default:
			if depth == 1 {
				if m := objKeyRe.FindStringSubmatch(s[i:]); m != nil {
					if !seen[m[1]] {
						seen[m[1]] = true
						keys = append(keys, m[1])
					}
					i += len(m[1])
					continue
				}
			}
			i++
		}
	}
	// Reaching the end with depth > 0 means the object literal was
	// never closed — an unterminated fragment, not a key list.
	return nil
}

// fieldsAfter returns the top-level keys of the first object literal
// found at or after position pos in chunk (skipping whitespace and
// commas). It returns nil when the next non-space token is not '{'
// (e.g. the data is a variable, not a literal).
func fieldsAfter(chunk string, pos int) []string {
	for pos < len(chunk) && (chunk[pos] == ' ' || chunk[pos] == '\t' || chunk[pos] == '\n' || chunk[pos] == ',') {
		pos++
	}
	if pos >= len(chunk) || chunk[pos] != '{' {
		return nil
	}
	return topLevelKeys(chunk[pos:])
}

// ExtractAPIBase finds the API base URL literal in a chunk: the axios
// baseURL value, or an https://host/api/v1-style literal. Returns ""
// when the chunk builds its base from a variable the extractor
// cannot see.
//
// The literal scan skips loopback/private hosts: a shipped bundle
// often contains a "http://localhost" dev fallback literal BEFORE
// the real API origin (this app's auth chunk has "http://localhost"
// x3 before the Azure URL), and attaching routes to localhost
// would misattribute them — the Scope Guard would refuse them
// anyway, but the inventory would record the wrong host. Among the
// remaining literals, one containing "/api/v1" wins (the app's API
// root); otherwise the first non-local literal wins.
func ExtractAPIBase(chunk string) string {
	base := ""
	if m := apiBaseRe.FindStringSubmatch(chunk); m != nil {
		base = strings.TrimRight(m[1], "/")
	} else {
		var first string
		for _, m := range apiBaseLiteralRe.FindAllStringSubmatch(chunk, -1) {
			u, err := url.Parse(m[1])
			if err != nil || u.Host == "" {
				continue
			}
			if isLocalHost(u.Hostname()) {
				continue
			}
			if strings.Contains(m[1], "/api/v1") {
				base = strings.TrimRight(m[1], "/")
				break
			}
			if first == "" {
				first = strings.TrimRight(m[1], "/")
			}
		}
		if base == "" {
			base = first
		}
	}
	if base == "" {
		return ""
	}
	// The axios base is often built in code as origin + "/api/v1"
	// (let m=g.includes("/api/v1")?g:g+"/api/v1"), while the literal
	// itself is the bare origin. When the chunk shows /api/v1 being
	// appended to the base, include it — otherwise every attached
	// route URL would miss the /api/v1 segment.
	if !strings.HasSuffix(base, "/api/v1") &&
		(strings.Contains(chunk, `+"/api/v1"`) || strings.Contains(chunk, `includes("/api/v1")`)) {
		base += "/api/v1"
	}
	return base
}

// isLocalHost reports whether a hostname is a loopback or private
// address (never a real API base in a shipped bundle).
func isLocalHost(host string) bool {
	h := strings.ToLower(host)
	switch h {
	case "localhost", "127.0.0.1", "::1", "0.0.0.0":
		return true
	}
	if ip := net.ParseIP(h); ip != nil {
		return ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast()
	}
	return false
}

// ExtractAPIRoutes scans a JS chunk for API call sites and returns
// them deduped (method + path). Only relative paths starting with
// "/" are returned; absolute URLs are the base's business, not a
// route's. Paths that are not API calls (page routes, asset paths)
// are returned too — the caller decides what is an API route by the
// base it resolves against; a plain "/about" is not attached as an
// API row (see AttachAPIRoute).
func ExtractAPIRoutes(chunk string) []APIRoute {
	seen := map[string]bool{}
	var out []APIRoute
	add := func(method, rawPath string, fields []string) {
		path, params := cleanAPIPath(rawPath)
		if path == "" {
			return
		}
		key := method + " " + path
		if seen[key] {
			return
		}
		seen[key] = true
		out = append(out, APIRoute{Method: method, Path: path, Fields: fields, Params: params})
	}
	// axios-style calls: method + path, then the data object.
	for _, m := range apiCallRe.FindAllStringSubmatchIndex(chunk, -1) {
		method := strings.ToUpper(chunk[m[2]:m[3]])
		path := chunk[m[4]:m[5]]
		var fields []string
		if method == "POST" || method == "PUT" || method == "PATCH" {
			fields = fieldsAfter(chunk, m[1])
		}
		add(method, path, fields)
	}
	// Template-literal calls: .get(`${host}/rest/...?q=${q}`) —
	// the path is the literal run after the first interpolation.
	// The same fieldsAfter scan applies (a POST template call with
	// a literal data object yields its field names).
	for _, m := range templateCallRe.FindAllStringSubmatchIndex(chunk, -1) {
		// NEXT27: mid-path interpolation (`/api/chats/${id}/messages`)
		// is already captured whole by apiCallRe; the template
		// pattern would also mint the suffix (/messages) as a junk
		// route. Only a host-slot template (`${host}/rest/...`,
		// nothing but the interpolation after the backtick) counts.
		if seg := chunk[m[0]:m[1]]; strings.Contains(seg, "`/") {
			continue
		}
		method := strings.ToUpper(chunk[m[2]:m[3]])
		path := chunk[m[4]:m[5]]
		var fields []string
		if method == "POST" || method == "PUT" || method == "PATCH" {
			fields = fieldsAfter(chunk, m[1])
		}
		add(method, path, fields)
	}
	// fetch-style calls: fetch(urlVar, {method: "POST", ...}) — the
	// method comes from the options object and the URL is a variable,
	// so no route can be attached from the call site itself. The one
	// fetch POST in this app is the handshake; its URL is built from
	// the base + "/security/handshake", which the literal scan below
	// recovers (fields via handshakeFields).
	// The handshake URL is built as base + "/security/handshake" (a
	// template, not a call-site literal). Recover it from the literal.
	if strings.Contains(chunk, "/security/handshake") {
		add("POST", "/security/handshake", handshakeFields(chunk))
	}
	return out
}

// handshakeFields extracts the JSON.stringify field names of the
// handshake POST body ({client_public_key: ...}).
func handshakeFields(chunk string) []string {
	idx := strings.Index(chunk, "/security/handshake")
	if idx < 0 {
		return nil
	}
	// The fetch call follows the URL construction; search forward
	// for the first JSON.stringify object literal.
	rest := chunk[idx:]
	if js := jsonStringifyRe.FindStringIndex(rest); js != nil {
		return fieldsAfter(rest, js[1]-1)
	}
	return nil
}

// ExtractWSRoutes scans a JS chunk for WebSocket URL templates of the
// form /ws/${id}?token= and returns the route pattern (one row per
// distinct token param name). The base host comes from ExtractAPIBase
// (http -> ws at attach time).
func ExtractWSRoutes(chunk string) []WSRoute {
	seen := map[string]bool{}
	var out []WSRoute
	for _, m := range wsTemplateRe.FindAllStringSubmatch(chunk, -1) {
		param := m[1]
		if seen[param] {
			continue
		}
		seen[param] = true
		out = append(out, WSRoute{Path: "/api/v1/ws/{id}", Param: param})
	}
	return out
}

// AttachAPIRoute records one API route in the inventory, resolving
// its relative path against the API base URL. Rows are added even
// when the host is out of scope (same precedent as the beacon row
// RunDeepJS adds): discovery records what exists; the Scope Guard
// refuses every request to it, and the POST prober skips it with an
// explicit reason. When the method+path row already exists, the JSON
// fields are merged instead of duplicating the row.
func AttachAPIRoute(inv *Inventory, base string, r APIRoute) {
	if base == "" {
		return
	}
	u, err := url.Parse(strings.TrimRight(base, "/") + r.Path)
	if err != nil || u.Host == "" {
		return
	}
	for i := range inv.Endpoints {
		if inv.Endpoints[i].Method == r.Method && inv.Endpoints[i].Path == u.Path && inv.Endpoints[i].Subdomain == u.Hostname() {
			inv.Endpoints[i].JSONFields = MergeParams(inv.Endpoints[i].JSONFields, r.Fields)
			inv.Endpoints[i].Params = MergeParams(inv.Endpoints[i].Params, r.Params)
			return
		}
	}
	inv.Endpoints = append(inv.Endpoints, Endpoint{
		Subdomain: u.Hostname(), Method: r.Method, Path: u.Path,
		URL: u.Scheme + "://" + u.Host + u.Path, JSONFields: r.Fields, Params: r.Params,
		Auth: false, Source: "js-api", FirstSeen: "wave8-api",
		Protocol: DetectProtocol(u.Path, ""), Kind: "api",
	})
}

// AttachWSRoute records one WebSocket route in the inventory. The
// handshake IS an HTTP GET upgrade, so the row's method is GET and
// its protocol is "websocket"; the token query param is recorded in
// Params. The {id} template slot is kept literally in the path: no
// real user id is ever substituted by discovery.
func AttachWSRoute(inv *Inventory, base string, r WSRoute) {
	if base == "" {
		return
	}
	// WS base: the API base with http(s) -> ws(s). The route path
	// is absolute (/api/v1/ws/{id}) while the base already ends in
	// /api/v1, so the path is made relative to the base's own path
	// first — otherwise the URL double-prefixes /api/v1.
	wsBase := strings.Replace(base, "https://", "wss://", 1)
	wsBase = strings.Replace(wsBase, "http://", "ws://", 1)
	baseU, err := url.Parse(wsBase)
	if err != nil || baseU.Host == "" {
		return
	}
	relPath := strings.TrimPrefix(r.Path, baseU.Path)
	u, err := url.Parse(wsBase + relPath)
	if err != nil || u.Host == "" {
		return
	}
	for i := range inv.Endpoints {
		if inv.Endpoints[i].Path == u.Path && inv.Endpoints[i].Subdomain == u.Hostname() {
			inv.Endpoints[i].Params = MergeParams(inv.Endpoints[i].Params, []string{r.Param})
			return
		}
	}
	inv.Endpoints = append(inv.Endpoints, Endpoint{
		Subdomain: u.Hostname(), Method: "GET", Path: u.Path,
		URL: u.Scheme + "://" + u.Host + u.Path + "?" + r.Param + "=", Params: []string{r.Param},
		Auth: false, Source: "js-ws", FirstSeen: "wave8-api",
		Protocol: "websocket", Kind: "api",
	})
}

// APIRouteCount counts API rows (source js-api/js-ws) in the inventory.
func APIRouteCount(inv Inventory) int {
	n := 0
	for _, ep := range inv.Endpoints {
		if ep.Source == "js-api" || ep.Source == "js-ws" {
			n++
		}
	}
	return n
}
