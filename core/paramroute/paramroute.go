// Package paramroute is SHIKARI's param-class routing table
// (next-wave lane B, 18 Dec 2026): one deterministic classifier
// that maps a parameter (name + optional value shape + location +
// path context) to the bug families that are actually worth
// spending payload budget on, replacing keyword spray.
//
// Why token-based, not substring: the old classifier keyed on
// substrings/suffixes, so "valid", "grid" and "paid" classified
// as object-id (suffix "id"), "curl" as url-like (suffix "url"),
// and pagination "page" as file-path. Worse, its "search" class
// matched no hunter contract at all (contracts speak
// reflective/injectable), so search params silently queued only
// generic any-param hunters. Here names are split into tokens
// (camelCase / snake_case / kebab-case / digits) and matched
// exactly; every class carries the hunter-contract class names
// it feeds (RouteClasses), so classifier and registry can never
// drift apart silently again.
//
// Safety posture: classification is routing only. It never
// confirms a bug, never enumerates ids, and a secret-looking
// param (token/password/api-key) routes to NO injection family:
// spraying payloads at credential fields is noise and can lock
// the operator's own test account. Object-id routes carry
// NeedsSessionPair: IDOR/BOLA proof needs test-a + test-b own
// accounts, never a stranger's id.
package paramroute

import (
	"net/url"
	"regexp"
	"sort"
	"strings"
)

// Class is the primary routing class of one parameter.
type Class string

const (
	ClassObjectID   Class = "object-id"
	ClassURLLike    Class = "url-like"
	ClassRedirect   Class = "redirect"
	ClassSearchText Class = "search-text"
	ClassFilePath   Class = "file-path"
	ClassUpload     Class = "upload"
	ClassAuth       Class = "auth"
	ClassSecret     Class = "secret"
	ClassEnum       Class = "enum"
	ClassAmount     Class = "amount"
	ClassEmail      Class = "email"
	ClassDate       Class = "date"
	ClassGraphQL    Class = "graphql"
	ClassAny        Class = "any-param"
)

// Input is one parameter observation. Value is optional and is
// only ever shape-checked (is it a URL, a UUID, a number) —
// callers must not persist it from here; Route carries no value.
type Input struct {
	Name     string // param / field / arg name
	Value    string // optional observed value (shape only)
	Location string // query|path|body|header|cookie|graphql-arg|form ("" = query)
	Path     string // endpoint path context, e.g. /api/orders/{id}
	Type     string // schema type when known: string|integer|number|boolean|file|ID|...
}

// Route is the routing verdict for one parameter.
type Route struct {
	Name string `json:"name"`
	// Class is the primary class; LegacyClass is the name the
	// pre-lane-B classifier used (search, file-path, ...) so
	// existing records stay readable.
	Class       Class  `json:"class"`
	LegacyClass string `json:"legacy_class"`
	// Families are the bug families worth budget, most specific
	// first. Empty for secret params (no spray).
	Families []string `json:"families,omitempty"`
	// RouteClasses are the hunter-contract param-class names
	// this param feeds (core/hunters ParamClasses vocabulary:
	// url-like, reflective, injectable, file-path, object-id,
	// redirect, auth, graphql, upload, any-param, ...).
	RouteClasses []string `json:"route_classes,omitempty"`
	// Confidence: high = name+value/schema agree, medium = name
	// token match, low = fallback any-param.
	Confidence string `json:"confidence"`
	Reason     string `json:"reason"`
	// NeedsSessionPair: proof needs two own accounts (IDOR/BOLA).
	NeedsSessionPair bool `json:"needs_session_pair,omitempty"`
	// StateChangingHint: mutation/upload/credential surface —
	// approve-gated probing only, never in a read-only pass.
	StateChangingHint bool `json:"state_changing_hint,omitempty"`
	// Budget is a relative payload-budget weight (1..5): spend
	// where signal is, not uniformly.
	Budget int `json:"budget"`
}

// routeTable is the single source of truth: class -> families,
// contract classes, budget. Adding a class without a row here
// is impossible by construction (Classify only returns classes
// present in this table or ClassAny).
var routeTable = map[Class]struct {
	legacy   string
	families []string
	classes  []string
	budget   int
}{
	ClassObjectID:   {"object-id", []string{"idor-bola", "authz"}, []string{"object-id"}, 5},
	ClassURLLike:    {"url-like", []string{"ssrf", "open-redirect"}, []string{"url-like"}, 5},
	ClassRedirect:   {"redirect", []string{"open-redirect", "oauth-redirect"}, []string{"redirect"}, 4},
	ClassSearchText: {"search", []string{"xss", "sqli", "nosqli", "ssti"}, []string{"reflective", "injectable"}, 4},
	ClassFilePath:   {"file-path", []string{"lfi", "path-traversal"}, []string{"file-path"}, 4},
	ClassUpload:     {"upload", []string{"file-upload"}, []string{"upload"}, 3},
	ClassAuth:       {"auth", []string{"auth-bypass", "otp", "session"}, []string{"auth"}, 3},
	ClassSecret:     {"secret", nil, nil, 0},
	ClassEnum:       {"enum", []string{"authz", "mass-assignment"}, []string{"any-param"}, 2},
	ClassAmount:     {"amount", []string{"business-logic", "mass-assignment"}, []string{"any-param"}, 3},
	ClassEmail:      {"email", []string{"xss", "sqli", "account-enumeration"}, []string{"reflective", "injectable"}, 3},
	ClassDate:       {"date", []string{"sqli"}, []string{"injectable"}, 1},
	ClassGraphQL:    {"graphql", []string{"graphql-authz", "idor-bola"}, []string{"graphql", "object-id"}, 4},
	ClassAny:        {"any-param", []string{"xss", "sqli"}, []string{"any-param"}, 1},
}

// Tokens splits a param name into lowercase word tokens:
// userId -> [user id], user_id -> [user id], X-CSRF-Token ->
// [x csrf token], address2 -> [address 2]. Exact token matching
// is what kills the substring false positives.
func Tokens(name string) []string {
	var out []string
	var cur strings.Builder
	flush := func() {
		if cur.Len() > 0 {
			out = append(out, strings.ToLower(cur.String()))
			cur.Reset()
		}
	}
	runes := []rune(name)
	for i, r := range runes {
		switch {
		case r == '_' || r == '-' || r == '.' || r == ' ' || r == '[' || r == ']':
			flush()
		case r >= 'A' && r <= 'Z':
			// camel boundary: lower/digit -> Upper, or acronym
			// end (URLValue -> url, value).
			if cur.Len() > 0 {
				prev := runes[i-1]
				nextLower := i+1 < len(runes) && runes[i+1] >= 'a' && runes[i+1] <= 'z'
				if (prev >= 'a' && prev <= 'z') || (prev >= '0' && prev <= '9') || nextLower {
					flush()
				}
			}
			cur.WriteRune(r)
		case r >= '0' && r <= '9':
			if cur.Len() > 0 {
				prev := runes[i-1]
				if (prev >= 'a' && prev <= 'z') || (prev >= 'A' && prev <= 'Z') {
					flush()
				}
			}
			cur.WriteRune(r)
		default:
			cur.WriteRune(r)
		}
	}
	flush()
	return out
}

func hasToken(tokens []string, wants ...string) bool {
	for _, t := range tokens {
		for _, w := range wants {
			if t == w {
				return true
			}
		}
	}
	return false
}

func lastToken(tokens []string) string {
	if len(tokens) == 0 {
		return ""
	}
	return tokens[len(tokens)-1]
}

var (
	uuidRe    = regexp.MustCompile(`^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}$`)
	numericRe = regexp.MustCompile(`^-?\d+$`)
	decimalRe = regexp.MustCompile(`^-?\d+\.\d+$`)
	emailRe   = regexp.MustCompile(`^[^@\s]+@[^@\s]+\.[^@\s]+$`)
	dateRe    = regexp.MustCompile(`^\d{4}-\d{2}-\d{2}([T ].*)?$`)
	fileExtRe = regexp.MustCompile(`(?i)\.(txt|pdf|png|jpe?g|gif|svg|csv|json|xml|ya?ml|log|bak|zip|tar|gz|docx?|xlsx?|php|jsp|aspx?)$`)
)

// ValueShape classifies an observed value without retaining
// it (NEXT132: endpoint profile param value_shape; asli value
// profile me kabhi nahi, sirf shape naam).
func ValueShape(v string) string { return valueShape(v) }

// valueShape classifies an observed value without retaining it.
func valueShape(v string) string {
	v = strings.TrimSpace(v)
	if v == "" {
		return ""
	}
	switch {
	case uuidRe.MatchString(v):
		return "uuid"
	case emailRe.MatchString(v):
		return "email"
	case dateRe.MatchString(v):
		return "date"
	case numericRe.MatchString(v):
		return "integer"
	case decimalRe.MatchString(v):
		return "decimal"
	}
	if u, err := url.Parse(v); err == nil && (u.Scheme == "http" || u.Scheme == "https") && u.Host != "" {
		return "url"
	}
	if strings.HasPrefix(v, "//") && len(v) > 2 {
		return "url"
	}
	if strings.Contains(v, "../") || strings.Contains(v, "..\\") || fileExtRe.MatchString(v) {
		return "file"
	}
	if strings.HasPrefix(v, "/") && strings.Count(v, "/") >= 1 && !strings.Contains(v, " ") {
		return "path"
	}
	return "text"
}

// secretTokens: credential material. Exact-token match only, so
// "tokenCount" (a count) still routes, while "accessToken" does
// not get payload-sprayed.
var secretTokens = []string{"password", "passwd", "pwd", "secret", "otp", "pin", "cvv"}

// Classify routes one parameter. Order matters: secret first
// (never spray credentials), then the specific signal classes,
// then any-param. A value/schema shape can raise confidence or
// break a tie, but a bare numeric value never invents an
// object-id out of a pagination param (page=2 is not BOLA).
func Classify(in Input) Route {
	name := strings.TrimSpace(in.Name)
	tokens := Tokens(name)
	shape := valueShape(in.Value)
	typ := strings.ToLower(strings.TrimSpace(in.Type))
	path := strings.ToLower(in.Path)
	loc := strings.ToLower(strings.TrimSpace(in.Location))

	mk := func(class Class, conf, reason string) Route {
		row := routeTable[class]
		r := Route{
			Name: name, Class: class, LegacyClass: row.legacy,
			Families:     append([]string{}, row.families...),
			RouteClasses: append([]string{}, row.classes...),
			Confidence:   conf, Reason: reason, Budget: row.budget,
		}
		if class == ClassObjectID || class == ClassGraphQL {
			r.NeedsSessionPair = true
		}
		if class == ClassUpload || class == ClassSecret {
			r.StateChangingHint = true
		}
		return r
	}

	if name == "" {
		return mk(ClassAny, "low", "empty param name")
	}
	// GraphQL endpoint/arg context wins for id-like args: the
	// node(id:) shape is BOLA in GraphQL clothing.
	isGraphQL := strings.Contains(path, "graphql") || loc == "graphql-arg"

	// 1. Secret / credential material: no injection spray.
	if hasToken(tokens, secretTokens...) ||
		(hasToken(tokens, "token") && !hasToken(tokens, "count", "type", "name")) ||
		(hasToken(tokens, "api") && hasToken(tokens, "key")) ||
		(hasToken(tokens, "private") && hasToken(tokens, "key")) ||
		hasToken(tokens, "authorization", "cookie", "csrf", "xsrf", "session") && loc == "header" {
		return mk(ClassSecret, "high", "credential-shaped param name; payload spray refused")
	}
	// 2. Upload surface.
	if typ == "file" || hasToken(tokens, "upload", "attachment", "avatar", "photo", "image", "document") && loc == "form" {
		return mk(ClassUpload, "medium", "file-upload shaped param")
	}
	// 3. Redirect params (before url-like: next/return are
	// redirect semantics, not fetch semantics). Exception:
	// callbackUrl/webhookUrl is a server-side fetch target
	// (SSRF), not a browser redirect.
	if hasToken(tokens, "url", "uri") && hasToken(tokens, "callback", "webhook") {
		return mk(ClassURLLike, "medium", "callback/webhook URL is a fetch target")
	}
	if hasToken(tokens, "redirect", "return", "next", "continue", "callback", "relay", "goto", "destination", "dest") &&
		!hasToken(tokens, "count", "page") {
		if shape == "url" || shape == "path" {
			return mk(ClassRedirect, "high", "redirect param with URL/path value")
		}
		return mk(ClassRedirect, "medium", "redirect param name")
	}
	// 4. URL-like (SSRF fetch surface). Token "url"/"uri" exact:
	// "curl" is one token and does not match.
	if hasToken(tokens, "url", "uri", "href", "link", "endpoint", "webhook", "fetch", "proxy", "host", "domain", "site") {
		if shape == "url" {
			return mk(ClassURLLike, "high", "url param with URL value")
		}
		return mk(ClassURLLike, "medium", "url-shaped param name")
	}
	if shape == "url" && !hasToken(tokens, "q", "query", "search", "keyword", "text", "comment", "name", "title") {
		return mk(ClassURLLike, "high", "value is a URL")
	}
	// 5. Object id. Last token id/uuid/guid, or a lone id-ish
	// name, or schema type ID. Pagination/sort names are
	// excluded before this (page/limit/offset are not objects).
	if hasToken(tokens, "page", "limit", "offset", "per", "cursor", "sort", "order", "dir", "direction") &&
		!hasToken(tokens, "id") {
		return mk(ClassEnum, "medium", "pagination/sort param, not an object id")
	}
	if lastToken(tokens) == "id" || lastToken(tokens) == "uuid" || lastToken(tokens) == "guid" ||
		(len(tokens) == 1 && (tokens[0] == "id" || tokens[0] == "uid" || tokens[0] == "pk")) ||
		typ == "id" {
		if isGraphQL {
			return mk(ClassGraphQL, "high", "graphql id argument (node/field BOLA surface)")
		}
		if shape == "uuid" || shape == "integer" {
			return mk(ClassObjectID, "high", "id param with id-shaped value")
		}
		return mk(ClassObjectID, "medium", "id param name")
	}
	if shape == "uuid" && loc == "path" {
		return mk(ClassObjectID, "high", "uuid path segment")
	}
	// 6. File path (LFI/traversal). "page" alone is pagination
	// (handled above), never file-path.
	if hasToken(tokens, "file", "filename", "filepath", "path", "template", "include", "download", "dir", "directory", "folder") {
		if shape == "file" || shape == "path" {
			return mk(ClassFilePath, "high", "file param with path-shaped value")
		}
		return mk(ClassFilePath, "medium", "file-shaped param name")
	}
	if shape == "file" {
		return mk(ClassFilePath, "high", "value is a file path")
	}
	// 7. Auth surface (non-secret): username/email login fields,
	// reset/verify codes handled as secret above when otp/pin.
	if strings.Contains(path, "/login") || strings.Contains(path, "/oauth") ||
		strings.Contains(path, "/reset") || strings.Contains(path, "/auth") ||
		hasToken(tokens, "username", "login", "otp") {
		if hasToken(tokens, "email", "mail") || shape == "email" {
			return mk(ClassEmail, "medium", "email param on auth surface")
		}
		return mk(ClassAuth, "medium", "auth-surface param")
	}
	// 8. Search / free text (reflective + injectable contracts).
	if hasToken(tokens, "q", "query", "search", "keyword", "keywords", "term", "text", "comment", "title", "name", "description", "message", "input", "filter") {
		return mk(ClassSearchText, "medium", "free-text/search param")
	}
	// 9. Email / amount / date / enum by name+shape.
	if hasToken(tokens, "email", "mail") || shape == "email" {
		return mk(ClassEmail, "medium", "email-shaped param")
	}
	if hasToken(tokens, "amount", "price", "total", "balance", "qty", "quantity", "cost", "fee", "discount", "credit", "debit") {
		return mk(ClassAmount, "medium", "money/quantity param (business-logic surface)")
	}
	if hasToken(tokens, "date", "time", "from", "to", "start", "end", "since", "until") && (shape == "date" || hasToken(tokens, "date", "time")) {
		return mk(ClassDate, "medium", "date/time param")
	}
	if typ == "boolean" || typ == "bool" || hasToken(tokens, "status", "type", "role", "state", "mode", "lang", "locale", "currency", "format", "view", "tab", "category", "kind") {
		return mk(ClassEnum, "medium", "enum/flag param")
	}
	if isGraphQL {
		return mk(ClassGraphQL, "low", "graphql argument, unclassified name")
	}
	return mk(ClassAny, "low", "no class signal; generic budget only")
}

// ClassifyAssetKey routes a legacy asset key of the form
// "host/path?param=value" or "class:host/path?param=" (the
// feedback-queue shape). An explicit known-class prefix wins;
// otherwise the param name (and value shape) decides, with the
// path as context. This is the drop-in replacement for the old
// substring classifier.
func ClassifyAssetKey(assetKey string) Route {
	k := strings.TrimSpace(assetKey)
	if i := strings.Index(k, ":"); i > 0 && !strings.Contains(k[:i], "/") && !strings.Contains(k[:i], ".") {
		if class, ok := classByName(k[:i]); ok {
			r := Classify(Input{Name: "x"}) // table row only
			row := routeTable[class]
			r.Name, r.Class, r.LegacyClass = "", class, row.legacy
			r.Families = append([]string{}, row.families...)
			r.RouteClasses = append([]string{}, row.classes...)
			r.Budget = row.budget
			r.Confidence, r.Reason = "high", "explicit class prefix"
			if class == ClassObjectID || class == ClassGraphQL {
				r.NeedsSessionPair = true
			}
			return r
		}
	}
	path, query := k, ""
	if i := strings.Index(k, "?"); i >= 0 {
		path, query = k[:i], k[i+1:]
	}
	// First query param decides; callers with several params
	// should classify each param (RouteParams) instead.
	name, value := "", ""
	if query != "" {
		first := strings.Split(query, "&")[0]
		if j := strings.Index(first, "="); j >= 0 {
			name, value = first[:j], first[j+1:]
			if dec, err := url.QueryUnescape(value); err == nil {
				value = dec
			}
		} else {
			name = first
		}
	}
	if name == "" {
		// No param: route by path shape alone.
		lp := strings.ToLower(path)
		switch {
		case strings.Contains(lp, "graphql"):
			return Classify(Input{Name: "id", Location: "graphql-arg", Path: path})
		case strings.Contains(lp, "/login"), strings.Contains(lp, "/oauth"),
			strings.Contains(lp, "/reset"), strings.Contains(lp, "/auth"):
			return Classify(Input{Name: "username", Path: path})
		case strings.Contains(lp, ".js"), strings.Contains(lp, "/api/"):
			r := Classify(Input{Name: "x"})
			r.Class, r.LegacyClass = ClassAny, "js-api"
			r.RouteClasses = []string{"any-param"}
			r.Confidence, r.Reason = "low", "js/api endpoint, no param"
			return r
		}
		return Classify(Input{Name: "x", Path: path})
	}
	return Classify(Input{Name: name, Value: value, Path: path})
}

func classByName(s string) (Class, bool) {
	s = strings.ToLower(strings.TrimSpace(s))
	for class, row := range routeTable {
		if string(class) == s || row.legacy == s {
			return class, true
		}
	}
	// Contract-class aliases from the hunter registry.
	switch s {
	case "reflective", "injectable":
		return ClassSearchText, true
	case "js-api":
		return ClassAny, true
	}
	return "", false
}

// RouteParams classifies a param-name list (inventory/schema
// shape), deduped by name, sorted by budget desc then name —
// the hunt order. Distinct count is len(result).
func RouteParams(names []string, path string) []Route {
	seen := map[string]bool{}
	var out []Route
	for _, n := range names {
		if n == "" || seen[n] {
			continue
		}
		seen[n] = true
		out = append(out, Classify(Input{Name: n, Path: path}))
	}
	sort.Slice(out, func(i, j int) bool {
		if out[i].Budget != out[j].Budget {
			return out[i].Budget > out[j].Budget
		}
		return out[i].Name < out[j].Name
	})
	return out
}

// ClassCounts folds routes into distinct class counts for
// coverage reporting (denominator = distinct params routed).
func ClassCounts(routes []Route) map[string]int {
	out := map[string]int{}
	for _, r := range routes {
		out[string(r.Class)]++
	}
	return out
}
