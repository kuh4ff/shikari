package share_link

// share_next35.go — NEXT35 share creation, API-write surface
// and structural/non-JSON extra scope.
//
// NEXT34 named gaps: (1) share creation flow untested — a
// guest minting a share link, or a freshly owner-created
// link granting extra scope, was invisible; (2) API-style
// write surface (PATCH/PUT with the share token, no GET
// edit marker) untested; (3) extra-scope was name-based
// only (a novel vocabulary like drive_items escaped) and
// non-JSON share responses were unexamined.
//
// Discipline unchanged: own links/objects from inventory
// only, token never guessed or printed (sha256:<8hex>
// only), every write behind Options.ApproveWrite
// (--approve share-write) — bina approve write ran 0 and
// the angle is named-skipped, never counted rejected-clean.
// Angles are counted only when actually decided, so
// AnglesTested == RejectedAngles + Candidates holds.

import (
	"encoding/json"
	"net/url"
	"regexp"
	"sort"
	"strconv"
	"strings"

	"shikari/core"
	"shikari/discovery"
)

// structuralSubresourceKeys are canonical collection names
// that are part of the shared object itself (its messages,
// comments, versions), not scope beyond it.
var structuralSubresourceKeys = map[string]bool{
	"messages": true, "message": true, "comments": true,
	"reactions": true, "versions": true, "revisions": true,
	"history": true, "attachments": true, "children": true,
	"participants": true, "reactionslist": true,
}

// structuralExtraScope finds extra scope by SHAPE, not name:
// a collection (or single nested object) of id-bearing
// objects whose ids differ from the shared object's id,
// under a key that is neither a shared-object container,
// an intended-scope (shared_*/this_*/current_*) qualifier,
// nor a known sub-resource of the shared object. This
// catches novel vocabulary (drive_items, notebook_pages)
// the NEXT34 generated name set cannot. Paths only, cap 8.
// A clean link carrying the same shape stops being a clean
// control, so the candidate bar (clean control + second
// signal for High) still guards false positives.
func structuralExtraScope(m map[string]any, sharedID string) []string {
	if m == nil || sharedID == "" {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	idOf := func(obj map[string]any) string {
		for k, v := range obj {
			ck := canonicalLabel(k)
			if ck == "id" || strings.HasSuffix(ck, "id") {
				switch t := v.(type) {
				case float64:
					return strconv.FormatInt(int64(t), 10)
				case string:
					if t != "" {
						return t
					}
				}
			}
		}
		return ""
	}
	var walk func(mm map[string]any, path string, depth int)
	walk = func(mm map[string]any, path string, depth int) {
		if depth > 2 || len(out) >= 8 {
			return
		}
		keys := make([]string, 0, len(mm))
		for k := range mm {
			keys = append(keys, k)
		}
		sort.Strings(keys)
		for _, k := range keys {
			ck := canonicalLabel(k)
			child := strings.ToLower(k)
			if path != "" {
				child = path + "." + child
			}
			if sharedObjectContainerMatch(k) || structuralSubresourceKeys[ck] ||
				strings.HasPrefix(ck, "shared") || strings.HasPrefix(ck, "this") ||
				strings.HasPrefix(ck, "current") {
				continue // intended scope: the shared object itself
			}
			if extraScopeKeyMatch(k) {
				continue // name-based pass already records it
			}
			switch v := mm[k].(type) {
			case []any:
				other := 0
				for _, item := range v {
					if obj, ok := item.(map[string]any); ok {
						if id := idOf(obj); id != "" && id != sharedID {
							other++
						}
					}
				}
				if other > 0 && !seen[child] {
					seen[child] = true
					out = append(out, child+"[]")
				}
			case map[string]any:
				if id := idOf(v); id != "" && id != sharedID && depth >= 1 {
					if !seen[child] {
						seen[child] = true
						out = append(out, child)
					}
					continue
				}
				walk(v, child, depth+1)
			}
		}
	}
	walk(m, "", 0)
	sort.Strings(out)
	return out
}

var htmlRefRe = regexp.MustCompile(`(?i)(?:href|src|action)\s*=\s*["']([^"']+)["']`)

// htmlExtraScopePaths extracts object paths linked from a
// non-JSON (HTML) share response: same-host paths carrying
// a numeric object id different from the shared id. Query
// and fragment are stripped before recording (a query may
// carry a token — raw token kabhi nahi). Paths only, cap 8.
func htmlExtraScopePaths(body, sharedID, host string) []string {
	if sharedID == "" || !strings.Contains(body, "<") {
		return nil
	}
	seen := map[string]bool{}
	var out []string
	for _, match := range htmlRefRe.FindAllStringSubmatch(body, -1) {
		u, err := url.Parse(match[1])
		if err != nil || u.Path == "" {
			continue
		}
		if u.Host != "" && host != "" && u.Host != host {
			continue
		}
		if strings.Contains(u.Path, "/share") || strings.Contains(u.Path, "/login") ||
			strings.Contains(u.Path, "/auth") {
			continue
		}
		objID := resourceObjectID(u.Path)
		if objID == "" || objID == sharedID {
			continue
		}
		if !seen[u.Path] {
			seen[u.Path] = true
			out = append(out, u.Path)
		}
		if len(out) >= 8 {
			break
		}
	}
	sort.Strings(out)
	return out
}

// mergeExtraKeys unions name-based, structural and HTML
// extra-scope evidence, deduped and sorted.
func mergeExtraKeys(groups ...[]string) []string {
	seen := map[string]bool{}
	var out []string
	for _, g := range groups {
		for _, k := range g {
			if !seen[k] {
				seen[k] = true
				out = append(out, k)
			}
		}
	}
	sort.Strings(out)
	return out
}

// shareCreationRows are inventoried concrete share-creation
// write rows: POST/PUT whose last path segment is a share
// surface word on an own object (POST /api/chats/101/share).
// Template rows ({id}) are never probed literally. Cap 3.
func shareCreationRows(inv discovery.Inventory, scope *core.Scope) []discovery.Endpoint {
	seen := map[string]bool{}
	var out []discovery.Endpoint
	for _, ep := range inv.Endpoints {
		method := strings.ToUpper(strings.TrimSpace(ep.Method))
		if method != "POST" && method != "PUT" {
			continue
		}
		u, err := url.Parse(ep.URL)
		if err != nil || u.Host == "" || strings.ContainsAny(u.Path, "{}") {
			continue
		}
		segs := strings.Split(strings.Trim(u.Path, "/"), "/")
		if len(segs) < 2 || !sharePathSegments[canonicalLabel(segs[len(segs)-1])] ||
			genericShareSegment(segs[len(segs)-1]) {
			continue
		}
		if resourceObjectID(u.Path) == "" {
			continue // creation must name an own concrete object
		}
		if scope != nil && !scope.HostAllowed(u.Hostname()) {
			continue
		}
		key := method + " " + ep.URL
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ep)
		if len(out) >= 3 {
			break
		}
	}
	return out
}

// apiWriteRows are inventoried concrete API write rows
// (POST/PUT/PATCH, never DELETE) on one host, excluding
// share-creation rows (their own angle) and auth routes.
func apiWriteRows(inv discovery.Inventory, host string) []discovery.Endpoint {
	seen := map[string]bool{}
	var out []discovery.Endpoint
	for _, ep := range inv.Endpoints {
		method := strings.ToUpper(strings.TrimSpace(ep.Method))
		if method != "POST" && method != "PUT" && method != "PATCH" {
			continue
		}
		u, err := url.Parse(ep.URL)
		if err != nil || u.Host != host || strings.ContainsAny(u.Path, "{}") {
			continue
		}
		p := strings.ToLower(u.Path)
		if !strings.HasPrefix(p, "/api/") || strings.Contains(p, "login") ||
			strings.Contains(p, "auth") {
			continue
		}
		segs := strings.Split(strings.Trim(u.Path, "/"), "/")
		if sharePathSegments[canonicalLabel(segs[len(segs)-1])] &&
			!genericShareSegment(segs[len(segs)-1]) {
			continue // share creation: separate angle
		}
		key := method + " " + ep.URL
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, ep)
	}
	return out
}

var shareLinkInBodyRe = regexp.MustCompile(`/(?:share|shared|sharing|share-link|shared-link|public-share|public-link)/([A-Za-z0-9._\-~]{4,})`)

// NEXT52: creation jawab token-only non-JSON roop —
// YAML `token: abc`, TOML `token = "abc"`, INI
// `token=abc` (section ke neeche bhi) bina /share/ path
// ke aata tha aur extraction use padhta hi nahi tha
// (regex sirf path pakadta tha): guest-mint / fresh-link
// angle accepted creation par bhi not-decided rehta tha.
// Key canonical-exact wahi set jo JSON token field ka hai
// (token/sharetoken/linktoken — share_token, share-token,
// shareToken, link_token sab usi me aate hain);
// token_type/access_token/mytoken kabhi nahi, value
// wahi token charset aur kam se kam 4, quotes optional.
// /share/ path roop pehle jeet-ta hai (share_url
// authoritative hai) — token-only sirf fallback hai.
// NEXT53: trailing comment wala roop (NEXT52 named
// baki) — YAML/TOML jawab `token: abc # created` line
// anchor par ruk jaata tha aur extraction khaali rehta
// tha. Sirf space ke baad `#` comment chhootta hai
// (YAML/TOML niyam wahi hai); value charset/quotes/
// canonical key set waisa hi, token_type/access_token
// comment ke saath bhi kabhi nahi.
var shareTokenOnlyLineRe = regexp.MustCompile(`(?m)^[ \t]*["']?([A-Za-z][A-Za-z0-9_-]*)["']?[ \t]*[:=][ \t]*["']?([A-Za-z0-9._\-~]{4,})["']?[ \t]*(?:#[^\r\n]*)?\r?$`)

// NEXT53: XML element token roop — XML creation jawab
// `<share><token>abc</token></share>` bina /share/ path
// ke extraction miss karta tha. Tag canonical-exact wahi
// set (token/sharetoken/linktoken), closing tag opening
// se exact milna zaroori hai (parseCreatedShare me
// check; RE2 backreference nahi deta), value wahi token
// charset kam se kam 4. token_type/access_token element
// kabhi nahi; attribute roop NEXT54 me aaya (neeche).
var shareTokenOnlyXMLRe = regexp.MustCompile(`<([A-Za-z][A-Za-z0-9_-]*)>[ \t\r\n]*([A-Za-z0-9._\-~]{4,})[ \t\r\n]*</([A-Za-z][A-Za-z0-9_-]*)>`)

// NEXT54: XML attribute token roop (NEXT53 named baki) —
// `<share token="abc" access="view"/>` bina /share/ path
// ke extraction miss karta tha. Attribute naam
// canonical-exact wahi set (token/sharetoken/linktoken),
// value wahi token charset kam se kam 4, quotes dono
// roop. token_type/access_token/data-token attribute
// kabhi nahi (poora naam capture hota hai, substring
// nahi).
var shareTokenOnlyXMLAttrRe = regexp.MustCompile(`\s([A-Za-z][A-Za-z0-9_-]*)\s*=\s*["']([A-Za-z0-9._\-~]{4,})["']`)

// NEXT54: form-encoded token roop (NEXT53 named baki) —
// creation jawab ek line `access=view&token=abc&scope=
// read` bina /share/ path ke extraction miss karta tha
// (line regex poori line anchor karta hai). Key
// canonical-exact wahi set, naam se pehle start/&/;/space
// boundary zaroori hai (mytoken/access_token ke andar ka
// token substring kabhi nahi), value wahi charset aur
// uske baad &/;/space/end zaroori hai (percent-encoded
// value aadha capture nahi hota — truncated token probe
// nahi banta).
var shareTokenValueRe = regexp.MustCompile(`^[A-Za-z0-9._\-~]{4,}$`)

// parseFormTokenOnly field-split se padhta hai (regex
// boundary kha jaata tha: pehla field access=view&
// trailing & consume karke agle token field ki boundary
// mita deta tha). Sirf plain form body par chalta hai —
// HTML/JSON body me query token uthana guess hoga.
func parseFormTokenOnly(body string) string {
	trimmed := strings.TrimSpace(body)
	if strings.ContainsAny(trimmed, "<{") {
		return ""
	}
	fields := strings.FieldsFunc(trimmed, func(r rune) bool {
		return r == '&' || r == ';' || r == ' ' || r == '\t' ||
			r == '\r' || r == '\n'
	})
	for _, field := range fields {
		name, value, hasValue := strings.Cut(field, "=")
		if !hasValue {
			continue
		}
		switch canonicalLabel(name) {
		case "token", "sharetoken", "linktoken":
			if shareTokenValueRe.MatchString(value) {
				return value
			}
		}
	}
	return ""
}

// parseCreatedShare extracts a created share link/token
// from a creation response: a URL/token field, or a
// /share/<token> path in the body. Returns the guest URL
// to read (same host only) and the token (in memory only;
// callers record tokenHash, never the raw value).
func parseCreatedShare(body, baseURL string) (string, string) {
	base, err := url.Parse(baseURL)
	if err != nil {
		return "", ""
	}
	resolve := func(raw string) (string, string) {
		u, err := url.Parse(raw)
		if err != nil {
			return "", ""
		}
		if u.Host == "" {
			u.Scheme, u.Host = base.Scheme, base.Host
		}
		if u.Host != base.Host {
			return "", "" // created link off-host: not probed
		}
		segs := strings.Split(strings.Trim(u.Path, "/"), "/")
		for i, seg := range segs {
			if sharePathSegments[canonicalLabel(seg)] && i+1 < len(segs) &&
				len(segs[i+1]) >= 4 && !surfaceSuffixWord(segs[i+1]) {
				return u.String(), segs[i+1]
			}
		}
		for _, k := range shareQueryParams {
			if v := u.Query().Get(k); len(v) >= 4 {
				return u.String(), v
			}
		}
		return "", ""
	}
	// NEXT48: JSON-RPC batch creation ka jawab top-level
	// array hota hai ([{"result":{"token":...}}]) —
	// parseBody sirf object padhta tha, token-field wala
	// batch jawab extraction miss karta tha, aur off-host
	// batch link regex fallback se base host par wapas
	// probe ho jaata tha. Array structured hai: walk hi
	// faisla hai, regex fallback nahi. Object par purana
	// regex fallback waisa hi.
	var parsed any
	isArray := false
	if json.Unmarshal([]byte(body), &parsed) == nil {
		_, isArray = parsed.([]any)
		if !isArray {
			if _, isMap := parsed.(map[string]any); !isMap {
				parsed = nil
			}
		}
	}
	if parsed != nil {
		var walk func(v any, depth int) (string, string)
		walk = func(v any, depth int) (string, string) {
			if depth > 3 {
				return "", ""
			}
			switch t := v.(type) {
			case map[string]any:
				keys := make([]string, 0, len(t))
				for k := range t {
					keys = append(keys, k)
				}
				sort.Strings(keys)
				for _, k := range keys {
					ck := canonicalLabel(k)
					if s, ok := t[k].(string); ok {
						switch ck {
						case "url", "shareurl", "link", "sharelink", "href":
							if gu, tok := resolve(s); gu != "" {
								return gu, tok
							}
						case "token", "sharetoken", "linktoken":
							if len(s) >= 4 {
								return base.Scheme + "://" + base.Host + "/share/" + s, s
							}
						}
					}
					if gu, tok := walk(t[k], depth+1); gu != "" {
						return gu, tok
					}
				}
			case []any:
				for _, item := range t {
					if gu, tok := walk(item, depth+1); gu != "" {
						return gu, tok
					}
				}
			}
			return "", ""
		}
		if gu, tok := walk(parsed, 0); gu != "" {
			return gu, tok
		}
		if isArray {
			return "", ""
		}
	}
	if match := shareLinkInBodyRe.FindStringSubmatch(body); match != nil {
		return base.Scheme + "://" + base.Host + "/share/" + match[1], match[1]
	}
	for _, match := range shareTokenOnlyLineRe.FindAllStringSubmatch(body, -1) {
		switch canonicalLabel(match[1]) {
		case "token", "sharetoken", "linktoken":
			return base.Scheme + "://" + base.Host + "/share/" + match[2], match[2]
		}
	}
	for _, match := range shareTokenOnlyXMLRe.FindAllStringSubmatch(body, -1) {
		if match[1] != match[3] {
			continue
		}
		switch canonicalLabel(match[1]) {
		case "token", "sharetoken", "linktoken":
			return base.Scheme + "://" + base.Host + "/share/" + match[2], match[2]
		}
	}
	for _, match := range shareTokenOnlyXMLAttrRe.FindAllStringSubmatch(body, -1) {
		switch canonicalLabel(match[1]) {
		case "token", "sharetoken", "linktoken":
			return base.Scheme + "://" + base.Host + "/share/" + match[2], match[2]
		}
	}
	if tok := parseFormTokenOnly(body); tok != "" {
		return base.Scheme + "://" + base.Host + "/share/" + tok, tok
	}
	return "", ""
}

// createdLinkExtraScope guest-reads a freshly created link
// and returns its extra-scope evidence (name + structural
// + HTML), guest status and whether content was served.
func createdLinkExtraScope(c *core.Client, guestURL, host string) ([]string, int, bool) {
	res, err := c.GetNoRedirect(guestURL)
	if err != nil || res == nil {
		return nil, 0, false
	}
	m := parseBody(res.Body)
	sharedID := sharedIDVariants(m)
	keys := mergeExtraKeys(collectExtraScope(m),
		structuralExtraScope(m, sharedID),
		htmlExtraScopePaths(res.Body, sharedID, host))
	return keys, res.Status, res.Status == 200 && (bodyHasContent(m) || len(keys) > 0)
}

var htmlSharedIDRe = regexp.MustCompile(`(?i)data-(?:chat|object|resource|document|page|item|shared)-id\s*=\s*["']([A-Za-z0-9._\-]+)["']`)

// htmlSharedID reads the shared object's id from a data-*
// attribute in a non-JSON share page, so HTML extra-scope
// paths can be judged against it. "" when absent — then
// HTML paths are not judged (no invented shared id).
func htmlSharedID(body string) string {
	if m := htmlSharedIDRe.FindStringSubmatch(body); m != nil {
		return m[1]
	}
	return ""
}
