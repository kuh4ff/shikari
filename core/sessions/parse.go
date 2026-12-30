package sessions

import (
	"encoding/json"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"
)

// Editor input formats. The cookie editor accepts every shape a
// user can realistically paste or upload:
//
//  1. Raw Cookie header: "session=abc; other=xyz" (optional
//     "Cookie:" label), quoted values, duplicate names
//     (last wins, warned), empty/cleared cookies (skipped,
//     warned — one bad analytics cookie never rejects the
//     auth cookie).
//  2. Set-Cookie line(s): "Set-Cookie: session=abc; Path=/;
//     Domain=.example.com; Expires=...; HttpOnly; Secure;
//     SameSite=Lax" — one or many lines, attributes honoured.
//  3. DevTools request-headers block (Cookie:/Set-Cookie:
//     lines extracted; an Authorization-only block is refused
//     by name — Bearer capture is not a cookie).
//  4. Copy-as-cURL / fetch: the Cookie header is extracted;
//     Authorization in the paste is NOT stored (warned).
//  5. JSON: cookie array (Cookie-Editor/EditThisCookie),
//     single cookie object, {"cookies":[...]},
//     {"role":...,"target":...,"cookies":[...]},
//     whole-file {"version":1,"sessions":[...]} / legacy array.
//
// Hard rules (idor-cookie audit 2026-12-17):
//   - Errors NEVER echo the pasted input. A bare token paste
//     must not put the credential in terminal/log (P0-5).
//   - UTF-8 BOM (Windows Notepad / PowerShell Out-File) is
//     stripped before any detection.
//   - sameSite Chrome values (no_restriction/unspecified)
//     normalise instead of rejecting the import; hostOnly is
//     honoured; millisecond expiries normalise to seconds.

func stripBOM(s string) string {
	return strings.TrimPrefix(s, "\ufeff")
}

type cookieJSON struct {
	Name           string          `json:"name"`
	Value          string          `json:"value"`
	Domain         string          `json:"domain"`
	Path           string          `json:"path"`
	Expires        json.RawMessage `json:"expires"`
	ExpirationDate json.RawMessage `json:"expirationDate"`
	HTTPOnly       *bool           `json:"httpOnly"`
	Secure         *bool           `json:"secure"`
	SameSite       *string         `json:"sameSite"`
	Session        *bool           `json:"session"`
	HostOnly       *bool           `json:"hostOnly"`
	FlagsKnown     *bool           `json:"flagsKnown"`
	// Known browser bookkeeping, accepted and ignored.
	StoreID     json.RawMessage `json:"storeId"`
	Partitioned json.RawMessage `json:"partitioned"`
	Priority    json.RawMessage `json:"priority"`
}

var knownCookieKeys = map[string]bool{
	"name": true, "value": true, "domain": true, "path": true,
	"expires": true, "expirationDate": true, "httpOnly": true,
	"secure": true, "sameSite": true, "session": true,
	"hostOnly": true, "flagsKnown": true, "storeId": true, "partitioned": true,
	"priority": true,
}

// normalizeDomain strips scheme/port/path/leading-dot a paste
// may carry ("https://example.com:8443/x" -> "example.com").
func normalizeDomain(d string) string {
	d = strings.ToLower(strings.TrimSpace(d))
	if i := strings.Index(d, "://"); i >= 0 {
		d = d[i+3:]
	}
	if i := strings.IndexAny(d, "/?#"); i >= 0 {
		d = d[:i]
	}
	if strings.Count(d, ":") == 1 {
		d = d[:strings.Index(d, ":")]
	}
	return strings.TrimPrefix(d, ".")
}

func normalizeSameSite(s string) (string, bool) {
	switch strings.ToLower(strings.TrimSpace(s)) {
	case "strict":
		return "strict", true
	case "lax":
		return "lax", true
	case "none", "no_restriction", "no-restriction":
		return "none", true
	case "", "unspecified":
		return "", true
	}
	return "", false
}

// epochToTime accepts unix seconds or milliseconds (a ms
// epoch read as seconds is year ~55000 and never expires).
func epochToTime(n float64) (time.Time, error) {
	if n < 0 {
		return time.Time{}, fmt.Errorf("negative expiry")
	}
	if n > 1e11 {
		n = n / 1000 // milliseconds
	}
	return time.Unix(int64(n), 0).UTC(), nil
}

func parseExpiry(raw json.RawMessage, field, name string) (*time.Time, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var s string
	if err := json.Unmarshal(raw, &s); err == nil {
		for _, layout := range []string{time.RFC3339, time.RFC1123, "Mon, 02 Jan 2006 15:04:05 GMT", time.RFC1123Z} {
			if t, err := time.Parse(layout, s); err == nil {
				return &t, nil
			}
		}
		return nil, fmt.Errorf("cookie %q %s is not a recognised date (want RFC 3339, e.g. 2027-01-01T00:00:00Z)", name, field)
	}
	var n float64
	if err := json.Unmarshal(raw, &n); err == nil {
		t, err := epochToTime(n)
		if err != nil {
			return nil, fmt.Errorf("cookie %q %s must not be negative", name, field)
		}
		return &t, nil
	}
	return nil, fmt.Errorf("cookie %q %s must be an RFC 3339 string or unix seconds/milliseconds", name, field)
}

func (cj cookieJSON) toCookie() (Cookie, []string, error) {
	var warnings []string
	c := Cookie{Name: strings.TrimSpace(cj.Name), Value: cj.Value,
		Domain: normalizeDomain(cj.Domain), Path: strings.TrimSpace(cj.Path)}
	if c.Path == "" {
		c.Path = "/"
	} else if !strings.HasPrefix(c.Path, "/") {
		c.Path = "/" + c.Path
	}
	if cj.HTTPOnly != nil || cj.Secure != nil || cj.SameSite != nil || cj.Session != nil || cj.HostOnly != nil {
		c.FlagsKnown = true
	}
	if cj.HTTPOnly != nil {
		c.HTTPOnly = *cj.HTTPOnly
	}
	if cj.Secure != nil {
		c.Secure = *cj.Secure
	}
	if cj.Session != nil {
		c.SessionCookie = *cj.Session
	}
	if cj.HostOnly != nil {
		c.HostOnly = *cj.HostOnly
	}
	if cj.FlagsKnown != nil && *cj.FlagsKnown {
		c.FlagsKnown = true
	}
	if cj.SameSite != nil {
		ss, ok := normalizeSameSite(*cj.SameSite)
		if !ok {
			return c, warnings, fmt.Errorf("cookie %q sameSite is not strict, lax, none or no_restriction", c.Name)
		}
		c.SameSite = ss
	}
	expExpires, err := parseExpiry(cj.Expires, "expires", c.Name)
	if err != nil {
		return c, warnings, err
	}
	if len(cj.ExpirationDate) > 0 && string(cj.ExpirationDate) != "null" {
		var n float64
		if err := json.Unmarshal(cj.ExpirationDate, &n); err != nil {
			return c, warnings, fmt.Errorf("cookie %q expirationDate must be unix seconds or milliseconds (Cookie-Editor form)", c.Name)
		}
		t, err := epochToTime(n)
		if err != nil {
			return c, warnings, fmt.Errorf("cookie %q expirationDate must not be negative", c.Name)
		}
		if expExpires != nil && !expExpires.Equal(t) {
			return c, warnings, fmt.Errorf("cookie %q has contradictory expiries in expires vs expirationDate", c.Name)
		}
		if expExpires == nil {
			c.Expires = &t
		} else {
			c.Expires = expExpires
		}
	} else if expExpires != nil {
		c.Expires = expExpires
	}
	if c.SessionCookie && c.Expires != nil {
		return c, warnings, fmt.Errorf("cookie %q is a session cookie (session:true) but carries an expiry", c.Name)
	}
	return c, warnings, nil
}

// splitCookiePairs splits on ';' respecting double-quoted
// values (a quoted value may itself contain ';').
func splitCookiePairs(s string) []string {
	var parts []string
	var b strings.Builder
	inQuote := false
	for _, ch := range s {
		switch {
		case ch == '"':
			inQuote = !inQuote
			b.WriteRune(ch)
		case ch == ';' && !inQuote:
			parts = append(parts, b.String())
			b.Reset()
		default:
			b.WriteRune(ch)
		}
	}
	parts = append(parts, b.String())
	return parts
}

func unquoteValue(v string) string {
	v = strings.TrimSpace(v)
	if len(v) >= 2 && v[0] == '"' && v[len(v)-1] == '"' {
		return v[1 : len(v)-1]
	}
	return v
}

// dedupCookies applies duplicate last-wins (name+domain+path)
// and drops empty values, warning for each. Order is first
// appearance; the surviving value is the last one seen — the
// browser's answer, stated once for every consumer.
func dedupCookies(in []Cookie) ([]Cookie, []string) {
	var warnings []string
	pos := map[string]int{}
	out := make([]Cookie, 0, len(in))
	for _, c := range in {
		if c.Value == "" {
			warnings = append(warnings, fmt.Sprintf("cookie %q has an empty value (cleared cookie) — skipped", c.Name))
			continue
		}
		key := strings.ToLower(c.Name) + "|" + strings.ToLower(c.Domain) + "|" + c.Path
		if i, dup := pos[key]; dup {
			warnings = append(warnings, fmt.Sprintf("duplicate cookie %q — last value wins", c.Name))
			out[i] = c
			continue
		}
		pos[key] = len(out)
		out = append(out, c)
	}
	return out, warnings
}

var setCookieAttrs = map[string]bool{
	"path": true, "domain": true, "expires": true, "max-age": true,
	"samesite": true, "httponly": true, "secure": true, "partitioned": true,
}

// parseSetCookie parses one Set-Cookie value (label already
// stripped) into one cookie with its attributes.
func parseSetCookie(s string) (Cookie, []string, error) {
	parts := splitCookiePairs(s)
	if len(parts) == 0 {
		return Cookie{}, nil, fmt.Errorf("empty Set-Cookie line")
	}
	first := strings.TrimSpace(parts[0])
	eq := strings.Index(first, "=")
	if eq <= 0 {
		return Cookie{}, nil, fmt.Errorf("Set-Cookie line has no name=value pair (input not echoed)")
	}
	c := Cookie{Name: strings.TrimSpace(first[:eq]), Value: unquoteValue(first[eq+1:]), Path: "/", FlagsKnown: true}
	var warnings []string
	for _, p := range parts[1:] {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		k, v, hasEq := strings.Cut(p, "=")
		switch strings.ToLower(strings.TrimSpace(k)) {
		case "path":
			if hasEq && strings.TrimSpace(v) != "" {
				c.Path = strings.TrimSpace(v)
				if !strings.HasPrefix(c.Path, "/") {
					c.Path = "/" + c.Path
				}
			}
		case "domain":
			if hasEq {
				c.Domain = normalizeDomain(v)
			}
		case "expires":
			if hasEq {
				for _, layout := range []string{"Mon, 02 Jan 2006 15:04:05 GMT", time.RFC1123, time.RFC3339} {
					if t, err := time.Parse(layout, strings.TrimSpace(v)); err == nil {
						c.Expires = &t
						break
					}
				}
			}
		case "max-age":
			if hasEq {
				if n, err := strconv.Atoi(strings.TrimSpace(v)); err == nil {
					t := time.Now().Add(time.Duration(n) * time.Second).UTC()
					c.Expires = &t
				}
			}
		case "samesite":
			if hasEq {
				if ss, ok := normalizeSameSite(v); ok {
					c.SameSite = ss
				}
			}
		case "httponly":
			c.HTTPOnly = true
		case "secure":
			c.Secure = true
		default:
			warnings = append(warnings, "unknown Set-Cookie attribute ignored (name only, value not echoed)")
		}
	}
	return c, warnings, nil
}

func looksLikeSetCookie(s string) bool {
	parts := splitCookiePairs(s)
	attrs := 0
	for _, p := range parts[1:] {
		k, _, _ := strings.Cut(strings.TrimSpace(p), "=")
		if setCookieAttrs[strings.ToLower(strings.TrimSpace(k))] {
			attrs++
		}
	}
	return attrs >= 2
}

var (
	curlCookieRe = regexp.MustCompile(`(?i)(?:-H|--header)\s+['"]cookie:\s*([^'"]+)['"]|--cookie\s+['"]([^'"]+)['"]|\s-b\s+['"]([^'"]+)['"]|"cookie"\s*:\s*"([^"]+)"|'cookie'\s*:\s*'([^']+)'`)
	authHeaderRe = regexp.MustCompile(`(?i)authorization\s*:`)
)

// ParseHeaderCookies parses a raw Cookie header value. See
// ParseHeaderCookiesWithWarnings for the full contract.
func ParseHeaderCookies(header string) ([]Cookie, error) {
	cookies, _, err := ParseHeaderCookiesWithWarnings(header)
	return cookies, err
}

// ParseHeaderCookiesWithWarnings is ParseHeaderCookies plus
// the per-cookie warnings (skipped empties, duplicates,
// ignored attributes, Authorization-not-stored). Warnings
// name cookies only — never values.
func ParseHeaderCookiesWithWarnings(header string) ([]Cookie, []string, error) {
	header = strings.TrimSpace(stripBOM(header))
	if header == "" {
		return nil, nil, fmt.Errorf("empty cookie input — paste a Cookie header (name=value), Set-Cookie line(s), or a JSON cookie list")
	}
	lower := strings.ToLower(header)
	// Copy-as-cURL / fetch.
	if strings.HasPrefix(lower, "curl ") || strings.Contains(lower, "fetch(") {
		m := curlCookieRe.FindStringSubmatch(header)
		if m == nil {
			return nil, nil, fmt.Errorf("curl/fetch paste holds no Cookie header — paste the Cookie header itself (name=value); input not echoed")
		}
		val := ""
		for _, g := range m[1:] {
			if g != "" {
				val = g
				break
			}
		}
		cookies, warnings, err := ParseHeaderCookiesWithWarnings(val)
		if authHeaderRe.MatchString(header) {
			warnings = append(warnings, "Authorization header in the paste was NOT stored — cookie capture stores cookies only")
		}
		return cookies, warnings, err
	}
	// Multi-line: Set-Cookie lines / DevTools headers block.
	if strings.Contains(header, "\n") {
		var setCookies, cookieLines []string
		sawAuth := false
		for _, line := range strings.Split(header, "\n") {
			line = strings.TrimSpace(stripBOM(line))
			ll := strings.ToLower(line)
			switch {
			case strings.HasPrefix(ll, "set-cookie:"):
				setCookies = append(setCookies, strings.TrimSpace(line[len("set-cookie:"):]))
			case strings.HasPrefix(ll, "cookie:"):
				cookieLines = append(cookieLines, strings.TrimSpace(line[len("cookie:"):]))
			case strings.HasPrefix(ll, "authorization:"):
				sawAuth = true
			}
		}
		if len(setCookies) > 0 {
			var all []Cookie
			var warnings []string
			for _, sc := range setCookies {
				c, w, err := parseSetCookie(sc)
				warnings = append(warnings, w...)
				if err != nil {
					warnings = append(warnings, "one Set-Cookie line skipped: "+err.Error())
					continue
				}
				all = append(all, c)
			}
			return finishCookies(all, warnings)
		}
		if len(cookieLines) > 0 {
			return ParseHeaderCookiesWithWarnings(strings.Join(cookieLines, "; "))
		}
		if sawAuth {
			return nil, nil, fmt.Errorf("paste holds an Authorization header but no Cookie header — Bearer-only capture is not stored as a cookie; paste the Cookie header (input not echoed)")
		}
		// Fall through: maybe a wrapped single header.
		header = strings.Join(strings.Fields(header), " ")
		lower = strings.ToLower(header)
	}
	if strings.HasPrefix(lower, "set-cookie:") {
		c, warnings, err := parseSetCookie(strings.TrimSpace(header[len("set-cookie:"):]))
		if err != nil {
			return nil, warnings, err
		}
		return finishCookies([]Cookie{c}, warnings)
	}
	if strings.HasPrefix(lower, "authorization:") {
		return nil, nil, fmt.Errorf("paste is an Authorization header, not a cookie — Bearer-only capture is not stored as a cookie; paste the Cookie header (input not echoed)")
	}
	if i := strings.Index(header, ":"); i >= 0 && strings.EqualFold(strings.TrimSpace(header[:i]), "cookie") {
		header = strings.TrimSpace(header[i+1:])
	}
	if looksLikeSetCookie(header) {
		c, warnings, err := parseSetCookie(header)
		if err != nil {
			return nil, warnings, err
		}
		return finishCookies([]Cookie{c}, warnings)
	}
	var all []Cookie
	var warnings []string
	for _, p := range splitCookiePairs(header) {
		p = strings.TrimSpace(p)
		if p == "" {
			continue
		}
		eq := strings.Index(p, "=")
		if eq <= 0 {
			// Never echo the pair: a bare token paste IS the
			// credential (P0-5).
			warnings = append(warnings, "one pasted item has no name=value shape — skipped (input not echoed)")
			continue
		}
		all = append(all, Cookie{Name: strings.TrimSpace(p[:eq]), Value: unquoteValue(p[eq+1:]), Path: "/"})
	}
	return finishCookies(all, warnings)
}

// finishCookies validates per-cookie (skip-with-warning),
// dedups last-wins, and errors only when nothing usable
// remains.
func finishCookies(in []Cookie, warnings []string) ([]Cookie, []string, error) {
	var valid []Cookie
	var firstErr error
	for _, c := range in {
		if c.Value == "" {
			valid = append(valid, c) // dedupCookies warns + skips
			continue
		}
		if err := ValidateCookie(c); err != nil {
			warnings = append(warnings, err.Error()+" — skipped")
			if firstErr == nil {
				firstErr = err
			}
			continue
		}
		valid = append(valid, c)
	}
	out, dw := dedupCookies(valid)
	warnings = append(warnings, dw...)
	if len(out) == 0 {
		if firstErr != nil {
			return nil, warnings, firstErr
		}
		return nil, warnings, fmt.Errorf("no usable cookies found — paste a Cookie header (name=value), Set-Cookie line(s), or a JSON cookie list (input not echoed)")
	}
	return out, warnings, nil
}

// ParseCookies parses one cookie-input payload into cookies.
func ParseCookies(data []byte) ([]Cookie, error) {
	cookies, _, err := ParseCookiesWithWarnings(data)
	return cookies, err
}

// ParseCookiesWithWarnings is ParseCookies plus warnings
// (unknown JSON keys are named, never silently dropped).
func ParseCookiesWithWarnings(data []byte) ([]Cookie, []string, error) {
	trimmed := strings.TrimSpace(stripBOM(string(data)))
	if trimmed == "" {
		return nil, nil, fmt.Errorf("empty cookie input — paste a Cookie header (name=value), Set-Cookie line(s), or a JSON cookie list")
	}
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		return ParseHeaderCookiesWithWarnings(trimmed)
	}
	clean := []byte(trimmed)
	if strings.HasPrefix(trimmed, "[") {
		var arr []cookieJSON
		if err := json.Unmarshal(clean, &arr); err != nil {
			return nil, nil, fmt.Errorf("cookie JSON array must hold objects like {\"name\":...,\"value\":...} (input not echoed)")
		}
		if len(arr) == 0 {
			return nil, nil, fmt.Errorf("cookie JSON array is empty — paste at least one cookie")
		}
		var rawArr []map[string]json.RawMessage
		_ = json.Unmarshal(clean, &rawArr)
		return cookiesFromJSON(arr, rawArr)
	}
	var obj map[string]json.RawMessage
	if err := json.Unmarshal(clean, &obj); err != nil {
		return nil, nil, fmt.Errorf("cookie JSON object does not parse (input not echoed)")
	}
	if rawCookies, ok := obj["cookies"]; ok {
		var arr []cookieJSON
		if err := json.Unmarshal(rawCookies, &arr); err != nil {
			return nil, nil, fmt.Errorf("\"cookies\" must be an array of {\"name\":...,\"value\":...} objects (input not echoed)")
		}
		if len(arr) == 0 {
			return nil, nil, fmt.Errorf("\"cookies\" is empty — paste at least one cookie")
		}
		var rawArr []map[string]json.RawMessage
		_ = json.Unmarshal(rawCookies, &rawArr)
		return cookiesFromJSON(arr, rawArr)
	}
	if _, hasName := obj["name"]; hasName {
		var cj cookieJSON
		if err := json.Unmarshal(clean, &cj); err != nil {
			return nil, nil, fmt.Errorf("cookie JSON object must look like {\"name\":...,\"value\":...} (input not echoed)")
		}
		return cookiesFromJSON([]cookieJSON{cj}, []map[string]json.RawMessage{obj})
	}
	return nil, nil, fmt.Errorf("cookie JSON must be a cookie object {\"name\":...,\"value\":...}, an array of them, or {\"cookies\":[...]} — got keys %s", keysOf(obj))
}

func cookiesFromJSON(arr []cookieJSON, rawArr []map[string]json.RawMessage) ([]Cookie, []string, error) {
	var out []Cookie
	var warnings []string
	for i, cj := range arr {
		if i < len(rawArr) {
			for k := range rawArr[i] {
				if !knownCookieKeys[k] {
					warnings = append(warnings, fmt.Sprintf("unknown cookie JSON key %q ignored", k))
				}
			}
		}
		c, w, err := cj.toCookie()
		warnings = append(warnings, w...)
		if err != nil {
			return nil, warnings, err
		}
		out = append(out, c)
	}
	return finishCookies(out, warnings)
}

func keysOf(obj map[string]json.RawMessage) string {
	keys := make([]string, 0, len(obj))
	for k := range obj {
		keys = append(keys, strconv.Quote(k))
	}
	return strings.Join(keys, ", ")
}

// ParseSessionInput parses one session's cookie input and
// binds it to role. A "role"/"target" key inside the JSON,
// when present, is preserved (target) / must agree (role) —
// never silently overwritten by the caller afterwards.
func ParseSessionInput(data []byte, role string) (Session, error) {
	sess, _, err := ParseSessionInputWithWarnings(data, role)
	return sess, err
}

func ParseSessionInputWithWarnings(data []byte, role string) (Session, []string, error) {
	role = strings.TrimSpace(role)
	if role == "" {
		return Session{}, nil, fmt.Errorf("a role is required (e.g. test-a) — pass --role test-a")
	}
	trimmed := strings.TrimSpace(stripBOM(string(data)))
	var jsonTarget string
	if strings.HasPrefix(trimmed, "{") {
		var obj map[string]json.RawMessage
		if err := json.Unmarshal([]byte(trimmed), &obj); err == nil {
			if rawSessions, ok := obj["sessions"]; ok {
				var arr []sessionJSON
				if err := json.Unmarshal(rawSessions, &arr); err != nil {
					return Session{}, nil, fmt.Errorf("auth add: \"sessions\" must be an array of sessions (input not echoed)")
				}
				if len(arr) == 0 {
					return Session{}, nil, fmt.Errorf("auth add: sessions file holds no sessions")
				}
				if len(arr) > 1 {
					return Session{}, nil, fmt.Errorf("auth add: file holds %d sessions — import all of them with `shikari auth import <file>` (auth add takes one session)", len(arr))
				}
				sess, err := arr[0].toSession()
				if err != nil {
					return Session{}, nil, err
				}
				if sess.Role == "" {
					sess.Role = role
				} else if sess.Role != role {
					return Session{}, nil, fmt.Errorf("JSON role %q does not match --role %q — use one role", sess.Role, role)
				}
				return sess, nil, nil
			}
			if rawRole, ok := obj["role"]; ok {
				var jr string
				if err := json.Unmarshal(rawRole, &jr); err == nil && jr != "" && jr != role {
					return Session{}, nil, fmt.Errorf("JSON role %q does not match --role %q — use one role", jr, role)
				}
			}
			if rawTarget, ok := obj["target"]; ok {
				var jt string
				if err := json.Unmarshal(rawTarget, &jt); err == nil {
					jsonTarget = NormalizeTarget(jt)
				}
			}
		}
	}
	// Bearer / localStorage capture: auth headers ride
	// alongside cookies, or alone (Bearer-only APIs).
	headers := extractAuthHeaders(trimmed)
	var headerWarnings []string
	if strings.HasPrefix(trimmed, "{") {
		var obj map[string]json.RawMessage
		if json.Unmarshal([]byte(trimmed), &obj) == nil {
			if hj, w := headersFromJSON(obj); len(hj) > 0 {
				if headers == nil {
					headers = hj
				} else {
					for k, v := range hj {
						headers[k] = v
					}
				}
				headerWarnings = append(headerWarnings, w...)
			}
		}
	}
	cookies, warnings, err := ParseCookiesWithWarnings(data)
	warnings = append(headerWarnings, warnings...)
	if err != nil {
		if len(headers) == 0 {
			return Session{}, warnings, err
		}
		// Bearer-only paste: no cookies is fine now.
		cookies = nil
		warnings = append(warnings, "Authorization header stored for Bearer capture (value never shown); no cookies in this paste")
	} else if len(headers) > 0 {
		warnings = append(warnings, "Authorization/CSRF header(s) stored alongside cookies (values never shown)")
	}
	sess := Session{Role: role, Target: jsonTarget, Cookies: cookies, Headers: headers}
	if err := ValidateSession(sess); err != nil {
		return Session{}, warnings, err
	}
	return sess, warnings, nil
}

type sessionJSON struct {
	Role                 string            `json:"role"`
	Target               string            `json:"target,omitempty"`
	Cookies              []cookieJSON      `json:"cookies"`
	Cookie               string            `json:"cookie"`
	Headers              map[string]string `json:"headers,omitempty"`
	Authorization        string            `json:"authorization,omitempty"`
	Markers              []string          `json:"markers,omitempty"`
	IdentityHash         string            `json:"identity_hash,omitempty"`
	IdentitySource       string            `json:"identity_source,omitempty"`
	IdentifiedAuthCookie string            `json:"identified_auth_cookie,omitempty"`
	AuthConfidence       string            `json:"auth_confidence,omitempty"`
	ProfileHost          string            `json:"profile_host,omitempty"`
}

func (sj sessionJSON) toSession() (Session, error) {
	sess := Session{Role: strings.TrimSpace(sj.Role), Target: NormalizeTarget(sj.Target),
		IdentifiedAuthCookie: sj.IdentifiedAuthCookie, AuthConfidence: sj.AuthConfidence, ProfileHost: sj.ProfileHost,
		Markers: sj.Markers, IdentityHash: sj.IdentityHash, IdentitySource: sj.IdentitySource}
	for name, v := range sj.Headers {
		if cn := canonicalAuthHeader(name); cn != "" && strings.TrimSpace(v) != "" {
			if sess.Headers == nil {
				sess.Headers = map[string]string{}
			}
			sess.Headers[cn] = strings.TrimSpace(v)
		}
	}
	if strings.TrimSpace(sj.Authorization) != "" {
		if sess.Headers == nil {
			sess.Headers = map[string]string{}
		}
		sess.Headers["Authorization"] = strings.TrimSpace(sj.Authorization)
	}
	switch {
	case len(sj.Cookies) > 0:
		// Re-marshal to reuse the warnings path's raw-key scan
		// is unnecessary for the store file; parse directly.
		var rawArr []map[string]json.RawMessage
		if b, err := json.Marshal(sj.Cookies); err == nil {
			_ = json.Unmarshal(b, &rawArr)
		}
		cookies, _, err := cookiesFromJSON(sj.Cookies, rawArr)
		if err != nil {
			return sess, err
		}
		sess.Cookies = cookies
	case strings.TrimSpace(sj.Cookie) != "":
		cookies, err := ParseHeaderCookies(sj.Cookie)
		if err != nil {
			return sess, fmt.Errorf("session %q: %v", sess.Role, err)
		}
		sess.Cookies = cookies
	default:
		if len(sess.Headers) == 0 {
			return sess, fmt.Errorf("session %q has no cookies or auth headers — give \"cookies\": [...], \"cookie\": \"name=value\", or \"authorization\": \"Bearer ...\"", sess.Role)
		}
	}
	if err := ValidateSession(sess); err != nil {
		return Session{}, err
	}
	return sess, nil
}

// ParseSessionsFile parses a whole sessions file (store +
// auth import). Duplicate (target, role) rejected; a store
// version newer than this build understands is refused
// instead of silently misread.
func ParseSessionsFile(data []byte) ([]Session, error) {
	trimmed := strings.TrimSpace(stripBOM(string(data)))
	if trimmed == "" {
		return nil, fmt.Errorf("sessions file is empty — add a session with `shikari auth add --role test-a --paste`")
	}
	if !strings.HasPrefix(trimmed, "{") && !strings.HasPrefix(trimmed, "[") {
		return nil, fmt.Errorf("sessions file must be JSON (an array of sessions or {\"sessions\": [...]}) — got plain text (input not echoed)")
	}
	clean := []byte(trimmed)
	var doc struct {
		Version  int           `json:"version"`
		Sessions []sessionJSON `json:"sessions"`
	}
	if strings.HasPrefix(trimmed, "{") {
		if err := json.Unmarshal(clean, &doc); err != nil {
			return nil, fmt.Errorf("sessions file does not parse (input not echoed)")
		}
		if doc.Version > 1 {
			return nil, fmt.Errorf("sessions file version %d is newer than this build understands (max 1) — refusing to misread it", doc.Version)
		}
		if doc.Sessions == nil {
			return nil, fmt.Errorf("sessions file object must hold a \"sessions\" array")
		}
		return sessionsFromJSON(doc.Sessions)
	}
	var arr []sessionJSON
	if err := json.Unmarshal(clean, &arr); err != nil {
		return nil, fmt.Errorf("sessions file does not parse (input not echoed)")
	}
	if len(arr) == 0 {
		return nil, fmt.Errorf("sessions file holds no sessions — add one with `shikari auth add --role test-a --paste`")
	}
	return sessionsFromJSON(arr)
}

func sessionsFromJSON(arr []sessionJSON) ([]Session, error) {
	out := make([]Session, 0, len(arr))
	seen := map[string]bool{}
	for _, sj := range arr {
		sess, err := sj.toSession()
		if err != nil {
			return nil, err
		}
		if seen[sess.Key()] {
			return nil, fmt.Errorf("sessions file names role %q twice for target %q — each account once per target", sess.Role, sess.Target)
		}
		seen[sess.Key()] = true
		out = append(out, sess)
	}
	return out, nil
}
