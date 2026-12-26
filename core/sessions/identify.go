package sessions

// Per-site cookie identification (DESIGN.md §1.4, first slice,
// 3 Dec 2026): static ranking (Pass 0/1) + live ablation
// (Pass 2). Every cookie in the pasted session is a candidate;
// live behaviour, not the name, decides which one carries the
// session. No cookie VALUE is ever logged, reported or returned
// here — only names, scores, statuses and body-equality
// booleans.
//
// Honesty notes (DESIGN.md §4.1): the static weights are
// starting values, not measured precision. A static score never
// confirms a cookie on its own; only live ablation does.
// Rotation (S8) scores 0 until a second capture exists — the
// diffing itself is a later slice.

import (
	"fmt"
	"math"
	"net"
	"net/url"
	"sort"
	"strings"
	"time"
)

// Auth-confidence values recorded on a Session after
// identification runs (DESIGN.md §3.1 store extension).
const (
	AuthConfidenceConfirmed    = "confirmed-auth"
	AuthConfidenceLikely       = "likely-auth"
	AuthConfidenceUnidentified = "unidentified"
)

// AblationCap is the live-ablation budget: at most 5 candidates
// per session per run (pacing + WAF budget, DESIGN.md §1.4).
// The #2-ranked candidate is always tested, even when #1
// already confirmed (a site can hold two auth cookies).
const AblationCap = 5

// LikelyStaticThreshold is the static score a one-half
// ablation needs to reach "likely-auth" (DESIGN.md §1.5): a
// remove-only flip OR a solo-only reproduction, plus a strong
// static prior, is likely — never confirmed.
const LikelyStaticThreshold = 25

// CookieRank is one candidate cookie's static standing: its
// score, which signals fired, and why it was excluded when it
// was (empty Excluded = testable). Names only, never values.
type CookieRank struct {
	Name     string   `json:"name"`
	Domain   string   `json:"domain,omitempty"`
	Path     string   `json:"path,omitempty"`
	Score    int      `json:"score"`
	Signals  []string `json:"signals,omitempty"`
	Excluded string   `json:"excluded,omitempty"`
}

// AblationEvidence is one candidate's live-ablation outcome:
// the remove-only half (does taking this cookie away break
// the authed response?) and the solo-only half (does this
// cookie alone reproduce it?). Bodies are compared by
// equality only — never stored, never printed.
type AblationEvidence struct {
	Name               string `json:"name"`
	StaticScore        int    `json:"static_score"`
	RemoveFlips        bool   `json:"remove_flips"`
	RemoveStatus       int    `json:"remove_status"`
	RemoveMatchesGuest bool   `json:"remove_matches_guest"`
	SoloReproduces     bool   `json:"solo_reproduces"`
	SoloStatus         int    `json:"solo_status"`
	Verdict            string `json:"verdict"` // confirmed-auth|likely-auth|not-auth
}

// Identification is the full Pass 0–2 record for one session:
// the ranked table, the ablation evidence, and the verdict.
// It is the input to the store extension (Session.
// IdentifiedAuthCookie / AuthConfidence / ProfileHost).
type Identification struct {
	Role             string             `json:"role"`
	TargetHost       string             `json:"target_host"`
	Route            string             `json:"route,omitempty"`
	Confidence       string             `json:"confidence"`
	AuthCookie       string             `json:"auth_cookie,omitempty"`
	SecondAuthCookie string             `json:"second_auth_cookie,omitempty"`
	Ranked           []CookieRank       `json:"ranked,omitempty"`
	Excluded         []CookieRank       `json:"excluded,omitempty"`
	Ablations        []AblationEvidence `json:"ablations,omitempty"`
	RequestsSent     int                `json:"requests_sent"`
	Note             string             `json:"note,omitempty"`
}

// BodyProbeFunc is the one request ablation makes: a
// scope-guarded GET with the given Cookie header, returning
// the HTTP status and the response body. The caller wires
// core.Client (GetWithCookie); this package never dials
// anything itself, so a unit test can stub the probe without
// a server. Bodies are compared, never logged.
type BodyProbeFunc func(url, cookieHeader string) (status int, body string, err error)

// tierAName reports whether a cookie name matches the Tier A
// auth-name list (DESIGN.md §1.3 S4): session/sess/auth/
// token/jwt/sid and the well-known session names, plus the
// __Host-/__Secure- prefixes.
func tierAName(lower string) bool {
	stripped := strings.NewReplacer("_", "", "-", "", ".", "").Replace(lower)
	for _, sub := range []string{"session", "sess", "auth", "token", "jwt", "sid", "phpsessid", "connectsid", "accesstoken", "refreshtoken", "idtoken", "sbaccesstoken"} {
		if strings.Contains(stripped, sub) {
			return true
		}
	}
	return strings.HasPrefix(lower, "__host-") || strings.HasPrefix(lower, "__secure-")
}

// tierBName reports whether a cookie name matches the Tier B
// auth-adjacent list (S4): login/user/account/identity/csrf.
// A CSRF cookie is auth-adjacent, not auth — it scores here
// and never passes ablation on its own for a GET probe.
func tierBName(lower string) bool {
	stripped := strings.NewReplacer("_", "", "-", "", ".", "").Replace(lower)
	for _, sub := range []string{"login", "user", "account", "identity", "csrf"} {
		if strings.Contains(stripped, sub) {
			return true
		}
	}
	return false
}

// shannonPerChar is the Shannon entropy of the value in bits
// per character (S7). Short/low-entropy values (preferences,
// consent flags) score near zero; random tokens score high.
func shannonPerChar(value string) float64 {
	if len(value) == 0 {
		return 0
	}
	counts := map[byte]int{}
	for i := 0; i < len(value); i++ {
		counts[value[i]]++
	}
	var h float64
	n := float64(len(value))
	for _, c := range counts {
		p := float64(c) / n
		h -= p * math.Log2(p)
	}
	return h
}

// jwtShaped reports whether the value looks like a JWT:
// three non-empty dot-separated base64url segments (S7).
func jwtShaped(value string) bool {
	parts := strings.Split(value, ".")
	if len(parts) != 3 {
		return false
	}
	for _, p := range parts {
		if p == "" {
			return false
		}
		for i := 0; i < len(p); i++ {
			c := p[i]
			if !(c >= 'A' && c <= 'Z' || c >= 'a' && c <= 'z' || c >= '0' && c <= '9' || c == '-' || c == '_') {
				return false
			}
		}
	}
	return true
}

// scoreCookie is Pass 1 (static score, no network) for one
// testable cookie. The caller has already applied the Pass 0
// exclusions, so this never sees a third-party or expired
// cookie. Weights are DESIGN.md §1.3 starting values.
func scoreCookie(c Cookie, targetHost string) CookieRank {
	r := CookieRank{Name: c.Name, Domain: c.Domain, Path: c.Path}
	lower := strings.ToLower(c.Name)
	// S4 — name pattern.
	switch {
	case tierAName(lower):
		r.Score += 25
		r.Signals = append(r.Signals, "S4:tier-A-name")
	case tierBName(lower):
		r.Score += 10
		r.Signals = append(r.Signals, "S4:tier-B-name")
	}
	// S5 — flags (only when the import actually carried them;
	// a raw-header paste has FlagsKnown=false and scores 0
	// here — "unknown" is not "false", DESIGN.md §1.2 D1).
	if c.FlagsKnown {
		if c.HTTPOnly {
			r.Score += 15
			r.Signals = append(r.Signals, "S5:httpOnly")
		} else {
			// The server explicitly did not mark it — a weak
			// negative. Unknown (raw header) scores 0, not -5.
			r.Score -= 5
			r.Signals = append(r.Signals, "S5:no-httpOnly")
		}
		if c.Secure {
			r.Score += 10
			r.Signals = append(r.Signals, "S5:secure")
		}
		switch c.SameSite {
		case "lax", "strict":
			r.Score += 5
			r.Signals = append(r.Signals, "S5:sameSite-"+c.SameSite)
		}
		if strings.HasPrefix(lower, "__host-") || strings.HasPrefix(lower, "__secure-") {
			r.Score += 10
			r.Signals = append(r.Signals, "S5:host-secure-prefix")
		}
	}
	// S6 — expiry shape.
	if c.SessionCookie {
		r.Score += 10
		r.Signals = append(r.Signals, "S6:session-cookie")
	} else if c.Expires != nil {
		ttl := time.Until(*c.Expires)
		switch {
		case ttl <= 24*time.Hour:
			r.Score += 10
			r.Signals = append(r.Signals, "S6:short-expiry")
		case ttl <= 30*24*time.Hour:
			r.Score += 5
			r.Signals = append(r.Signals, "S6:medium-expiry")
		case ttl > 365*24*time.Hour:
			r.Score -= 10
			r.Signals = append(r.Signals, "S6:far-future-expiry")
		}
	}
	// S7 — value entropy + length, capped at +15 so it can
	// never outvote S1/S2; low-entropy/short values are
	// preferences, not sessions.
	ent := shannonPerChar(c.Value)
	s7 := 0
	if len(c.Value) < 8 || ent < 2.0 {
		s7 = -15
		r.Signals = append(r.Signals, "S7:low-entropy-short")
	} else {
		if ent >= 3.5 && len(c.Value) >= 20 {
			s7 += 15
			r.Signals = append(r.Signals, "S7:high-entropy-long")
		}
		if jwtShaped(c.Value) {
			s7 += 10
			r.Signals = append(r.Signals, "S7:jwt-shaped")
		}
		if s7 > 15 {
			s7 = 15
		}
	}
	r.Score += s7
	// S8 — scope (rotation scores 0: no second capture yet).
	if c.Domain != "" {
		if cookieDomainMatches(targetHost, c.Domain) {
			if c.Path == "/" || strings.HasPrefix(c.Path, "/api") {
				r.Score += 5
				r.Signals = append(r.Signals, "S8:scope-path")
			}
		}
	}
	if r.Signals == nil {
		r.Signals = []string{}
	}
	return r
}

// RankCookies runs Pass 0 (intake + exclusion, no network) and
// Pass 1 (static score, no network) for one session. The
// ranked slice is sorted desc by (score, file order); the
// excluded slice records what Pass 0 dropped and why —
// third-party-domain, expired, duplicate — never silently.
func RankCookies(sess Session, targetHost string) (ranked, excluded []CookieRank) {
	seen := map[string]bool{}
	for _, c := range sess.Cookies {
		key := strings.ToLower(c.Name) + "|" + strings.ToLower(c.Domain) + "|" + c.Path
		if seen[key] {
			excluded = append(excluded, CookieRank{Name: c.Name, Domain: c.Domain, Path: c.Path, Excluded: "duplicate"})
			continue
		}
		seen[key] = true
		if c.Domain != "" && !cookieDomainMatches(targetHost, c.Domain) {
			excluded = append(excluded, CookieRank{Name: c.Name, Domain: c.Domain, Path: c.Path, Excluded: "third-party-domain"})
			continue
		}
		if c.Expires != nil && time.Now().After(*c.Expires) {
			excluded = append(excluded, CookieRank{Name: c.Name, Domain: c.Domain, Path: c.Path, Excluded: "expired"})
			continue
		}
		ranked = append(ranked, scoreCookie(c, targetHost))
	}
	sort.SliceStable(ranked, func(i, j int) bool { return ranked[i].Score > ranked[j].Score })
	if ranked == nil {
		ranked = []CookieRank{}
	}
	if excluded == nil {
		excluded = []CookieRank{}
	}
	return ranked, excluded
}

// headerWithout renders the session's cookies minus the one
// named cookie (same name+domain+path), scope-filtered for the
// request URL — the remove-only half of ablation.
func headerWithout(sess Session, name, domain, path, rawURL string) string {
	kept := make([]Cookie, 0, len(sess.Cookies))
	for _, c := range sess.Cookies {
		if c.Name == name && c.Domain == domain && c.Path == path {
			continue
		}
		kept = append(kept, c)
	}
	trimmed := sess
	trimmed.Cookies = kept
	return headerForSession(trimmed, rawURL)
}

// findCookie returns the session cookie matching a rank entry.
func findCookie(sess Session, r CookieRank) (Cookie, bool) {
	for _, c := range sess.Cookies {
		if c.Name == r.Name && c.Domain == r.Domain && c.Path == r.Path {
			return c, true
		}
	}
	return Cookie{}, false
}

// IdentifyAuthCookie runs Pass 2 (live ablation) for one
// session: baseline (full session) + guest control on the first
// gated probe route, then remove-only + solo-only per candidate
// in ranked order, top AblationCap, always testing #2. A
// candidate is confirmed only when BOTH halves agree; one half
// plus a strong static score is likely-auth. The route must be
// gated (guest differs from baseline) or no confirmation is
// possible there — the run reports unidentified rather than
// guessing.
func IdentifyAuthCookie(probe BodyProbeFunc, base string, sess Session, targetHost string, routes []ProbeRoute) Identification {
	id := Identification{Role: sess.Role, TargetHost: targetHost, Confidence: AuthConfidenceUnidentified}
	ranked, excluded := RankCookies(sess, targetHost)
	id.Ranked = ranked
	id.Excluded = excluded
	if len(ranked) == 0 {
		id.Note = "no testable cookies — every cookie was excluded (third-party, expired or duplicate) or the session holds none"
		return id
	}
	if len(routes) == 0 {
		routes = []ProbeRoute{{Path: "/api/user/me"}}
	}
	// Baseline + guest control on the first gated route.
	var routeURL, baseBody, guestBody string
	var guestStatus int
	gated := false
	for _, rt := range routes {
		u := rt.URL(base)
		status, body, err := probe(u, sess.HeaderForURL(u))
		id.RequestsSent++
		if err != nil || status != 200 {
			continue
		}
		gs, gb, gerr := probe(u, "")
		id.RequestsSent++
		if gerr != nil {
			continue
		}
		if gs == 200 && gb == body {
			continue // route not gated — guest sees the same body
		}
		routeURL, baseBody, guestBody, guestStatus = u, body, gb, gs
		id.Route = rt.Path
		if rt.Host != "" {
			id.Route = rt.Host + rt.Path
		}
		gated = true
		break
	}
	if !gated {
		id.Note = fmt.Sprintf("route-not-gated: no probe route distinguished authed from guest (tried %d route(s)) — auth cookie unidentified, never guessed from the static score", len(routes))
		return id
	}
	// Ablation, ranked order, top cap, always #2.
	testSet := ranked
	if len(testSet) > AblationCap {
		testSet = testSet[:AblationCap]
	}
	var confirmed, likely []string
	testedSecond := len(testSet) < 2
	for i, r := range testSet {
		if _, ok := findCookie(sess, r); !ok {
			continue
		}
		ev := AblationEvidence{Name: r.Name, StaticScore: r.Score}
		// Remove-only half.
		remStatus, remBody, remErr := probe(routeURL, headerWithout(sess, r.Name, r.Domain, r.Path, routeURL))
		id.RequestsSent++
		if remErr == nil {
			ev.RemoveStatus = remStatus
			ev.RemoveFlips = remStatus != 200 || remBody != baseBody
			ev.RemoveMatchesGuest = remBody == guestBody && remStatus == guestStatus
		}
		// Solo-only half.
		soloStatus, soloBody, soloErr := probe(routeURL, r.Name+"="+mustCookieValue(sess, r))
		id.RequestsSent++
		if soloErr == nil {
			ev.SoloStatus = soloStatus
			ev.SoloReproduces = soloStatus == 200 && soloBody == baseBody
		}
		switch {
		case ev.RemoveFlips && ev.SoloReproduces:
			ev.Verdict = AuthConfidenceConfirmed
			confirmed = append(confirmed, r.Name)
		case (ev.RemoveFlips || ev.SoloReproduces) && r.Score >= LikelyStaticThreshold:
			ev.Verdict = AuthConfidenceLikely
			likely = append(likely, r.Name)
		default:
			ev.Verdict = "not-auth"
		}
		id.Ablations = append(id.Ablations, ev)
		if i == 1 {
			testedSecond = true
		}
		// Stop early on a confirmation once #2 has been
		// tested — never stop before #2 (two auth cookies).
		if len(confirmed) > 0 && testedSecond {
			break
		}
	}
	switch {
	case len(confirmed) > 0:
		id.Confidence = AuthConfidenceConfirmed
		id.AuthCookie = confirmed[0]
		if len(confirmed) > 1 {
			id.SecondAuthCookie = confirmed[1]
			id.Note = fmt.Sprintf("two auth cookies confirmed (%s, %s) — site may use access + refresh", confirmed[0], confirmed[1])
		}
	case len(likely) > 0:
		id.Confidence = AuthConfidenceLikely
		id.AuthCookie = likely[0]
		id.Note = "one ablation half only, plus a strong static score — likely-auth, not confirmed; needs a second route or a second capture"
	default:
		id.Note = "ablation found no auth cookie on this route — every tested candidate failed both halves"
	}
	return id
}

// mustCookieValue returns the value of the ranked cookie (the
// caller already proved it exists in the session).
func mustCookieValue(sess Session, r CookieRank) string {
	if c, ok := findCookie(sess, r); ok {
		return c.Value
	}
	return ""
}

// ApplyIdentification records an identification outcome on the
// session (DESIGN.md §3.1 store extension). The fields are
// written by the tool after Pass 2, never hand-edited into a
// claim: a later run re-runs Pass 2 rather than trusting them.
func ApplyIdentification(sess *Session, id Identification) {
	sess.ProfileHost = id.TargetHost
	sess.AuthConfidence = id.Confidence
	sess.IdentifiedAuthCookie = id.AuthCookie
}

// DomainMatches reports whether a cookie scoped to domain may
// be sent to host (exact or subdomain match). Exported for the
// R2 bridge (cmd_sessions.go), which filters Wave-1 cookies by
// the scope target before converting them.
func DomainMatches(host, domain string) bool {
	return cookieDomainMatches(host, domain)
}

// headerForSession renders a session's cookies scope-filtered
// for a request URL: bound-target gate first, then domain/path.
// Domainless cookies ride only for a target-bound session;
// unparseable URL sends nothing (fail-closed, was: all cookies).
func headerForSession(sess Session, rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return "" // fail-closed: never blast cookies at an unparseable URL
	}
	host := u.Hostname()
	if !sess.targetAllowsHost(host) {
		return ""
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	parts := make([]string, 0, len(sess.Cookies))
	for _, c := range sess.Cookies {
		if c.Domain == "" && NormalizeTarget(sess.Target) == "" {
			continue
		}
		if c.Domain != "" && !cookieMatchesHost(c, host) {
			continue
		}
		if !cookiePathMatches(path, c.Path) {
			continue
		}
		if !cookieSendable(c, u.Scheme, host) {
			continue
		}
		parts = append(parts, cookiePair(c))
	}
	return strings.Join(parts, "; ")
}

// cookieDomainMatches reports whether a cookie scoped to domain
// may be sent to host: exact match, or host is a subdomain of
// the cookie domain (a leading dot is ignored). Matching is
// case-insensitive and port-insensitive (the caller passes a
// bare hostname).
// cookieMatchesHost is cookieDomainMatches plus the hostOnly
// rule: a host-only cookie rides to its exact host only.
func cookieMatchesHost(c Cookie, host string) bool {
	if c.HostOnly {
		h := strings.ToLower(strings.TrimSpace(host))
		d := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(c.Domain, ".")))
		return h != "" && h == d
	}
	return cookieDomainMatches(host, c.Domain)
}

func cookieDomainMatches(host, domain string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	d := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(domain, ".")))
	if h == "" || d == "" {
		return false
	}
	if h == d {
		return true
	}
	return strings.HasSuffix(h, "."+d)
}

// cookiePathMatches reports whether a cookie scoped to
// cookiePath may be sent to request path reqPath (RFC 6265
// path-match: equal, or a prefix ending at a "/" boundary;
// "/" matches everything). An empty cookie path means "/".
func cookiePathMatches(reqPath, cookiePath string) bool {
	cp := cookiePath
	if cp == "" {
		cp = "/"
	}
	if cp == "/" {
		return true
	}
	if reqPath == cp {
		return true
	}
	if strings.HasPrefix(reqPath, cp) {
		if strings.HasSuffix(cp, "/") {
			return true
		}
		if len(reqPath) > len(cp) && reqPath[len(cp)] == '/' {
			return true
		}
	}
	return false
}

// cookieSendable is the browser sending rule the domain/path
// filter missed (backend next7): an expired cookie never
// rides, and a Secure cookie never rides plain http --
// except loopback, which browsers treat as trustworthy and
// the lab twin depends on. Scheme "" (host-only render)
// cannot judge Secure, so only expiry applies there.
func cookieSendable(c Cookie, scheme, host string) bool {
	if c.Expires != nil && !time.Now().Before(*c.Expires) {
		return false
	}
	if c.Secure && scheme != "" && !strings.EqualFold(scheme, "https") && !isLoopbackHost(host) {
		return false
	}
	return true
}

func isLoopbackHost(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}
