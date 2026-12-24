package sessions

import (
	"fmt"
	"net/url"
	"strings"
	"time"
)

// Live state of one session, as recorded by the live checker.
// Only the state, the probe status and the masked hash are ever
// stored or printed — never a cookie value.
type LiveState string

const (
	// Live means the probe answered 200 with the session: the
	// cookie works right now.
	Live LiveState = "live"
	// Expired means the probe answered 401/403: the session is
	// dead. The run stops for this cookie; the surface re-prompts
	// for a fresh one.
	Expired LiveState = "expired"
	// Unknown means the probe could not decide (network error, a
	// non-401 status, no /api/user/me route). The run proceeds
	// with the session but records the uncertainty — it never
	// claims "live" on inconclusive evidence.
	Unknown LiveState = "unknown"
)

// LiveResult is one session's live-check outcome.
type LiveResult struct {
	Role       string    `json:"role"`
	Target     string    `json:"target,omitempty"`
	State      LiveState `json:"state"`
	StatusCode int       `json:"status_code"`
	CheckedAt  time.Time `json:"checked_at"`
	Note       string    `json:"note,omitempty"`
	// Route names the probe route that decided the state
	// ("/api/user/me", or "hpanel.hostinger.com/" for the
	// hostinger fallback) — empty when no route decided.
	Route string `json:"route,omitempty"`
	// Hash identifies WHICH cookie was checked (truncated
	// SHA-256 of the header), without ever exposing the value.
	Hash string `json:"cookie_hash"`
}

// ProbeFunc is the one request the live checker makes: a
// scope-guarded GET with the session's Cookie header, returning
// the HTTP status. The caller wires core.Client (main passes an
// adapter); this package never dials anything itself, so a unit
// test can stub the probe without a server.
type ProbeFunc func(url, cookieHeader string) (status int, err error)

// BaseURLFor derives the probe base from a scope target: plain
// http for loopback targets (the twin), https everywhere else.
// The probe only ever hits in-scope hosts — the caller passes a
// base built from scope.yaml, never a user-typed URL.
func BaseURLFor(target string) string {
	if target == "127.0.0.1" || target == "localhost" || strings.HasPrefix(target, "127.") {
		return "http://" + target
	}
	return "https://" + target
}

// ProbeRoute is one live-check probe target: a path on the base
// host (Host empty), or a path on a named in-scope host (Host
// set — the hostinger hpanel fallback). The probe goes through
// the caller's scope-guarded client, so an out-of-scope Host is
// refused by the scope guard and the route stays unknown.
type ProbeRoute struct {
	Host string `json:"host,omitempty"`
	Path string `json:"path"`
}

// URL renders the probe URL for a route against base.
func (r ProbeRoute) URL(base string) string {
	base = strings.TrimSuffix(base, "/")
	if r.Host == "" {
		return base + r.Path
	}
	return BaseURLFor(r.Host) + r.Path
}

// DefaultProbeRoutes is the fallback-route set for a probe base
// (3 Dec 2026, G6). www.hostinger.com serves no /api/* at all
// (every /api/* path is 404 guest-side, verified 3 Dec 2026),
// so /api/user/me can never prove a session live there; the
// site-specific fallback is hpanel.hostinger.com / — guest gets
// 403 there, a live session must differ. hpanel is in the
// standing scope (in_scope); if a run's scope lacks it, the
// scope guard refuses the probe and the route stays unknown.
// Any other host gets the canonical /api/user/me only.
func DefaultProbeRoutes(base string) []ProbeRoute {
	host := ProbeHost(base)
	if host == "hostinger.com" || host == "www.hostinger.com" {
		return []ProbeRoute{{Host: "hpanel.hostinger.com", Path: "/"}, {Path: "/api/user/me"}}
	}
	return []ProbeRoute{{Path: "/api/user/me"}}
}

// ProbeHost extracts the bare lowercase hostname from a probe
// base URL (or a bare hostname). Exported for callers that need
// the request host for domain matching (auth identify).
func ProbeHost(base string) string {
	base = strings.TrimSuffix(strings.TrimSpace(base), "/")
	if strings.Contains(base, "://") {
		if u, err := url.Parse(base); err == nil && u.Host != "" {
			return strings.ToLower(u.Hostname())
		}
	}
	return strings.ToLower(strings.TrimSpace(base))
}

// LiveCheckWithRoutes validates one session against an ordered
// list of probe routes (3 Dec 2026, G6). Per route: 401/403
// with the session means expired; 200 means live ONLY when
// the guest control on the same route gets something else
// (401/403, a redirect to login, or a 404 for a route that
// exists authed) — a 200 both sides proves nothing (SPA shells
// and public routes return 200 to guests too). A route that
// cannot decide is recorded in the note and the next route is
// tried. Nothing decisive anywhere: one homepage probe for
// reachability, then unknown with every tried route named.
// Cookies are sent scope-filtered (HeaderForURL, G2).
// ProbeHeadersFunc sends with full auth headers (cookie +
// Bearer/CSRF). Guest = empty headers.
type ProbeHeadersFunc func(url string, headers map[string]string) (status int, err error)

func LiveCheckWithRoutes(probe ProbeFunc, base string, sess Session, routes []ProbeRoute) LiveResult {
	return liveCheck(probe, nil, base, sess, routes)
}

// LiveCheckHeadersWithRoutes is LiveCheckWithRoutes for
// Bearer/localStorage sessions: auth headers ride too.
func LiveCheckHeadersWithRoutes(probe ProbeHeadersFunc, base string, sess Session, routes []ProbeRoute) LiveResult {
	return liveCheck(nil, probe, base, sess, routes)
}

func liveCheck(probe ProbeFunc, probeH ProbeHeadersFunc, base string, sess Session, routes []ProbeRoute) LiveResult {
	base = strings.TrimSuffix(base, "/")
	res := LiveResult{Role: sess.Role, Target: NormalizeTarget(sess.Target), CheckedAt: time.Now().UTC(), Hash: AccountFingerprint(sess)}
	if sess.Expired() {
		res.State = Expired
		res.Note = "cookie expiry is past — re-add a fresh cookie"
		return res
	}
	// A session bound to a different target, or a legacy
	// unbound session with no provable owner, is never sent
	// here and never judged expired for it. Production callers
	// filter exact-target sessions before live-check
	// (liveCheckSessionsWithRoutes); re-capture binds legacy.
	baseHost := ProbeHost(base)
	if NormalizeTarget(sess.Target) == "" {
		res.State = Unknown
		res.Note = "session has no target binding (legacy unbound) - nothing sent; re-capture it for this target"
		return res
	} else if baseHost != "" && !sess.targetAllowsHost(baseHost) {
		res.State = Unknown
		res.Note = "session is bound to " + NormalizeTarget(sess.Target) + ", live-check base is " + baseHost + " - nothing sent, state undecided"
		return res
	}
	if len(routes) == 0 {
		routes = DefaultProbeRoutes(base)
	}
	send := func(u string, guest bool) (int, error) {
		if probeH != nil {
			if guest {
				return probeH(u, nil)
			}
			h := map[string]string{}
			if c := sess.HeaderForURL(u); c != "" {
				h["Cookie"] = c
			}
			if sess.targetAllowsHost(ProbeHost(u)) {
				for k, v := range sess.Headers {
					h[k] = v
				}
			}
			return probeH(u, h)
		}
		if guest {
			return probe(u, "")
		}
		return probe(u, sess.HeaderForURL(u))
	}
	var tried []string
	for _, rt := range routes {
		u := rt.URL(base)
		label := rt.Path
		if rt.Host != "" {
			label = rt.Host + rt.Path
		}
		status, err := send(u, false)
		if err != nil {
			tried = append(tried, label+": probe error")
			continue
		}
		switch {
		case status == 401:
			// 401 with the session: server says unauthenticated.
			res.State = Expired
			res.StatusCode = status
			res.Route = label
			res.Note = fmt.Sprintf("GET %s -> 401 with this session — re-add a fresh cookie", label)
			return res
		case status == 403:
			// Guest control: a WAF/role-forbidden 403 answers
			// the guest the same way — that is blocked, not
			// proof the cookie is dead.
			gs, gerr := send(u, true)
			if gerr == nil && gs == 403 {
				tried = append(tried, fmt.Sprintf("%s: %d both authed and guest (blocked/WAF, not proof of expiry)", label, status))
				continue
			}
			res.State = Expired
			res.StatusCode = status
			res.Route = label
			res.Note = fmt.Sprintf("GET %s -> %d with this session, guest -> %d — re-add a fresh cookie", label, status, gs)
			return res
		case status >= 300 && status < 400:
			// Authed redirect where the guest is NOT redirected
			// the same way reads as bounce-to-login (stale).
			// Both redirected = canonicalisation, undecided.
			gs, gerr := send(u, true)
			if gerr == nil && !(gs >= 300 && gs < 400) {
				res.State = Expired
				res.StatusCode = status
				res.Route = label
				res.Note = fmt.Sprintf("GET %s -> %d redirect with this session, guest -> %d (bounce-to-login shape) — re-add a fresh cookie", label, status, gs)
				return res
			}
			tried = append(tried, fmt.Sprintf("%s: %d both (redirect, undecided)", label, status))
		case status == 200:
			gs, gerr := send(u, true)
			if gerr != nil {
				tried = append(tried, label+": guest probe error")
				continue
			}
			if gs == 401 || gs == 403 || (gs >= 300 && gs < 400) || gs == 404 {
				res.State = Live
				res.StatusCode = status
				res.Route = label
				res.Note = fmt.Sprintf("GET %s -> 200 with this session, guest -> %d (route differentiates authed from guest)", label, gs)
				return res
			}
			tried = append(tried, fmt.Sprintf("%s: 200 both (not gated)", label))
		default:
			tried = append(tried, fmt.Sprintf("%s: -> %d (no 200, no 401/403)", label, status))
		}
	}
	// No decisive route: try the homepage once. A 200 there
	// proves reachability, not a live session.
	homeStatus, homeErr := send(base+"/", false)
	if homeErr != nil {
		res.State = Unknown
		res.Note = fmt.Sprintf("no decisive route (tried: %s); homepage probe failed: %v", strings.Join(tried, "; "), homeErr)
		return res
	}
	res.State = Unknown
	res.Note = fmt.Sprintf("no decisive route (tried: %s); homepage -> %d — session state undecided", strings.Join(tried, "; "), homeStatus)
	return res
}

// LiveCheck validates one session with a lightweight
// authenticated probe: GET <base>/api/user/me with the session's
// cookies (plus the hostinger hpanel fallback when the base is
// a hostinger host — see DefaultProbeRoutes). 200 means live
// only when the guest control differs; 401/403 means expired.
// Anything else falls back to GET <base>/ (the authed
// homepage): a 200 there still cannot prove the session works,
// so the state stays unknown with the reason recorded.
func LiveCheck(probe ProbeFunc, base string, sess Session) LiveResult {
	return LiveCheckWithRoutes(probe, base, sess, nil)
}

// LiveCheckAll checks every session in file order and returns the
// results in the same order. It never fails the run on a probe
// error — an undecided session is recorded as unknown.
func LiveCheckAll(probe ProbeFunc, base string, sessions []Session) []LiveResult {
	return LiveCheckAllWithRoutes(probe, base, sessions, nil)
}

// LiveCheckAllWithRoutes checks every session in file order
// against the given probe routes (nil = defaults for the base).
// It never fails the run on a probe error — an undecided
// session is recorded as unknown.
func LiveCheckAllWithRoutes(probe ProbeFunc, base string, sessions []Session, routes []ProbeRoute) []LiveResult {
	out := make([]LiveResult, 0, len(sessions))
	for _, s := range sessions {
		out = append(out, LiveCheckWithRoutes(probe, base, s, routes))
	}
	return out
}

// LiveSessions filters a live-check result to the sessions that
// are live. Expired sessions are excluded from every auth-gated
// run; unknown sessions are kept (with their uncertainty
// recorded) because the checker could not prove them dead.
func LiveSessions(sessions []Session, results []LiveResult) []Session {
	// Keyed by (target, role): expired test-a on target1 must
	// not drop test-a on target2.
	byKey := map[string]LiveState{}
	for _, r := range results {
		byKey[NormalizeTarget(r.Target)+"\x00"+r.Role] = r.State
	}
	out := make([]Session, 0, len(sessions))
	for _, s := range sessions {
		if st, ok := byKey[s.Key()]; ok && st == Expired {
			continue
		}
		out = append(out, s)
	}
	return out
}

// ExpiredRoles lists the roles whose live check came back expired,
// in file order — the roles the surface must re-prompt for.
func ExpiredRoles(results []LiveResult) []string {
	var out []string
	seen := map[string]bool{}
	for _, r := range results {
		if r.State != Expired {
			continue
		}
		label := r.Role
		if t := NormalizeTarget(r.Target); t != "" {
			label = r.Role + "@" + t
		}
		if !seen[label] {
			seen[label] = true
			out = append(out, label)
		}
	}
	return out
}

// LiveCheckHeadersAllWithRoutes checks every session with
// full auth headers (Bearer sessions included).
func LiveCheckHeadersAllWithRoutes(probe ProbeHeadersFunc, base string, sessions []Session, routes []ProbeRoute) []LiveResult {
	out := make([]LiveResult, 0, len(sessions))
	for _, s := range sessions {
		out = append(out, LiveCheckHeadersWithRoutes(probe, base, s, routes))
	}
	return out
}
