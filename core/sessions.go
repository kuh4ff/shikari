package core

import (
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"runtime"
	"strings"
	"time"

	"shikari/core/fileacl"
)

// Session is one test-account session: a role name and the cookie
// header value the user supplied. Sessions are loaded from
// config/sessions.json (user-supplied, never committed, 0600 only).

// Session is one test-account session: a role name and the cookie
// header value the user supplied. Sessions are loaded from
// config/sessions.json (user-supplied, never committed, 0600 only).
// They live in memory only and are never written to evidence, logs
// or reports — Redact() also masks cookie headers everywhere.
// SessionCookie is one structured cookie of a session: name +
// value plus the domain/path scope a browser would carry. It
// exists so send paths can filter by domain/path (G2, 3 Dec
// 2026) instead of blasting one header string at every host.
type SessionCookie struct {
	Name   string `json:"name"`
	Value  string `json:"value"`
	Domain string `json:"domain,omitempty"`
	Path   string `json:"path,omitempty"`
	// Browser sending rules (backend next7): these were
	// dropped by LoadSessions/toCoreSessions, so the hunters'
	// send path replayed Secure cookies over http, host-only
	// cookies to subdomains and expired cookies anywhere --
	// exactly what core/sessions already refused.
	Secure     bool       `json:"secure,omitempty"`
	HostOnly   bool       `json:"hostOnly,omitempty"`
	Expires    *time.Time `json:"expires,omitempty"`
	FlagsKnown bool       `json:"flagsKnown,omitempty"`
}

// sessionCookieSendable mirrors sessions.cookieSendable:
// expired never rides; Secure never rides plain http except
// loopback (trustworthy; lab twin). Scheme "" = host-only
// render, expiry only.
func sessionCookieSendable(c SessionCookie, scheme, host string) bool {
	if c.Expires != nil && !time.Now().Before(*c.Expires) {
		return false
	}
	if c.Secure && scheme != "" && !strings.EqualFold(scheme, "https") && !isLoopbackHostCore(host) {
		return false
	}
	return true
}

func isLoopbackHostCore(host string) bool {
	h := strings.ToLower(strings.TrimSpace(host))
	if h == "localhost" {
		return true
	}
	ip := net.ParseIP(h)
	return ip != nil && ip.IsLoopback()
}

// sessionCookieMatchesHost is domain match plus hostOnly.
func sessionCookieMatchesHost(c SessionCookie, host string) bool {
	if c.HostOnly {
		h := strings.ToLower(strings.TrimSpace(host))
		d := strings.ToLower(strings.TrimSpace(strings.TrimPrefix(c.Domain, ".")))
		return h != "" && h == d
	}
	return sessionCookieDomainMatches(host, c.Domain)
}

type Session struct {
	Role string `json:"role"`
	// Target is the host the session was captured for
	// (wave8-B); empty = legacy unbound.
	Target string `json:"target,omitempty"`
	Cookie string `json:"cookie"`
	// Cookies is the structured form of Cookie (same pairs,
	// plus domain/path). Empty for legacy-array loads, where
	// only the header string exists — HeaderForURL then falls
	// back to Cookie. Populated by LoadSessions for v1 files
	// and by toCoreSessions (cmd_sessions.go).
	Cookies []SessionCookie `json:"cookies,omitempty"`
	// Headers holds captured auth headers (Authorization:
	// Bearer, CSRF) for Bearer/localStorage APIs. Secret:
	// never logged, redacted at capture.
	Headers map[string]string `json:"headers,omitempty"`
	// Markers are seeded-marker strings planted in artefacts
	// only this account owns.
	Markers []string `json:"markers,omitempty"`
	// IdentityHash is the stored /me fingerprint hash.
	IdentityHash string `json:"identity_hash,omitempty"`
}

// AuthHeaders returns the headers an arm for this session
// sends: Cookie (domain/path filtered) + captured auth
// headers. Values are secrets - send only, never log.
func (s Session) AuthHeaders(rawURL string) map[string]string {
	out := map[string]string{}
	if c := s.HeaderForURL(rawURL); c != "" {
		out["Cookie"] = c
	}
	// Captured auth headers (Bearer/CSRF) replay ONLY at the
	// session's recorded target (or its subdomain). A legacy
	// unbound session has no provable owner: its Bearer/CSRF
	// never replays anywhere (fail-closed; re-capture binds it).
	if s.Target == "" {
		return out
	}
	u, err := url.Parse(rawURL)
	if err != nil || u.Hostname() == "" || !s.targetAllowsHost(u.Hostname()) {
		return out
	}
	for k, v := range s.Headers {
		out[k] = v
	}
	return out
}

// HasAuthMaterial reports cookies OR auth headers present.
func (s Session) HasAuthMaterial() bool {
	return s.Cookie != "" || len(s.Cookies) > 0 || len(s.Headers) > 0
}

// HeaderForURL renders the session's cookies for one request
// URL, domain- and path-filtered (G2). When Cookies is empty
// (legacy load) it falls back to the stored header string.
func (s Session) HeaderForURL(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil || u.Host == "" {
		return "" // fail-closed: never blast cookies at an unparseable URL
	}
	host := u.Hostname()
	if !s.targetAllowsHost(host) {
		return "" // bound to another target: never replay here
	}
	if len(s.Cookies) == 0 {
		// Legacy header string: only a target-bound session may
		// send it (host already matched above). Unbound = owner
		// unprovable, send nothing.
		if s.Target == "" {
			return ""
		}
		return s.Cookie
	}
	path := u.EscapedPath()
	if path == "" {
		path = "/"
	}
	parts := make([]string, 0, len(s.Cookies))
	for _, c := range s.Cookies {
		if c.Domain == "" && s.Target == "" {
			continue // domainless + unbound: no provable owner host
		}
		if c.Domain != "" && !sessionCookieMatchesHost(c, host) {
			continue
		}
		if !sessionCookiePathMatches(path, c.Path) {
			continue
		}
		if !sessionCookieSendable(c, u.Scheme, host) {
			continue
		}
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

// targetAllowsHost: a session bound to a target sends only to
// that host or its subdomains. Unbound sessions pass this gate
// and are then filtered per-cookie (domain must be recorded).
func (s Session) targetAllowsHost(host string) bool {
	if s.Target == "" {
		return true
	}
	// www.<domain> binding covers the domain and its subdomains
	// (capture target is often www, endpoints api/hpanel);
	// a subdomain binding also covers its parent host. Sibling
	// subdomains of a non-www binding stay blocked.
	t := strings.TrimPrefix(strings.ToLower(strings.TrimSpace(s.Target)), "www.")
	return sessionCookieDomainMatches(host, t) || sessionCookieDomainMatches(t, host)
}

// HeaderFor renders the session's cookies for one host,
// domain-filtered only (G2). Empty Cookies falls back to
// the stored header string.
func (s Session) HeaderFor(host string) string {
	if strings.TrimSpace(host) == "" || !s.targetAllowsHost(host) {
		return ""
	}
	if len(s.Cookies) == 0 {
		if s.Target == "" {
			return ""
		}
		return s.Cookie
	}
	parts := make([]string, 0, len(s.Cookies))
	for _, c := range s.Cookies {
		if c.Domain == "" && s.Target == "" {
			continue
		}
		if c.Domain != "" && !sessionCookieMatchesHost(c, host) {
			continue
		}
		if !sessionCookieSendable(c, "", host) {
			continue
		}
		parts = append(parts, c.Name+"="+c.Value)
	}
	return strings.Join(parts, "; ")
}

// sessionCookieDomainMatches / sessionCookiePathMatches are
// the domain/path rules for the structured form — the twin
// of cookieDomainMatches / cookiePathMatches in
// core/sessions (identify.go); keep the two in sync.
func sessionCookieDomainMatches(host, domain string) bool {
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

func sessionCookiePathMatches(reqPath, cookiePath string) bool {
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

// LoadSessions reads config/sessions.json. A missing file is not an
// error — it means replay is skipped (see H01). A file readable by
// anyone else (permissions wider than 0600) is refused.
//
// Two on-disk shapes are accepted (plan/56): the legacy array
// [{"role":...,"cookie":"name=value; ..."}] and the v1 object
// {"version":1,"sessions":[{"role":...,"cookies":[{"name":...,
// "value":...}]}]} written by core/sessions.Store. Both yield the
// same in-memory Session{Role, Cookie-header} — the header string
// is what core.Client sends, and it is never logged.
func LoadSessions(path string) ([]Session, error) {
	info, err := os.Stat(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, nil
		}
		return nil, err
	}
	// Unix permission bits do not exist on Windows (Go reports
	// 0666 for every regular file), so the 0600 check would refuse
	// every sessions file there. Skip the check on Windows; the
	// file still lives under the user's profile. (plan/81)
	if runtime.GOOS != "windows" && info.Mode().Perm()&0o077 != 0 {
		return nil, fmt.Errorf("sessions file %s must be mode 0600 (found %o)", path, info.Mode().Perm())
	}
	// Windows: mode bits do not exist, so a broad DACL (Everyone /
	// Users / Authenticated Users) is the 0666 equivalent. This
	// reader used to skip the check entirely while the store
	// only warned. Auto-tighten to owner-only before reading
	// cookie material; refuse if tightening cannot be verified.
	if runtime.GOOS == "windows" && fileacl.IsBroad(path) {
		if err := fileacl.ProtectOwnerOnly(path); err != nil {
			return nil, fmt.Errorf("sessions file %s is readable by other local accounts and could not be tightened to owner-only: %w", path, err)
		}
	}
	data, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	var sessions []Session
	if err := json.Unmarshal(data, &sessions); err == nil {
		return checkSessions(sessions)
	}
	// v1 object shape: {"version":1,"sessions":[...]}.
	var doc struct {
		Version  int `json:"version"`
		Sessions []struct {
			Role    string `json:"role"`
			Target  string `json:"target"`
			Cookies []struct {
				Name       string     `json:"name"`
				Value      string     `json:"value"`
				Domain     string     `json:"domain"`
				Path       string     `json:"path"`
				Secure     bool       `json:"secure"`
				HostOnly   bool       `json:"hostOnly"`
				Expires    *time.Time `json:"expires"`
				FlagsKnown bool       `json:"flagsKnown"`
			} `json:"cookies"`
			Cookie       string            `json:"cookie"`
			Headers      map[string]string `json:"headers"`
			Markers      []string          `json:"markers"`
			IdentityHash string            `json:"identity_hash"`
		} `json:"sessions"`
	}
	if err := json.Unmarshal(data, &doc); err != nil {
		return nil, fmt.Errorf("parse sessions: %w", err)
	}
	if doc.Sessions == nil {
		return nil, fmt.Errorf("parse sessions: not an array of sessions nor {\"sessions\": [...]}")
	}
	sessions = make([]Session, 0, len(doc.Sessions))
	for _, s := range doc.Sessions {
		header := s.Cookie
		var structured []SessionCookie
		if len(s.Cookies) > 0 {
			parts := make([]string, 0, len(s.Cookies))
			for _, c := range s.Cookies {
				parts = append(parts, c.Name+"="+c.Value)
				structured = append(structured, SessionCookie{Name: c.Name, Value: c.Value, Domain: c.Domain, Path: c.Path, Secure: c.Secure, HostOnly: c.HostOnly, Expires: c.Expires, FlagsKnown: c.FlagsKnown})
			}
			header = joinCookieParts(parts)
		}
		sessions = append(sessions, Session{Role: s.Role, Target: s.Target, Cookie: header, Cookies: structured, Headers: s.Headers, Markers: s.Markers, IdentityHash: s.IdentityHash})
	}
	return checkSessions(sessions)
}

func joinCookieParts(parts []string) string {
	out := ""
	for i, p := range parts {
		if i > 0 {
			out += "; "
		}
		out += p
	}
	return out
}

// LoadSessionsForTarget loads the store and returns only the
// sessions usable for target (wave8-B): exact-target entries
// ONLY. A legacy unbound entry is NOT a fallback: in a
// multi-target store an unbound cookie has no provable owner,
// and falling back replayed the previous target's session on
// the next hunt. No target = no sessions (fail-closed).
// Order is test-a, test-b, test-c, test-admin, then others.
func LoadSessionsForTarget(path, target string) ([]Session, error) {
	all, err := LoadSessions(path)
	if err != nil {
		return nil, err
	}
	want := strings.ToLower(strings.TrimSpace(target))
	byRole := map[string]Session{}
	for _, s := range all {
		if want != "" && strings.ToLower(strings.TrimSpace(s.Target)) == want {
			byRole[s.Role] = s
		}
	}
	out := make([]Session, 0, len(byRole))
	for _, role := range []string{"test-a", "test-b", "test-c", "test-admin"} {
		if s, ok := byRole[role]; ok {
			out = append(out, s)
			delete(byRole, role)
		}
	}
	for _, s := range byRole {
		out = append(out, s)
	}
	return out, nil
}

func checkSessions(sessions []Session) ([]Session, error) {
	for _, s := range sessions {
		if s.Role == "" || !s.HasAuthMaterial() {
			return nil, fmt.Errorf("sessions file: every entry needs role and cookie or auth headers")
		}
	}
	return sessions, nil
}
