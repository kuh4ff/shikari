// Package sessions is SHIKARI's single session/cookie system
// (plan/56): one store for every auth-gated hunter — BOLA/IDOR,
// authz, JWT session tests, GraphQL authed, OTP flows, race with
// sessions. It owns the cookie store (0600), the cookie editor
// input formats (paste / JSON upload), the live checker, the
// cookie selector (rule engine + AI-planner hook) and the expiry
// prompter contract every surface implements.
//
// Security (non-negotiable, plan/56 §5):
//   - Cookies are secrets. The store file is 0600; a wider mode
//     is refused on load. Cookie VALUES are never written to
//     logs, reports, plan files or JSON exports — only a truncated
//     SHA-256 hash, the cookie name/domain/path, expiry and role.
//   - Values are never sent to any host outside scope.yaml: the
//     live checker and the hunters send them only through
//     core.Client (scope-guarded) to in-scope hosts.
//   - The twin keeps its own seeded fake sessions; real sessions
//     are never written into the twin, and twin sessions are never
//     used against any other host.
//   - This package never imports core/ai and never sends a
//     request itself: the live checker takes a probe function
//     supplied by the caller (main wires core.Client), so there
//     is no import cycle with package core and no hidden I/O.
package sessions

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"runtime"
	"shikari/core/fileacl"
	"strings"
	"time"
)

// Cookie is one parsed cookie: name/value plus the scoping fields
// a browser would carry. Value is the secret — never print it,
// never marshal it into any output except the 0600 store file.
type Cookie struct {
	Name    string     `json:"name"`
	Value   string     `json:"value"`
	Domain  string     `json:"domain,omitempty"`
	Path    string     `json:"path,omitempty"`
	Expires *time.Time `json:"expires,omitempty"`
	// Cookie-Editor flags (3 Dec 2026, G1/D1). FlagsKnown
	// tells "the import carried these keys" apart from "a
	// raw-header paste never had them": unknown is not
	// false, and the static ranking scores them differently.
	// All omitempty: old store files still parse, with the
	// flags unknown.
	HTTPOnly      bool   `json:"httpOnly,omitempty"`
	Secure        bool   `json:"secure,omitempty"`
	SameSite      string `json:"sameSite,omitempty"`
	SessionCookie bool   `json:"session,omitempty"`
	FlagsKnown    bool   `json:"flagsKnown,omitempty"`
	// HostOnly (Cookie-Editor hostOnly): the cookie may be
	// sent to its exact host only, never to subdomains.
	// Dropping it (the old parse) sent host-only cookies to
	// api.* arms the browser would never send them to.
	HostOnly bool `json:"hostOnly,omitempty"`
}

// Session is one test account: a role name and its cookies. The
// role is the stable identifier (test-a / test-b / test-admin);
// the cookies are the secret material for that account.
type Session struct {
	Role string `json:"role"`
	// Target is the host this session was captured for
	// (wave8-B). The store key is (target, role): test-a for a
	// new target must never overwrite the previous target's
	// test-a. Empty = legacy unbound (pre-wave8-B files).
	Target  string   `json:"target,omitempty"`
	Cookies []Cookie `json:"cookies"`
	// Identification outcome (3 Dec 2026, DESIGN.md §3.1):
	// written by the tool after Pass 2 (auth identify),
	// never hand-edited into a claim. A later run re-runs
	// Pass 2 rather than trusting these fields.
	IdentifiedAuthCookie string `json:"identified_auth_cookie,omitempty"`
	AuthConfidence       string `json:"auth_confidence,omitempty"` // confirmed-auth|likely-auth|unidentified
	ProfileHost          string `json:"profile_host,omitempty"`
	// Headers holds captured auth headers (Authorization:
	// Bearer, CSRF) for Bearer/localStorage APIs. Secret
	// material, same rules as cookie values: 0600 store
	// only, hash-only views, never logged.
	Headers map[string]string `json:"headers,omitempty"`
	// Markers are seeded-marker strings planted in artefacts
	// only this account owns (improvement 2).
	Markers []string `json:"markers,omitempty"`
	// IdentityHash is the /me fingerprint hash recorded at
	// capture (improvement 1); "" = not probed. Hash only.
	IdentityHash string `json:"identity_hash,omitempty"`
	// IdentitySource is provenance: "me-route" or
	// "owner-response:<route-class>" (NEXT150). Never a value.
	IdentitySource string `json:"identity_source,omitempty"`
}

// Header renders the session's cookies as one Cookie header value
// ("name=value; name2=value2"), in file order. This is the form
// core.Client sends; the header string itself is never logged.
// cookiePair renders one name=value pair, quoting the value
// when it carries a separator character (space, ';', ',') so
// the header round-trips through the parser instead of
// splitting into phantom pairs.
func cookiePair(c Cookie) string {
	if strings.ContainsAny(c.Value, " ;,\"") {
		return c.Name + "=\"" + c.Value + "\""
	}
	return c.Name + "=" + c.Value
}

func (s Session) Header() string {
	parts := make([]string, 0, len(s.Cookies))
	for _, c := range s.Cookies {
		parts = append(parts, cookiePair(c))
	}
	return strings.Join(parts, "; ")
}

// HeaderFor renders the session's cookies for one host,
// domain-filtered (3 Dec 2026, G2): a cookie scoped to
// another domain never rides to this host, and a session
// bound to another target sends nothing here. Cookies with
// no domain recorded ride only for a target-bound session
// (host already matched); domainless + unbound never sends.
// Path is not filtered here;
// use HeaderForURL when the request path is known.
func (s Session) HeaderFor(host string) string {
	if strings.TrimSpace(host) == "" || !s.targetAllowsHost(host) {
		return ""
	}
	parts := make([]string, 0, len(s.Cookies))
	for _, c := range s.Cookies {
		if c.Domain == "" && NormalizeTarget(s.Target) == "" {
			continue // domainless + unbound: no provable owner host
		}
		if c.Domain != "" && !cookieMatchesHost(c, host) {
			continue
		}
		if !cookieSendable(c, "", host) {
			continue // expired never rides; scheme unknown here
		}
		parts = append(parts, cookiePair(c))
	}
	return strings.Join(parts, "; ")
}

// targetAllowsHost: a session bound to a target sends only to
// that host or its subdomains (twin of core.Session rule).
func (s Session) targetAllowsHost(host string) bool {
	t := strings.TrimPrefix(NormalizeTarget(s.Target), "www.")
	if t == "" {
		return true
	}
	return cookieDomainMatches(host, t) || cookieDomainMatches(t, host)
}

// HeaderForURL renders the session's cookies for one request
// URL, domain- AND path-filtered (G2): the browser's own
// sending rules, applied to a pasted session. Live-check,
// ablation and the a01 replay send through this, never
// through the unfiltered Header().
func (s Session) HeaderForURL(rawURL string) string {
	return headerForSession(s, rawURL)
}

// Expired reports whether every cookie with a known expiry is past
// it. A session with no expiry anywhere is not expired by this
// check — only the live checker can prove it dead.
func (s Session) Expired() bool {
	now := time.Now()
	// Identified auth cookie decides alone: a 1-year analytics
	// cookie must not resurrect a dead auth cookie, and an
	// expired analytics cookie must not kill a live session.
	if s.IdentifiedAuthCookie != "" {
		for _, c := range s.Cookies {
			if c.Name == s.IdentifiedAuthCookie && c.Expires != nil {
				return !now.Before(*c.Expires)
			}
		}
	}
	// Auth-like cookies decide next: expired only when every
	// auth cookie carries a past expiry. An auth session
	// cookie (no expiry) is live until the server says
	// otherwise — expired analytics cannot kill it.
	authSeen, authLive := false, false
	for _, c := range s.Cookies {
		if !tierAName(strings.ToLower(c.Name)) {
			continue
		}
		authSeen = true
		if c.Expires == nil || now.Before(*c.Expires) {
			authLive = true
		}
	}
	if authSeen {
		return !authLive
	}
	known := false
	for _, c := range s.Cookies {
		if c.Expires == nil {
			continue
		}
		known = true
		if now.Before(*c.Expires) {
			return false
		}
	}
	return known
}

// Hash returns the truncated SHA-256 of one cookie value: the only
// form of a cookie value that may appear in logs, reports or
// masked listings. 12 hex chars — enough to tell two sessions
// apart, useless for replay.
func Hash(value string) string {
	sum := sha256.Sum256([]byte(value))
	return hex.EncodeToString(sum[:])[:12]
}

// CookieView is the masked, safe-to-print form of one cookie:
// name + scope + hash + expiry, never the value.
type CookieView struct {
	Name     string `json:"name"`
	Domain   string `json:"domain,omitempty"`
	Path     string `json:"path,omitempty"`
	Expires  string `json:"expires,omitempty"`
	Hash     string `json:"hash"`
	HTTPOnly bool   `json:"httpOnly,omitempty"`
	Secure   bool   `json:"secure,omitempty"`
	SameSite string `json:"sameSite,omitempty"`
	// FlagsKnown=false means "unknown" (raw-header paste),
	// not "false" — see Cookie.FlagsKnown.
	FlagsKnown bool `json:"flagsKnown,omitempty"`
	HostOnly   bool `json:"hostOnly,omitempty"`
}

// SessionView is the masked, safe-to-print form of one session.
type SessionView struct {
	Role    string       `json:"role"`
	Target  string       `json:"target,omitempty"`
	Cookies []CookieView `json:"cookies"`
	// Headers is name -> truncated hash (Bearer capture is
	// visible as present, value never shown).
	Headers map[string]string `json:"headers,omitempty"`
	Markers int               `json:"markers,omitempty"`
	Live    string            `json:"live,omitempty"` // live|expired|unknown, when checked
}

// View renders the masked view of a session.
func (s Session) View() SessionView {
	v := SessionView{Role: s.Role, Target: NormalizeTarget(s.Target), Headers: s.HeaderHashes(), Markers: len(s.Markers)}
	for _, c := range s.Cookies {
		cv := CookieView{Name: c.Name, Domain: c.Domain, Path: c.Path, Hash: Hash(c.Value), HTTPOnly: c.HTTPOnly, Secure: c.Secure, SameSite: c.SameSite, FlagsKnown: c.FlagsKnown, HostOnly: c.HostOnly}
		if c.Expires != nil {
			cv.Expires = c.Expires.UTC().Format(time.RFC3339)
		}
		v.Cookies = append(v.Cookies, cv)
	}
	if v.Cookies == nil {
		v.Cookies = []CookieView{}
	}
	return v
}

// Store is the on-disk session store. Path defaults to
// config/sessions.json. The file holds the v1 object format
// {"version":1,"sessions":[...]}; the legacy array format
// [{"role":...,"cookie":"name=value; ..."}] is still read (see
// ParseSessionsFile) so older files keep working, but Save always
// writes v1.
type Store struct {
	Path string
}

// DefaultPath is the session file path in a run directory.
func DefaultPath(dir string) string {
	return filepath.Join(dir, "config", "sessions.json")
}

// NewStore builds a store for path (DefaultPath when empty).
func NewStore(path string) *Store {
	if path == "" {
		path = DefaultPath(".")
	}
	return &Store{Path: path}
}

// Load reads the store. A missing file is not an error — it means
// no sessions exist yet (auth-gated hunters are skipped, never
// faked). A file readable by anyone else (wider than 0600) is
// refused, same rule as core.LoadSessions.
func (st *Store) Load() ([]Session, error) {
	info, err := os.Stat(st.Path)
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
		return nil, fmt.Errorf("sessions file %s must be mode 0600 (found %o)", st.Path, info.Mode().Perm())
	}
	// Windows has no Unix mode bits, so the check above is
	// skipped there — but a too-broad ACL is still detectable:
	// warn (best-effort, never fail the load) when the file is
	// readable by Everyone / Users / Authenticated Users.
	// (3 Dec 2026, G7.)
	if runtime.GOOS == "windows" {
		if warn := CheckWindowsSessionACL(st.Path); warn != "" {
			fmt.Printf("sessions: warning — %s\n", warn)
		}
	}
	data, err := os.ReadFile(st.Path)
	if err != nil {
		return nil, err
	}
	return ParseSessionsFile(data)
}

// CheckWindowsSessionACL inspects a sessions file's Windows ACL
// and returns a warning when a broad principal (Everyone,
// BUILTIN\Users, Authenticated Users) can read it. Best-effort
// only: "" means "no problem found or could not tell" — it never
// errors, and it is a no-op off Windows, where the Unix mode
// check applies instead. Save now writes a protected DACL
// (core/fileacl), so a warning here means a pre-fix or hand-copied
// file; the next save tightens it automatically.
func CheckWindowsSessionACL(path string) string {
	if runtime.GOOS != "windows" {
		return ""
	}
	if fileacl.IsBroad(path) {
		return fmt.Sprintf("sessions file %s is readable by other local accounts (Windows ACL) — it will be tightened to owner-only on the next save, or now with: icacls %q /inheritance:r /grant:r %%USERNAME%%:F", filepath.Base(path), path)
	}
	return ""
}

// Save writes sessions atomically (temp file + rename), owner-only.
func (st *Store) Save(sessions []Session) error {
	if err := os.MkdirAll(filepath.Dir(st.Path), 0o755); err != nil {
		return err
	}
	doc := struct {
		Version  int       `json:"version"`
		Sessions []Session `json:"sessions"`
	}{Version: 1, Sessions: sessions}
	if doc.Sessions == nil {
		doc.Sessions = []Session{}
	}
	data, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return err
	}
	// Owner-only on every platform: 0600 on Unix, protected DACL
	// on Windows (mode bits do not exist there — the temp file
	// used to inherit the config dir's broad ACL, wave-2 Worker S).
	return fileacl.WriteFileOwnerOnly(st.Path, data)
}

// Add inserts or replaces the session for (target, role) and
// saves atomically under the store lock. A re-add for the same
// target+role replaces that entry only; the same role captured
// for another target is preserved (wave8-B: role-only keying
// silently overwrote the previous target's session).
func (st *Store) Add(sess Session) error {
	sess.Target = NormalizeTarget(sess.Target)
	unlock, err := acquireStoreLock(st.Path)
	if err != nil {
		return err
	}
	defer unlock()
	sessions, err := st.Load()
	if err != nil {
		return err
	}
	out := make([]Session, 0, len(sessions)+1)
	replaced := false
	for _, s := range sessions {
		if s.Key() == sess.Key() {
			out = append(out, sess)
			replaced = true
			continue
		}
		out = append(out, s)
	}
	if !replaced {
		out = append(out, sess)
	}
	return st.Save(out)
}

// Remove deletes every session for role (all targets). Prefer
// RemoveTarget when the target is known. Removing a role that
// does not exist is not an error.
func (st *Store) Remove(role string) (bool, error) {
	return st.removeMatching(func(s Session) bool { return s.Role == role })
}

// RemoveTarget deletes only the (target, role) session; the same
// role for other targets is preserved (wave8-B).
func (st *Store) RemoveTarget(target, role string) (bool, error) {
	want := Session{Role: role, Target: target}.Key()
	return st.removeMatching(func(s Session) bool { return s.Key() == want })
}

func (st *Store) removeMatching(match func(Session) bool) (bool, error) {
	unlock, err := acquireStoreLock(st.Path)
	if err != nil {
		return false, err
	}
	defer unlock()
	sessions, err := st.Load()
	if err != nil {
		return false, err
	}
	out := make([]Session, 0, len(sessions))
	found := false
	for _, s := range sessions {
		if match(s) {
			found = true
			continue
		}
		out = append(out, s)
	}
	if !found {
		return false, nil
	}
	return true, st.Save(out)
}

// Find returns the session for role, or false when absent.
func Find(sessions []Session, role string) (Session, bool) {
	for _, s := range sessions {
		if s.Role == role {
			return s, true
		}
	}
	return Session{}, false
}

// Roles returns the role names in file order.
func Roles(sessions []Session) []string {
	out := make([]string, 0, len(sessions))
	for _, s := range sessions {
		out = append(out, s.Role)
	}
	return out
}

var (
	// tokenRe is the RFC 6265 cookie-name token set.
	tokenRe = regexp.MustCompile(`^[!#$%&'*+\-.^_` + "`" + `|~0-9A-Za-z]+$`)
	// hostRe is a permissive hostname check for the domain field:
	// dotted labels, or a leading dot for a domain cookie.
	hostRe = regexp.MustCompile(`^\.?[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?(\.[A-Za-z0-9]([A-Za-z0-9\-]*[A-Za-z0-9])?)*$`)
)

// ValidateCookie checks one parsed cookie: a token name, a
// non-empty value with no control characters, ';' or comma (the
// header separators), a plausible domain and a '/'-rooted path.
// It reports the first problem in plain language — the editor
// surfaces this verbatim so a bad paste is fixable, not silent.
func ValidateCookie(c Cookie) error {
	if c.Name == "" {
		return fmt.Errorf("cookie is missing its name")
	}
	if !tokenRe.MatchString(c.Name) {
		return fmt.Errorf("cookie name %q is not a valid cookie token (letters, digits and !#$%%&'*+-.^_`|~ only)", c.Name)
	}
	if c.Value == "" {
		return fmt.Errorf("cookie %q has an empty value — paste the full cookie value", c.Name)
	}
	for _, ch := range c.Value {
		// Space/comma/semicolon are legitimate in real cookie
		// values (quoted on render, see cookiePair); only
		// control characters can never appear. The value
		// itself is never echoed in the error.
		if ch < 0x20 || ch == 0x7f {
			return fmt.Errorf("cookie %q value contains a control character that cannot appear in a cookie value", c.Name)
		}
	}
	if c.Domain != "" && !hostRe.MatchString(c.Domain) && c.Domain != "localhost" {
		return fmt.Errorf("cookie %q domain %q does not look like a hostname", c.Name, c.Domain)
	}
	if c.Path != "" && !strings.HasPrefix(c.Path, "/") {
		return fmt.Errorf("cookie %q path %q must start with /", c.Name, c.Path)
	}
	return nil
}

// ValidateSession checks a whole session: a role name and at
// least one valid cookie. Role names are the scope.yaml account
// names (test-a, test-b, test-admin) by convention; anything
// non-empty is accepted so a twin or custom account still works.
func ValidateSession(s Session) error {
	if strings.TrimSpace(s.Role) == "" {
		return fmt.Errorf("session is missing its role (e.g. test-a)")
	}
	if len(s.Cookies) == 0 && len(s.Headers) == 0 {
		return fmt.Errorf("session %q has no cookies or auth headers — paste a Cookie header or an Authorization: Bearer header", s.Role)
	}
	if err := ValidateHeaders(s.Headers); err != nil {
		return err
	}
	for _, c := range s.Cookies {
		if err := ValidateCookie(c); err != nil {
			return err
		}
	}
	return nil
}
