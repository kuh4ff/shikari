// Per-target session isolation + guided capture plan (wave8-B,
// 15 Dec 2026). User bugs: (1) entering a new target lost the
// previous session; (2) IDOR capture asked only for test-a,
// never test-b.
//
// Root causes fixed here and in sessions.go/parse.go:
//   - The store keyed sessions by ROLE ONLY. Adding test-a for a
//     second target silently overwrote the first target's test-a,
//     and ParseSessionsFile rejected a file naming one role twice
//     even for different targets. The key is now (target, role);
//     legacy entries with no target stay readable as "unbound".
//   - No surface could answer "which sessions belong to THIS
//     target, which role is next, is this the same account
//     again" — each capture loop improvised (count>=2, file
//     order, no distinctness). The pure helpers below are that
//     single answer; wizard/dashboard/TUI consume them.
package sessions

import (
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"
)

// NormalizeTarget canonicalises a target host for session keying:
// lower-case, no scheme/path/port, no trailing dot. "" stays ""
// (legacy unbound). It never invents a host.
func NormalizeTarget(raw string) string {
	s := strings.ToLower(strings.TrimSpace(raw))
	if s == "" {
		return ""
	}
	if strings.Contains(s, "://") {
		if u, err := url.Parse(s); err == nil && u.Host != "" {
			s = u.Host
		}
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if strings.HasPrefix(s, "[") {
		// Bracketed IPv6 literal, optionally with :port.
		if end := strings.Index(s, "]"); end > 0 {
			return s[1:end]
		}
	}
	if strings.Count(s, ":") == 1 {
		s = s[:strings.Index(s, ":")] // strip :port
	}
	// Bare IPv6 (::1) keeps every colon — the old LastIndex
	// strip turned it into ":".
	return strings.TrimSuffix(s, ".")
}

// Key is the store identity of a session: (target, role). Two
// targets may each hold a test-a; one target may not hold two.
func (s Session) Key() string {
	return NormalizeTarget(s.Target) + "\x00" + strings.TrimSpace(s.Role)
}

// CaptureRoles is the guided multi-account order: test-a and
// test-b are required for IDOR/BOLA, test-c and test-admin are
// optional matrix wideners. Every capture surface walks THIS
// list — test-b is always offered, never inferred from a count.
var CaptureRoles = []string{"test-a", "test-b", "test-c", "test-admin"}

// RequiredRole reports whether IDOR/BOLA is blocked without role.
func RequiredRole(role string) bool { return role == "test-a" || role == "test-b" }

// SkipConsequence states, per role, what skipping costs. Shown
// at the skip decision, never after the fact.
func SkipConsequence(role string) string {
	if RequiredRole(role) {
		return "IDOR/BOLA stays BLOCKED - one account proves nothing (guest probe still runs)"
	}
	return "IDOR matrix runs without the " + role + " arm (narrower, still valid)"
}

func roleRank(role string) int {
	for i, r := range CaptureRoles {
		if r == role {
			return i
		}
	}
	return len(CaptureRoles)
}

// ForTarget returns the sessions usable for target, in capture
// order (test-a, test-b, test-c, test-admin, then others by
// role): exact-target entries ONLY. A legacy unbound entry is
// NOT a fallback (bugs lane C): an unbound cookie has no
// provable owner, and falling back replayed the previous
// target's session on the next hunt. Re-capture binds it.
// Sessions bound to OTHER targets are never returned, and no
// target means no sessions.
func ForTarget(list []Session, target string) []Session {
	want := NormalizeTarget(target)
	byRole := map[string]Session{}
	for _, s := range list {
		if want != "" && NormalizeTarget(s.Target) == want {
			byRole[s.Role] = s
		}
	}
	out := make([]Session, 0, len(byRole))
	for _, s := range byRole {
		out = append(out, s)
	}
	sort.SliceStable(out, func(i, j int) bool {
		ri, rj := roleRank(out[i].Role), roleRank(out[j].Role)
		if ri != rj {
			return ri < rj
		}
		if out[i].Role != out[j].Role {
			return out[i].Role < out[j].Role
		}
		return NormalizeTarget(out[i].Target) < NormalizeTarget(out[j].Target)
	})
	return out
}

// FindForTarget returns the session for (target, role), exact
// binding only (same rule as ForTarget).
func FindForTarget(list []Session, target, role string) (Session, bool) {
	for _, s := range ForTarget(list, target) {
		if s.Role == role {
			return s, true
		}
	}
	return Session{}, false
}

// AccountFingerprint hashes the cookie name=value set of a
// session (order-independent). Hash only — safe to print/compare.
func AccountFingerprint(s Session) string {
	parts := make([]string, 0, len(s.Cookies)+len(s.Headers))
	for _, c := range s.Cookies {
		parts = append(parts, c.Name+"="+Hash(c.Value))
	}
	for name, v := range s.Headers {
		parts = append(parts, "header:"+name+"="+Hash(v))
	}
	sort.Strings(parts)
	return Hash(strings.Join(parts, ";"))
}

// authCookieHashes maps auth-like cookie name -> value hash
// for one session: the identified auth cookie when known,
// else every Tier-A-named cookie. Distinctness is judged on
// THESE, not the whole set — the same login re-captured with
// one extra analytics cookie, or as auth-cookie-only vs the
// full header, is still the same account (P0-4).
func authCookieHashes(s Session) map[string]string {
	out := map[string]string{}
	for _, c := range s.Cookies {
		if s.IdentifiedAuthCookie != "" {
			if c.Name == s.IdentifiedAuthCookie {
				out[strings.ToLower(c.Name)] = Hash(c.Value)
			}
			continue
		}
		if tierAName(strings.ToLower(c.Name)) {
			out[strings.ToLower(c.Name)] = Hash(c.Value)
		}
	}
	return out
}

// SameAccount reports whether two sessions are the same login
// captured twice, which proves nothing in a swap test: either
// the whole cookie set is identical, or an auth cookie
// (identified, else Tier-A-named) carries the same name+value
// hash in both. A rotated auth value cannot be proved same
// this way — that limit is stated, never papered over.
// Empty sessions are never "the same account".
func SameAccount(a, b Session) bool {
	if !a.HasAuthMaterial() || !b.HasAuthMaterial() {
		return false
	}
	// Same stored /me identity = same principal, even when
	// the two logins carry different cookie/Bearer values.
	if SameIdentity(a, b) {
		return true
	}
	// Same Authorization value = same login captured twice.
	if av, bv := a.Headers["Authorization"], b.Headers["Authorization"]; av != "" && av == bv {
		return true
	}
	if AccountFingerprint(a) == AccountFingerprint(b) {
		return true
	}
	ha, hb := authCookieHashes(a), authCookieHashes(b)
	for name, h := range ha {
		if hb[name] == h && h != "" {
			return true
		}
	}
	return false
}

// ValidateCapture is the shared capture-time gate every
// surface (CLI add/import, TUI, guided form) must pass before
// storing: target binding must not contradict the capture
// target, at least one cookie must actually be sendable to
// the target (wrong-domain paste FAILs here, not later as a
// guest arm), the session must not be expired by its auth
// cookie, and it must be a distinct account from every other
// role stored for the target. Errors name roles/hosts only —
// never cookie values.
func ValidateCapture(candidate Session, target string, existing []Session) error {
	want := NormalizeTarget(target)
	if want == "" {
		want = NormalizeTarget(candidate.Target)
	}
	if ct := NormalizeTarget(candidate.Target); ct != "" && want != "" && ct != want {
		return fmt.Errorf("capture FAIL - session is bound to target %s but capture target is %s - nothing stored; re-capture for %s or pass the matching target", ct, want, want)
	}
	if want != "" && len(candidate.Headers) == 0 {
		sendable := 0
		for _, c := range candidate.Cookies {
			if c.Domain == "" || cookieMatchesHost(c, want) || cookieDomainMatches(strings.TrimPrefix(c.Domain, "."), want) {
				// No recorded domain (raw paste), domain
				// cookie covering the target, or a
				// subdomain cookie under the target —
				// all can ride to some in-scope host.
				sendable++
			}
		}
		if sendable == 0 {
			return fmt.Errorf("capture FAIL - 0 of %d cookie(s) will be sent to target %s (cookie domains do not match the target) - nothing stored; paste cookies captured on %s", len(candidate.Cookies), want, want)
		}
	}
	if candidate.Expired() {
		return fmt.Errorf("capture FAIL - %s auth cookie is already expired by its recorded expiry - nothing stored; re-capture a fresh login", candidate.Role)
	}
	if conflict := distinctConflictFor(existing, candidate, want); conflict != "" {
		return fmt.Errorf("capture FAIL - %s carries the same auth material/identity as %s (same account captured twice; IDOR would prove nothing) - nothing stored; re-capture %s logged in as a DIFFERENT test account", candidate.Role, conflict, candidate.Role)
	}
	return nil
}

// DistinctConflict returns the role in list (usable for
// candidate's target) that already holds candidate's exact
// cookies under a DIFFERENT role, or "" when candidate is a
// genuinely distinct account. Capture surfaces must FAIL and
// re-ask the same role on a conflict, never store it.
func DistinctConflict(list []Session, candidate Session) string {
	return distinctConflictFor(list, candidate, NormalizeTarget(candidate.Target))
}

func distinctConflictFor(list []Session, candidate Session, want string) string {
	// Capture gate, not replay: compare against exact-target
	// entries AND legacy unbound entries (an unbound test-a
	// holding the same login must still block a test-b capture
	// for this target). ForTarget replay stays exact-only.
	want = NormalizeTarget(want)
	for _, s := range list {
		t := NormalizeTarget(s.Target)
		if t != "" && want != "" && t != want {
			continue
		}
		if s.Role == candidate.Role {
			continue
		}
		if SameAccount(s, candidate) {
			return s.Role
		}
	}
	return ""
}

// DistinctPairCount counts distinct accounts usable for target
// (deduped by cookie fingerprint, not by role count): two roles
// holding one login count once. Headline counts use this.
func DistinctPairCount(list []Session, target string) int {
	var reps []Session
	for _, s := range ForTarget(list, target) {
		if !s.HasAuthMaterial() {
			continue
		}
		dup := false
		for _, r := range reps {
			if SameAccount(r, s) {
				dup = true
				break
			}
		}
		if !dup {
			reps = append(reps, s)
		}
	}
	return len(reps)
}

// NextMissingRole returns the first guided role not yet captured
// for target and not in skipped, or "" when the loop is done.
// This replaces every "len(stored) >= 2" shortcut, which stopped
// offering test-b whenever any two roles (or one login twice)
// existed.
func NextMissingRole(list []Session, target string, skipped map[string]bool) string {
	for _, role := range CaptureRoles {
		if skipped[role] {
			continue
		}
		if _, ok := FindForTarget(list, target, role); !ok {
			return role
		}
	}
	return ""
}

// CapturePlanLines renders the capture state for one target:
// what is stored (role + target binding, never values), what is
// next, and the skip consequence for the next role. Pure text so
// CLI, wizard, dashboard and TUI all say the same thing.
func CapturePlanLines(list []Session, target string) []string {
	want := NormalizeTarget(target)
	usable := ForTarget(list, want)
	lines := []string{fmt.Sprintf("sessions for %s: %d stored, %d distinct account(s)", displayTarget(want), len(usable), DistinctPairCount(list, want))}
	for _, role := range CaptureRoles {
		s, ok := FindForTarget(list, want, role)
		switch {
		case !ok && RequiredRole(role):
			lines = append(lines, fmt.Sprintf("  %s: MISSING (required) - skip consequence: %s", role, SkipConsequence(role)))
		case !ok:
			lines = append(lines, fmt.Sprintf("  %s: not captured (optional) - skip consequence: %s", role, SkipConsequence(role)))
		case NormalizeTarget(s.Target) == "":
			lines = append(lines, fmt.Sprintf("  %s: captured (legacy unbound - verify it belongs to %s, re-capture to bind it)", role, displayTarget(want)))
		default:
			lines = append(lines, fmt.Sprintf("  %s: captured for %s", role, NormalizeTarget(s.Target)))
		}
	}
	lines = append(lines, "auth material: cookie header OR Authorization: Bearer (localStorage access_token paste also works); values are stored 0600 and only ever shown as hashes")
	lines = append(lines, MarkerGuidanceLines("test-a", nil)...)
	if next := NextMissingRole(list, want, nil); next != "" {
		lines = append(lines, "next to capture: "+next)
	} else {
		lines = append(lines, "next to capture: none - test-a/test-b/test-c/test-admin all captured")
	}
	return lines
}

func displayTarget(t string) string {
	if t == "" {
		return "(no target)"
	}
	return t
}

// --- store lock (crash/concurrency safety) ---
//
// Add/Remove are load-modify-save. Two terminals capturing at
// once (wizard + TUI, proxy + paste) used to race: last writer
// won and the other session silently vanished — the same
// "previous session not saved" symptom. A lock file beside the
// store serialises writers; a stale lock (crashed holder) is
// broken after 30s so capture never wedges forever.

func acquireStoreLock(storePath string) (func(), error) {
	lockPath := storePath + ".lock"
	if err := os.MkdirAll(filepath.Dir(storePath), 0o755); err != nil {
		return nil, err
	}
	deadline := time.Now().Add(10 * time.Second)
	for {
		f, err := os.OpenFile(lockPath, os.O_CREATE|os.O_EXCL|os.O_WRONLY, 0o600)
		if err == nil {
			fmt.Fprintf(f, "%d\n", os.Getpid())
			f.Close()
			return func() { _ = os.Remove(lockPath) }, nil
		}
		if !os.IsExist(err) && !os.IsPermission(err) {
			return nil, err
		}
		// Windows: recreating a just-removed lock can return
		// Access-denied while the old file is delete-pending or
		// being scanned. That is contention, not a fatal error:
		// fall through to the retry loop until the deadline.
		if info, statErr := os.Stat(lockPath); statErr == nil && time.Since(info.ModTime()) > 30*time.Second {
			_ = os.Remove(lockPath) // stale: holder crashed
			continue
		}
		if time.Now().After(deadline) {
			return nil, fmt.Errorf("sessions store %s is locked by another shikari process - retry in a few seconds", filepath.Base(storePath))
		}
		time.Sleep(25 * time.Millisecond)
	}
}
