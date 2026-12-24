// ReconfirmH13 — second-role confirmation for H13 cache candidates.
//
// An H13 candidate is raised on ONE observation: a response carries
// Cache-Control: public AND sets a cookie. That alone never proves a
// shared cache serves session-dependent content to another user —
// the cookie could be minted fresh per request (not cached at all)
// or a static server-issued value (not per-role session data).
// Validate used to pass H13 through on a plain re-GET (200 + not
// blocked), which proves only that the endpoint still answers.
//
// ReconfirmH13 proves the cross-role leak with three read-only GETs:
//  1. Role 1 (the hunt client): re-fetch the candidate URL. The
//     condition must still hold (200, not blocked, Cache-Control:
//     public, >= 1 Set-Cookie).
//  2. Role 2 (a second anonymous session — a fresh client built from
//     the same scope, no cookies carried): fetch the same URL. If it
//     receives the SAME cookie name=value the first role got, the
//     session-bearing response is shared across roles; if it gets a
//     fresh value (or none), there is no cross-role leak. A session
//     value embedded in the response body (len >= 8, to avoid
//     trivial matches like "1") counts the same way. Bodies are
//     Redact()ed by the client, so the body path is best-effort —
//     the Set-Cookie header comparison is the primary proof.
//  3. Cache-buster: the same URL with a random ?shikari-cb= query
//     param forces a cache miss. If the origin then mints a
//     DIFFERENT value for the same cookie name, the identical value
//     on both plain fetches came from the shared cache — confirmed.
//     If it mints the SAME value, the server is deterministic and
//     the value is not per-role session data — rejected.
//
// Cookie values are never written out raw: reasons carry a masked
// sample (first/last 4 chars) only. The hpanel session's 11
// identical H13 findings (2026-11-26) were one weak condition, not
// 11 findings — the h13Seen dedup in RunLive already collapses
// them to 1 candidate per host; this is the second half, proving
// that the 1 remaining candidate is a real cross-role leak before
// validate confirms it.
package pack

import (
	"crypto/rand"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"

	"shikari/core"
)

// ReconfirmH13 re-probes an h13_cache candidate with a second role
// and a cache-buster. It returns (true, confirmation) only when a
// second anonymous role receives the same session-bearing response
// the first role got AND a cache-busted fetch mints a fresh value
// for the same cookie — proving the shared value came from the
// cache. Every other outcome is (false, reason): the candidate
// stays a candidate, never a finding.
func ReconfirmH13(c *core.Client, cd core.Candidate) (bool, string) {
	// Role 1: the condition must still hold on re-probe.
	r1, err := c.Get(cd.URL)
	if err != nil {
		return false, "role-1 re-probe failed: " + core.Redact(err.Error())
	}
	if r1 == nil || r1.Status != 200 || core.IsBlocked(r1) {
		status := 0
		blocked := false
		if r1 != nil {
			status, blocked = r1.Status, core.IsBlocked(r1)
		}
		return false, fmt.Sprintf("role-1 re-probe status %d blocked=%v — condition gone", status, blocked)
	}
	if !strings.Contains(strings.ToLower(r1.Headers.Get("Cache-Control")), "public") {
		return false, "response no longer cacheable on re-probe (Cache-Control: " + r1.Headers.Get("Cache-Control") + ")"
	}
	r1Cookies := parseSetCookies(r1.Headers["Set-Cookie"])
	if len(r1Cookies) == 0 {
		return false, "no Set-Cookie on re-probe — cache-deception condition gone"
	}

	// Role 2: a second anonymous session — a fresh client from the
	// same scope, carrying no cookies. The core client is stateless
	// (no cookie jar), so a fresh client IS a second role; fall back
	// to the same client if the scope is unavailable.
	c2 := c
	if c != nil && c.Scope != nil {
		c2 = core.NewClient(c.Scope)
	}
	r2, err := c2.Get(cd.URL)
	if err != nil {
		return false, "second-role fetch failed: " + core.Redact(err.Error())
	}
	if r2 == nil || r2.Status != 200 || core.IsBlocked(r2) {
		status := 0
		blocked := false
		if r2 != nil {
			status, blocked = r2.Status, core.IsBlocked(r2)
		}
		return false, fmt.Sprintf("second-role fetch status %d blocked=%v — cannot confirm cross-role leak", status, blocked)
	}

	// Shared session value? First the Set-Cookie header (primary
	// proof), then the response body (a session token embedded in
	// cached HTML — classic cache deception).
	r2Cookies := parseSetCookies(r2.Headers["Set-Cookie"])
	sharedName, sharedValue, via := "", "", ""
	for name, v := range r1Cookies {
		if v2, ok := r2Cookies[name]; ok && v2 == v {
			sharedName, sharedValue, via = name, v, "Set-Cookie header"
			break
		}
	}
	if sharedName == "" {
		for name, v := range r1Cookies {
			if len(v) >= 8 && strings.Contains(r2.Body, v) {
				sharedName, sharedValue, via = name, v, "response body"
				break
			}
		}
	}
	if sharedName == "" {
		return false, "second role got a fresh/no session cookie and no session value in the body — session-bearing response is not shared across roles"
	}

	// Tie-break: force a cache miss. If the origin mints a fresh
	// value for the same cookie name, the identical value on both
	// plain fetches came from the shared cache. If it mints the
	// same value, the server is deterministic — the value is not
	// per-role session data.
	busted, err := cacheBusterURL(cd.URL)
	if err != nil {
		return false, "cannot build cache-buster URL: " + core.Redact(err.Error())
	}
	r3, err := c2.Get(busted)
	if err != nil {
		return false, "cache-buster fetch failed: " + core.Redact(err.Error()) + " — cannot distinguish cached response from deterministic server value"
	}
	if r3 == nil || r3.Status != 200 || core.IsBlocked(r3) {
		status := 0
		blocked := false
		if r3 != nil {
			status, blocked = r3.Status, core.IsBlocked(r3)
		}
		return false, fmt.Sprintf("cache-buster fetch status %d blocked=%v — cannot distinguish cached response from deterministic server value", status, blocked)
	}
	bustedCookies := parseSetCookies(r3.Headers["Set-Cookie"])
	if v3, ok := bustedCookies[sharedName]; ok && v3 != sharedValue {
		return true, fmt.Sprintf("second role received the same session cookie (%s=%s) as the first role in the %s, but a cache-busted fetch got a fresh value — shared cache serves the session-bearing response cross-role",
			sharedName, maskCookieValue(sharedValue), via)
	}
	return false, fmt.Sprintf("cookie value identical across cache-busted fetch — server-issued static value for %s, not per-role session data", sharedName)
}

// parseSetCookies pulls name=value pairs out of Set-Cookie headers.
// First value wins per name; malformed entries are skipped.
func parseSetCookies(headers []string) map[string]string {
	out := map[string]string{}
	for _, sc := range headers {
		parts := strings.SplitN(sc, ";", 2)
		kv := strings.SplitN(strings.TrimSpace(parts[0]), "=", 2)
		if len(kv) != 2 || kv[0] == "" || kv[1] == "" {
			continue
		}
		if _, ok := out[kv[0]]; !ok {
			out[kv[0]] = kv[1]
		}
	}
	return out
}

// maskCookieValue keeps first/last 4 chars only — a cookie value is
// a session identifier and must never appear raw in a reason, a
// proof, or a log. (BC25 lesson, 2026-11-27: never slice past the
// length — a 1-char value panicked maskToken with
// "slice bounds out of range [:2] with length 1".)
func maskCookieValue(v string) string {
	if len(v) < 2 {
		return v + "..."
	}
	if len(v) <= 8 {
		return v[:2] + "..."
	}
	return v[:4] + "..." + v[len(v)-4:]
}

// cacheBusterURL returns url with a random ?shikari-cb= query param
// appended, forcing a cache miss (the cache key includes the query
// string). Existing query params are preserved.
func cacheBusterURL(rawURL string) (string, error) {
	u, err := url.Parse(rawURL)
	if err != nil {
		return "", err
	}
	var b [4]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", err
	}
	q := u.Query()
	q.Set("shikari-cb", hex.EncodeToString(b[:]))
	u.RawQuery = q.Encode()
	return u.String(), nil
}
