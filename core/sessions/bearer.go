package sessions

// bearer.go — Bearer / localStorage capture + seeded markers +
// identity sentinel (IDOR remaining lane, 17 Dec 2026).
//
// Modern APIs authenticate with Authorization: Bearer, not
// cookies. Capture now stores that header in Session.Headers
// (0600 store, hash-only views, never logged) instead of
// refusing it. Accepted paste shapes (ParseSessionInput):
//   - "Authorization: Bearer <token>" line alone or in a
//     DevTools headers block (with or without Cookie:)
//   - copy-as-cURL / fetch carrying -H 'Authorization: ...'
//   - JSON {"authorization":"Bearer ..."} / {"headers":{...}}
//   - localStorage dump {"access_token":"..."} /
//     {"accessToken":...} / {"auth_token":...} / {"token":...}
//     (bare token values become "Bearer <token>")
// ParseHeaderCookies stays cookie-only by contract; the
// session-level parser is where headers land.

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
)

// AuthHeaderNames are the session headers capture stores and
// arms carry. Anything else in a paste is dropped with a
// warning naming the header only.
var AuthHeaderNames = map[string]bool{
	"Authorization": true, "X-Csrf-Token": true, "X-Xsrf-Token": true,
	"X-CSRFToken": true, "X-Auth-Token": true, "X-Api-Key": true,
}

func canonicalAuthHeader(name string) string {
	for k := range AuthHeaderNames {
		if strings.EqualFold(k, strings.TrimSpace(name)) {
			return k
		}
	}
	return ""
}

var (
	bearerLineRe = regexp.MustCompile(`(?im)^\s*authorization\s*:\s*(.+?)\s*$`)
	curlAuthRe   = regexp.MustCompile(`(?i)(?:-H|--header)\s+['"]authorization:\s*([^'"]+)['"]|"authorization"\s*:\s*"([^"]+)"|'authorization'\s*:\s*'([^']+)'`)
	csrfLineRe   = regexp.MustCompile(`(?im)^\s*(x-csrf-token|x-xsrf-token|x-csrftoken)\s*:\s*(.+?)\s*$`)
)

// extractAuthHeaders pulls Authorization/CSRF headers out of a
// paste (headers block, cURL, fetch). Values are secrets:
// callers store them in the 0600 store only, never print them.
func extractAuthHeaders(paste string) map[string]string {
	out := map[string]string{}
	if m := curlAuthRe.FindStringSubmatch(paste); m != nil {
		for _, g := range m[1:] {
			if strings.TrimSpace(g) != "" {
				out["Authorization"] = strings.TrimSpace(g)
				break
			}
		}
	}
	if _, ok := out["Authorization"]; !ok {
		if m := bearerLineRe.FindStringSubmatch(paste); m != nil {
			out["Authorization"] = strings.TrimSpace(m[1])
		}
	}
	if m := csrfLineRe.FindStringSubmatch(paste); m != nil {
		out[canonicalAuthHeader(m[1])] = strings.TrimSpace(m[2])
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// headersFromJSON reads {"authorization":...}, {"headers":{...}}
// and localStorage token keys from a JSON paste object.
func headersFromJSON(obj map[string]json.RawMessage) (map[string]string, []string) {
	out := map[string]string{}
	var warnings []string
	get := func(k string) string {
		raw, ok := obj[k]
		if !ok {
			return ""
		}
		var s string
		if json.Unmarshal(raw, &s) == nil {
			return strings.TrimSpace(s)
		}
		return ""
	}
	if v := get("authorization"); v != "" {
		out["Authorization"] = v
	}
	if raw, ok := obj["headers"]; ok {
		var hm map[string]string
		if json.Unmarshal(raw, &hm) == nil {
			for name, v := range hm {
				if cn := canonicalAuthHeader(name); cn != "" && strings.TrimSpace(v) != "" {
					out[cn] = strings.TrimSpace(v)
				} else if strings.TrimSpace(v) != "" {
					warnings = append(warnings, "header "+name+" in the paste was NOT stored (only Authorization/CSRF auth headers are captured)")
				}
			}
		}
	}
	// localStorage shapes: a bare token value is a Bearer token.
	if _, ok := out["Authorization"]; !ok {
		for _, k := range []string{"access_token", "accessToken", "auth_token", "authToken", "id_token", "token"} {
			if v := get(k); v != "" {
				if strings.Contains(v, " ") {
					out["Authorization"] = v
				} else {
					out["Authorization"] = "Bearer " + v
				}
				warnings = append(warnings, "localStorage "+k+" stored as Authorization: Bearer (value never shown)")
				break
			}
		}
	}
	if len(out) == 0 {
		return nil, warnings
	}
	return out, warnings
}

// ValidateHeaders checks stored auth headers: known names,
// non-empty, no control characters. Values never echoed.
func ValidateHeaders(h map[string]string) error {
	for name, v := range h {
		if canonicalAuthHeader(name) == "" {
			return fmt.Errorf("session header %q is not a capturable auth header", name)
		}
		if strings.TrimSpace(v) == "" {
			return fmt.Errorf("session header %s has an empty value", name)
		}
		for _, ch := range v {
			if ch < 0x20 || ch == 0x7f {
				return fmt.Errorf("session header %s value contains a control character", name)
			}
		}
	}
	return nil
}

// HasAuthMaterial reports whether the session can authenticate
// at all: cookies OR auth headers (Bearer-only counts).
func (s Session) HasAuthMaterial() bool {
	return len(s.Cookies) > 0 || len(s.Headers) > 0
}

// HeaderHashes is the masked view of stored headers:
// canonical name -> truncated hash. Safe to print.
func (s Session) HeaderHashes() map[string]string {
	if len(s.Headers) == 0 {
		return nil
	}
	out := map[string]string{}
	for name, v := range s.Headers {
		out[name] = Hash(v)
	}
	return out
}

// --- seeded markers (improvement 2) ---

// GenerateMarker mints a unique seeded-marker string for one
// account. The user plants it in an artefact only that account
// owns (profile name, note title, draft); if it appears under
// another account's session that is signal-1 proof.
func GenerateMarker(role string) string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		sum := sha256.Sum256([]byte(role))
		copy(b[:], sum[:8])
	}
	return "shikari-marker-" + role + "-" + hex.EncodeToString(b[:])
}

// MarkerGuidanceLines is the capture-time guidance every
// surface shows after an account is captured.
func MarkerGuidanceLines(role string, markers []string) []string {
	if len(markers) == 0 {
		return []string{
			"seeded marker: create one artefact only " + role + " owns (profile name / note / draft title) containing a unique string like " + GenerateMarker(role) + ", then record it with the session markers - a marker seen under another account is certain proof, a generic 200 body is not",
		}
	}
	return []string{"seeded marker recorded for " + role + " (" + fmt.Sprint(len(markers)) + " marker(s), values shown only to you at capture)"}
}

// --- identity sentinel (improvement 1) ---

// IdentityRoutes are the /me-class routes probed per arm at
// capture and at run start/end. Order matters: most specific
// first. Only in-scope hosts are ever probed (caller client).
var IdentityRoutes = []string{"/api/user/me", "/api/me", "/api/auth/me", "/api/profile", "/me"}

// volatileIdentityRe strips per-response noise from an identity
// body WITHOUT stripping identity itself: UUIDs and ids stay
// (they ARE the principal), timestamps/nonces/csrf go.
var volatileIdentityRe = regexp.MustCompile(`(?i)"(csrf|_token|nonce|request_?id|session_?id|iat|exp|timestamp|date|time)"\s*:\s*("[^"]*"|\d+)|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?`)

// IdentityFingerprint hashes a /me-class body to a principal
// fingerprint. Hash only - the body itself is never stored.
func IdentityFingerprint(body string) string {
	t := strings.TrimSpace(body)
	if t == "" || t == "{}" || t == "[]" || t == "null" {
		return ""
	}
	t = volatileIdentityRe.ReplaceAllString(t, "")
	return Hash(t)
}

// SameIdentity reports whether two sessions carry the same
// stored identity fingerprint (same principal, two logins).
func SameIdentity(a, b Session) bool {
	return a.IdentityHash != "" && a.IdentityHash == b.IdentityHash
}

// SortedHeaderNames for deterministic masked listings.
func SortedHeaderNames(h map[string]string) []string {
	names := make([]string, 0, len(h))
	for n := range h {
		names = append(names, n)
	}
	sort.Strings(names)
	return names
}
