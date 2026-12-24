package pack

import (
	"regexp"
	"strconv"
	"strings"
)

// Remaining-B pack helpers: H10 version-diff direction, H04 Next.js
// fingerprint strength, H11 websocket inventory hygiene, H16
// sanitizer recognition.

var versionSegRe = regexp.MustCompile(`(?i)^v([0-9]+)$`)

// versionOfPath returns (templatePath, version, label) where the
// version segment is replaced by {v} in the template. version is
// the numeric version, 0 for beta/legacy, -1 when no version
// segment exists. Segment match only: /api/v1beta/x is not v1.
func versionOfPath(path string) (string, int, string) {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		low := strings.ToLower(s)
		if m := versionSegRe.FindStringSubmatch(low); m != nil {
			n, err := strconv.Atoi(m[1])
			if err == nil && n >= 1 && n <= 99 {
				segs[i] = "{v}"
				return strings.Join(segs, "/"), n, low
			}
		}
		if low == "beta" || low == "legacy" {
			segs[i] = "{v}"
			return strings.Join(segs, "/"), 0, low
		}
	}
	return "", -1, ""
}

// replaceVersionSegment swaps the version segment in a URL path.
func replaceVersionSegment(rawURL, newSeg string) string {
	// Operate on the path portion only; query preserved verbatim.
	base, query := rawURL, ""
	if i := strings.Index(rawURL, "?"); i >= 0 {
		base, query = rawURL[:i], rawURL[i:]
	}
	segs := strings.Split(base, "/")
	for i, s := range segs {
		low := strings.ToLower(s)
		if versionSegRe.MatchString(low) || low == "beta" || low == "legacy" {
			segs[i] = newSeg
			return strings.Join(segs, "/") + query
		}
	}
	return rawURL
}

var (
	normalizeNumRe  = regexp.MustCompile(`\b[0-9]{4,}\b`)
	normalizeUUIDRe = regexp.MustCompile(`(?i)[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}`)
	normalizeTSRe   = regexp.MustCompile(`\d{4}-\d{2}-\d{2}[T ][0-9:.-]+Z?`)
)

// normalizeVersionBody strips volatile values (timestamps, UUIDs,
// long numbers/nonces) so a version diff is a shape diff, not a
// clock diff.
func normalizeVersionBody(body string) string {
	body = normalizeTSRe.ReplaceAllString(body, "<ts>")
	body = normalizeUUIDRe.ReplaceAllString(body, "<uuid>")
	body = normalizeNumRe.ReplaceAllString(body, "<n>")
	return strings.Join(strings.Fields(body), " ")
}

// loginOrSoft404 reports a body that is a login wall or soft-404,
// which must never mint a version candidate.
func loginOrSoft404(status int, body string) bool {
	low := strings.ToLower(body)
	if strings.Contains(low, "not found") && status == 200 && len(body) < 2000 {
		return true
	}
	loginWords := 0
	for _, w := range []string{"sign in", "log in", "login", "password", "unauthorized", "authentication required"} {
		if strings.Contains(low, w) {
			loginWords++
		}
	}
	return loginWords >= 2 && !strings.Contains(low, "\"")
}

var buildIDRe = regexp.MustCompile(`"buildId"\s*:\s*"([^"]{1,80})"`)

// nextMarkers grades Next.js fingerprint evidence. Strong markers
// are Next-specific paths/globals; weak markers are headers a
// proxy can spoof or strip.
func nextMarkers(body string, headerGet func(string) string) (strong, weak []string, buildID string) {
	for _, m := range []string{"_next/static", "__NEXT_DATA__", "__next_f", "/_next/data/"} {
		if strings.Contains(body, m) {
			strong = append(strong, m)
		}
	}
	if headerGet != nil {
		if strings.Contains(headerGet("X-Powered-By"), "Next.js") {
			weak = append(weak, "X-Powered-By: Next.js")
		}
		for _, h := range []string{"X-Nextjs-Cache", "X-Nextjs-Prerender", "X-Nextjs-Stale-Time"} {
			if headerGet(h) != "" {
				weak = append(weak, h)
			}
		}
	}
	if m := buildIDRe.FindStringSubmatch(body); m != nil {
		buildID = m[1]
	}
	return strong, weak, buildID
}

// wsAuthModel classifies a websocket endpoint's likely auth lane
// from param NAMES only (values are never stored).
func wsAuthModel(paramNames []string) string {
	for _, p := range paramNames {
		low := strings.ToLower(p)
		if strings.Contains(low, "token") || strings.Contains(low, "ticket") || strings.Contains(low, "apikey") || strings.Contains(low, "api_key") || low == "key" ||
			strings.Contains(low, "auth") || strings.Contains(low, "session") {
			return "token-param (" + p + ")"
		}
	}
	return "cookie/header/subprotocol (no token param in inventory)"
}

// wsPathTemplate collapses numeric/uuid path segments for dedup.
func wsPathTemplate(path string) string {
	segs := strings.Split(path, "/")
	for i, s := range segs {
		if normalizeUUIDRe.MatchString(s) {
			segs[i] = "{id}"
			continue
		}
		numeric := s != ""
		for _, r := range s {
			if r < '0' || r > '9' {
				numeric = false
			}
		}
		if numeric {
			segs[i] = "{id}"
		}
	}
	return strings.Join(segs, "/")
}

// sanitizerReason recognises a sanitizer/encoder wrapper around
// the sink RHS (H16): DOMPurify.sanitize, escape*, encodeURI*
// (encodeURIComponent only - encodeURI does not encode / ? #),
// TrustedTypes policy creation. Unknown wrappers stay unproven.
func sanitizerReason(rhs string) string {
	for _, w := range []string{"DOMPurify.sanitize", "sanitizeHtml", "createPolicy", "trustedTypes"} {
		if strings.Contains(rhs, w) {
			return "sanitizer wrapper " + w + " around sink value"
		}
	}
	if strings.Contains(rhs, "encodeURIComponent(") {
		return "encodeURIComponent wrapper around sink value"
	}
	for _, w := range []string{"escapeHtml", "escapeHTML", "_.escape", "he.encode", "entities.encode"} {
		if strings.Contains(rhs, w) {
			return "HTML-escape wrapper " + w + " around sink value"
		}
	}
	return ""
}
