package store

import (
	"regexp"

	"shikari/core"
)

// RedactText removes secrets from any free text before it is stored.
// It layers on top of core.Redact (emails, bearer tokens, api keys,
// cookies, phone-like numbers) with patterns core.Redact does not
// cover, aimed at HTTP evidence in particular:
//
//   - any `Authorization:` header line, whatever the scheme
//   - named credential fields (token, secret, password, session id...)
//   - JWT-shaped values (eyJ...)
//   - x-api-key / api-key header lines
//
// The replacement keeps the field name so the shape of the evidence
// stays readable; the value is gone. If in doubt, redact: evidence
// that cannot be read back is still useful as a shape, while a leaked
// credential in the store is a breach.
var (
	authHeaderRe   = regexp.MustCompile(`(?im)^(authorization\s*:\s*)[^\r\n]+`)
	apiKeyHeaderRe = regexp.MustCompile(`(?im)^((?:x-)?api[-_]?key\s*:\s*)[^\r\n]+`)
	credFieldRe    = regexp.MustCompile(`(?i)(api[_-]?key|access[_-]?token|auth[_-]?token|refresh[_-]?token|id[_-]?token|client[_-]?secret|secret|password|passwd|pwd|session[_-]?id|session[_-]?token|csrf[_-]?token|private[_-]?key|token)\s*["']?\s*[:=]\s*["']?[^"'\s,}\]]+`)
	jwtRe          = regexp.MustCompile(`\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}(?:\.[A-Za-z0-9_-]{10,})?`)
	// Bare `session=<value>` / `cookie=<value>` assignments (no -id /
	// -token suffix): a cookie value in a history note is a secret
	// exactly as much as a session id is.
	bareSessionRe = regexp.MustCompile(`(?i)(session\s*=\s*)[^\s;,}]+`)
	bareCookieRe  = regexp.MustCompile(`(?i)(cookie\s*=\s*)[^\s;,}]+`)
)

// RedactText redacts secrets from s. It never returns an error; on an
// empty input it returns "".
func RedactText(s string) string {
	if s == "" {
		return ""
	}
	s = core.Redact(s)
	s = authHeaderRe.ReplaceAllString(s, "${1}[REDACTED]")
	s = apiKeyHeaderRe.ReplaceAllString(s, "${1}[REDACTED]")
	s = credFieldRe.ReplaceAllString(s, "${1}=[REDACTED]")
	s = bareSessionRe.ReplaceAllString(s, "${1}[REDACTED]")
	s = bareCookieRe.ReplaceAllString(s, "${1}[REDACTED]")
	s = jwtRe.ReplaceAllString(s, "[JWT-REDACTED]")
	return s
}
