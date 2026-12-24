package core

import (
	"regexp"
	"strings"
)

var (
	emailRe  = regexp.MustCompile(`[a-zA-Z0-9._%+\-]+@[a-zA-Z0-9.\-]+\.[a-zA-Z]{2,}`)
	bearerRe = regexp.MustCompile(`(?i)(bearer\s+)[A-Za-z0-9._\-~+/=]{8,}`)
	apiKeyRe = regexp.MustCompile(`(?i)(api[_-]?key\s*[:=]\s*['"]?)[A-Za-z0-9._\-]{8,}`)
	cookieRe = regexp.MustCompile(`(?i)(cookie\s*:\s*)[^\r\n]+`)
	phoneRe  = regexp.MustCompile(`\b[6-9]\d{9}\b`)
	// Secret-bearing query/form parameters (research lane R1/R8):
	// token=, secret=, password= ... in a URL reached report.sarif
	// verbatim because Redact only knew bearer/api-key shapes.
	secretParamRe = regexp.MustCompile(`(?i)\b(access_token|refresh_token|id_token|token|client_secret|secret|password|passwd|api_key|apikey|auth|sessionid|session|private_key)=([^&\s"'<>;,]+)`)
)

// Redact masks emails, bearer tokens, API keys, cookies and phone-like
// numbers before anything is written to disk, logs or reports.
// Every writer in SHIKARI must call Redact. See plan/07-EVIDENCE-VAULT.md.
func Redact(s string) string {
	s = emailRe.ReplaceAllString(s, "[EMAIL-REDACTED]")
	s = bearerRe.ReplaceAllString(s, "${1}[TOKEN-REDACTED]")
	s = apiKeyRe.ReplaceAllString(s, "${1}[KEY-REDACTED]")
	s = cookieRe.ReplaceAllString(s, "${1}[COOKIE-REDACTED]")
	s = phoneRe.ReplaceAllString(s, "[PHONE-REDACTED]")
	s = secretParamRe.ReplaceAllString(s, "${1}=[REDACTED]")
	return s
}

// LooksLikeSecret reports whether a string still contains an obvious
// unmasked secret after redaction (used by the pre-release grep check).
func LooksLikeSecret(s string) bool {
	if emailRe.MatchString(s) {
		return true
	}
	if bearerRe.MatchString(s) {
		return true
	}
	// A redacted value must not mask a second, still-raw secret param
	// in the same string: strip the redacted pairs, then re-check.
	stripped := secretParamRe.ReplaceAllStringFunc(s, func(m string) string {
		if i := strings.Index(m, "="); i >= 0 && strings.Contains(m[i+1:], "REDACTED") { // placeholder, not a secret
			return ""
		}
		return m
	})
	return secretParamRe.MatchString(stripped)
}
