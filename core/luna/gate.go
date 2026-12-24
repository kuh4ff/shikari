package luna

import (
	"encoding/json"
	"fmt"
	"regexp"
	"sort"
	"strings"
	"sync"
	"time"

	"shikari/core/store"
)

// Redaction gate (hook H8, built first). Every outbound Luna payload
// passes through Gate.Scrub; there is no bypass. Defence in depth:
//
//  1. Type level: hook input structs have no field that can carry API
//     keys, cookies, session tokens, Authorization headers, CA private
//     keys, passwords or OTPs. Sending one is a compile error, not a
//     runtime hope.
//  2. Value scrub: token-like strings, emails, phone numbers and other
//     PII patterns are replaced with masked placeholders.
//  3. Data minimisation: bodies are truncated, headers are allowlisted.
//  4. Canary: tests plant secrets in every hook payload; one leak fails
//     the ship (see gate_test.go).
//  5. Audit: every send is logged (hook, time, redacted copy) for the
//     session-book luna/ chapter. Hidden sends never happen.
//
// The relay is third-party and not private; the setup tab says so. The
// gate scrubs regardless - the warning sits on top of the gate, not
// instead of it.

// MaxFieldLen caps any single scrubbed text field sent to Luna.
const MaxFieldLen = 2000

// MaxBodyLen caps a scrubbed request/response body excerpt.
const MaxBodyLen = 4000

var (
	// Bearer / Basic credentials and long token-like strings.
	reBearer   = regexp.MustCompile(`(?i)\b(bearer|basic)\s+[A-Za-z0-9._\-+/=]{8,}`)
	reJWT      = regexp.MustCompile(`\beyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{4,}\.[A-Za-z0-9_\-]{4,}\b`)
	reAPIKey   = regexp.MustCompile(`\b(sk|pk|api|key|token|secret)[-_][A-Za-z0-9_\-]{8,}\b`)
	reLongHex  = regexp.MustCompile(`\b[0-9a-fA-F]{32,}\b`)
	reLongB64  = regexp.MustCompile(`\b[A-Za-z0-9+/]{40,}={0,2}\b`)
	reEmail    = regexp.MustCompile(`\b[A-Za-z0-9._%+\-]+@[A-Za-z0-9.\-]+\.[A-Za-z]{2,}\b`)
	rePhoneIN  = regexp.MustCompile(`\b(?:\+91[\s\-]?)?[6-9]\d{9}\b`)
	reCard     = regexp.MustCompile(`\b(?:\d[ \-]?){13,19}\b`)
	reCookieKV = regexp.MustCompile(`(?i)\b(cookie|set-cookie|authorization|x-api-key|api[_-]?key|password|passwd|otp|session[_-]?id|auth[_-]?token|access[_-]?token|refresh[_-]?token)\s*[:=]\s*[^\s;,"']+`)
	reURLCred  = regexp.MustCompile(`(https?://)[^/@\s:]+:[^/@\s]+@`)
	rePrivKey  = regexp.MustCompile(`(?s)-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----`)
)

// ScrubText masks secret/PII-shaped values in free text. It layers the
// existing canary-tested store.RedactText (which layers core.Redact -
// the same redaction reports/session-book use) under Luna-specific
// patterns. Applied to every string field of every hook payload, and
// to Luna's own output rationale text before it is stored or shown.
func ScrubText(s string) string {
	if s == "" {
		return s
	}
	s = store.RedactText(s)
	s = rePrivKey.ReplaceAllString(s, "[redacted-private-key]")
	s = reURLCred.ReplaceAllString(s, "${1}[redacted]@")
	s = reCookieKV.ReplaceAllString(s, "$1=[redacted]")
	s = reBearer.ReplaceAllString(s, "$1 [redacted]")
	s = reJWT.ReplaceAllString(s, "[redacted-jwt]")
	s = reAPIKey.ReplaceAllString(s, "[redacted-key]")
	s = reEmail.ReplaceAllString(s, "[redacted-email]")
	s = rePhoneIN.ReplaceAllString(s, "[redacted-phone]")
	s = reCard.ReplaceAllString(s, "[redacted-number]")
	s = reLongHex.ReplaceAllString(s, "[redacted-hex]")
	s = reLongB64.ReplaceAllString(s, "[redacted-token]")
	return s
}

// truncate caps s at n bytes on a rune boundary, marking the cut.
func truncate(s string, n int) string {
	if len(s) <= n {
		return s
	}
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + " [truncated]"
}

// ScrubField scrubs and caps one text field.
func ScrubField(s string) string { return truncate(ScrubText(s), MaxFieldLen) }

// ScrubBody scrubs and caps a request/response body excerpt.
func ScrubBody(s string) string { return truncate(ScrubText(s), MaxBodyLen) }

// headerAllowlist is the only set of headers that may leave the laptop.
// Everything else (Cookie, Authorization, X-Api-Key, ...) is dropped by
// construction, not scrubbed after the fact.
var headerAllowlist = map[string]bool{
	"content-type":              true,
	"accept":                    true,
	"x-content-type-options":    true,
	"x-frame-options":           true,
	"content-security-policy":   true,
	"strict-transport-security": true,
	"cache-control":             true,
	"server":                    true, // fingerprint class only; value scrubbed
}

// ScrubHeaders returns only allowlisted headers with scrubbed values.
func ScrubHeaders(h map[string]string) map[string]string {
	if len(h) == 0 {
		return nil
	}
	out := make(map[string]string, len(h))
	keys := make([]string, 0, len(h))
	for k := range h {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		if headerAllowlist[strings.ToLower(strings.TrimSpace(k))] {
			out[k] = ScrubField(h[k])
		}
	}
	if len(out) == 0 {
		return nil
	}
	return out
}

// AuditEntry is one gate send record for the session-book luna/ chapter.
// Payload is the redacted copy exactly as sent.
type AuditEntry struct {
	At      time.Time `json:"at"`
	Hook    string    `json:"hook"`
	Payload string    `json:"payload_redacted"`
}

// Gate is the single outbound path. Client code must call Prepare and
// send only what it returns.
type Gate struct {
	mu    sync.Mutex
	audit []AuditEntry
	now   func() time.Time
}

// NewGate returns a gate with an empty audit log.
func NewGate() *Gate { return &Gate{now: time.Now} }

// Prepare marshals an already-typed hook payload, runs a final
// whole-payload scrub as a safety net, records the audit entry, and
// returns the exact bytes to send. The typed struct is the primary
// defence; the whole-payload pass catches anything a future field
// addition might smuggle in.
func (g *Gate) Prepare(hook string, payload any) ([]byte, error) {
	raw, err := json.Marshal(payload)
	if err != nil {
		return nil, fmt.Errorf("luna gate: marshal %s payload: %w", hook, err)
	}
	scrubbed := ScrubText(string(raw))
	// The scrub must not corrupt JSON structure: placeholders contain no
	// quotes/backslashes, but verify before anything leaves the laptop.
	var check any
	if err := json.Unmarshal([]byte(scrubbed), &check); err != nil {
		return nil, fmt.Errorf("luna gate: scrubbed %s payload is not valid JSON, send blocked: %w", hook, err)
	}
	g.mu.Lock()
	g.audit = append(g.audit, AuditEntry{At: g.now(), Hook: hook, Payload: scrubbed})
	g.mu.Unlock()
	return []byte(scrubbed), nil
}

// Audit returns a copy of the send log (redacted copies only).
func (g *Gate) Audit() []AuditEntry {
	g.mu.Lock()
	defer g.mu.Unlock()
	out := make([]AuditEntry, len(g.audit))
	copy(out, g.audit)
	return out
}
