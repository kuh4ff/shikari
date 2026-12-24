package spec

import (
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"strings"
	"sync/atomic"
)

// phase374 integrate-b711: payload-approval gate for probe hunters.
//
// The spec.Hunter interface carries no approved flag, and several
// hunters (PSW01/PSW02/PSW11/PSW14, BC03/BC30/BC39, BC02 login
// checks) historically sent injection / credential / cache probes
// with no gate at all, or hardcoded approved=true into PostJSON.
// The hunt/validate entry points now publish the run's explicit
// --payloads --approve payloads decision here, once per run, and
// gated hunters consult PayloadsApproved before sending anything.
// Default is DENIED: a library caller or test that never sets it
// gets the safe behaviour. This is permission only; it never
// widens scope, rate, or method allowance.
var payloadsApproved atomic.Bool

// SetPayloadsApproved records the run's explicit payload approval.
// Callers: main.go hunt (payloadArmed) and validate
// (--approve payloads). Never set from config/scope files.
func SetPayloadsApproved(v bool) { payloadsApproved.Store(v) }

// PayloadsApproved reports whether this run explicitly approved
// payload-class probing.
func PayloadsApproved() bool { return payloadsApproved.Load() }

// GateSkip is the standard skip note for a gated hunter.
func GateSkip(id string) string {
	return id + ": payload-gated, needs --payloads --approve payloads (no probe sent)"
}

// knownAccount is the own test-account NAME for this run, held in
// memory only so PSW14 Reconfirm does not need the username stored
// in candidate proof/evidence (phase374 PSW14 P4). Never persisted,
// never logged.
var knownAccount atomic.Value // string

// SetKnownAccount records scope.Accounts[0] for this run (or "").
func SetKnownAccount(name string) { knownAccount.Store(name) }

// KnownAccount returns the run's own test-account name, or "".
func KnownAccount() string {
	if v := knownAccount.Load(); v != nil {
		if s, ok := v.(string); ok {
			return s
		}
	}
	return ""
}

// UniqueMarker returns a run-unique inert marker. Cache probes must
// never use the fixed shared Marker on a shared cache key: a stale
// entry from an earlier run/user would contaminate the verdict, and
// the fixed value is guessable (phase374 PSW11 P3).
func UniqueMarker() string {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return Marker + "-fallback"
	}
	return "SHIKARI-" + hex.EncodeToString(b[:])
}

// CacheBusterURL returns rawURL with a unique shikari_cb query
// value, so every cache probe request lands on its OWN cache key
// that no real visitor will ever request. The canonical URL is
// never probed by cache hunters (phase374 PSW11 P1 / H13 C1:
// success on the canonical key = poisoning real users).
func CacheBusterURL(rawURL, token string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Set("shikari_cb", token)
	u.RawQuery = q.Encode()
	return u.String()
}

// StripCacheBuster removes any shikari_cb value (reconfirm mints a
// fresh buster instead of reusing the hunt's key).
func StripCacheBuster(rawURL string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Del("shikari_cb")
	u.RawQuery = q.Encode()
	return u.String()
}

// MaskSecret is the only masking shape allowed in proof text:
// first 2 chars + length + short hash. The old first4+last4 mask
// revealed 8 of 9 chars of a short token (phase374 BC25 P1).
func MaskSecret(v string) string {
	if v == "" {
		return "(empty)"
	}
	sum := sha256.Sum256([]byte(v))
	head := v
	if len(head) > 2 {
		head = head[:2]
	}
	return fmt.Sprintf("%s... len=%d sha256:%s", head, len(v), hex.EncodeToString(sum[:4]))
}

// IsSensitiveAuthParam reports whether a param name is an OTP /
// token / code surface that automation must never probe: guesses
// can consume a one-time code or trigger lockout on the account
// (phase374 BC39 P5). Password/pass are NOT in this set; they are
// handled by the approve gate + own-account rules of their hunter.
func IsSensitiveAuthParam(name string) bool {
	switch strings.ToLower(strings.TrimSpace(name)) {
	case "otp", "code", "pin", "token", "secret", "totp", "mfa", "2fa",
		"verification_code", "verify_code", "reset_token", "access_token",
		"refresh_token", "api_key", "apikey":
		return true
	}
	return false
}

// URLHasSensitiveAuthParam reports whether a candidate URL carries
// an OTP/token/code param. Validate must never re-GET such a URL:
// replaying it can burn the user's own one-time code
// (phase374 H03 O1).
func URLHasSensitiveAuthParam(rawURL string) bool {
	u, err := url.Parse(rawURL)
	if err != nil {
		return false
	}
	for k, vs := range u.Query() {
		if IsSensitiveAuthParam(k) {
			for _, v := range vs {
				if v != "" {
					return true
				}
			}
		}
	}
	return false
}

// LoginEndpoint reports whether a path is a login/signin endpoint
// by segment, excluding oauth/authorize/callback/author shapes that
// substring matching used to pick first (phase374 BC03 P4, PSW14 P5).
func LoginEndpoint(path string) bool {
	p := strings.ToLower(path)
	for _, bad := range []string{"oauth", "authorize", "callback", "author"} {
		if strings.Contains(p, bad) {
			return false
		}
	}
	for _, seg := range strings.FieldsFunc(p, func(r rune) bool {
		return r == '/' || r == '-' || r == '_' || r == '.'
	}) {
		switch seg {
		case "login", "signin", "sign", "auth", "authenticate":
			return true
		}
	}
	return strings.Contains(p, "login") || strings.Contains(p, "signin")
}
