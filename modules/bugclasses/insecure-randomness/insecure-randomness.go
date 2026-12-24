// Package insecrandom implements BC25: insecure randomness (CWE-338).
// Tokens are collected read-only from responses (Set-Cookie session
// ids, CSRF tokens, reset tokens in URLs) and checked for length /
// entropy / pattern: sequential, timestamp-based, <16 chars of
// entropy, or repeated values across requests = candidate. Nothing
// is ever submitted or mutated.
package insecrandom

import (
	"regexp"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for BC25.
type Hunter struct{}

// Meta returns the BC25 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC25", Slug: "insecure-randomness", Name: "Insecure Randomness",
		CWE: "CWE-338", Ceiling: "Medium", Mode: "probe",
		Summary: "Read-only token collection; short/sequential/timestamp-based/repeated tokens = candidate.",
	}
}

var (
	csrfRe  = regexp.MustCompile(`(?i)["']?(?:csrf[_-]?token|_csrf|xsrf[_-]?token)["']?\s*[:=]\s*["']([A-Za-z0-9_\-\.]{4,})["']`)
	tokenRe = regexp.MustCompile(`[?&](?:token|reset[_-]?token)=([A-Za-z0-9_\-]{4,})`)
)

// tokenWeak reports whether a token is too weak to be a secure random.
func tokenWeak(tok string) (bool, string) {
	if len(tok) < 16 {
		return true, "short token (<16 chars)"
	}
	allDigit := true
	for _, r := range tok {
		if r < '0' || r > '9' {
			allDigit = false
			break
		}
	}
	if allDigit {
		return true, "numeric-only token"
	}
	// Sequential ascending run of 6+ or one repeated char.
	seq, same := true, true
	for i := 1; i < len(tok) && i < 8; i++ {
		if tok[i] != tok[i-1]+1 {
			seq = false
		}
		if tok[i] != tok[i-1] {
			same = false
		}
	}
	if seq || same {
		return true, "sequential/repeated token"
	}
	// Tiny alphabet: fewer than 4 distinct chars in a 16+ token.
	distinct := map[byte]bool{}
	for i := 0; i < len(tok); i++ {
		distinct[tok[i]] = true
	}
	if len(distinct) < 4 {
		return true, "low-entropy token (tiny alphabet)"
	}
	return false, ""
}

// tokenHit is one token-like value and where it came from. The
// source matters: a cookie that repeats across fetches can be a
// session token, a value that repeats in the body or a URL is
// usually a static fragment (fix-all 2026-12-03 gap 3 — r6/r7
// flagged static JS fragments as BC25 Medium). The cookie name
// matters too: a value is only a token when the cookie that
// carries it is token-named — "consent=functional" is a
// preference, not a token.
type tokenHit struct {
	value  string
	source string // "cookie" | "body" | "url"
	name   string // cookie name; "" for body/url hits
}

// isTokenName reports whether a cookie name looks like it carries
// a token (session / token / csrf / auth ...). Names outside this
// list (consent, country, flag, ...) are preferences, never
// tokens, however short their value.
func isTokenName(name string) bool {
	name = strings.ToLower(name)
	for _, k := range []string{"session", "token", "csrf", "xsrf", "auth", "sid", "jwt", "sso", "remember"} {
		if strings.Contains(name, k) {
			return true
		}
	}
	return false
}

// isTokenLike reports whether v looks like a real token: long
// enough and mixed enough that a short static value ("IN", "0",
// "functional", "/") never qualifies.
func isTokenLike(v string) bool {
	if len(v) < 16 {
		return false
	}
	classes := 0
	hasDigit, hasLower, hasUpper := false, false, false
	for _, r := range v {
		switch {
		case r >= '0' && r <= '9':
			hasDigit = true
		case r >= 'a' && r <= 'z':
			hasLower = true
		case r >= 'A' && r <= 'Z':
			hasUpper = true
		}
	}
	for _, b := range []bool{hasDigit, hasLower, hasUpper} {
		if b {
			classes++
		}
	}
	return classes >= 2
}

// collectTokens pulls token values out of one response: Set-Cookie
// values, CSRF tokens in the body, tokens in the URL.
func collectTokens(res *core.Result) []tokenHit {
	var out []tokenHit
	seen := map[string]bool{}
	add := func(v, source, name string) {
		if v != "" && !seen[v] {
			seen[v] = true
			out = append(out, tokenHit{value: v, source: source, name: name})
		}
	}
	for _, sc := range res.Headers.Values("Set-Cookie") {
		parts := strings.SplitN(sc, ";", 2)
		kv := strings.SplitN(strings.TrimSpace(parts[0]), "=", 2)
		if len(kv) == 2 {
			add(kv[1], "cookie", kv[0])
		}
	}
	for _, m := range csrfRe.FindAllStringSubmatch(res.Body, -1) {
		add(m[1], "body", "")
	}
	for _, m := range tokenRe.FindAllStringSubmatch(res.URL, -1) {
		add(m[1], "url", "")
	}
	return out
}

// maskToken: phase374 P1 - first4+last4 leaked 8/9 chars of a
// short token. Single safe shape via spec.MaskSecret.
func maskToken(v string) string { return spec.MaskSecret(v) }

// checkURL fetches url twice and reports token weaknesses: a
// cookie token repeated across both responses, or a weak token
// in either. A value is "repeated" only when it is a cookie that
// looks like a real token (len>=16, >=2 char classes) and is
// unchanged across both fetches — body/URL fragments and short
// static values ("/", "functional", "IN", "0") are not tokens.
func checkURL(c *core.Client, u string) (weak []string, repeated []string) {
	seen := map[string]int{}
	isCookie := map[string]bool{}
	cookieName := map[string]string{}
	for i := 0; i < 2; i++ {
		res, err := c.Get(u)
		if err != nil || res == nil {
			continue
		}
		for _, hit := range collectTokens(res) {
			seen[hit.value]++
			if hit.source == "cookie" {
				isCookie[hit.value] = true
				cookieName[hit.value] = hit.name
			}
			// The weak branch only fires for token-named
			// cookies (or body/URL tokens, which are token
			// fields by construction): a short preference
			// value is not a weak token.
			if isWeak, why := tokenWeak(hit.value); isWeak && (hit.source != "cookie" || isTokenName(hit.name)) {
				weak = append(weak, maskToken(hit.value)+" ("+why+", source="+hit.source+")")
			}
		}
	}
	for tok, n := range seen {
		// Same name gate as the weak branch: a long static
		// preference cookie that repeats is not a token.
		if n >= 2 && isCookie[tok] && isTokenLike(tok) && isTokenName(cookieName[tok]) {
			repeated = append(repeated, maskToken(tok)+" (source=cookie)")
		}
	}
	return dedup(weak), dedup(repeated)
}

func dedup(in []string) []string {
	seen := map[string]bool{}
	var out []string
	for _, s := range in {
		if !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	return out
}

// Run collects tokens from the first 3 endpoints (each fetched twice).
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n := 0
	for _, ep := range spec.FirstEndpoints(inv, 3) {
		weak, repeated := checkURL(c, ep.URL)
		for _, r := range repeated {
			if n >= 5 {
				break
			}
			n++
			out = append(out, spec.Cand(spec.IDFor("BC25", n), "bc_insecure-randomness",
				"Static token across fetches (persistence or weak randomness - unconfirmed)", ep.URL,
				"Low", "Low", "OWASP:2025 A02", "CWE-338",
				"check: repeated-token; token sample: "+r+" seen unchanged in 2 responses from "+ep.URL+" — confirm the cookie is a session/token cookie, not a static preference value"))
		}
		for _, w := range weak {
			if n >= 5 {
				break
			}
			n++
			out = append(out, spec.Cand(spec.IDFor("BC25", n), "bc_insecure-randomness",
				"Weak token ("+w+")", ep.URL,
				"Low", "Low", "OWASP:2025 A02", "CWE-338",
				"check: weak-token; token sample: "+w+" from "+ep.URL+" (full token never stored)"))
		}
	}
	if len(out) == 0 {
		skips = append(skips, "no weak or repeated tokens in collected responses")
	}
	return out, skips
}

// Reconfirm re-collects tokens from the candidate URL and checks the
// same weakness reproduces.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	weak, repeated := checkURL(c, cd.URL)
	if strings.Contains(cd.Proof, "check: repeated-token") {
		if len(repeated) > 0 {
			return true, "reproduced: token still repeated across requests at " + cd.URL
		}
		return false, "no repeated token on re-probe at " + cd.URL
	}
	if len(weak) > 0 {
		return true, "reproduced: weak token still issued at " + cd.URL + " (" + weak[0] + ")"
	}
	return false, "no weak token on re-probe at " + cd.URL
}
