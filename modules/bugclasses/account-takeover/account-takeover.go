// Package accounttakeover implements BC02: account takeover (CWE-640).
// Safe checks only, runnable without live accounts in tests and on the
// user's OWN test accounts live: reset-token entropy/format, session
// fixation on login (same session id before/after login), and logout
// invalidation (old cookie still works after logout). Third-party
// accounts are never touched. Login/logout checks run only when the
// scope names an own test account; without one they are skipped with
// a note, never faked.
package accounttakeover

import (
	"net/http"
	"regexp"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for BC02.
type Hunter struct{}

// Meta returns the BC02 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC02", Slug: "account-takeover", Name: "Account Takeover",
		CWE: "CWE-640", Ceiling: "High", Mode: "probe",
		Summary: "Reset-token entropy, session fixation on login, and logout invalidation — own test accounts only.",
	}
}

var tokenRe = regexp.MustCompile(`(?i)["']?(?:reset[_-]?token|password[_-]?reset[_-]?token)["']?\s*[:=]\s*["']?([A-Za-z0-9_\-]{4,})`)

// tokenWeak reports whether a reset/session token is guessable.
func tokenWeak(tok string) (bool, string) {
	if len(tok) < 8 {
		return true, "very short token (<8 chars)"
	}
	allDigit := true
	for _, r := range tok {
		if r < '0' || r > '9' {
			allDigit = false
			break
		}
	}
	if allDigit && len(tok) <= 10 {
		return true, "numeric-only token"
	}
	if len(tok) == 10 && strings.HasPrefix(tok, "1") && allDigit {
		return true, "timestamp-like token"
	}
	if len(tok) == 13 && strings.HasPrefix(tok, "1") && allDigit {
		return true, "timestamp-like token"
	}
	// Sequential run (abcdef / 123456 / aaaaaa) of 6+.
	seq := true
	same := true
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
	return false, ""
}

// extractTokens pulls token-like values out of a response body.
func extractTokens(body string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range tokenRe.FindAllStringSubmatch(body, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	return out
}

// firstCookieValue returns the value of the first Set-Cookie header.
func firstCookieValue(h http.Header) (string, string) {
	for _, sc := range h.Values("Set-Cookie") {
		parts := strings.SplitN(sc, ";", 2)
		kv := strings.SplitN(strings.TrimSpace(parts[0]), "=", 2)
		if len(kv) == 2 {
			return kv[0], kv[1]
		}
	}
	return "", ""
}

// maskToken keeps first/last 4 chars only.
func maskToken(v string) string {
	// phase374 BC25 P1: first4+last4 leaked most of a short
	// token. One masking shape everywhere: spec.MaskSecret.
	return spec.MaskSecret(v)
}

func findEndpoint(inv discovery.Inventory, needles ...string) *discovery.Endpoint {
	for i, ep := range inv.Endpoints {
		p := strings.ToLower(ep.Path)
		for _, n := range needles {
			if strings.Contains(p, n) {
				return &inv.Endpoints[i]
			}
		}
	}
	return nil
}

// loginFlow performs the safe login sequence against a test double:
// GET the login page (collect pre-login session), POST login with the
// pre-login cookie. Returns pre/post session values. A non-200 login
// means the login did not complete (real site, no credentials) and
// the caller must treat fixation/logout as inconclusive.
func loginFlow(c *core.Client, loginURL string) (pre, post string, completed bool, note string) {
	preRes, err := c.Get(loginURL)
	if err != nil || preRes == nil {
		return "", "", false, "login page fetch failed: " + loginURL
	}
	_, pre = firstCookieValue(preRes.Headers)
	cookie := ""
	if pre != "" {
		// Rebuild "name=value" from the first cookie.
		for _, sc := range preRes.Headers.Values("Set-Cookie") {
			parts := strings.SplitN(sc, ";", 2)
			cookie = strings.TrimSpace(parts[0])
			break
		}
	}
	postRes, err := c.DoWithCookie("POST", loginURL, spec.PayloadsApproved(), cookie)
	if err != nil || postRes == nil {
		return pre, "", false, "login POST failed: " + loginURL
	}
	if postRes.Status == http.StatusUnauthorized || postRes.Status == http.StatusForbidden {
		return pre, "", false, "login not completed (HTTP " + http.StatusText(postRes.Status) + ") — fixation/logout checks inconclusive without own test-account credentials"
	}
	_, post = firstCookieValue(postRes.Headers)
	// phase374 BC02: an empty-credential POST that merely
	// re-renders the login page (200, no cookie, no redirect, no
	// logout marker) is NOT a completed login. The old shape
	// called that completed and minted fixation/logout Highs.
	bodyLow := strings.ToLower(postRes.Body)
	completedProof := post != "" ||
		(postRes.Status >= 300 && postRes.Status < 400) ||
		strings.Contains(bodyLow, "logout") || strings.Contains(bodyLow, "logged in")
	if !completedProof {
		return pre, "", false, "login not completed (no session cookie/redirect/logout marker after empty POST) - fixation/logout inconclusive without own test-account credentials"
	}
	if post == "" {
		post = pre // completed, but no new cookie issued at all
	}
	return pre, post, true, ""
}

// Run checks reset-token entropy (GET only), then — only when the
// scope names an own test account — session fixation and logout
// invalidation.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n := 0

	// 1. Reset-token entropy: GET reset/forgot endpoints, scan the
	// body for a token. A GET never triggers a reset email.
	if rst := findEndpoint(inv, "reset", "forgot"); rst != nil {
		res, err := c.Get(rst.URL)
		if err == nil && res != nil {
			for _, tok := range extractTokens(res.Body) {
				if weak, why := tokenWeak(tok); weak {
					n++
					out = append(out, spec.Cand(spec.IDFor("BC02", n), "bc_account-takeover",
						"Weak password-reset token ("+why+")", rst.URL,
						"Medium", "Low", "OWASP:2025 A07", "CWE-640",
						"check: reset-token; token sample: "+maskToken(tok)+" ("+why+"); full token never stored"))
				}
			}
		}
	}

	// 2/3. Fixation + logout need a login attempt on an own account.
	login := findEndpoint(inv, "login", "signin", "auth")
	if login == nil {
		skips = append(skips, "no login endpoint in inventory — fixation/logout checks skipped")
		return out, skips
	}
	if len(scope.Accounts) == 0 {
		skips = append(skips, "no own test account configured in scope — login/logout checks not attempted (never touches third-party accounts)")
		return out, skips
	}
	if !scope.MethodAllowed("POST") {
		skips = append(skips, "POST not allowed by scope — login/logout checks skipped")
		return out, skips
	}
	if !spec.PayloadsApproved() {
		skips = append(skips, spec.GateSkip("account-takeover login/logout checks"))
		return out, skips
	}
	pre, post, completed, note := loginFlow(c, login.URL)
	if note != "" {
		skips = append(skips, note)
	}
	if !completed {
		return out, skips
	}
	if pre != "" && pre == post {
		n++
		out = append(out, spec.Cand(spec.IDFor("BC02", n), "bc_account-takeover",
			"Session fixation: same session id before and after login", login.URL,
			"Medium", "Low", "OWASP:2025 A07", "CWE-384",
			"check: session-fixation; login: "+login.URL+"; session sample: "+maskToken(pre)+" (same value pre/post login)"))
	}
	// Logout invalidation: log out with the post-login cookie, then
	// re-use the old cookie on a protected endpoint.
	logout := findEndpoint(inv, "logout", "signout")
	protected := findEndpoint(inv, "me", "profile", "account")
	if logout == nil || protected == nil {
		skips = append(skips, "no logout or protected endpoint in inventory — logout-invalidation check skipped")
		return out, skips
	}
	oldCookie := sessionCookieHeader(c, login.URL, post)
	// batch11 controls: protected must be readable WITH the
	// session before logout and NOT readable as guest with the
	// same body -- otherwise a public page mints a logout FP.
	preRes, preErr := c.GetWithCookie(protected.URL, oldCookie)
	if preErr != nil || preRes == nil || preRes.Status != http.StatusOK {
		skips = append(skips, "protected endpoint not readable with session before logout — logout-invalidation inconclusive")
		return out, skips
	}
	if guest, gerr := c.Get(protected.URL); gerr == nil && guest != nil && guest.Status == http.StatusOK && guest.Body == preRes.Body {
		skips = append(skips, "protected endpoint is public (guest gets identical body) — logout-invalidation inconclusive")
		return out, skips
	}
	_, _ = c.DoWithCookie("POST", logout.URL, spec.PayloadsApproved(), oldCookie)
	res, err := c.GetWithCookie(protected.URL, oldCookie)
	if err == nil && res != nil && res.Status == http.StatusOK && res.Body == preRes.Body {
		n++
		out = append(out, spec.Cand(spec.IDFor("BC02", n), "bc_account-takeover",
			"Session not invalidated after logout (old cookie still works)", protected.URL,
			"Medium", "Low", "OWASP:2025 A07", "CWE-613",
			"check: logout-invalidation; login: "+login.URL+"; logout: "+logout.URL+"; old session still accepted on "+protected.URL))
	}
	return out, skips
}

// sessionCookieHeader rebuilds "name=value" for a session value by
// reading the cookie name off the login page.
func sessionCookieHeader(c *core.Client, loginURL, value string) string {
	res, err := c.Get(loginURL)
	if err != nil || res == nil {
		return ""
	}
	name, _ := firstCookieValue(res.Headers)
	if name == "" || value == "" {
		return ""
	}
	return name + "=" + value
}

// checkFromProof re-runs one check named in the proof.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	proof := cd.Proof
	if !strings.Contains(proof, "check: reset-token") && !spec.PayloadsApproved() {
		return false, "needs-review: " + spec.GateSkip("account-takeover login/logout checks")
	}
	switch {
	case strings.Contains(proof, "check: reset-token"):
		res, err := c.Get(cd.URL)
		if err != nil || res == nil {
			return false, "re-fetch failed: " + cd.URL
		}
		for _, tok := range extractTokens(res.Body) {
			if weak, _ := tokenWeak(tok); weak {
				return true, "reproduced: weak reset token still returned at " + cd.URL
			}
		}
		return false, "no weak reset token on re-probe at " + cd.URL
	case strings.Contains(proof, "check: session-fixation"):
		pre, post, completed, _ := loginFlow(c, cd.URL)
		if !completed {
			return false, "login not completed on re-probe — inconclusive"
		}
		if pre != "" && pre == post {
			return true, "reproduced: same session id before/after login at " + cd.URL
		}
		return false, "fresh session issued on re-probe at " + cd.URL
	case strings.Contains(proof, "check: logout-invalidation"):
		loginURL := after(proof, "login: ")
		logoutURL := after(proof, "logout: ")
		if loginURL == "" || logoutURL == "" {
			return false, "cannot rebuild logout check from proof"
		}
		_, post, completed, _ := loginFlow(c, loginURL)
		if !completed {
			return false, "login not completed on re-probe — inconclusive"
		}
		oldCookie := sessionCookieHeader(c, loginURL, post)
		_, _ = c.DoWithCookie("POST", logoutURL, spec.PayloadsApproved(), oldCookie)
		res, err := c.GetWithCookie(cd.URL, oldCookie)
		if err == nil && res != nil && res.Status == http.StatusOK {
			return true, "reproduced: old session still accepted after logout at " + cd.URL
		}
		return false, "old session rejected after logout on re-probe at " + cd.URL
	}
	return false, "unknown check in proof"
}

func after(s, marker string) string {
	i := strings.Index(s, marker)
	if i < 0 {
		return ""
	}
	rest := s[i+len(marker):]
	if j := strings.Index(rest, ";"); j >= 0 {
		return rest[:j]
	}
	return rest
}
