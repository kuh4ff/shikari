// Package bruteforce implements BC03: brute-force / rate-limit
// (CWE-307). Paced wrong-guess probes (MAX 5) against the best
// login point in inventory. 429 / lockout / CAPTCHA challenge /
// Retry-After after guesses = protected (no candidate); no
// protection after 5 wrong guesses = candidate. Wrong guesses
// only, own test account only, never more than 5 attempts per
// Run/Reconfirm, and only ONE login point is probed (guessing at
// every login-shaped row would multiply lockout risk).
//
// Batch14: the point and its field names/encoding come from
// spec.LoginPoints over the whole inventory (was: first
// login-shaped row, always JSON username/password - a GET page or
// email form in front of the real API made the test invalid).
// WAF/5xx/redirect answers are inconclusive, a CAPTCHA widget
// merely present in the page is not protection, and a wrong guess
// that appears ACCEPTED stops the probe as needs-review.
package bruteforce

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for BC03.
type Hunter struct{}

// Meta returns the BC03 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC03", Slug: "brute-force-rate-limit", Name: "Brute Force Rate Limit",
		CWE: "CWE-307", Ceiling: "Medium", Mode: "probe",
		Summary: "5 paced wrong guesses at a login endpoint; 429/lockout/CAPTCHA = protected, none = candidate.",
	}
}

// maxGuesses is the hard cap on wrong guesses per Run/Reconfirm.
const maxGuesses = 5

// isProtected reports whether a response shows rate limiting.
// A bare "captcha" substring is NOT protection: login pages carry
// CAPTCHA widgets/scripts from the first load. A challenge phrase
// or a 403/429 with captcha wording is.
func isProtected(status int, body string) bool {
	if status == 429 {
		return true
	}
	l := strings.ToLower(body)
	for _, s := range []string{"too many", "lockout", "locked out", "account locked", "try again later", "rate limit", "rate-limit", "complete the captcha", "captcha required", "verify you are human", "are you a robot"} {
		if strings.Contains(l, s) {
			return true
		}
	}
	if (status == 403 || status == 401) && strings.Contains(l, "captcha") && strings.Contains(l, "challenge") {
		return true
	}
	return false
}

// inconclusiveStatus: wrong endpoint/method/shape, WAF, server
// error, or a redirect (form login answering 302) - none of these
// measure rate limiting, and none may mint a candidate.
func inconclusiveStatus(status int) bool {
	switch status {
	case 400, 403, 404, 405, 415, 422:
		return true
	}
	return status >= 300 && status < 400 || status >= 500
}

func looksAccepted(status int, body string) bool {
	if status < 200 || status >= 300 {
		return false
	}
	l := strings.ToLower(body)
	for _, s := range []string{"welcome", "authenticated", "logged in", "login success", "login successful", "access granted"} {
		if strings.Contains(l, s) {
			return true
		}
	}
	return false
}

// probe sends the paced wrong guesses for the OWN test account
// only. Caller must have checked spec.PayloadsApproved.
func probe(c *core.Client, pt spec.LoginPoint, username string) (protected bool, statuses []int, inconclusive bool, err error) {
	for i := 1; i <= maxGuesses; i++ {
		var res *core.Result
		var rerr error
		wrong := fmt.Sprintf("wrong-guess-%d-SHIKARI", i)
		if pt.Form {
			form := url.Values{}
			form.Set(pt.UserField, username)
			form.Set(pt.PassField, wrong)
			res, rerr = c.PostForm(pt.URL, form, spec.PayloadsApproved())
		} else {
			body, _ := json.Marshal(map[string]string{pt.UserField: username, pt.PassField: wrong})
			res, rerr = c.PostJSON(pt.URL, body, spec.PayloadsApproved())
		}
		if rerr != nil || res == nil {
			return false, statuses, false, rerr
		}
		statuses = append(statuses, res.Status)
		if isProtected(res.Status, res.Body) || res.Headers.Get("Retry-After") != "" {
			return true, statuses, false, nil
		}
		if looksAccepted(res.Status, res.Body) {
			// A wrong guess must never be accepted; stop at
			// once and hand to a human instead of guessing on.
			return false, statuses, true, nil
		}
		if inconclusiveStatus(res.Status) {
			return false, statuses, true, nil
		}
	}
	return false, statuses, false, nil
}

// Run probes the best login point with 5 wrong guesses.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	if !spec.PayloadsApproved() {
		return nil, []string{spec.GateSkip("brute-force-rate-limit")}
	}
	if scope == nil || len(scope.Accounts) == 0 {
		return nil, []string{"brute-force-rate-limit: no own test account in scope - credential guesses are never sent for fake/third-party users"}
	}
	points, total := spec.LoginPoints(inv, 1)
	if len(points) == 0 {
		return nil, []string{"brute-force-rate-limit: no login endpoint in inventory (no-surface) - skipped"}
	}
	if !scope.MethodAllowed("POST") {
		return nil, []string{"brute-force-rate-limit: POST not allowed by scope - skipped"}
	}
	pt := points[0]
	var skips []string
	if total > 1 {
		skips = append(skips, fmt.Sprintf("brute-force-rate-limit: %d login points in inventory, only the best-ranked probed (lockout budget)", total))
	}
	protected, statuses, inconclusive, err := probe(c, pt, scope.Accounts[0])
	if err != nil {
		return nil, append(skips, "brute-force probe failed: "+core.Redact(err.Error()))
	}
	if inconclusive {
		return nil, append(skips, fmt.Sprintf("brute-force probe inconclusive: login endpoint answered %v (wrong shape/WAF/redirect, or a wrong guess looked accepted - needs human review)", statuses))
	}
	if protected {
		return nil, append(skips, fmt.Sprintf("login endpoint protected after wrong guesses (statuses %v) - no candidate", statuses))
	}
	return []core.Candidate{spec.Cand(spec.IDFor("BC03", 1), "bc_brute-force-rate-limit",
		"No rate limiting after 5 wrong login guesses (own account)", pt.URL,
		"Low", "Low", "OWASP:2025 A07", "CWE-307",
		fmt.Sprintf("probe: POST %s x5 wrong guesses for own test account (name withheld); %s; statuses %v, no 429/lockout/CAPTCHA-challenge/Retry-After in 5 tries - threshold/delay/MFA posture beyond 5 is unmeasured, and the rate-limit class is policy-excluded on some programs (check program rules before reporting)", pt.URL, spec.FieldsProof(pt), statuses))}, skips
}

// Reconfirm repeats the 5 paced wrong guesses with the same
// fields/encoding Run used (recovered from proof).
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	if !spec.PayloadsApproved() {
		return false, "needs-review: " + spec.GateSkip("brute-force-rate-limit")
	}
	if spec.KnownAccount() == "" {
		return false, "needs-review: own test account name not available this run (never stored in evidence)"
	}
	pt := spec.ParseFieldsProof(cd.Proof, cd.URL)
	protected, statuses, inconclusive, err := probe(c, pt, spec.KnownAccount())
	if err != nil {
		return false, "re-probe failed: " + core.Redact(err.Error())
	}
	if inconclusive {
		return false, fmt.Sprintf("inconclusive on re-probe (statuses %v)", statuses)
	}
	if protected {
		return false, fmt.Sprintf("protection appeared on re-probe (statuses %v)", statuses)
	}
	return true, fmt.Sprintf("reproduced: still no rate limiting after 5 wrong guesses (statuses %v)", statuses)
}
