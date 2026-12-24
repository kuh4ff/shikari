// Package userenum implements PSW14: authentication - username
// enumeration via different responses (PortSwigger: Authentication /
// Vulnerabilities in password-based login - username enumeration).
//
// The same wrong password is sent for the own test-account
// username and for a nonexistent username. A candidate needs
// BOTH halves cleanly: a password-error (and no user-error) for
// the known user AND a user-error (and no password-error) for the
// unknown one. Two requests per Run, wrong guesses only, never a
// real password, never a third-party account.
//
// Batch14: point/fields/encoding from spec.LoginPoints over the
// whole inventory (was first login-shaped row, always JSON
// username/password); the unknown user is format-matched to the
// known one (an email-shaped known account compared against a
// bare unknown name minted a validation-error "diff"); a page
// carrying both phrases (JS bundle text) no longer fires; a
// wrong-shape answer on the known side is inconclusive.
package userenum

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for PSW14.
type Hunter struct{}

// Meta returns the PSW14 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "PSW14", Slug: "auth-username-enumeration", Name: "Authentication (Username Enumeration)",
		CWE: "CWE-204", Ceiling: "Medium", Mode: "probe",
		Summary: "Same wrong password for a known test-account user vs an unknown user; differing error text leaks existence.",
	}
}

const wrongPassword = "wrong-guess-SHIKARI"
const unknownUser = "shikari-unknown-user-7x9q"

var passwordErrorPhrases = []string{
	"incorrect password", "wrong password", "invalid password",
	"password is incorrect", "password does not match",
}

var userErrorPhrases = []string{
	"user not found", "no such user", "unknown user",
	"user does not exist", "account not found", "invalid username",
	"username not found", "no account with", "email not found",
	"no user with",
}

func containsAny(body string, phrases []string) bool {
	l := strings.ToLower(body)
	for _, p := range phrases {
		if strings.Contains(l, p) {
			return true
		}
	}
	return false
}

// detectEnumeration: known = password-error only, unknown =
// user-error only. A bare status diff is not evidence, and a
// body carrying both phrase families is page text, not a leak.
func detectEnumeration(knownStatus int, knownBody string, unknownStatus int, unknownBody string) bool {
	_ = knownStatus
	_ = unknownStatus
	if !containsAny(knownBody, passwordErrorPhrases) || containsAny(knownBody, userErrorPhrases) {
		return false
	}
	return containsAny(unknownBody, userErrorPhrases) && !containsAny(unknownBody, passwordErrorPhrases)
}

// unknownFor format-matches the nonexistent user to the known
// account shape so format validation cannot fake a diff.
func unknownFor(known string) string {
	if strings.Contains(known, "@") {
		return "shikari-unknown-7x9q@example.invalid"
	}
	return unknownUser
}

func probe(c *core.Client, pt spec.LoginPoint, username string) (int, string, error) {
	var res *core.Result
	var err error
	if pt.Form {
		form := url.Values{}
		form.Set(pt.UserField, username)
		form.Set(pt.PassField, wrongPassword)
		res, err = c.PostForm(pt.URL, form, spec.PayloadsApproved())
	} else {
		body, _ := json.Marshal(map[string]string{pt.UserField: username, pt.PassField: wrongPassword})
		res, err = c.PostJSON(pt.URL, body, spec.PayloadsApproved())
	}
	if err != nil || res == nil {
		return 0, "", err
	}
	return res.Status, res.Body, nil
}

func lockoutSignal(status int, body string) bool {
	return status == 429 || containsAny(body, []string{"locked", "lockout", "captcha", "too many"})
}

func runPair(c *core.Client, pt spec.LoginPoint, knownUser string) (bool, int, int, string) {
	ks, kb, err := probe(c, pt, knownUser)
	if err != nil {
		return false, 0, 0, "probe failed: " + core.Redact(err.Error())
	}
	if lockoutSignal(ks, kb) {
		return false, ks, 0, "lockout/captcha/429 signal on own account - stopped, no further guesses"
	}
	// Wrong endpoint/method/shape on the KNOWN side means the
	// pair cannot measure enumeration (unknown-side 404 with a
	// user-error phrase is itself the signal, so it is allowed).
	if ks == 404 || ks == 405 || ks == 415 || ks >= 500 {
		return false, ks, 0, fmt.Sprintf("inconclusive: login endpoint answered %d for the known user (wrong shape)", ks)
	}
	us, ub, err := probe(c, pt, unknownFor(knownUser))
	if err != nil {
		return false, ks, 0, "probe failed: " + core.Redact(err.Error())
	}
	if detectEnumeration(ks, kb, us, ub) {
		return true, ks, us, ""
	}
	return false, ks, us, "known and unknown users get indistinguishable errors - no candidate"
}

// Run sends two wrong-password POSTs and compares responses.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	if !spec.PayloadsApproved() {
		return nil, []string{spec.GateSkip("auth-username-enumeration")}
	}
	if scope == nil || len(scope.Accounts) == 0 {
		return nil, []string{"auth-username-enumeration: no named test account in scope - cannot run without a known username"}
	}
	points, total := spec.LoginPoints(inv, 1)
	if len(points) == 0 || !points[0].Preferred {
		return nil, []string{"auth-username-enumeration: no POST login point in inventory (no-surface) - skipped"}
	}
	if !scope.MethodAllowed("POST") {
		return nil, []string{"auth-username-enumeration: POST not allowed by scope - skipped"}
	}
	pt := points[0]
	knownUser := scope.Accounts[0]
	hit, ks, us, why := runPair(c, pt, knownUser)
	if !hit {
		return nil, []string{"auth-username-enumeration: " + why}
	}
	var skips []string
	if total > 1 {
		skips = append(skips, fmt.Sprintf("auth-username-enumeration: %d login points in inventory, only the best-ranked probed", total))
	}
	return []core.Candidate{spec.Cand(spec.IDFor("PSW14", 1), "psw_auth-username-enumeration",
		"Username enumeration: login errors differ for known vs unknown user", pt.URL,
		"Low", "Low", "A07:2021-Identification and Authentication Failures", "CWE-204",
		fmt.Sprintf("probe: POST %s x2 wrong password (value withheld); %s; own test account (name withheld, sample %s) -> status %d (password error only), format-matched unknown user -> status %d (user error only); wrong guesses only, no real password; enumeration alone is Low until chained", pt.URL, spec.FieldsProof(pt), spec.MaskSecret(knownUser), ks, us))}, skips
}

// Reconfirm repeats the known/unknown pair with the same shape.
// The known username is never stored in evidence; it comes from
// spec.KnownAccount.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	if !spec.PayloadsApproved() {
		return false, "needs-review: " + spec.GateSkip("auth-username-enumeration")
	}
	knownUser := spec.KnownAccount()
	if knownUser == "" {
		return false, "needs-review: own test account name not available this run (never stored in evidence)"
	}
	pt := spec.ParseFieldsProof(cd.Proof, cd.URL)
	hit, _, _, why := runPair(c, pt, knownUser)
	if hit {
		return true, "reproduced: known vs unknown user errors still differ on re-probe"
	}
	return false, why
}
