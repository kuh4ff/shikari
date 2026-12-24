// Package typejuggling implements the SHIKARI Type Juggling hunter
// (BC39, CWE-704). Safe probe only, on the own test account: the
// password field sent as JSON number 0, as string "0", and as an
// array ["0"], against a wrong-string baseline control. The
// candidate signal is an auth-outcome diff across variants with
// the baseline rejected - a behaviour diff only, NEVER a bypass
// claim, and no session is created or used.
//
// Batch14: the old probe sent GET query variants with NO username
// at all (scope.Accounts was checked, never used), so no auth
// outcome could exist; query values are always strings, so 0 vs
// "0" was a value diff, not a type diff; FirstEndpoints(8)
// starved the login row; status was ignored. Now: whole-inventory
// login points (spec.LoginPoints), POST JSON/form with the own
// username, status+body classification, baseline control, capped
// credential attempts. OTP/token/code fields are never probed.
package typejuggling

import (
	"encoding/json"
	"fmt"
	"net/url"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for Type Juggling (BC39).
type Hunter struct{}

// Meta returns the static metadata for this hunter.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC39", Slug: "type-juggling", Name: "Type Juggling",
		CWE: "CWE-704", Ceiling: "Medium", Mode: "probe",
		Summary: "Safe 0 vs \"0\" vs array probe on auth-adjacent params; an auth-outcome diff is the signal, never a bypass claim.",
	}
}

var successWords = []string{"welcome", "authenticated", "logged in", "login success", "login successful", "access granted"}
var failureWords = []string{"invalid", "denied", "failed", "incorrect", "unauthorized", "unauthorised", "wrong password"}

// authOutcome classifies a response as "success", "failure", or
// "other" from status + body. Failure vocabulary wins (a failure
// page carrying "welcome back" is a failure).
func authOutcome(status int, body string) string {
	low := strings.ToLower(body)
	for _, w := range failureWords {
		if strings.Contains(low, w) {
			return "failure"
		}
	}
	if status == 401 || status == 403 {
		return "failure"
	}
	if status >= 200 && status < 400 {
		for _, w := range successWords {
			if strings.Contains(low, w) {
				return "success"
			}
		}
	}
	return "other"
}

// detectTypeJuggling reports true when outcomes across variant
// bodies disagree (kept for the pure unit test; Run uses the
// status-aware path with a baseline control).
func detectTypeJuggling(bodies []string) bool {
	seen := map[string]bool{}
	for _, b := range bodies {
		seen[authOutcome(200, b)] = true
	}
	return seen["success"] && seen["failure"]
}

// lockoutSignal reports a stop condition: further credential
// attempts on the own account risk lockout, so probing stops.
func lockoutSignal(status int, body string) bool {
	if status == 429 || status == 423 {
		return true
	}
	low := strings.ToLower(body)
	for _, w := range []string{"too many attempts", "account locked", "temporarily locked", "captcha", "rate limit"} {
		if strings.Contains(low, w) {
			return true
		}
	}
	return false
}

// probePoint sends baseline + variants to one login point and
// returns their outcomes. JSON points get true type variants
// (number/string/bool/null/array/object - Remaining-B: bool, null
// and object are the classic loose-comparison shapes and were
// missing); form points can only vary string vs array shape,
// which the proof names as the weaker arm. A lockout/rate-limit
// signal stops the point immediately (remaining variants unsent).
func probePoint(c *core.Client, pt spec.LoginPoint, username string) (baseline string, variants []string, err error) {
	stopped := false
	send := func(pass any) (string, error) {
		var res *core.Result
		var rerr error
		if pt.Form {
			form := url.Values{}
			form.Set(pt.UserField, username)
			switch v := pass.(type) {
			case string:
				form.Set(pt.PassField, v)
			case []string:
				for _, item := range v {
					form.Add(pt.PassField+"[]", item)
				}
			default:
				form.Set(pt.PassField, fmt.Sprintf("%v", v))
			}
			res, rerr = c.PostForm(pt.URL, form, spec.PayloadsApproved())
		} else {
			body, _ := json.Marshal(map[string]any{pt.UserField: username, pt.PassField: pass})
			res, rerr = c.PostJSON(pt.URL, body, spec.PayloadsApproved())
		}
		if rerr != nil || res == nil {
			return "other", rerr
		}
		if lockoutSignal(res.Status, res.Body) {
			stopped = true
			return "locked", nil
		}
		// Session-cookie issuance is auth-state evidence a body
		// word cannot fake: a fresh session-shaped Set-Cookie on
		// a 2xx/3xx counts as success even without success words.
		outcome := authOutcome(res.Status, res.Body)
		if outcome == "other" && res.Status >= 200 && res.Status < 400 {
			for _, sc := range res.Headers["Set-Cookie"] {
				name, _ := spec.ParseSetCookie(sc)
				if spec.SessionCookieName(name) {
					return "success", nil
				}
			}
		}
		return outcome, nil
	}
	baseline, err = send("wrong-guess-SHIKARI")
	if err != nil || stopped {
		return baseline, nil, err
	}
	type variant struct {
		label string
		value any
	}
	var vs []variant
	if pt.Form {
		vs = []variant{{"string", "0"}, {"array", []string{"0"}}}
	} else {
		vs = []variant{{"number0", 0}, {"string0", "0"}, {"boolTrue", true},
			{"null", nil}, {"array", []string{"0"}}, {"object", map[string]any{}}}
	}
	for _, v := range vs {
		outcome, verr := send(v.value)
		if verr != nil {
			return baseline, variants, verr
		}
		variants = append(variants, v.label+"="+outcome)
		if stopped {
			break
		}
	}
	return baseline, variants, nil
}

func jugglingDiff(baseline string, variants []string) bool {
	if baseline != "failure" {
		return false
	}
	seen := map[string]bool{}
	for _, v := range variants {
		// Variants are label=outcome; bare outcomes (unit tests,
		// legacy) still classify.
		outcome := v
		if i := strings.LastIndex(v, "="); i >= 0 {
			outcome = v[i+1:]
		}
		if outcome == "locked" {
			return false // stopped for lockout: inconclusive, never a diff
		}
		seen[outcome] = true
	}
	return seen["success"] && seen["failure"]
}

// Run probes up to 2 login points (baseline + up to 6 typed
// variants each, stopping on any lockout signal).
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	if !spec.PayloadsApproved() {
		return nil, []string{spec.GateSkip("type-juggling")}
	}
	if scope == nil || len(scope.Accounts) == 0 {
		return nil, []string{"type-juggling: no own test account in scope - auth-surface probing skipped"}
	}
	if !scope.MethodAllowed("POST") {
		return nil, []string{"type-juggling: POST not allowed by scope - skipped"}
	}
	points, total := spec.LoginPoints(inv, 2)
	// Only preferred (POST/API/form) points carry a real auth
	// outcome; a bare GET login page is not probed.
	var pref []spec.LoginPoint
	for _, pt := range points {
		if pt.Preferred && !spec.IsSensitiveAuthParam(pt.PassField) {
			pref = append(pref, pt)
		}
	}
	if len(pref) == 0 {
		return nil, []string{"type-juggling: no POST login point with a password field in inventory (no-surface) - skipped"}
	}
	var out []core.Candidate
	var skips []string
	if total > len(pref) {
		skips = append(skips, fmt.Sprintf("type-juggling: %d login points in inventory, %d probed (credential-attempt budget)", total, len(pref)))
	}
	n := 0
	for _, pt := range pref {
		baseline, variants, err := probePoint(c, pt, scope.Accounts[0])
		if err != nil {
			skips = append(skips, "type-juggling: probe failed at "+pt.URL+": "+core.Redact(err.Error()))
			continue
		}
		if jugglingDiff(baseline, variants) {
			n++
			arm := "JSON typed variants number 0 / string \"0\" / bool true / null / array / object"
			if pt.Form {
				arm = "form string \"0\" vs array field (form arm cannot send a JSON number - weaker evidence)"
			}
			out = append(out, spec.Cand(spec.IDFor("BC39", n), "bc_type-juggling",
				"Type juggling: auth outcome differs across 0 vs \"0\" vs array",
				pt.URL, "Low", "Low", "A03:2021-Injection", "CWE-704",
				fmt.Sprintf("probe: POST %s own test account (name withheld), %s; %s; wrong-string baseline rejected, labelled variant outcomes %v disagree. Behaviour diff only; NO bypass is claimed and no session was used.", pt.URL, spec.FieldsProof(pt), arm, variants)))
		}
	}
	if len(out) == 0 {
		skips = append(skips, "type-juggling: no auth-outcome diff on probed login points (baseline-controlled)")
	}
	return out, skips
}

// Reconfirm re-sends baseline + variants with the same fields.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	if !spec.PayloadsApproved() {
		return false, "needs-review: " + spec.GateSkip("type-juggling")
	}
	if spec.KnownAccount() == "" {
		return false, "needs-review: own test account name not available this run (never stored in evidence)"
	}
	pt := spec.ParseFieldsProof(cd.Proof, cd.URL)
	if spec.IsSensitiveAuthParam(pt.PassField) {
		return false, "needs-review: candidate password field is an OTP/token surface - never re-probed"
	}
	baseline, variants, err := probePoint(c, pt, spec.KnownAccount())
	if err != nil {
		return false, "re-probe failed: " + core.Redact(err.Error())
	}
	if jugglingDiff(baseline, variants) {
		return true, "reproduced: auth-outcome diff persists across 0 vs \"0\" vs array (baseline rejected)"
	}
	return false, "no auth-outcome diff on re-probe"
}
