package intercept

import (
	"encoding/json"
	"fmt"
	"net/http"
	"regexp"
	"sort"
	"strings"

	"shikari/core"
)

// Match & Replace rules, Burp-style (DESIGN.md §3.6): regex
// rules applied to live traffic AND to replays through the same
// code path (ApplyRules). A rule targets one (direction,
// location) group — request/response × header/body/first-line —
// and replaces the matched text with a LITERAL replacement
// string (no $1 group expansion in v1 — recorded limitation,
// keeps rule application total and predictable). Rules apply in
// file order, first match wins per group. Rules apply ONLY to
// in-scope traffic: the proxy calls ApplyRules only in the
// in-scope branch, and the repeater only ever sends in-scope
// requests (core.Client enforces it).
//
// Rule `replace` values are redacted in logs (they may contain
// a token). The rules file itself should be 0600 when it
// contains a token; LoadRules warns when a replace value
// LooksLikeSecret, and the CLI warns again when such a file is
// group/world-readable.
type Rule struct {
	Name      string `json:"name"`
	Direction string `json:"direction"`       // request|response
	Location  string `json:"location"`        // header|body|first-line
	Match     string `json:"match"`           // RE2 regex
	Replace   string `json:"replace"`         // literal replacement ("" deletes the matched header line)
	Scope     string `json:"scope,omitempty"` // in-scope-only (default; the only value in v1)

	re *regexp.Regexp `json:"-"`
}

// RuleFile is the on-disk shape: {"rules": [...]}.
type RuleFile struct {
	Rules []Rule `json:"rules"`
}

// RuleSet is an ordered list of rules, applied in file order.
type RuleSet []Rule

// LoadRules parses a rules file ({"rules": [...]}). An empty
// file is an empty set, not an error. It returns warnings —
// one per rule whose replace value looks like a live secret
// (replaceLooksSecret: LooksLikeSecret, or a Cookie line
// carrying a real value) — alongside the rules.
func LoadRules(data []byte) (RuleSet, []string, error) {
	if len(strings.TrimSpace(string(data))) == 0 {
		return RuleSet{}, nil, nil
	}
	var rf RuleFile
	if err := json.Unmarshal(data, &rf); err != nil {
		return nil, nil, fmt.Errorf("match&replace: parse rules file: %w", err)
	}
	rs := RuleSet(rf.Rules)
	if err := rs.compile(); err != nil {
		return nil, nil, err
	}
	if err := rs.Validate(); err != nil {
		return nil, nil, err
	}
	var warnings []string
	for _, r := range rs {
		if replaceLooksSecret(r.Replace) {
			warnings = append(warnings, fmt.Sprintf("rule %q: replace value looks like a secret — keep the rules file 0600", r.Name))
		}
	}
	return rs, warnings, nil
}

// replaceLooksSecret reports whether a rule's replace value
// looks like it carries a live secret: core.LooksLikeSecret,
// or a Cookie line carrying a real value (the token-swap case
// — LooksLikeSecret does not match a bare session value, but a
// rules file holding one IS a credential file and must be
// 0600). A [REDACTED:...] placeholder is not a secret. The
// warning is advisory, never a gate.
func replaceLooksSecret(replace string) bool {
	if core.LooksLikeSecret(replace) {
		return true
	}
	if strings.Contains(strings.ToLower(replace), "cookie:") && !strings.Contains(replace, "[REDACTED:") {
		return true
	}
	return false
}

// compile compiles every rule's Match regex (RE2 — Go stdlib,
// no backtracking engine).
func (rs RuleSet) compile() error {
	for i := range rs {
		re, err := regexp.Compile(rs[i].Match)
		if err != nil {
			return fmt.Errorf("match&replace: rule %q: bad match regex: %w", rs[i].Name, err)
		}
		rs[i].re = re
	}
	return nil
}

// Validate reports the first malformed rule: unknown direction
// / location / scope, empty name/match, or an uncompiled regex.
func (rs RuleSet) Validate() error {
	for _, r := range rs {
		if r.Name == "" {
			return fmt.Errorf("match&replace: rule with empty name")
		}
		switch r.Direction {
		case "request", "response":
		default:
			return fmt.Errorf("match&replace: rule %q: unknown direction %q", r.Name, r.Direction)
		}
		switch r.Location {
		case "header", "body", "first-line":
		default:
			return fmt.Errorf("match&replace: rule %q: unknown location %q", r.Name, r.Location)
		}
		if r.Scope != "" && r.Scope != "in-scope-only" {
			return fmt.Errorf("match&replace: rule %q: unknown scope %q", r.Name, r.Scope)
		}
		if r.Match == "" {
			return fmt.Errorf("match&replace: rule %q: empty match", r.Name)
		}
		if r.re == nil {
			return fmt.Errorf("match&replace: rule %q: regex not compiled", r.Name)
		}
	}
	return nil
}

// authRuleRe is the NeedsApproval heuristic: a rule whose match
// text names auth material (cookie, authorization, session,
// token) changes what the server sees as the user, so it needs
// --approve per run (DESIGN.md §3.9). Header normalisation
// rules (User-Agent) do not match this and need no approval.
var authRuleRe = regexp.MustCompile(`(?i)cookie|authorization|session|token|auth`)

// NeedsApproval reports whether this single rule swaps or
// strips auth material (cookie / Authorization / session /
// token). Such rules need --approve per run; the proxy refuses
// to start with them otherwise.
func (r Rule) NeedsApproval() bool {
	return authRuleRe.MatchString(r.Match)
}

// NeedsApproval reports whether any rule in the set swaps or
// strips auth material (cookie / Authorization / session /
// token). Such rules need --approve per run; the proxy refuses
// to start with them otherwise.
func (rs RuleSet) NeedsApproval() bool {
	for _, r := range rs {
		if r.NeedsApproval() {
			return true
		}
	}
	return false
}

// RuleTarget is what ApplyRules rewrites: a request or response
// in its three rewritable parts. Headers are name -> joined
// value (canonical names); Body is the raw body bytes (empty
// when there is no body / the body is streamed and no body rule
// exists). FirstLine is "METHOD target HTTP/1.1" for requests
// and "HTTP/1.1 200 OK" for responses. Callers re-parse
// FirstLine after application (the proxy validates the result
// stays in scope; the repeater validates it still parses).
type RuleTarget struct {
	FirstLine string
	Headers   map[string]string
	Body      []byte
}

// Apply applies the rules for one direction to the target, in
// file order, first match wins per (direction, location) group.
// It mutates the target in place and returns the names of the
// rules that fired (names only — never replace values, which
// may contain a token). Rules built literally (TokenSwapRule /
// StripHeaderRule) compile their regex at construction; rules
// that somehow arrive uncompiled are compiled lazily here and
// skipped if they fail to compile.
func (rs RuleSet) Apply(direction string, t *RuleTarget) []string {
	_ = rs.compile()
	var applied []string
	fired := map[string]bool{} // location group already rewritten
	for i := range rs {
		r := &rs[i]
		if r.Direction != direction {
			continue
		}
		if fired[r.Location] {
			continue
		}
		if rs.applyOne(r, t) {
			fired[r.Location] = true
			applied = append(applied, r.Name)
		}
	}
	return applied
}

func (rs RuleSet) applyOne(r *Rule, t *RuleTarget) bool {
	if r.re == nil {
		return false
	}
	switch r.Location {
	case "header":
		// Headers are matched line by line ("Name: value"),
		// in sorted-name order so application is
		// deterministic. A replacement that empties the line
		// deletes the header.
		names := make([]string, 0, len(t.Headers))
		for name := range t.Headers {
			names = append(names, name)
		}
		sort.Strings(names)
		for _, name := range names {
			line := name + ": " + t.Headers[name]
			if !r.re.MatchString(line) {
				continue
			}
			// ReplaceAllLiteralString: the replacement is
			// literal (no $1 expansion, §3.6).
			out := r.re.ReplaceAllLiteralString(line, r.Replace)
			out = strings.TrimSpace(out)
			if out == "" {
				delete(t.Headers, name)
			} else if idx := strings.Index(out, ":"); idx > 0 {
				newName := strings.TrimSpace(out[:idx])
				newVal := strings.TrimSpace(out[idx+1:])
				if newName != name {
					delete(t.Headers, name)
				}
				t.Headers[http.CanonicalHeaderKey(newName)] = newVal
			} else {
				// Replacement dropped the colon: treat the
				// line as deleted rather than inventing a
				// header from it.
				delete(t.Headers, name)
			}
			return true
		}
		return false
	case "body":
		if len(t.Body) == 0 {
			return false
		}
		if !r.re.MatchString(string(t.Body)) {
			return false
		}
		t.Body = []byte(r.re.ReplaceAllLiteralString(string(t.Body), r.Replace))
		return true
	case "first-line":
		if !r.re.MatchString(t.FirstLine) {
			return false
		}
		t.FirstLine = r.re.ReplaceAllLiteralString(t.FirstLine, r.Replace)
		return true
	}
	return false
}

// TokenSwapRule builds the R2 session-swap primitive as a rule:
// replace a whole Cookie header line with the other account's
// cookie line. The replacement is the FULL new Cookie line
// (the operator supplies it from the session file) — with
// literal-only replacement there is no $1 to preserve the
// other cookies in the line, so a token swap replaces the
// line wholesale. The value lives only in the rule
// (operator-supplied); it is never written to the JSONL.
func TokenSwapRule(name, newCookieLine string) Rule {
	return Rule{
		Name:      name,
		Direction: "request",
		Location:  "header",
		Match:     `^Cookie:.*$`,
		Replace:   newCookieLine,
		Scope:     "in-scope-only",
		re:        regexp.MustCompile(`^Cookie:.*$`),
	}
}

// StripHeaderRule builds a rule that strips one header (request
// or response direction).
func StripHeaderRule(name, direction, header string) Rule {
	match := `(?i)^` + regexp.QuoteMeta(header) + `:.*$`
	return Rule{
		Name:      name,
		Direction: direction,
		Location:  "header",
		Match:     match,
		Replace:   "",
		Scope:     "in-scope-only",
		re:        regexp.MustCompile(match),
	}
}
