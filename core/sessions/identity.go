package sessions

// identity.go — next20261222 authz-diff P1: live identity
// verify. Cookie distinctness (ValidateCapture) cannot tell
// "same account, fresh cookie" from two accounts. Identity
// is read from an identity endpoint with a guest control:
// guest must be refused, A and B must return different
// stable identity hashes. Hash only ever leaves this file.

import (
	"encoding/json"
	"regexp"
	"strings"
)

// IdentityProbeFunc fetches url with headers (nil = guest),
// returning status + body. Caller wires the scope-guarded
// client; identity values are hashed before any storage.
type IdentityProbeFunc func(url string, headers map[string]string) (status int, body string, err error)

var identityFieldRe = regexp.MustCompile(`(?i)"(id|user_id|uid|email|username|user|account_id)"\s*:\s*"?([^",}\s]+)"?`)

// ExtractIdentityHash pulls a stable identity value (id /
// email / username) from a JSON-ish body and hashes it.
// "" when no identity field is present.
func ExtractIdentityHash(body string) string {
	// Prefer structured JSON walk for nested {user:{id}}.
	var v any
	if json.Unmarshal([]byte(body), &v) == nil {
		if id := findIdentity(v, 0); id != "" {
			return Hash(strings.ToLower(id))
		}
	}
	m := identityFieldRe.FindStringSubmatch(body)
	if m == nil {
		return ""
	}
	return Hash(strings.ToLower(m[2]))
}

func findIdentity(v any, depth int) string {
	if depth > 4 {
		return ""
	}
	switch t := v.(type) {
	case map[string]any:
		for _, k := range []string{"id", "user_id", "uid", "email", "username", "user", "account_id"} {
			if raw, ok := t[k]; ok {
				switch x := raw.(type) {
				case string:
					if x != "" {
						return x
					}
				case float64:
					return strings.TrimRight(strings.TrimRight(jsonNumber(x), "0"), ".")
				}
			}
		}
		for _, raw := range t {
			if id := findIdentity(raw, depth+1); id != "" {
				return id
			}
		}
	case []any:
		for _, raw := range t {
			if id := findIdentity(raw, depth+1); id != "" {
				return id
			}
		}
	}
	return ""
}

func jsonNumber(f float64) string {
	b, _ := json.Marshal(f)
	return string(b)
}

// IdentityVerdict is the A!=B proof outcome.
type IdentityVerdict struct {
	Verdict string // distinct | same-account | unknown
	Route   string
	HashA   string
	HashB   string
	Note    string
}

// VerifyDistinctIdentities proves test-a and test-b are
// different accounts on base. Same hash = same-account
// (capture must be redone); no decisive route = unknown,
// never claimed distinct.
func VerifyDistinctIdentities(probe IdentityProbeFunc, base string, a, b Session) IdentityVerdict {
	base = strings.TrimSuffix(base, "/")
	headers := func(s Session, u string) map[string]string {
		h := map[string]string{}
		if c := s.HeaderForURL(u); c != "" {
			h["Cookie"] = c
		}
		if s.targetAllowsHost(ProbeHost(u)) {
			for k, v := range s.Headers {
				h[k] = v
			}
		}
		return h
	}
	for _, path := range IdentityRoutes {
		u := base + path
		gs, _, gerr := probe(u, nil)
		if gerr != nil || gs == 200 {
			continue // public route proves nothing
		}
		sa, bodyA, errA := probe(u, headers(a, u))
		sb, bodyB, errB := probe(u, headers(b, u))
		if errA != nil || errB != nil || sa != 200 || sb != 200 {
			continue
		}
		ha, hb := ExtractIdentityHash(bodyA), ExtractIdentityHash(bodyB)
		if ha == "" || hb == "" {
			continue
		}
		if ha == hb {
			return IdentityVerdict{Verdict: "same-account", Route: path, HashA: ha, HashB: hb,
				Note: "test-a and test-b resolve to the same identity hash - re-capture one role with a different own account"}
		}
		return IdentityVerdict{Verdict: "distinct", Route: path, HashA: ha, HashB: hb,
			Note: "identity hashes differ, guest refused on " + path}
	}
	return IdentityVerdict{Verdict: "unknown", Note: "no identity route differentiated guest/A/B - distinctness unproven, authz verdicts stay candidate-grade"}
}
