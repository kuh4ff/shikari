package authz

// sentinel.go — identity sentinel (improvement 1).
//
// Two logins of the SAME principal captured as test-a/test-b
// is the biggest false-positive source in two-account IDOR:
// every cross read "leaks" because it is the same account.
// The sentinel fingerprints a /me-class route body per arm
// (hash only) at run start and end:
//   - owner fingerprint == peer fingerprint (and the route
//     differentiates guest) => INVALID RUN, nothing sent.
//   - an arm's fingerprint dies/changes by run end => that
//     arm's trailing verdicts are downgraded, never trusted
//     as "enforced" (mid-run expiry is not enforcement).
//   - route does not differentiate guest => sentinel unknown,
//     run proceeds with the limit stated, never faked.

import (
	"regexp"
	"strings"

	"shikari/core/sessions"
)

// IdentityRoutes re-exported for driver/a01 wiring.
var IdentityRoutes = sessions.IdentityRoutes

var volatileSentinelRe = regexp.MustCompile(`(?i)"(csrf|_token|nonce|request_?id|session_?id|iat|exp|timestamp|date|time)"\s*:\s*("[^"]*"|\d+)|\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:?\d{2})?`)

// IdentityFingerprint hashes a /me body. Identity fields
// (id, uuid, email) are KEPT - they are the principal.
// Volatile fields (timestamps, csrf, nonce) are stripped.
//
// NEXT32-human (HUMAN16228-C section 3): the fingerprint MUST
// live in the same hash domain as the stored capture hash
// (sessions.ExtractIdentityHash — hash of the id field alone,
// written by auth capture). The sentinel start bracket seeds
// from that stored hash while the end bracket live-probes; a
// whole-body hash here can never equal the stored id hash, so
// every captured arm read as "identity died mid-run" and its
// two-signal leaks were downgraded to uncertain (deal/123).
// Prefer the extracted-identity hash; the volatile-stripped
// whole-body hash stays only for bodies with no identity field
// (no stored hash can exist for those, capture uses the same
// extractor).
func IdentityFingerprint(body string) string {
	t := strings.TrimSpace(body)
	if t == "" || t == "{}" || t == "[]" || t == "null" || IsEmptyBody(t) {
		return ""
	}
	if h := sessions.ExtractIdentityHash(t); h != "" {
		return h
	}
	return hashShort(volatileSentinelRe.ReplaceAllString(t, ""))
}

// SentinelResult is one bracket check.
type SentinelResult struct {
	// Fingerprints arm -> hash ("" = no identity read).
	Fingerprints map[string]string `json:"fingerprints,omitempty"`
	// State: ok | invalid-same-principal | unknown-route
	State string `json:"state"`
	Note  string `json:"note,omitempty"`
}

// EvaluateSentinel judges start fingerprints. owner is the
// owner arm name; peers are expected-deny arm names; guestFP
// is the no-session fingerprint ("" when guest was refused).
func EvaluateSentinel(owner string, peers []string, fps map[string]string, guestFP string) SentinelResult {
	res := SentinelResult{Fingerprints: fps, State: "unknown-route",
		Note: "identity route did not differentiate accounts - same-principal capture cannot be ruled out by sentinel"}
	ownerFP := fps[owner]
	if ownerFP == "" {
		return res
	}
	if guestFP != "" && guestFP == ownerFP {
		res.Note = "identity route returns the same body to guest - route is public/generic, sentinel unusable"
		return res
	}
	for _, p := range peers {
		if fps[p] != "" && fps[p] == ownerFP {
			res.State = "invalid-same-principal"
			res.Note = "INVALID RUN: " + owner + " and " + p + " carry the same /me identity fingerprint (same principal captured twice) - cross-account verdicts would prove nothing; re-capture " + p + " as a DIFFERENT test account"
			return res
		}
	}
	// Owner read + at least one peer read that differs.
	for _, p := range peers {
		if fps[p] != "" {
			res.State = "ok"
			res.Note = "identity sentinel: owner and peer fingerprints differ (hashes only)"
			return res
		}
	}
	return res
}

// SentinelDiedArms compares start/end fingerprints: arms that
// read an identity at start but not at end (or a different
// one) died or rotated mid-run.
func SentinelDiedArms(start, end map[string]string) []string {
	var died []string
	for arm, fp := range start {
		if fp == "" {
			continue
		}
		if end[arm] != fp {
			died = append(died, arm)
		}
	}
	return died
}
