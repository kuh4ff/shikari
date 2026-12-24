// Package nosql implements the SHIKARI NoSQL Injection hunter (BC31,
// CWE-943). Safe error-based probe only: `$ne` / `$gt` operator
// values on query params. A NoSQL error signature that appears in
// the probe response but not in the baseline is the candidate
// signal. No data is extracted and no operator is used to bypass
// authentication.
package nosql

import (
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for NoSQL Injection (BC31).
type Hunter struct{}

// Meta returns the static metadata for this hunter.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC31", Slug: "nosql-injection", Name: "NoSQL Injection",
		CWE: "CWE-943", Ceiling: "Medium", Mode: "probe",
		Summary: "Error-based probe; NoSQL error signature in the response diff is the signal.",
	}
}

// nosqlSignatures are error phrases from NoSQL drivers. Matched
// case-insensitively against response bodies.
var nosqlSignatures = []string{
	// Batch12: generic stack words (mongodb/bson/objectid/nosql/
	// mongoose) dropped - a stack mention on any error page is
	// not injection. Error phrases only.
	"mongoerror",
	"mongoservererror",
	"casterror",
	"unknown operator",
	"invalid operator",
	"badvalue",
	// NOTE: "$ne" and "$gt" are deliberately NOT signatures — they
	// are the probe's own operators, so any reflection of the
	// probe value would "match" (plan/39 smoke: the homepage
	// echoes the query and the reflected $ne counted as a
	// "NoSQL error"). Only real error words count.
}

// nosqlMarkers are the safe probe values, sent one at a time. They
// are operators with empty operands — they cannot match a document
// or bypass a check, they can only trip a parser error.
var nosqlMarkers = []string{`{"$ne": ""}`, `{"$gt": ""}`}

// hasNoSQLSig reports whether body contains a NoSQL error signature.
func hasNoSQLSig(body string) bool {
	low := strings.ToLower(body)
	for _, s := range nosqlSignatures {
		if strings.Contains(low, s) {
			return true
		}
	}
	return false
}

// detectNoSQL reports true when a NoSQL error signature appears in
// the probe response but not in the baseline response.
func detectNoSQL(probeBody, baselineBody string) bool {
	if hasNoSQLSig(baselineBody) {
		return false
	}
	return hasNoSQLSig(probeBody)
}

// probeParam picks the probe param: the first listed param, else "q".
func probeParam(ep discovery.Endpoint) string {
	if len(ep.Params) > 0 {
		return ep.Params[0]
	}
	return "q"
}

// Run probes with the safe markers. Batch12: payload-gated (brains
// approval=payloads; previously sent ungated), whole-inventory
// relevant-first selection (was FirstEndpoints(8) starvation),
// no invented/sensitive param, no redirect following, and a benign
// control value: the signature must appear for a marker but NOT
// for an ordinary value or the baseline, or it is generic error
// disclosure / stack mention, not this injection class.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	if !spec.PayloadsApproved() {
		return nil, []string{spec.GateSkip("BC31")}
	}
	points, eligible := spec.OrderedPoints(inv, 8, func(ep discovery.Endpoint) (string, bool, bool) {
		// Batch12: {"$ne":""} on a login/user/password point is an
		// auth-bypass attempt, not an error probe. Never probe it.
		if spec.LoginEndpoint(ep.Path) || spec.HasSegment(ep.Path, "login", "signin", "auth") {
			return "", false, false
		}
		param, pref := spec.PickParam(ep, []string{"filter", "query", "search", "q", "where"})
		if param == "password" || param == "pass" || param == "username" || param == "user" {
			return "", false, false
		}
		return param, pref, param != ""
	})
	if eligible == 0 {
		return nil, []string{"nosql-injection: no-surface (no GET endpoint with a probeable param)"}
	}
	var out []core.Candidate
	var skips []string
	if eligible > len(points) {
		skips = append(skips, "nosql-injection: probed 8 of "+itoa12(eligible)+" param points (cap 8, rest not probed)")
	}
	n := 0
	for _, pt := range points {
		if len(out) >= 5 {
			break
		}
		base, err := c.GetNoRedirect(pt.Endpoint.URL)
		if err != nil || base == nil {
			skips = append(skips, "baseline fetch failed: "+pt.Endpoint.URL)
			continue
		}
		if hasNoSQLSig(base.Body) {
			continue
		}
		for _, marker := range nosqlMarkers {
			probeURL := spec.ProbeURL(pt.Endpoint.URL, pt.Param, marker)
			res, err := c.GetNoRedirect(probeURL)
			if err != nil || res == nil {
				skips = append(skips, "probe fetch failed: "+probeURL)
				continue
			}
			if !detectNoSQL(res.Body, base.Body) {
				continue
			}
			// Benign control fetched only on a hit (request economy):
			// same signature for an ordinary value kills the claim.
			ctl, err := c.GetNoRedirect(spec.ProbeURL(pt.Endpoint.URL, pt.Param, "shikari-benign"))
			if err != nil || ctl == nil || hasNoSQLSig(ctl.Body) {
				skips = append(skips, "nosql-injection: signature also on benign control at "+pt.Endpoint.URL+" (generic error, not minted)")
				break
			}
			n++
			out = append(out, spec.Cand(spec.IDFor("BC31", n), "bc_nosql-injection",
				"NoSQL injection: error signature in response diff", probeURL, "Low", "Low", "A03:2021-Injection", Hunter{}.Meta().CWE,
				"probe: "+pt.Param+"="+marker+" - error signature in probe response, absent from baseline and benign control. Error-based signal only; no data extracted; auth/login surfaces never probed."))
			break
		}
	}
	if len(out) == 0 {
		skips = append(skips, "no nosql-injection error signature on probed endpoints")
	}
	return out, skips
}

// Reconfirm re-runs baseline + probe + benign control (Batch12:
// previously any signature in the probe body confirmed, even if
// the endpoint always serves it).
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	if !spec.PayloadsApproved() {
		return false, "needs-review: " + spec.GateSkip("BC31")
	}
	param := spec.CandidateParam(cd.URL, nosqlMarkers...)
	if param == "" {
		return false, "probe param not found in candidate URL"
	}
	base, err := c.GetNoRedirect(spec.StripParam(cd.URL, param))
	if err != nil || base == nil {
		return false, "baseline re-fetch failed"
	}
	res, err := c.GetNoRedirect(cd.URL)
	if err != nil || res == nil {
		return false, "re-probe request failed"
	}
	if !detectNoSQL(res.Body, base.Body) {
		return false, "no error signature differential on re-probe"
	}
	ctl, err := c.GetNoRedirect(spec.ProbeURL(spec.StripParam(cd.URL, param), param, "shikari-benign"))
	if err != nil || ctl == nil || hasNoSQLSig(ctl.Body) {
		return false, "signature also on benign control (generic error)"
	}
	return true, "reproduced: error signature differential vs baseline and benign control"
}

func itoa12(n int) string {
	if n == 0 {
		return "0"
	}
	s := ""
	for n > 0 {
		s = string(rune('0'+n%10)) + s
		n /= 10
	}
	return s
}
