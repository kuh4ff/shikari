// Package ldap implements the SHIKARI LDAP Injection hunter (BC28,
// CWE-90). Safe error-based probe only: `*` and `)(` markers on
// search params. An LDAP error signature that appears in the probe
// response but not in the baseline is the candidate signal. No
// filter is crafted to extract directory data.
package ldap

import (
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for LDAP Injection (BC28).
type Hunter struct{}

// Meta returns the static metadata for this hunter.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC28", Slug: "ldap-injection", Name: "LDAP Injection",
		CWE: "CWE-90", Ceiling: "Medium", Mode: "probe",
		Summary: "Error-based probe; LDAP error signature in the response diff is the signal.",
	}
}

// ldapSignatures are error phrases from LDAP stacks. Matched
// case-insensitively against response bodies.
var ldapSignatures = []string{
	"javax.naming",
	"namingexception",
	"ldapexception",
	"invalid dn",
	"ldap error",
	"invalid ldap filter",
}

// ldapMarkers are the safe probe values, sent one at a time.
// Batch12: "*" dropped - a wildcard search can LIST directory
// entries (data extraction). Unbalanced-filter markers only error.
var ldapMarkers = []string{")(", "(()"}

// searchParams are preferred param names, in order.
var searchParams = []string{"q", "search", "query", "user", "name", "keyword"}

// hasLDAPSig reports whether body contains an LDAP error signature.
func hasLDAPSig(body string) bool {
	low := strings.ToLower(body)
	for _, s := range ldapSignatures {
		if strings.Contains(low, s) {
			return true
		}
	}
	return false
}

// detectLDAP reports true when an LDAP error signature appears in
// the probe response but not in the baseline response.
func detectLDAP(probeBody, baselineBody string) bool {
	if hasLDAPSig(baselineBody) {
		return false
	}
	return hasLDAPSig(probeBody)
}

// searchParam picks the probe param: a search-ish param when one
// exists, else the first listed param, else "q".
func searchParam(ep discovery.Endpoint) string {
	for _, want := range searchParams {
		for _, prm := range ep.Params {
			if strings.EqualFold(prm, want) {
				return prm
			}
		}
	}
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
		return nil, []string{spec.GateSkip("BC28")}
	}
	points, eligible := spec.OrderedPoints(inv, 8, func(ep discovery.Endpoint) (string, bool, bool) {
		param, pref := spec.PickParam(ep, searchParams)
		return param, pref, param != ""
	})
	if eligible == 0 {
		return nil, []string{"ldap-injection: no-surface (no GET endpoint with a probeable param)"}
	}
	var out []core.Candidate
	var skips []string
	if eligible > len(points) {
		skips = append(skips, "ldap-injection: probed 8 of "+itoa12(eligible)+" param points (cap 8, rest not probed)")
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
		if hasLDAPSig(base.Body) {
			continue
		}
		for _, marker := range ldapMarkers {
			probeURL := spec.ProbeURL(pt.Endpoint.URL, pt.Param, marker)
			res, err := c.GetNoRedirect(probeURL)
			if err != nil || res == nil {
				skips = append(skips, "probe fetch failed: "+probeURL)
				continue
			}
			if !detectLDAP(res.Body, base.Body) {
				continue
			}
			// Benign control fetched only on a hit (request economy):
			// same signature for an ordinary value kills the claim.
			ctl, err := c.GetNoRedirect(spec.ProbeURL(pt.Endpoint.URL, pt.Param, "shikari-benign"))
			if err != nil || ctl == nil || hasLDAPSig(ctl.Body) {
				skips = append(skips, "ldap-injection: signature also on benign control at "+pt.Endpoint.URL+" (generic error, not minted)")
				break
			}
			n++
			out = append(out, spec.Cand(spec.IDFor("BC28", n), "bc_ldap-injection",
				"LDAP injection: error signature in response diff", probeURL, "Low", "Low", "A03:2021-Injection", Hunter{}.Meta().CWE,
				"probe: "+pt.Param+"="+marker+" - error signature in probe response, absent from baseline and benign control. Error-based signal only; no directory data extracted, no wildcard sent."))
			break
		}
	}
	if len(out) == 0 {
		skips = append(skips, "no ldap-injection error signature on probed endpoints")
	}
	return out, skips
}

// Reconfirm re-runs baseline + probe + benign control (Batch12:
// previously any signature in the probe body confirmed, even if
// the endpoint always serves it).
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	if !spec.PayloadsApproved() {
		return false, "needs-review: " + spec.GateSkip("BC28")
	}
	param := spec.CandidateParam(cd.URL, ldapMarkers...)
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
	if !detectLDAP(res.Body, base.Body) {
		return false, "no error signature differential on re-probe"
	}
	ctl, err := c.GetNoRedirect(spec.ProbeURL(spec.StripParam(cd.URL, param), param, "shikari-benign"))
	if err != nil || ctl == nil || hasLDAPSig(ctl.Body) {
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
