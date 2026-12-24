// Package xslt implements the SHIKARI XSLT Injection hunter (BC44,
// CWE-94). It first identifies XSLT processing — an xml-stylesheet
// processing instruction or a .xsl reference in a response — and
// then sends one safe inert probe: `<xsl:value-of select="1+1"/>`.
// The candidate signal is that the expression was evaluated (the
// literal probe is gone and a `2` result appears) where the baseline
// shows none. No system function or external document is invoked.
package xslt

import (
	"regexp"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for XSLT Injection (BC44).
type Hunter struct{}

// Meta returns the static metadata for this hunter.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC44", Slug: "xslt-injection", Name: "XSLT Injection",
		CWE: "CWE-94", Ceiling: "Medium", Mode: "probe",
		Summary: "Identify XSLT processing, then an inert 12345+54321 probe; evaluation to 66666 is the signal.",
	}
}

// inertProbe is the probe value: pure arithmetic, no function call,
// no document() call, no external reference.
// Batch12: 1+1=2 was too weak (any dynamic page gains a
// standalone 2). 12345+54321=66666 is a distinctive result.
const inertProbe = `<xsl:value-of select="12345+54321"/>`

const inertResult = "66666"

// resultRe matches the standalone evaluated result 66666.
var resultRe = regexp.MustCompile(`\b66666\b`)

// isXSLTSurface reports whether a response shows XSLT processing:
// an xml-stylesheet instruction or a .xsl reference.
func isXSLTSurface(body string) bool {
	low := strings.ToLower(body)
	return strings.Contains(low, "xml-stylesheet") || strings.Contains(low, ".xsl")
}

// detectXSLT reports true when the probe response shows the inert
// expression was evaluated: the literal probe is absent, the body
// changed from baseline, and a standalone 2 appears.
func detectXSLT(probeBody, baselineBody string) bool {
	if strings.Contains(probeBody, "xsl:value-of") {
		return false // echoed literally - not evaluated
	}
	if probeBody == baselineBody {
		return false
	}
	if resultRe.MatchString(baselineBody) {
		return false
	}
	return resultRe.MatchString(probeBody)
}

// probeParam picks the probe param: an xsl/xml-named param when one
// exists, else the first listed param, else "xsl".
func probeParam(ep discovery.Endpoint) string {
	for _, want := range []string{"xsl", "xml", "stylesheet"} {
		for _, prm := range ep.Params {
			if strings.EqualFold(prm, want) {
				return prm
			}
		}
	}
	if len(ep.Params) > 0 {
		return ep.Params[0]
	}
	return "xsl"
}

// Run identifies XSLT surfaces, then probes each with the inert
// arithmetic. Batch12: payload-gated (was ungated), whole-
// inventory scan with cap named, benign control, no redirects.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	if !spec.PayloadsApproved() {
		return nil, []string{spec.GateSkip("BC44")}
	}
	points, eligible := spec.OrderedPoints(inv, 8, func(ep discovery.Endpoint) (string, bool, bool) {
		param, pref := spec.PickParam(ep, []string{"xsl", "xml", "stylesheet"})
		if param == "" {
			return "", false, false
		}
		return param, pref, true
	})
	if eligible == 0 {
		return nil, []string{"xslt-injection: no-surface (no GET endpoint with a probeable param)"}
	}
	var out []core.Candidate
	var skips []string
	if eligible > len(points) {
		skips = append(skips, "xslt-injection: scanned 8 of "+itoa12(eligible)+" param points for XSLT surface (cap 8)")
	}
	n := 0
	surfaces := 0
	for _, pt := range points {
		if len(out) >= 5 {
			break
		}
		base, err := c.GetNoRedirect(pt.Endpoint.URL)
		if err != nil || base == nil {
			skips = append(skips, "baseline fetch failed: "+pt.Endpoint.URL)
			continue
		}
		if !isXSLTSurface(base.Body) {
			continue
		}
		surfaces++
		probeURL := spec.ProbeURL(pt.Endpoint.URL, pt.Param, inertProbe)
		res, err := c.GetNoRedirect(probeURL)
		if err != nil || res == nil {
			skips = append(skips, "probe fetch failed: "+probeURL)
			continue
		}
		if !detectXSLT(res.Body, base.Body) {
			continue
		}
		ctl, err := c.GetNoRedirect(spec.ProbeURL(pt.Endpoint.URL, pt.Param, "shikari-benign"))
		if err != nil || ctl == nil || resultRe.MatchString(ctl.Body) {
			skips = append(skips, "xslt-injection: result also on benign control at "+pt.Endpoint.URL+" (not minted)")
			continue
		}
		n++
		out = append(out, spec.Cand(spec.IDFor("BC44", n), "bc_xslt-injection",
			"XSLT injection: inert 12345+54321 evaluated to 66666",
			probeURL, "Low", "Low", "A03:2021-Injection", "CWE-94",
			"probe: "+inertProbe+" - XSLT surface identified, literal probe absent, evaluated result 66666 appears; baseline and benign control show none. Inert arithmetic only, no document()/system function."))
	}
	if surfaces == 0 {
		skips = append(skips, "xslt-injection: no XSLT surface (xml-stylesheet/.xsl) on scanned endpoints")
	} else if len(out) == 0 {
		skips = append(skips, "no XSLT evaluation signal on identified surfaces")
	}
	return out, skips
}

// Reconfirm re-runs baseline + probe + benign control (Batch12:
// previously detectXSLT(body, "") confirmed on any standalone 2;
// legacy 1+1 candidates cannot reconfirm under the 66666 rule).
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	if !spec.PayloadsApproved() {
		return false, "needs-review: " + spec.GateSkip("BC44")
	}
	param := spec.CandidateParam(cd.URL, "xsl:value-of")
	if param == "" {
		return false, "probe param not found in candidate URL"
	}
	baseURL := spec.StripParam(cd.URL, param)
	base, err := c.GetNoRedirect(baseURL)
	if err != nil || base == nil {
		return false, "baseline re-fetch failed"
	}
	res, err := c.GetNoRedirect(cd.URL)
	if err != nil || res == nil {
		return false, "re-probe request failed"
	}
	if !detectXSLT(res.Body, base.Body) {
		return false, "no XSLT evaluation differential on re-probe (legacy 1+1 candidates do not reconfirm)"
	}
	ctl, err := c.GetNoRedirect(spec.ProbeURL(baseURL, param, "shikari-benign"))
	if err != nil || ctl == nil || resultRe.MatchString(ctl.Body) {
		return false, "result also on benign control"
	}
	return true, "reproduced: inert arithmetic evaluated to 66666, controls clean"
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
