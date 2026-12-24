// Package latex implements the SHIKARI LaTeX Injection hunter
// (BC29, CWE-94). It identifies LaTeX endpoints, then sends one
// inert-math probe. No file access, no \input, no shell escape.
//
// Batch13 (P155): payload-gated (brains approval=payloads; was
// ungated), whole-inventory selection (was FirstEndpoints(8)),
// segment endpoint match (was substring: /context, /texture,
// /rendered-page all counted, and bare /render with a q param),
// no invented/sensitive param, distinctive fraction 17/29 (was
// 1/2 or 0.5 anywhere in a changed body - a price/date/dynamic
// page fired, and baseline containing 1/2 was never checked),
// benign control, reconfirm baseline+probe+control parity (was
// baseline "" - any page containing 1/2 confirmed).
package latex

import (
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

type Hunter struct{}

func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC29", Slug: "latex-injection", Name: "LaTeX Injection",
		CWE: "CWE-94", Ceiling: "Low", Mode: "probe",
		Summary: "Identify LaTeX endpoints, then an inert \\frac{1}{2} probe; rendering as 1/2 is the signal.",
	}
}

// inertMath is distinctive: a rendered 17/29 in the response is
// not a price, date, or version string a dynamic page already had.
const inertMath = `\frac{17}{29}`
const renderedToken = "17/29"

var latexParams = []string{"tex", "latex", "formula", "eq", "math", "expression"}

// isLaTeXEndpoint: a tex/latex/katex/mathjax/equation segment, a
// latex-named param, or a render segment WITH a math-ish param.
// Bare /render?q= is a video/page renderer until proven otherwise.
func isLaTeXEndpoint(ep discovery.Endpoint) bool {
	if spec.HasSegment(ep.Path, "tex", "latex", "katex", "mathjax", "equation", "equations") {
		return true
	}
	for _, prm := range ep.Params {
		for _, want := range latexParams {
			if strings.EqualFold(prm, want) {
				return true
			}
		}
	}
	return false
}

// detectLaTeX: literal probe absent (not echoed), distinctive
// rendered token present in probe and absent from baseline.
func detectLaTeX(probeBody, baselineBody string) bool {
	if strings.Contains(probeBody, `\frac`) {
		return false
	}
	if strings.Contains(baselineBody, renderedToken) {
		return false
	}
	return strings.Contains(probeBody, renderedToken)
}

func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	if !spec.PayloadsApproved() {
		return nil, []string{spec.GateSkip("BC29")}
	}
	points, eligible := spec.OrderedPoints(inv, 8, func(ep discovery.Endpoint) (string, bool, bool) {
		if !isLaTeXEndpoint(ep) {
			return "", false, false
		}
		param, pref := spec.PickParam(ep, latexParams)
		// A latex segment with only an id param: probing id with
		// math proves nothing. Require a math param, or any
		// non-sensitive param on a strong segment.
		if param == "" {
			return "", false, false
		}
		if !pref && !spec.HasSegment(ep.Path, "tex", "latex", "katex", "mathjax", "equation") {
			return "", false, false
		}
		return param, pref, true
	})
	if eligible == 0 {
		return nil, []string{"latex-injection: no-surface (no GET LaTeX endpoint with a math param; POST/KaTeX-HTML rendering arms are manual, clean GET is not LaTeX-clean)"}
	}
	var out []core.Candidate
	var skips []string
	if eligible > len(points) {
		skips = append(skips, "latex-injection: probed "+spec.Itoa(len(points))+" of "+spec.Itoa(eligible)+" LaTeX points (cap 8, rest not probed)")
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
		probeURL := spec.ProbeURL(pt.Endpoint.URL, pt.Param, inertMath)
		res, err := c.GetNoRedirect(probeURL)
		if err != nil || res == nil {
			skips = append(skips, "probe fetch failed: "+probeURL)
			continue
		}
		if !detectLaTeX(res.Body, base.Body) {
			continue
		}
		ctl, err := c.GetNoRedirect(spec.ProbeURL(pt.Endpoint.URL, pt.Param, "shikari-benign"))
		if err != nil || ctl == nil || strings.Contains(ctl.Body, renderedToken) {
			skips = append(skips, "latex-injection: rendered token also on benign control at "+pt.Endpoint.URL+" (dynamic page, not minted)")
			continue
		}
		n++
		out = append(out, spec.Cand(spec.IDFor("BC29", n), "bc_latex-injection",
			"LaTeX injection: inert math rendered as "+renderedToken,
			probeURL, "Low", "Low", "A03:2021-Injection", "CWE-94",
			"probe: "+inertMath+" - literal probe absent, rendered "+renderedToken+" present, absent from baseline and benign control. Inert math only; no file or shell primitive used."))
	}
	if len(out) == 0 {
		skips = append(skips, "no LaTeX rendering signal on identified endpoints (KaTeX/MathML HTML arm not covered)")
	}
	return out, skips
}

func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	if !spec.PayloadsApproved() {
		return false, "needs-review: " + spec.GateSkip("BC29")
	}
	param := spec.CandidateParam(cd.URL, inertMath, `\frac`)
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
	if !detectLaTeX(res.Body, base.Body) {
		return false, "no LaTeX rendering differential on re-probe"
	}
	ctl, err := c.GetNoRedirect(spec.ProbeURL(baseURL, param, "shikari-benign"))
	if err != nil || ctl == nil || strings.Contains(ctl.Body, renderedToken) {
		return false, "rendered token also on benign control (dynamic page)"
	}
	return true, "reproduced: inert math rendered as " + renderedToken + " vs baseline and control"
}
