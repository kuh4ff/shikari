// Package ssi implements the SHIKARI Server-Side Include Injection
// hunter (BC37, CWE-97). Safe inert probe only: a single
// `<!--#echo var="DATE_LOCAL" -->` directive on text params. It
// reads no file and includes nothing. The candidate signal is that
// the directive was evaluated — the literal directive is gone from
// the response and a date value appears that the baseline page does
// not show. A verbatim reflection of the directive is NOT a hit.
package ssi

import (
	"regexp"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for Server-Side Include Injection (BC37).
type Hunter struct{}

// Meta returns the static metadata for this hunter.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC37", Slug: "server-side-include-injection", Name: "Server-Side Include Injection",
		CWE: "CWE-97", Ceiling: "Medium", Mode: "probe",
		Summary: "Inert SSI directive probe; evaluated output (directive gone, date shown) is the signal.",
	}
}

// inertDirective is the probe value: an echo of the local date only.
// It includes no file and executes no command.
const inertDirective = `<!--#echo var="DATE_LOCAL" -->`

// dateRe matches date-shaped output an evaluated DATE_LOCAL echo
// would produce: weekday/month names, ISO dates, clock times.
var dateRe = regexp.MustCompile(`(?i)\b(monday|tuesday|wednesday|thursday|friday|saturday|sunday|january|february|march|april|may|june|july|august|september|october|november|december)\b|\b\d{4}[-/]\d{2}[-/]\d{2}\b|\b\d{2}:\d{2}:\d{2}\b`)

// detectSSI reports true when the probe response shows an evaluated
// directive: the literal directive is absent, a date value is
// present, the baseline shows no date, and the body changed.
func detectSSI(probeBody, baselineBody string) bool {
	if strings.Contains(probeBody, "<!--#echo") {
		return false // reflected verbatim — not evaluated
	}
	if !dateRe.MatchString(probeBody) {
		return false
	}
	if dateRe.MatchString(baselineBody) {
		return false // the page already shows a date without any probe
	}
	return probeBody != baselineBody
}

// probeParam picks the probe param: the first listed param, else "page".
func probeParam(ep discovery.Endpoint) string {
	if len(ep.Params) > 0 {
		return ep.Params[0]
	}
	return "page"
}

// Run probes text params with the inert SSI directive. Batch12:
// payload-gated (was ungated), relevant-first selection, benign
// control on a hit (a dynamic date/footer appearing for any value
// is not SSI evaluation), no redirects.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	if !spec.PayloadsApproved() {
		return nil, []string{spec.GateSkip("BC37")}
	}
	points, eligible := spec.OrderedPoints(inv, 8, func(ep discovery.Endpoint) (string, bool, bool) {
		param, pref := spec.PickParam(ep, []string{"page", "name", "file", "template", "q"})
		return param, pref, param != ""
	})
	if eligible == 0 {
		return nil, []string{"server-side-include-injection: no-surface (no GET endpoint with a probeable param)"}
	}
	var out []core.Candidate
	var skips []string
	if eligible > len(points) {
		skips = append(skips, "server-side-include-injection: probed 8 of "+itoa12(eligible)+" param points (cap 8, rest not probed)")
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
		probeURL := spec.ProbeURL(pt.Endpoint.URL, pt.Param, inertDirective)
		res, err := c.GetNoRedirect(probeURL)
		if err != nil || res == nil {
			skips = append(skips, "probe fetch failed: "+probeURL)
			continue
		}
		if !detectSSI(res.Body, base.Body) {
			continue
		}
		ctl, err := c.GetNoRedirect(spec.ProbeURL(pt.Endpoint.URL, pt.Param, "shikari-benign"))
		if err != nil || ctl == nil || detectSSI(ctl.Body, base.Body) {
			skips = append(skips, "server-side-include-injection: date also on benign control at "+pt.Endpoint.URL+" (dynamic page, not minted)")
			continue
		}
		n++
		out = append(out, spec.Cand(spec.IDFor("BC37", n), "bc_server-side-include-injection",
			"SSI injection: inert directive evaluated (date shown)",
			probeURL, "Low", "Low", "A03:2021-Injection", "CWE-97",
			"probe: "+inertDirective+" - literal directive absent and a date appears that baseline and benign control do not show. Inert echo only; no file included, no command run."))
	}
	if len(out) == 0 {
		skips = append(skips, "no SSI evaluation signal on probed endpoints")
	}
	return out, skips
}

// Reconfirm re-runs baseline + probe + benign control (Batch12:
// previously detectSSI(body, "") confirmed on ANY date).
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	if !spec.PayloadsApproved() {
		return false, "needs-review: " + spec.GateSkip("BC37")
	}
	param := spec.CandidateParam(cd.URL, "#echo")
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
	if !detectSSI(res.Body, base.Body) {
		return false, "no SSI evaluation differential on re-probe"
	}
	ctl, err := c.GetNoRedirect(spec.ProbeURL(baseURL, param, "shikari-benign"))
	if err != nil || ctl == nil || detectSSI(ctl.Body, base.Body) {
		return false, "date also on benign control (dynamic page)"
	}
	return true, "reproduced: inert SSI directive evaluated, controls clean"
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
