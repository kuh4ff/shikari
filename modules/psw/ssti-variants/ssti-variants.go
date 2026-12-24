// Package sstivariants implements PSW10: server-side template
// injection — engine variants (PortSwigger: SSTI — construct /
// detect / identify across template engines).
//
// The existing SSTI hunter (inj_ssti) sends only the {{7*7}}
// mustache-style probe. This hunter adds the other inert-math
// spellings: ${7*7} (EL/JSP/FreeMarker), #{7*7} (FreeMarker/Thymeleaf
// style) and <%= 7*7 %> (ERB/JSP). Every probe is inert arithmetic:
// an evaluated result of 49 with the literal probe text absent is
// a candidate. No method calls, no object access, no output
// exfiltration — math only, same rule as inj_ssti.
package sstivariants

import (
	"net/url"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for PSW10.
type Hunter struct{}

// Meta returns the PSW10 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "PSW10", Slug: "ssti-variants", Name: "SSTI (Engine Variants)",
		CWE: "CWE-94", Ceiling: "High", Mode: "probe",
		Summary: "Inert math in ${}, #{} and <%= %> spellings; an evaluated 49 with the literal probe absent is a candidate.",
	}
}

// sstiProbes are the inert-math spellings, one per engine family.
var sstiProbes = []string{"${7*7}", "#{7*7}", "<%= 7*7 %>"}

// detectSSTI reports whether the probed body carries the evaluated
// result (49) while neither the probed body nor the baseline
// carries it for any other reason: the literal probe must be
// absent from the probed body, and the baseline must not contain
// 49 at all.
func detectSSTI(probed, baseline, probe string) bool {
	if strings.Contains(probed, probe) {
		return false
	}
	if !strings.Contains(probed, "49") {
		return false
	}
	return !strings.Contains(baseline, "49")
}

// probeURL builds ep.URL with param set to the query-escaped value.
// Escaping is load-bearing: "#{7*7}" contains a fragment marker and
// "<%= 7*7 %>" contains spaces — sent raw, the server would never
// receive them. The server decodes the value back before evaluating.
func probeURL(epURL, param, value string) string {
	sep := "?"
	if strings.Contains(epURL, "?") {
		sep = "&"
	}
	return epURL + sep + param + "=" + url.QueryEscape(value)
}

func pickParam(ep discovery.Endpoint) string {
	for _, p := range ep.Params {
		if strings.EqualFold(p, "q") || strings.EqualFold(p, "name") || strings.EqualFold(p, "template") {
			return p
		}
	}
	if len(ep.Params) > 0 {
		return ep.Params[0]
	}
	return ""
}

// Run probes the first endpoints that carry a query param.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n := 0
	for _, ep := range spec.FirstEndpoints(inv, 5) {
		param := pickParam(ep)
		if param == "" {
			continue
		}
		base, err := c.Get(ep.URL)
		if err != nil || base == nil {
			continue
		}
		for _, probe := range sstiProbes {
			res, err := c.Get(probeURL(ep.URL, param, probe))
			if err != nil || res == nil {
				continue
			}
			if !detectSSTI(res.Body, base.Body, probe) {
				continue
			}
			n++
			out = append(out, spec.Cand(spec.IDFor("PSW10", n), "psw_ssti-variants",
				"SSTI: inert math evaluated ("+probe+" -> 49)", probeURL(ep.URL, param, probe),
				"Medium", "Low", "A03:2021-Injection", "CWE-94",
				"probe: param "+param+"="+probe+"; response contains 49, literal probe absent, baseline has no 49; inert arithmetic only, no method calls"))
		}
	}
	if len(out) == 0 {
		skips = append(skips, "ssti-variants: no inert-math variant evaluated to 49")
	}
	return out, skips
}

// Reconfirm re-sends the exact probe from the candidate URL and
// re-checks against a fresh baseline.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	res, err := c.Get(cd.URL)
	if err != nil || res == nil {
		return false, "re-probe request failed: " + errString(err)
	}
	baseURL := cd.URL
	if i := strings.Index(baseURL, "?"); i >= 0 {
		baseURL = baseURL[:i]
	}
	base, err := c.Get(baseURL)
	if err != nil || base == nil {
		return false, "re-probe request failed: " + errString(err)
	}
	// Recover the probe value from the URL query (decoded — the
	// candidate URL carries the query-escaped form).
	probe := ""
	if u, err := url.Parse(cd.URL); err == nil {
		for _, v := range u.Query()[pickParamFromURL(u)] {
			for _, p := range sstiProbes {
				if v == p {
					probe = p
				}
			}
		}
		// Fallback: scan every query value, not just the picked param.
		if probe == "" {
			for _, vs := range u.Query() {
				for _, v := range vs {
					for _, p := range sstiProbes {
						if v == p {
							probe = p
						}
					}
				}
			}
		}
	}
	if probe == "" {
		return false, "cannot recover probe value from candidate URL"
	}
	if detectSSTI(res.Body, base.Body, probe) {
		return true, "reproduced: inert math still evaluates to 49 on re-probe"
	}
	return false, "no SSTI evaluation on re-probe"
}

// pickParamFromURL returns the first query-param name in u, or "".
func pickParamFromURL(u *url.URL) string {
	for k := range u.Query() {
		return k
	}
	return ""
}

func errString(err error) string {
	if err == nil {
		return "empty response"
	}
	return err.Error()
}
