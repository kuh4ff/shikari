// Package xxe implements the SHIKARI XXE Injection hunter (BC45,
// CWE-611). Safe inert-entity probe only: an internal entity with a
// literal value - NO external entity, NO SYSTEM identifier, NO file
// read, NO outbound request.
//
// phase374 reconcile (deep fix): the old probe sent
// <!ENTITY xxe "SHIKARI-MARKER"> as a GET param and minted a High
// candidate when the marker reflected. The marker was literally in
// the probe, so plain reflection proved nothing. The hunter now
// requires a DIFFERENTIAL with a run-unique marker:
//   - probe A: entity defined AND referenced (&xxe;) - a parser
//     that expands internal entities returns the marker value;
//   - control B: the marker alone as plain text;
//   - control C: entity defined but NOT referenced.
//
// A candidate needs A to carry the marker while baseline, B and C
// do not. Reflection of the raw probe fails B/C and mints nothing.
// Severity is Medium/Medium: internal-entity expansion is proven,
// external-entity/file/OAST impact is NOT attempted and would be
// required for High. Payload-gated like the other probe hunters.
package xxe

import (
	"net/url"
	"regexp"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for XXE Injection (BC45).
type Hunter struct{}

// Meta returns the static metadata for this hunter.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC45", Slug: "xxe-injection", Name: "XXE Injection",
		CWE: "CWE-611", Ceiling: "Medium", Mode: "probe",
		Summary: "Differential inert-entity probe: referenced entity expands to a unique marker while plain/unreferenced controls do not; reflection alone mints nothing.",
	}
}

// entityProbe is probe A: entity defined and referenced.
func entityProbe(marker string) string {
	return `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY xxe "` + marker + `">]><r>&xxe;</r>`
}

// unreferencedControl is control C: entity defined, never referenced.
func unreferencedControl(marker string) string {
	return `<?xml version="1.0"?><!DOCTYPE r [<!ENTITY xxe "` + marker + `">]><r>ok</r>`
}

// detectXXE is the differential verdict: marker in the referenced
// probe only - absent from baseline, plain-marker control and
// unreferenced-entity control.
func detectXXE(probeBody, plainBody, unrefBody, baselineBody, marker string) bool {
	if marker == "" {
		return false
	}
	if strings.Contains(baselineBody, marker) ||
		strings.Contains(plainBody, marker) ||
		strings.Contains(unrefBody, marker) {
		return false
	}
	return strings.Contains(probeBody, marker)
}

// isXMLEndpoint reports whether an endpoint looks XML-accepting:
// an xml-ish path, or an xml/data/body param.
func isXMLEndpoint(ep discovery.Endpoint) bool {
	p := strings.ToLower(ep.Path)
	if strings.Contains(p, "xml") || strings.Contains(p, "soap") {
		return true
	}
	for _, prm := range ep.Params {
		switch strings.ToLower(prm) {
		case "xml", "data", "body", "payload":
			return true
		}
	}
	return false
}

// xmlParam picks the probe param: an xml-named param when one exists,
// else the first listed param, else "xml".
func xmlParam(ep discovery.Endpoint) string {
	for _, prm := range ep.Params {
		if strings.EqualFold(prm, "xml") {
			return prm
		}
	}
	if len(ep.Params) > 0 {
		return ep.Params[0]
	}
	return "xml"
}

func fetchBody(c *core.Client, rawURL string) (string, bool) {
	res, err := c.GetNoRedirect(rawURL)
	if err != nil || res == nil {
		return "", false
	}
	return res.Body, true
}

// Run probes XML-accepting endpoints with the differential
// inert-entity sequence. Payload-gated: without explicit payload
// approval nothing is sent.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	if !spec.PayloadsApproved() {
		return nil, []string{spec.GateSkip("BC45")}
	}
	var out []core.Candidate
	var skips []string
	n := 0
	// Batch12: whole-inventory XML-surface selection (was
	// FirstEndpoints(8): an XML endpoint at position 9+ starved
	// silently), sensitive params never picked, truncation named.
	// GET-param arm only: POST XML-body XXE is a manual/deep arm,
	// named in skips so a clean GET result is never read as
	// "XXE clean".
	points, eligible := spec.OrderedPoints(inv, 8, func(ep discovery.Endpoint) (string, bool, bool) {
		if !isXMLEndpoint(ep) {
			return "", false, false
		}
		param, pref := spec.PickParam(ep, []string{"xml", "data", "body", "payload"})
		if param == "" {
			param = "xml" // xml/soap path with no listed param
		}
		return param, pref, true
	})
	if eligible == 0 {
		return nil, []string{"xxe-injection: no-surface (no XML-ish GET endpoint; POST XML-body arm not run by this hunter)"}
	}
	if eligible > len(points) {
		skips = append(skips, "xxe-injection: probed 8 of "+itoa12(eligible)+" XML points (cap 8, rest not probed)")
	}
	for _, pt := range points {
		ep := pt.Endpoint
		if len(out) >= 5 {
			break
		}
		marker := spec.UniqueMarker()
		param := pt.Param
		base, ok := fetchBody(c, ep.URL)
		if !ok {
			skips = append(skips, "baseline fetch failed: "+ep.URL)
			continue
		}
		probeURL := spec.ProbeURL(ep.URL, param, entityProbe(marker))
		probe, ok := fetchBody(c, probeURL)
		if !ok {
			skips = append(skips, "probe fetch failed: "+probeURL)
			continue
		}
		if !strings.Contains(probe, marker) {
			continue
		}
		plain, ok1 := fetchBody(c, spec.ProbeURL(ep.URL, param, marker))
		unref, ok2 := fetchBody(c, spec.ProbeURL(ep.URL, param, unreferencedControl(marker)))
		if !ok1 || !ok2 {
			skips = append(skips, "differential control fetch failed: "+ep.URL)
			continue
		}
		if detectXXE(probe, plain, unref, base, marker) {
			n++
			out = append(out, spec.Cand(spec.IDFor("BC45", n), "bc_xxe-injection",
				"XXE: internal entity expansion proven (differential)",
				probeURL, "Medium", "Medium", "A03:2021-Injection", "CWE-611",
				"differential: referenced inert entity expanded to unique marker "+marker+
					"; plain-marker and unreferenced-entity controls and baseline did not contain it. "+
					"Internal entity only - no external entity, file read or OAST was attempted; "+
					"High would require external-entity/OAST proof."))
		}
	}
	if len(out) == 0 {
		skips = append(skips, "no XXE differential signal on probed XML endpoints")
	}
	return out, skips
}

var markerRe = regexp.MustCompile(`SHIKARI-[0-9a-f]{16}`)

// Reconfirm re-runs the full differential sequence rebuilt from the
// candidate URL (unique marker + probe param recovered from it).
// Reflection alone never reconfirms.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	if !spec.PayloadsApproved() {
		return false, spec.GateSkip("BC45")
	}
	u, err := url.Parse(cd.URL)
	if err != nil {
		return false, "candidate URL unparseable"
	}
	marker := markerRe.FindString(cd.URL)
	if marker == "" {
		// Legacy fixed-marker candidates were reflection-only;
		// they cannot reconfirm under the differential rule.
		return false, "no unique marker in candidate URL - reflection-only legacy candidate, not reconfirmed"
	}
	param := ""
	for k, vs := range u.Query() {
		for _, v := range vs {
			if strings.Contains(v, marker) {
				param = k
			}
		}
	}
	if param == "" {
		return false, "probe param not found in candidate URL"
	}
	// Batch12: strip only the probe param; other query params a
	// baseline may need are preserved (was: whole query dropped).
	baseURLStr := spec.StripParam(cd.URL, param)
	base, ok := fetchBody(c, baseURLStr)
	if !ok {
		return false, "baseline re-fetch failed"
	}
	probe, ok := fetchBody(c, cd.URL)
	if !ok {
		return false, "probe re-fetch failed"
	}
	plain, ok1 := fetchBody(c, spec.ProbeURL(baseURLStr, param, marker))
	unref, ok2 := fetchBody(c, spec.ProbeURL(baseURLStr, param, unreferencedControl(marker)))
	if !ok1 || !ok2 {
		return false, "differential control re-fetch failed"
	}
	if detectXXE(probe, plain, unref, base, marker) {
		return true, "reproduced: referenced entity expanded, controls clean"
	}
	return false, "differential not reproduced (reflection or no expansion)"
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
