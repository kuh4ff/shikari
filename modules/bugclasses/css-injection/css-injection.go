// Package cssinj implements the SHIKARI CSS Injection hunter (BC05,
// CWE-79). Context-aware reflection probe only: the inert marker is
// sent on a param and the candidate signal is that it is reflected
// inside a `<style>` block or a `style=` attribute. Plain reflection
// elsewhere in the page is NOT a hit — context is the whole test.
package cssinj

import (
	"net/url"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for CSS Injection (BC05).
type Hunter struct{}

// Meta returns the static metadata for this hunter.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC05", Slug: "css-injection", Name: "CSS Injection",
		CWE: "CWE-79", Ceiling: "Low", Mode: "probe",
		Summary: "Marker reflected inside a <style> block or style= attribute (context-aware reflection).",
	}
}

// inStyleBlock reports whether position pos in the lower-cased body
// sits inside a <style>...</style> block.
func inStyleBlock(lowBody string, pos int) bool {
	open := strings.LastIndex(lowBody[:pos], "<style")
	if open < 0 {
		return false
	}
	closeIdx := strings.LastIndex(lowBody[:pos], "</style>")
	return closeIdx < open
}

// inStyleAttr reports whether position pos in body sits inside a
// style="..." or style='...' attribute value.
func inStyleAttr(body string, pos int) bool {
	low := strings.ToLower(body[:pos])
	// Batch12: style = "..." (spaces around =) too.
	for _, prefix := range []string{`style="`, "style='", `style = "`, "style = '"} {
		open := strings.LastIndex(low, prefix)
		if open < 0 {
			continue
		}
		quote := prefix[len(prefix)-1:]
		if !strings.Contains(body[open+len(prefix):pos], quote) {
			return true
		}
	}
	return false
}

// reflectInCSSContext reports whether the marker occurs anywhere in
// body inside a <style> block or a style= attribute.
func reflectInCSSContext(body, marker string) bool {
	lowBody := strings.ToLower(body)
	idx := 0
	for {
		rel := strings.Index(body[idx:], marker)
		if rel < 0 {
			return false
		}
		pos := idx + rel
		if inStyleBlock(lowBody, pos) || inStyleAttr(body, pos) {
			return true
		}
		idx = pos + len(marker)
	}
}

// detectCSS reports true when the marker is reflected in a CSS
// context in the probe response but not in the baseline response.
func detectCSS(probeBody, baselineBody, marker string) bool {
	if reflectInCSSContext(baselineBody, marker) {
		return false
	}
	return reflectInCSSContext(probeBody, marker)
}

// probeParam picks the probe param: the first listed param, else "q".
func probeParam(ep discovery.Endpoint) string {
	if len(ep.Params) > 0 {
		return ep.Params[0]
	}
	return "q"
}

// Run probes params with a run-unique inert marker and checks CSS
// context. Batch12: unique marker (fixed SHIKARI-MARKER was
// guessable/stale across runs), relevant-first selection, no
// invented/sensitive param, no redirects. Marker-in-style-context
// is reflection only; breakout/exfiltration is manual step 2.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	points, eligible := spec.OrderedPoints(inv, 8, func(ep discovery.Endpoint) (string, bool, bool) {
		param, pref := spec.PickParam(ep, []string{"q", "search", "query", "name", "color", "theme", "style", "css"})
		return param, pref, param != ""
	})
	if eligible == 0 {
		return nil, []string{"css-injection: no-surface (no GET endpoint with a probeable param)"}
	}
	var out []core.Candidate
	var skips []string
	if eligible > len(points) {
		skips = append(skips, "css-injection: probed 8 of "+itoa12(eligible)+" param points (cap 8, rest not probed)")
	}
	marker := spec.UniqueMarker()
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
		probeURL := spec.ProbeURL(pt.Endpoint.URL, pt.Param, marker)
		res, err := c.GetNoRedirect(probeURL)
		if err != nil || res == nil {
			skips = append(skips, "probe fetch failed: "+probeURL)
			continue
		}
		if detectCSS(res.Body, base.Body, marker) {
			n++
			out = append(out, spec.Cand(spec.IDFor("BC05", n), "bc_css-injection",
				"CSS injection: marker reflected inside a style context",
				probeURL, "Low", "Low", "A03:2021-Injection", "CWE-79",
				"probe: "+pt.Param+"="+marker+" - unique marker reflected inside a <style> block or style= attribute; baseline shows no such reflection. Context-aware reflection only; no style breakout attempted."))
		}
	}
	if len(out) == 0 {
		skips = append(skips, "no CSS-context reflection on probed endpoints")
	}
	return out, skips
}

// Reconfirm parses the unique marker from the candidate URL and
// re-checks CSS-context reflection against a clean baseline
// (Batch12: previously the fixed marker with no baseline).
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	marker := ""
	if u, err := url.Parse(cd.URL); err == nil {
		for _, vs := range u.Query() {
			for _, v := range vs {
				if strings.HasPrefix(v, "SHIKARI-") {
					marker = v
				}
			}
		}
	}
	if marker == "" {
		marker = spec.Marker // legacy fixed-marker candidate
	}
	param := spec.CandidateParam(cd.URL, marker)
	baseBody := ""
	if param != "" {
		if base, err := c.GetNoRedirect(spec.StripParam(cd.URL, param)); err == nil && base != nil {
			baseBody = base.Body
		}
	}
	res, err := c.GetNoRedirect(cd.URL)
	if err != nil || res == nil {
		return false, "re-probe request failed"
	}
	if detectCSS(res.Body, baseBody, marker) {
		return true, "reproduced: marker reflected in a CSS context again"
	}
	return false, "no CSS-context reflection on re-probe"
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
