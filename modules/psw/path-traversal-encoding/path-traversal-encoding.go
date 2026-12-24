// Package traversalenc implements PSW02: encoded path traversal
// (PortSwigger: Path traversal — common obstacles: encoded,
// double-encoded and non-standard traversals).
//
// BC15 covers plain "../" traversal toward a known in-scope file.
// This hunter adds the encoded variants (%2e%2e%2f, ..%2f,
// double-encoded %252e%252e%252f). The target is always the same
// KNOWN in-scope file (robots.txt) — no sensitive file is ever
// requested, and the proof is the robots.txt marker, never file
// content beyond it.
package traversalenc

import (
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for PSW02.
type Hunter struct{}

// Meta returns the PSW02 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "PSW02", Slug: "path-traversal-encoding", Name: "Path Traversal (Encoded)",
		CWE: "CWE-22", Ceiling: "Medium", Mode: "probe",
		Summary: "Encoded traversal variants toward in-scope robots.txt; the robots marker in the response is a candidate.",
	}
}

// encodedProbes are the traversal values, sent verbatim (NOT
// re-encoded — spec.ProbeURL would double-encode them).
var encodedProbes = []string{
	"%2e%2e%2frobots.txt",
	"..%2frobots.txt",
	"%252e%252e%252frobots.txt",
}

// detectTraversal reports whether the probed body carries the
// robots.txt marker while the baseline does not.
func detectTraversal(probed, baseline string) bool {
	// phase374 P3: a lone "User-agent:" mention (docs/blog/SEO
	// text) is not robots.txt. Require robots directive shape:
	// User-agent plus at least one more directive line.
	if !strings.Contains(probed, "User-agent:") {
		return false
	}
	shape := false
	for _, d := range []string{"Disallow:", "Allow:", "Sitemap:", "Crawl-delay:"} {
		if strings.Contains(probed, d) {
			shape = true
		}
	}
	if !shape {
		return false
	}
	return !strings.Contains(baseline, "User-agent:")
}

// probeURL REPLACES param's value verbatim (Batch12: appending a
// duplicate left the original value first, so first-value servers
// never saw the probe - same flaw PSW01 fixed). The encoded value
// is inserted raw, never re-encoded; other params are preserved.
func probeURL(epURL, param, value string) string {
	base, query, _ := strings.Cut(epURL, "?")
	var kept []string
	if query != "" {
		for _, pair := range strings.Split(query, "&") {
			k, _, _ := strings.Cut(pair, "=")
			if k != param {
				kept = append(kept, pair)
			}
		}
	}
	kept = append(kept, param+"="+value)
	return base + "?" + strings.Join(kept, "&")
}

func pickParam(ep discovery.Endpoint) string {
	for _, p := range ep.Params {
		if strings.EqualFold(p, "q") || strings.EqualFold(p, "file") || strings.EqualFold(p, "path") {
			return p
		}
	}
	if len(ep.Params) > 0 {
		return ep.Params[0]
	}
	return ""
}

// Run probes the first endpoints that carry a query param.
// phase374 P1: traversal payloads are payload-gated. Target file
// is only the known in-scope robots.txt, never a sensitive file.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	if !spec.PayloadsApproved() {
		return nil, []string{spec.GateSkip("path-traversal-encoding")}
	}
	var out []core.Candidate
	var skips []string
	n := 0
	points, eligible := spec.OrderedPoints(inv, 5, func(ep discovery.Endpoint) (string, bool, bool) {
		param, pref := spec.PickParam(ep, []string{"file", "path", "q", "doc", "page", "include", "filename"})
		return param, pref, param != ""
	})
	if eligible == 0 {
		return nil, []string{"path-traversal-encoding: no-surface (no GET endpoint with a probeable param)"}
	}
	if eligible > len(points) {
		skips = append(skips, "path-traversal-encoding: probed 5 of "+itoa12(eligible)+" param points (cap 5, rest not probed)")
	}
	for _, pt := range points {
		ep := pt.Endpoint
		param := pt.Param
		base, err := c.GetNoRedirect(ep.URL)
		if err != nil || base == nil {
			continue
		}
		// Plain control: if plain ../ also reaches it, encoding
		// was not the bypass (BC15 owns that claim) - recorded in
		// proof, still one deduped Low lead (P6/P10: public-file
		// reachability is not proven directory escape).
		plainHit := false
		if pr, perr := c.GetNoRedirect(probeURL(ep.URL, param, "../robots.txt")); perr == nil && pr != nil {
			plainHit = detectTraversal(pr.Body, base.Body)
		}
		for _, probe := range encodedProbes {
			res, err := c.GetNoRedirect(probeURL(ep.URL, param, probe))
			if err != nil || res == nil {
				continue
			}
			if !detectTraversal(res.Body, base.Body) {
				continue
			}
			n++
			note := "plain ../ control did not reach it (encoding-specific)"
			if plainHit {
				note = "plain ../ control ALSO reached it (not encoding-specific; BC15 dedup)"
			}
			out = append(out, spec.Cand(spec.IDFor("PSW02", n), "psw_path-traversal-encoding",
				"Encoded path traversal reaches in-scope robots.txt (lead)", probeURL(ep.URL, param, probe),
				"Low", "Low", "A01:2021-Broken Access Control", "CWE-22",
				"probe: param "+param+"="+probe+"; response carries robots.txt directive shape absent from baseline; "+note+"; target was the known in-scope robots.txt only; public-file reachability alone does not prove restricted-directory escape"))
			break // one deduped candidate per endpoint (P6)
		}
	}
	if len(out) == 0 {
		skips = append(skips, "path-traversal-encoding: no encoded traversal reached robots.txt")
	}
	return out, skips
}

// Reconfirm re-GETs the candidate URL (which carries the exact
// encoded probe) and a clean baseline of the same endpoint.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	if !spec.PayloadsApproved() {
		return false, "needs-review: " + spec.GateSkip("path-traversal-encoding")
	}
	res, err := c.GetNoRedirect(cd.URL)
	if err != nil || res == nil {
		return false, "re-probe request failed: " + errString(err)
	}
	// Batch12: strip only the probe param (was: whole query).
	param := spec.CandidateParam(cd.URL, "robots.txt")
	if param == "" {
		return false, "probe param not found in candidate URL"
	}
	baseURL := spec.StripParam(cd.URL, param)
	base, err := c.GetNoRedirect(baseURL)
	if err != nil || base == nil {
		return false, "re-probe request failed: " + errString(err)
	}
	if detectTraversal(res.Body, base.Body) {
		return true, "reproduced: encoded traversal still reaches robots.txt on re-probe"
	}
	return false, "no robots.txt marker on re-probe"
}

func errString(err error) string {
	if err == nil {
		return "empty response"
	}
	return err.Error()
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
