// Package traversal implements the SHIKARI Directory Traversal hunter
// (BC15, CWE-22). Safe probe only: `../` sequences traversing toward
// a KNOWN in-scope file, robots.txt, on file/path params. The
// candidate signal is the robots.txt content (a "User-agent:" line)
// in the probe response where the baseline has none. It NEVER probes
// for /etc/passwd or any sensitive file, and never reads anything
// outside the target's own public files.
package traversal

import (
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for Directory Traversal (BC15).
type Hunter struct{}

// Meta returns the static metadata for this hunter.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC15", Slug: "directory-traversal", Name: "Directory Traversal",
		CWE: "CWE-22", Ceiling: "Medium", Mode: "probe",
		Summary: "Safe probe toward the known in-scope robots.txt via ../ sequences; reaching it proves traversal.",
	}
}

// traversalValues are the probe values, in order of depth. Each aims
// only at the target's own robots.txt — never a sensitive file.
var traversalValues = []string{
	"../robots.txt",
	"../../robots.txt",
	"../../../robots.txt",
}

// fileParams are preferred param names, in order.
var fileParams = []string{"file", "path", "doc", "page", "include", "filename"}

// detectTraversal reports true when the probe response contains the
// robots.txt content marker and the baseline does not.
func detectTraversal(probeBody, baselineBody string) bool {
	// Batch12: robots directive SHAPE (PSW02 already required it;
	// BC15 minted on a lone "User-agent:" docs/blog mention).
	if spec.RobotsShape(baselineBody) {
		return false
	}
	return spec.RobotsShape(probeBody)
}

// fileParam picks the probe param: a file-ish param when one exists,
// else the first listed param, else "file".
func fileParam(ep discovery.Endpoint) string {
	for _, want := range fileParams {
		for _, prm := range ep.Params {
			if strings.EqualFold(prm, want) {
				return prm
			}
		}
	}
	if len(ep.Params) > 0 {
		return ep.Params[0]
	}
	return "file"
}

// Run probes file/path params with ../ traversals toward robots.txt.
// Batch12: payload-gated (was ungated), relevant-first whole-
// inventory selection, no invented/sensitive param, no redirects,
// plus two controls on a hit: a benign nonexistent file and plain
// "robots.txt" - if either also serves robots shape, this is a
// catch-all or legitimate public-file serving, not traversal.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	if !spec.PayloadsApproved() {
		return nil, []string{spec.GateSkip("BC15")}
	}
	points, eligible := spec.OrderedPoints(inv, 8, func(ep discovery.Endpoint) (string, bool, bool) {
		param, pref := spec.PickParam(ep, fileParams)
		return param, pref, param != ""
	})
	if eligible == 0 {
		return nil, []string{"directory-traversal: no-surface (no GET endpoint with a probeable param)"}
	}
	var out []core.Candidate
	var skips []string
	if eligible > len(points) {
		skips = append(skips, "directory-traversal: probed 8 of "+itoa12(eligible)+" param points (cap 8, rest not probed)")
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
		for _, value := range traversalValues {
			probeURL := spec.ProbeURL(pt.Endpoint.URL, pt.Param, value)
			res, err := c.GetNoRedirect(probeURL)
			if err != nil || res == nil {
				skips = append(skips, "probe fetch failed: "+probeURL)
				continue
			}
			if !detectTraversal(res.Body, base.Body) {
				continue
			}
			benign, err1 := c.GetNoRedirect(spec.ProbeURL(pt.Endpoint.URL, pt.Param, "shikari-nonexistent.txt"))
			plain, err2 := c.GetNoRedirect(spec.ProbeURL(pt.Endpoint.URL, pt.Param, "robots.txt"))
			if err1 != nil || err2 != nil || benign == nil || plain == nil ||
				spec.RobotsShape(benign.Body) || spec.RobotsShape(plain.Body) {
				skips = append(skips, "directory-traversal: robots shape also via benign/plain control at "+pt.Endpoint.URL+" (catch-all or public-file serving, not minted)")
				break
			}
			n++
			out = append(out, spec.Cand(spec.IDFor("BC15", n), "bc_directory-traversal",
				"Directory traversal: ../ sequence reached in-scope robots.txt",
				probeURL, "Low", "Low", "A01:2021-Broken Access Control", "CWE-22",
				"probe: "+pt.Param+"="+value+" - probe response carries robots.txt directive shape; baseline, benign-file and plain-robots.txt controls do not. Traversal toward a known in-scope file only; no sensitive file was probed; restricted-directory escape beyond the public file is not proven."))
			break
		}
	}
	if len(out) == 0 {
		skips = append(skips, "no traversal signal on probed endpoints")
	}
	return out, skips
}

// Reconfirm re-runs baseline + probe + both controls (Batch12:
// previously any robots content in the probe body confirmed).
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	if !spec.PayloadsApproved() {
		return false, "needs-review: " + spec.GateSkip("BC15")
	}
	param := spec.CandidateParam(cd.URL, "robots.txt")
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
	if !detectTraversal(res.Body, base.Body) {
		return false, "no robots.txt shape differential on re-probe"
	}
	benign, err1 := c.GetNoRedirect(spec.ProbeURL(baseURL, param, "shikari-nonexistent.txt"))
	plain, err2 := c.GetNoRedirect(spec.ProbeURL(baseURL, param, "robots.txt"))
	if err1 != nil || err2 != nil || benign == nil || plain == nil ||
		spec.RobotsShape(benign.Body) || spec.RobotsShape(plain.Body) {
		return false, "robots shape also via benign/plain control (not traversal)"
	}
	return true, "reproduced: traversal reached robots.txt, controls clean"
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
