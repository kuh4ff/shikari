// Package fileincl implements the SHIKARI File Inclusion hunter
// (BC18, CWE-98). Safe probe only: including a KNOWN in-scope local
// file, robots.txt, via a file param. The candidate signal is the
// robots.txt content (a "User-agent:" line) in the probe response
// where the baseline has none. It NEVER includes /etc/passwd or any
// sensitive file, and never requests a remote URL.
package fileincl

import (
	"net/url"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for File Inclusion (BC18).
type Hunter struct{}

// Meta returns the static metadata for this hunter.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC18", Slug: "file-inclusion", Name: "File Inclusion",
		CWE: "CWE-98", Ceiling: "Medium", Mode: "probe",
		Summary: "Safe probe including the known in-scope robots.txt; its content in the response proves inclusion.",
	}
}

// includeValues are the probe values, in order. Each names only the
// target's own robots.txt — never a sensitive file, never a URL.
var includeValues = []string{
	"robots.txt",
	"./robots.txt",
}

// fileParams are preferred param names, in order.
var fileParams = []string{"file", "page", "include", "path", "doc", "template"}

// detectInclusion reports true when the probe response contains the
// robots.txt content marker and the baseline does not.
func detectInclusion(probeBody, baselineBody string) bool {
	if strings.Contains(baselineBody, "User-agent:") {
		return false
	}
	return strings.Contains(probeBody, "User-agent:")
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

// Run probes file params with the in-scope robots.txt include.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n := 0
	for _, ep := range spec.FirstEndpoints(inv, 8) {
		if len(out) >= 5 {
			break
		}
		param := fileParam(ep)
		base, err := c.Get(ep.URL)
		if err != nil || base == nil {
			skips = append(skips, "baseline fetch failed: "+ep.URL)
			continue
		}
		for _, value := range includeValues {
			probeURL := spec.ProbeURL(ep.URL, param, value)
			res, err := c.Get(probeURL)
			if err != nil || res == nil {
				skips = append(skips, "probe fetch failed: "+probeURL)
				continue
			}
			if detectInclusion(res.Body, base.Body) {
				n++
				out = append(out, spec.Cand(spec.IDFor("BC18", n), "bc_file-inclusion",
					"File inclusion: in-scope robots.txt included via file param",
					probeURL, "Low", "Low", "A01:2021-Broken Access Control", "CWE-98",
					"probe: "+param+"="+value+" — probe response contains the robots.txt User-agent line; baseline does not. Inclusion of a known in-scope file only; no sensitive file was included."))
				break
			}
		}
	}
	if len(out) == 0 {
		skips = append(skips, "no file-inclusion signal on probed endpoints")
	}
	return out, skips
}

// Reconfirm re-sends the exact include probe (rebuilt from the
// candidate URL, which carries the probe value) and checks the
// in-scope robots.txt content is included again, with two
// benign controls measured (fixwave Lane C B2):
//   - benign-value control: the same param set to a
//     guaranteed-nonexistent file must NOT return the
//     robots.txt content (a page that always embeds robots
//     text is not inclusion);
//   - baseline control: the same URL without the include
//     param must NOT contain the content either.
//
// An unmeasurable or firing control lands needs-review.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	res, err := c.Get(cd.URL)
	if err != nil {
		return false, "re-probe request failed: " + err.Error()
	}
	if res == nil {
		return false, "re-probe returned no response"
	}
	if !strings.Contains(res.Body, "User-agent:") {
		return false, "no robots.txt content on re-probe"
	}
	u, err := url.Parse(cd.URL)
	if err != nil {
		return false, "needs-review: control unmeasured - candidate URL unparseable"
	}
	q := u.Query()
	param := ""
	for k, vs := range q {
		for _, v := range vs {
			if strings.Contains(v, "robots.txt") {
				param = k
			}
		}
	}
	if param == "" {
		return false, "needs-review: control unmeasured - no robots.txt include param in candidate URL"
	}
	benign := *u
	bq := benign.Query()
	bq.Set(param, "shikari-nonexistent-7x9.txt")
	benign.RawQuery = bq.Encode()
	bres, err := c.Get(benign.String())
	if err != nil || bres == nil {
		return false, "needs-review: control unmeasured - benign nonexistent-file probe failed"
	}
	if strings.Contains(bres.Body, "User-agent:") {
		return false, "needs-review: control failed - benign nonexistent-file param also returns robots.txt content (page embeds it, not inclusion)"
	}
	base := *u
	lq := base.Query()
	lq.Del(param)
	base.RawQuery = lq.Encode()
	lres, err := c.Get(base.String())
	if err != nil || lres == nil {
		return false, "needs-review: control unmeasured - baseline (no include param) probe failed"
	}
	if strings.Contains(lres.Body, "User-agent:") {
		return false, "needs-review: control failed - baseline without include param already contains robots.txt content"
	}
	return true, "reproduced: robots.txt included again via " + param + "; control: benign nonexistent-file param and no-param baseline do not return robots.txt content"
}
