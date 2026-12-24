// Package csvinj implements the SHIKARI CSV Injection hunter (BC06,
// CWE-1236). Safe probe only: an export endpoint is requested with
// a marker field starting with a formula character (`=`, `+`, `-`,
// `@`). The candidate signal is that the formula prefix survives
// unsanitised at a CSV cell boundary. No spreadsheet is opened and
// no formula is executed.
//
// Batch13 (P153): payload-gated (brains approval=payloads; was
// ungated), whole-inventory relevant-first selection (was
// FirstEndpoints(8) starvation), segment export match (was
// substring: /downloadable, /csv-help), no invented/sensitive
// param, run-unique marker, cell-boundary detection (was prefix
// anywhere in body, incl. HTML/JSON echo), benign control, and
// reconfirm parity (baseline + probe + control, no redirects).
package csvinj

import (
	"net/url"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

type Hunter struct{}

func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC06", Slug: "csv-injection", Name: "CSV Injection",
		CWE: "CWE-1236", Ceiling: "Low", Mode: "probe",
		Summary: "Export requested with a formula-prefixed marker field; the prefix surviving unsanitised in the CSV is the signal.",
	}
}

var formulaPrefixes = []string{"=", "+", "-", "@"}

// exportFieldParams are params whose value plausibly lands in an
// exported cell (a name/title/comment field), preferred over an
// id/filter param that never reaches the CSV.
var exportFieldParams = []string{"name", "title", "description", "comment", "notes", "note", "text", "label", "value", "query", "q", "search"}

// isExportEndpoint: segment match or .csv suffix, or a format param
// (export via ?format=csv on a plain path). Substring matching
// flagged /downloadable and /csv-help; a docs/guide segment kills
// the hit even when an export segment is present.
func isExportEndpoint(ep discovery.Endpoint) bool {
	p := strings.ToLower(ep.Path)
	if strings.HasSuffix(p, ".csv") {
		return true
	}
	if spec.HasSegment(ep.Path, "guide", "docs", "help", "tutorial") {
		return false
	}
	if spec.HasSegment(ep.Path, "export", "exports", "csv", "download", "downloads") {
		return true
	}
	for _, prm := range ep.Params {
		switch strings.ToLower(prm) {
		case "format", "export_format", "file_format", "output":
			return true
		}
	}
	return false
}

// csvCellHit reports whether prefix+marker starts a CSV cell:
// at body start or after a delimiter/newline/quote, allowing the
// leading space/tab spreadsheets trim before evaluating a formula.
// A prefix+marker mid-word in an HTML/JSON echo is not a cell.
func csvCellHit(body, prefix, marker string) bool {
	needle := prefix + marker
	for i := 0; i+len(needle) <= len(body); {
		j := strings.Index(body[i:], needle)
		if j < 0 {
			return false
		}
		pos := i + j
		// Walk back over spaces/tabs a spreadsheet would trim.
		k := pos
		for k > 0 && (body[k-1] == ' ' || body[k-1] == '\t') {
			k--
		}
		if k == 0 {
			return true
		}
		switch body[k-1] {
		case '\n', '\r', ',', ';', '"', '\'':
			return true
		}
		i = pos + 1
	}
	return false
}

// detectCSV kept for the fixed-marker shape: cell-boundary hit and
// no marker at all in the baseline.
func detectCSV(probeBody, baselineBody, prefix string) bool {
	return detectCSVMarker(probeBody, baselineBody, prefix, spec.Marker)
}

func detectCSVMarker(probeBody, baselineBody, prefix, marker string) bool {
	if strings.Contains(baselineBody, marker) {
		return false
	}
	return csvCellHit(probeBody, prefix, marker)
}

// csvLikeResponse rejects HTML/JSON echoes: prefix survival in a
// web page or JSON value is not a spreadsheet cell.
func csvLikeResponse(res *core.Result) bool {
	ct := strings.ToLower(res.Headers.Get("Content-Type"))
	if strings.Contains(ct, "text/html") || strings.Contains(ct, "application/json") {
		return false
	}
	if strings.Contains(strings.ToLower(res.Headers.Get("Content-Disposition")), "attachment") {
		return true
	}
	low := strings.ToLower(res.Body)
	if strings.Contains(low, "<html") || strings.Contains(low, "<!doctype") {
		return false
	}
	return true
}

func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	if !spec.PayloadsApproved() {
		return nil, []string{spec.GateSkip("BC06")}
	}
	points, eligible := spec.OrderedPoints(inv, 8, func(ep discovery.Endpoint) (string, bool, bool) {
		if !isExportEndpoint(ep) {
			return "", false, false
		}
		param, pref := spec.PickParam(ep, exportFieldParams)
		// No param = stored-field export; a GET probe cannot set
		// the cell, and inventing "name" only probes a param the
		// app may ignore. Named in the no-surface skip.
		return param, pref, param != ""
	})
	if eligible == 0 {
		return nil, []string{"csv-injection: no-surface (no GET export endpoint with a probeable field param; stored-field/POST export is manual)"}
	}
	var out []core.Candidate
	var skips []string
	if eligible > len(points) {
		skips = append(skips, "csv-injection: probed "+spec.Itoa(len(points))+" of "+spec.Itoa(eligible)+" export points (cap 8, rest not probed)")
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
		if strings.Contains(base.Body, marker) {
			continue
		}
		for _, prefix := range formulaPrefixes {
			probeURL := spec.ProbeURL(pt.Endpoint.URL, pt.Param, prefix+marker)
			res, err := c.GetNoRedirect(probeURL)
			if err != nil || res == nil {
				skips = append(skips, "probe fetch failed: "+probeURL)
				continue
			}
			if !detectCSVMarker(res.Body, base.Body, prefix, marker) || !csvLikeResponse(res) {
				continue
			}
			// Benign control: plain marker, no prefix. If the app
			// itself prepends the formula char to every field,
			// the control shows the same cell and kills the claim.
			ctl, err := c.GetNoRedirect(spec.ProbeURL(pt.Endpoint.URL, pt.Param, marker))
			if err != nil || ctl == nil || csvCellHit(ctl.Body, prefix, marker) {
				skips = append(skips, "csv-injection: prefix also on benign control at "+pt.Endpoint.URL+" (app-prepended, not minted)")
				break
			}
			n++
			out = append(out, spec.Cand(spec.IDFor("BC06", n), "bc_csv-injection",
				"CSV injection: formula prefix survives unsanitised in export",
				probeURL, "Low", "Low", "A03:2021-Injection", "CWE-1236",
				"probe: "+pt.Param+"="+prefix+marker+" - exported CSV cell still starts with "+prefix+"; absent from baseline and benign control. Prefix survival only; no formula was executed."))
			break
		}
	}
	if len(out) == 0 {
		skips = append(skips, "no CSV formula-prefix survival on probed export endpoints")
	}
	return out, skips
}

// Reconfirm re-runs baseline + probe + benign control with the
// exact marker/prefix/param parsed from the candidate URL (legacy
// fixed-marker candidates included).
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	if !spec.PayloadsApproved() {
		return false, "needs-review: " + spec.GateSkip("BC06")
	}
	u, err := url.Parse(cd.URL)
	if err != nil {
		return false, "candidate URL unparseable"
	}
	param, prefix, marker := "", "", ""
	for k, vs := range u.Query() {
		for _, v := range vs {
			for _, p := range formulaPrefixes {
				if strings.HasPrefix(v, p) && strings.Contains(v, "SHIKARI") {
					param, prefix, marker = k, p, strings.TrimPrefix(v, p)
				}
			}
		}
	}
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
	if !detectCSVMarker(res.Body, base.Body, prefix, marker) || !csvLikeResponse(res) {
		return false, "no formula-prefixed cell in export on re-probe"
	}
	ctl, err := c.GetNoRedirect(spec.ProbeURL(baseURL, param, marker))
	if err != nil || ctl == nil || csvCellHit(ctl.Body, prefix, marker) {
		return false, "prefix also on benign control (app-prepended)"
	}
	return true, "reproduced: formula prefix " + prefix + " still starts an export cell, absent from baseline and control"
}
