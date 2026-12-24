// Package gwt implements the BC19 Google Web Toolkit hunter (plan/38).
//
// Mode is identify: .nocache.js / gwt.rpc references in JS chunks are a
// GWT surface note. Candidates are Info and can never become findings.
package gwt

import (
	"fmt"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for BC19.
type Hunter struct{}

// Meta returns the BC19 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC19", Slug: "google-web-toolkit", Name: "Google Web Toolkit",
		CWE: "CWE-200", Ceiling: "Info", Mode: "identify",
		Summary: ".nocache.js / gwt.rpc references in JS chunks mark GWT surface; identification only.",
	}
}

// gwtMarkers are strings that evidence a GWT surface in a JS chunk.
var gwtMarkers = []string{".nocache.js", "gwt.rpc", "__gwt", "com.google.gwt", "GWT.runAsync"}

// containsGWT reports whether a chunk references GWT.
func containsGWT(chunk string) bool {
	for _, m := range gwtMarkers {
		if strings.Contains(chunk, m) {
			return true
		}
	}
	return false
}

// gwtMarkersFound lists which markers matched (proof names them;
// the old proof claimed .nocache.js/gwt.rpc regardless of match).
func gwtMarkersFound(chunk string) []string {
	var out []string
	for _, m := range gwtMarkers {
		if strings.Contains(chunk, m) {
			out = append(out, m)
		}
	}
	return out
}

// Run scans JS chunks and inventory paths for GWT references.
// Batch16: ranked chunks (first-5 starved the app chunk), sorted
// deterministic order, dedup by host+marker-set, query stripped,
// cap denominator, and an inventory-path arm - a *.nocache.js /
// gwt.rpc endpoint row is itself the surface and was invisible
// when only chunk bodies were scanned.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	chunks, skips := spec.JSChunksRanked(c, inv, scope, 256) // laneN6: was 8/182 coverage hole; shared cache keeps fetch cost bounded
	var out []core.Candidate
	n, total, oos := 0, 0, 0
	seen := map[string]bool{}
	emit := func(rawURL, proof string) {
		key := strings.ToLower(spec.StripQueryFrag(rawURL)) + "|" + proof
		if seen[key] {
			return
		}
		seen[key] = true
		total++
		if n >= 5 {
			return
		}
		n++
		out = append(out, spec.Cand(spec.IDFor("BC19", n), "bc_google-web-toolkit",
			"Google Web Toolkit surface", spec.StripQueryFrag(rawURL), "Info", "Low",
			"A05:2021-Security Misconfiguration", "CWE-200", proof+"; identification only"))
	}
	for _, u := range spec.SortedChunkURLs(chunks) {
		if ms := gwtMarkersFound(chunks[u]); len(ms) > 0 {
			emit(u, "GWT marker(s) ["+strings.Join(ms, ",")+"] in JS chunk")
		}
	}
	for _, ep := range inv.Endpoints {
		lp := strings.ToLower(ep.Path)
		if !(strings.HasSuffix(lp, ".nocache.js") || strings.HasSuffix(lp, ".cache.html") ||
			strings.HasSuffix(lp, "/gwt.rpc") || strings.HasSuffix(lp, ".gwt.rpc")) {
			continue
		}
		if ep.URL == "" {
			continue
		}
		if scope != nil && !spec.InScopeURL(scope, ep.URL) {
			oos++
			continue
		}
		emit(ep.URL, "GWT endpoint path in inventory: "+ep.Path)
	}
	if oos > 0 {
		skips = append(skips, fmt.Sprintf("google-web-toolkit: %d GWT path(s) on out-of-scope hosts not noted", oos))
	}
	if total > n {
		skips = append(skips, spec.CapNote("bc19", total, n))
	}
	if len(out) == 0 {
		skips = append(skips, fmt.Sprintf("google-web-toolkit: no GWT reference in %d JS chunk(s) or inventory paths", len(chunks)))
	}
	return out, skips
}

// Reconfirm for an identify-only hunter never re-probes.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	return false, "identification only — no re-probe"
}
