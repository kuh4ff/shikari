// Package externalvarmod implements BC17: external variable
// modification. Remaining-B class honesty: CWE-473 is PHP
// register_globals/extract; this hunter tests JS window.* globals
// (client config injection, CWE-79/915-adjacent). Candidates say
// so explicitly and static-only hits are Info; the registry CWE
// label is retained only as the bug-class slot name. Static arm:
// window.<name> written from URL input in JS chunks, ranked by
// variable sensitivity (admin/debug/apiUrl > theme). Live arm:
// ?debug=/?config= marker probe
// — Batch15 payload-gated (a debug/config param can flip real
// behaviour; it was sent ungated to the first 3 inventory rows,
// static and POST rows included, with inventory query params
// replayed and no baseline control).
package externalvarmod

import (
	"fmt"
	"regexp"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

type Hunter struct{}

func (Hunter) Meta() spec.Entry {
	return spec.Entry{ID: "BC17", Slug: "external-variable-modification", Name: "External Variable Modification",
		CWE: "CWE-473", Ceiling: "Low", Mode: "probe",
		Summary: "URL param reflected into a JS global/config variable (static + live probe with SHIKARI-MARKER)."}
}

// Assignment, not comparison: the old \s*= matched window.x == ...
var staticWriteRe = regexp.MustCompile(`window\.([A-Za-z_$][\w$]*)\s*=\s*[^=;][^;]{0,200}?(location\.search|location\.href|URLSearchParams|getQueryParam|query\.|params\[|searchParams)`)

func liveWriteRe(marker string) *regexp.Regexp {
	return regexp.MustCompile(`(?i)(window\.\w+\s*=|var\s+\w+\s*=|const\s+\w+\s*=|let\s+\w+\s*=|__CONFIG__\s*=)[^;\n]{0,200}` + regexp.QuoteMeta(marker))
}

// varSensitivity ranks a JS global name: config/auth-shaped names
// matter, cosmetic names are noise.
func varSensitivity(name string) string {
	low := strings.ToLower(name)
	for _, w := range []string{"admin", "debug", "config", "api", "auth", "token", "role", "user", "endpoint", "url", "host", "env", "feature", "flag"} {
		if strings.Contains(low, w) {
			return "sensitive-name"
		}
	}
	return "generic-name"
}

func staticVarWrites(body string) []string {
	seen := map[string]bool{}
	var out []string
	for _, m := range staticWriteRe.FindAllStringSubmatch(body, -1) {
		if !seen[m[1]] {
			seen[m[1]] = true
			out = append(out, m[1])
		}
	}
	return out
}

func liveVarWrite(body, marker string) bool {
	return liveWriteRe(marker).MatchString(body)
}

func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n, total := 0, 0

	chunks, sk := spec.JSChunksRanked(c, inv, scope, 256) // laneN6: was 8/182 coverage hole; shared cache keeps fetch cost bounded
	skips = append(skips, sk...)
	seenName := map[string]bool{}
	for _, u := range spec.SortedChunkURLs(chunks) {
		for _, name := range staticVarWrites(chunks[u]) {
			if seenName[name] {
				continue
			}
			seenName[name] = true
			total++
			if n >= 5 {
				continue
			}
			n++
			cu := spec.StripQueryFrag(u)
			sev := "Info"
			if varSensitivity(name) == "sensitive-name" {
				sev = "Low"
			}
			out = append(out, spec.Cand(spec.IDFor("BC17", n), "bc_external-variable-modification",
				"URL input flows into window."+name+" (static, JS global - not PHP CWE-473)", cu, sev, "Low", "OWASP:2025 A03", "CWE-473",
				"static: window."+name+" ("+varSensitivity(name)+") assigned from URL input (location.search/URLSearchParams) in "+cu+"; JS client-config injection surface, sanitisation/allowlist unproven - manual check; dedup vs BC12/H16 before filing"))
		}
	}

	if !spec.PayloadsApproved() {
		skips = append(skips, spec.GateSkip("bc17 live arm"))
	} else {
		pages, eligible, _ := spec.PageEndpoints(inv, scope, 5)
		probed, failed := 0, 0
		for _, ep := range pages {
			if n >= 10 {
				break
			}
			base := spec.StripQueryFrag(ep.URL)
			// Baseline control: marker already in an assignment
			// without our probe is not our reflection.
			bres, berr := c.Get(base)
			if berr != nil || bres == nil {
				failed++
				continue
			}
			if liveVarWrite(bres.Body, spec.Marker) {
				continue
			}
			for _, param := range []string{"debug", "config"} {
				probeURL := spec.ProbeURL(base, param, spec.Marker)
				res, err := c.Get(probeURL)
				probed++
				if err != nil || res == nil {
					failed++
					continue
				}
				if res.Status < 200 || res.Status >= 300 {
					continue // error-page reflection is not a write
				}
				if liveVarWrite(res.Body, spec.Marker) {
					total++
					n++
					out = append(out, spec.Cand(spec.IDFor("BC17", n), "bc_external-variable-modification",
						"URL param ?"+param+"= reflected into a JS variable", probeURL,
						"Low", "Medium", "OWASP:2025 A03", "CWE-473",
						"probe: "+probeURL+"; marker observed inside a JS variable assignment, absent from the unprobed baseline; impact depends on the variable's sink"))
					break
				}
			}
		}
		if eligible > 5 {
			skips = append(skips, spec.CapNote("bc17 live arm", eligible, 5))
		}
		if probed == 0 && failed > 0 {
			skips = append(skips, fmt.Sprintf("bc17 live arm: inconclusive — all %d baseline fetch(es) failed", failed))
		}
	}
	if total > n {
		skips = append(skips, spec.CapNote("bc17", total, n))
	}
	if len(out) == 0 {
		skips = append(skips, fmt.Sprintf("bc17: no URL-to-JS-global variable write observed in %d chunk(s) (live arm %s)", len(chunks), map[bool]string{true: "probed", false: "gated"}[spec.PayloadsApproved()]))
	}
	return out, skips
}

func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	isLive := strings.Contains(cd.URL, "="+spec.Marker)
	if isLive && !spec.PayloadsApproved() {
		return false, spec.GateSkip("bc17 reconfirm")
	}
	res, err := c.Get(cd.URL)
	if err != nil || res == nil {
		return false, "re-fetch failed: " + cd.URL
	}
	if isLive && liveVarWrite(res.Body, spec.Marker) {
		return true, "reproduced: marker still lands in a JS variable assignment at " + cd.URL
	}
	for _, name := range staticVarWrites(res.Body) {
		if strings.Contains(cd.Proof, "window."+name) {
			return true, "reproduced: window." + name + " still written from URL input in " + cd.URL
		}
	}
	return false, "no variable write on re-probe at " + cd.URL
}
