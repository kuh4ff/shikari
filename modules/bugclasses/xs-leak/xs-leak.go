// Package xsleak implements the BC43 XS-Leak hunter (plan/38).
//
// Mode is identify: it notes cross-origin inclusion without CORP/COOP
// headers plus frameable surface. Candidates are Info notes and can
// never become findings.
package xsleak

import (
	"net/http"
	"regexp"
	"sort"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for BC43.
type Hunter struct{}

// Meta returns the BC43 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC43", Slug: "xs-leak", Name: "XS-Leak",
		CWE: "CWE-200", Ceiling: "Low", Mode: "identify",
		Summary: "Cross-origin inclusion without CORP/COOP headers; identification only.",
	}
}

var (
	crossOriginRefRe = regexp.MustCompile(`(?i)(?:src|href)\s*=\s*["']https?://([^/"'\s]+)`)
	crossOriginURLRe = regexp.MustCompile(`(?i)url\(\s*["']?https?://([^/"'\s)]+)`)
)

// leakSurface reports whether a response embeds cross-origin resources
// while sending neither CORP nor COOP. Either header present is a miss.
func leakSurface(h http.Header, body, targetHost string) (bool, string) {
	if h.Get("Cross-Origin-Resource-Policy") != "" || h.Get("Cross-Origin-Opener-Policy") != "" {
		return false, "CORP/COOP present"
	}
	hosts := map[string]bool{}
	for _, m := range crossOriginRefRe.FindAllStringSubmatch(body, -1) {
		hosts[strings.ToLower(m[1])] = true
	}
	for _, m := range crossOriginURLRe.FindAllStringSubmatch(body, -1) {
		hosts[strings.ToLower(m[1])] = true
	}
	target := strings.ToLower(targetHost)
	var cross []string
	for host := range hosts {
		if host == target || strings.HasSuffix(host, "."+target) {
			continue
		}
		// Strip any port before comparing.
		bare := host
		if i := strings.LastIndex(bare, ":"); i >= 0 {
			bare = bare[:i]
		}
		if bare == target {
			continue
		}
		cross = append(cross, host)
	}
	if len(cross) == 0 {
		return false, "no cross-origin resources embedded"
	}
	sort.Strings(cross)
	note := "cross-origin resources embedded (" + strings.Join(cross, ", ") + ") with no CORP/COOP headers"
	if h.Get("X-Frame-Options") == "" && !strings.Contains(strings.ToLower(h.Get("Content-Security-Policy")), "frame-ancestors") {
		note += "; also frameable (no X-Frame-Options / CSP frame-ancestors)"
	}
	return true, note
}

// Run checks the first endpoints for cross-origin inclusion without
// CORP/COOP. No request leaves scope.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n := 0
	for _, ep := range spec.FirstEndpoints(inv, 5) {
		res, err := c.Get(ep.URL)
		if err != nil || res == nil {
			skips = append(skips, "xs-leak: fetch failed: "+ep.URL)
			continue
		}
		hit, why := leakSurface(res.Headers, res.Body, scope.Target)
		if !hit {
			continue
		}
		n++
		out = append(out, spec.Cand(spec.IDFor("BC43", n), "bc_xs-leak",
			"XS-Leak surface: "+why, ep.URL, "Info", "Low",
			"A01:2021-Broken Access Control", "CWE-200",
			why+"; identification only — no cross-origin probe sent"))
	}
	if len(out) == 0 {
		skips = append(skips, "xs-leak: no cross-origin inclusion without CORP/COOP found")
	}
	return out, skips
}

// Reconfirm for an identify-only hunter never re-probes.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	return false, "identification only — no re-probe"
}
