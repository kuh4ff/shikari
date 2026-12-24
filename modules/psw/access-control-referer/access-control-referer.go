// Package referer implements PSW05: access control — Referer-based
// controls (PortSwigger: Access control / Referer-based access
// control). Some apps gate admin functionality on the Referer
// header instead of a session: no Referer → 403, any Referer →
// 200. The probe is two safe GETs of the same admin-ish endpoint,
// one without and one with a same-target Referer. A 403→200 flip
// is a candidate. It never sends credentials and never performs a
// state-changing request.
package referer

import (
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for PSW05.
type Hunter struct{}

// Meta returns the PSW05 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "PSW05", Slug: "access-control-referer", Name: "Access Control (Referer-Based)",
		CWE: "CWE-862", Ceiling: "Medium", Mode: "probe",
		Summary: "Admin endpoint: 403 without Referer, 200 with a same-target Referer — Referer-gated access.",
	}
}

// adminish reports whether a path looks like gated functionality.
func adminish(path string) bool {
	// Batch12: segment match, not substring (/managerial-blog and
	// /settings-guide are not gated functionality).
	return spec.HasSegment(path, "admin", "manage", "settings", "config", "dashboard", "internal", "actuator")
}

// loginish reports whether a 200 body is just a login shell, which
// a Referer flip to a public login page must not mint as access.
func loginish(body string) bool {
	low := strings.ToLower(body)
	return strings.Contains(low, `type="password"`) || strings.Contains(low, "type='password'")
}

// originOf returns scheme://host/ for a URL (the same-target
// Referer an app would see from its own pages, port included).
func originOf(rawURL string) string {
	if i := strings.Index(rawURL, "://"); i >= 0 {
		rest := rawURL[i+3:]
		if j := strings.IndexAny(rest, "/?#"); j >= 0 {
			rest = rest[:j]
		}
		return rawURL[:i+3] + rest + "/"
	}
	return rawURL
}

// refererGate runs the full differential: refused without Referer,
// 200 with same-origin Referer, refused again without (stability),
// body actually changed and is not a login shell. No redirects are
// followed, so a 302-to-login can never read as a 200 flip.
func refererGate(c *core.Client, rawURL string) (bool, int, int, string) {
	base, err := c.GetNoRedirect(rawURL)
	if err != nil || base == nil {
		return false, 0, 0, "baseline fetch failed"
	}
	if base.Status != 401 && base.Status != 403 {
		return false, base.Status, 0, "baseline not refused"
	}
	probed, err := c.GetNoRedirectWithHeaders(rawURL, map[string]string{"Referer": originOf(rawURL)})
	if err != nil || probed == nil {
		return false, base.Status, 0, "referer probe fetch failed"
	}
	if !detectRefererGate(base.Status, probed.Status) {
		return false, base.Status, probed.Status, "no flip"
	}
	if probed.Body == base.Body || loginish(probed.Body) {
		return false, base.Status, probed.Status, "200 body is unchanged or a login shell"
	}
	base2, err := c.GetNoRedirect(rawURL)
	if err != nil || base2 == nil || (base2.Status != 401 && base2.Status != 403) {
		return false, base.Status, probed.Status, "baseline not stably refused on repeat"
	}
	// Foreign-Referer control, recorded not required: any-Referer
	// vs same-origin-only are both Referer-gated, differently weak.
	foreign := "foreign Referer did not flip it (same-origin check)"
	if fr, ferr := c.GetNoRedirectWithHeaders(rawURL, map[string]string{"Referer": "https://example.invalid/"}); ferr == nil && fr != nil && fr.Status == 200 && !loginish(fr.Body) {
		foreign = "ANY Referer flips it (presence-only check, weaker)"
	}
	return true, base.Status, probed.Status, foreign
}

// detectRefererGate reports whether the baseline was refused while
// the Referer-carrying probe succeeded.
func detectRefererGate(baseStatus, probeStatus int) bool {
	if baseStatus != 401 && baseStatus != 403 {
		return false
	}
	return probeStatus == 200
}

// Run probes admin-ish inventory endpoints with and without Referer.
// Batch12: whole-inventory scan (was unbounded + substring), cap 8
// probed points with truncation named, deduped, static/non-GET
// skipped, no-surface named distinctly from probed-and-clean.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	points, eligible := spec.OrderedPoints(inv, 8, func(ep discovery.Endpoint) (string, bool, bool) {
		return "", true, adminish(ep.Path)
	})
	if eligible == 0 {
		return nil, []string{"access-control-referer: no-surface (no admin-ish GET endpoint in inventory)"}
	}
	var out []core.Candidate
	var skips []string
	if eligible > len(points) {
		skips = append(skips, "access-control-referer: probed "+itoa(len(points))+" of "+itoa(eligible)+" admin-ish endpoints (cap 8, rest not probed)")
	}
	n := 0
	for _, pt := range points {
		ok, baseStatus, probeStatus, note := refererGate(c, pt.Endpoint.URL)
		if !ok {
			continue
		}
		n++
		out = append(out, spec.Cand(spec.IDFor("PSW05", n), "psw_access-control-referer",
			"Referer-gated access control: refused without Referer, 200 with Referer", pt.Endpoint.URL,
			"Low", "Low", "A01:2021-Broken Access Control", "CWE-862",
			"probe: GET "+pt.Endpoint.URL+" baseline status "+itoa(baseStatus)+" (stable on repeat); same GET with Referer: "+originOf(pt.Endpoint.URL)+" status "+itoa(probeStatus)+"; body changed, not a login shell, no redirect followed; "+note+"; no credentials sent, no state change; authenticated-data impact not proven"))
	}
	if len(out) == 0 {
		skips = append(skips, "access-control-referer: no admin endpoint flipped on Referer")
	}
	return out, skips
}

// Reconfirm repeats the full baseline/Referer/baseline differential.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	ok, _, _, note := refererGate(c, cd.URL)
	if ok {
		return true, "reproduced: refused without Referer, 200 with Referer, refused again (" + note + ")"
	}
	return false, "no Referer gate on re-probe: " + note
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var b [8]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		b[i] = '-'
	}
	return string(b[i:])
}
