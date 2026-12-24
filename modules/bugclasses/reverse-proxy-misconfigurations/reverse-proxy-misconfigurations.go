// Package reverseproxy implements the BC35 reverse proxy misconfiguration
// hunter (plan/38): an X-Forwarded-Host reflection probe.
// Host-header handling itself is covered by BC41 virtual-hosts
// (core.Client.GetWithHost, added 2026-11-22) — this hunter does not
// duplicate that probe.
package reverseproxy

import (
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for BC35.
type Hunter struct{}

// Meta returns the BC35 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC35", Slug: "reverse-proxy-misconfigurations", Name: "Reverse Proxy Misconfigurations",
		CWE: "CWE-441", Ceiling: "Medium", Mode: "probe",
		Summary: "X-Forwarded-Host reflection probe; Location/body reflecting the forwarded host is a candidate.",
	}
}

// evilHost is the benign forwarded-host value sent in the probe.
const evilHost = "evil.example"

// forwardedHostReflected reports whether the probed response reflects
// the forwarded host in its Location header or body. If the baseline
// (no header) already contains the value, the result is inconclusive.
func forwardedHostReflected(baselineBody string, res *core.Result, evil string) (bool, string) {
	if res == nil {
		return false, "missing response"
	}
	if strings.Contains(baselineBody, evil) {
		return false, "baseline already contains forwarded host — inconclusive"
	}
	if loc := res.Headers.Get("Location"); strings.Contains(loc, evil) {
		return true, "Location reflects X-Forwarded-Host: " + loc
	}
	if strings.Contains(res.Body, evil) {
		return true, "response body reflects X-Forwarded-Host"
	}
	return false, "forwarded host not reflected"
}

// Run probes the first endpoints with X-Forwarded-Host.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n := 0
	for _, ep := range spec.FirstEndpoints(inv, 3) {
		base, err := c.Get(ep.URL)
		if err != nil || base == nil {
			skips = append(skips, "reverse-proxy: baseline fetch failed: "+ep.URL)
			continue
		}
		res, err := c.GetNoRedirectWithHeaders(ep.URL, map[string]string{"X-Forwarded-Host": evilHost})
		if err != nil || res == nil {
			skips = append(skips, "reverse-proxy: probe failed: "+ep.URL)
			continue
		}
		hit, why := forwardedHostReflected(base.Body, res, evilHost)
		if !hit {
			continue
		}
		n++
		out = append(out, spec.Cand(spec.IDFor("BC35", n), "bc_reverse-proxy-misconfigurations",
			"Reverse proxy misconfiguration: "+why, ep.URL, "Low", "Low",
			"A05:2021-Security Misconfiguration", "CWE-441",
			"probe: X-Forwarded-Host: "+evilHost+"; "+why))
	}
	if len(out) == 0 {
		skips = append(skips, "reverse-proxy: no endpoint reflected X-Forwarded-Host")
	}
	return out, skips
}

// Reconfirm re-sends the header probe to the candidate URL and checks
// the reflection reproduces against a fresh baseline.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	base, err := c.Get(cd.URL)
	if err != nil || base == nil {
		return false, "re-probe request failed: " + errString(err)
	}
	res, err := c.GetNoRedirectWithHeaders(cd.URL, map[string]string{"X-Forwarded-Host": evilHost})
	if err != nil || res == nil {
		return false, "re-probe request failed: " + errString(err)
	}
	hit, why := forwardedHostReflected(base.Body, res, evilHost)
	if hit {
		return true, "reproduced: " + why
	}
	return false, "no forwarded-host reflection on re-probe"
}

func errString(err error) string {
	if err == nil {
		return "empty response"
	}
	return err.Error()
}
