// Package a05_config implements the OWASP:2025 A02 Security
// Misconfiguration module (directory name kept from v1; see
// plan/04-TEST-ENGINE.md §1). Phase 0 real check: security headers.
//
// For the target homepage (and up to 5 inventory endpoints) it records
// which of the five baseline headers are missing. A missing header is
// a CANDIDATE (Low/Info), never a finding — headers alone prove
// nothing about exploitability.
package a05_config

import (
	"fmt"
	"net/url"
	"strings"

	"shikari/core"
	"shikari/discovery"
)

var requiredHeaders = []struct {
	Name     string
	Severity string
}{
	{"Strict-Transport-Security", "Low"},
	{"Content-Security-Policy", "Low"},
	{"X-Content-Type-Options", "Info"},
	{"X-Frame-Options", "Info"},
	{"Referrer-Policy", "Info"},
}

// HeaderCheck runs the Phase 0 security-headers check.
func HeaderCheck(c *core.Client, inv discovery.Inventory) []core.Candidate {
	var out []core.Candidate
	// Hunters lane (2026-11-27): the homepage target comes from the
	// inventory (scheme+host+port) when one exists - "https://"+target
	// hits a dead :443 on localhost/custom-port targets.
	home := "https://" + inv.Target + "/"
	if len(inv.Endpoints) > 0 {
		if u, err := url.Parse(inv.Endpoints[0].URL); err == nil && u.Host != "" {
			home = u.Scheme + "://" + u.Host + "/"
		}
	}
	targets := []string{home}
	for _, ep := range inv.Endpoints {
		if len(targets) >= 6 {
			break
		}
		targets = append(targets, ep.URL)
	}
	seen := map[string]bool{}
	n := 0
	for _, u := range targets {
		if seen[u] {
			continue
		}
		seen[u] = true
		res, err := c.Get(u)
		if err != nil {
			continue
		}
		// fix20261221: security headers protect HTML documents.
		// A 401 JSON response missing CSP is not a finding
		// (0.146 EV-A02-001 false positive; homepage had CSP).
		// Only 200 text/html responses are checked.
		if res.Status != 200 || !strings.Contains(strings.ToLower(res.Headers.Get("Content-Type")), "text/html") {
			continue
		}
		var missing []string
		for _, h := range requiredHeaders {
			if res.Headers.Get(h.Name) == "" {
				missing = append(missing, h.Name)
			}
		}
		if len(missing) == 0 {
			continue
		}
		n++
		out = append(out, core.Candidate{
			ID:         fmt.Sprintf("EV-A02-%03d", n),
			Module:     "a05_config",
			Title:      "Missing security headers (candidate)",
			URL:        u,
			Severity:   "Low",
			Confidence: "High",
			OWASP:      "OWASP:2025 A02",
			CWE:        "CWE-693",
			Proof: fmt.Sprintf("GET %s -> HTTP %d. Missing: %s. "+
				"Headers alone do not prove exploitability; validate before reporting.",
				u, res.Status, strings.Join(missing, ", ")),
		})
	}
	return out
}
