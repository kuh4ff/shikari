// Package vhosts implements the BC41 virtual hosts hunter (plan/38).
//
// The probe sends a real alternate Host header via core.Client.GetWithHost
// (added by the coordinator: doLimit sets req.Host, guarded so the
// override must be the URL host, the scope target, a subdomain of the
// target, or "localhost" for a loopback target). Earlier this module
// could not send the header at all — Go's transport drops a "Host"
// entry set via Header.Set — and it honestly emitted zero candidates
// rather than faking the probe (Batch B report). That limitation is
// now fixed at the client layer; this module sends the real probe.
package vhosts

import (
	"fmt"
	"net"
	"regexp"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for BC41.
type Hunter struct{}

// Meta returns the BC41 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC41", Slug: "virtual-hosts", Name: "Virtual Hosts",
		CWE: "CWE-200", Ceiling: "Low", Mode: "probe",
		Summary: "Safe GET with alternate Host headers (req.Host) derived from the target domain; a status/content diff is a candidate.",
	}
}

var digitRe = regexp.MustCompile(`[0-9]`)

// volatileRe strips per-fetch telemetry IDs before a body
// comparison: Sentry trace/baggage values, UUIDs, and long hex
// runs (trace IDs, nonces). Live-verified 2026-11-22: the
// kuashal.tech homepage differs between ANY two fetches in its
// sentry-trace meta tag alone, which made the UA/vhost control
// report "baseline unstable (dynamic page)" on a page that is
// otherwise byte-identical. Stripping runs >= 16 hex chars is the
// same trade as the digit strip — a page that differs ONLY in
// telemetry IDs is not a UA/vhost diff.
var (
	hexRunRe  = regexp.MustCompile(`[0-9a-fA-F]{16,}`)
	uuidRe    = regexp.MustCompile(`[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12}`)
	sentryRe  = regexp.MustCompile(`sentry-trace" content="[^"]*"`)
	baggageRe = regexp.MustCompile(`baggage" content="[^"]*"`)
)

// normalizeBody strips digits and volatile telemetry IDs so purely
// dynamic content does not count as a vhost-driven diff.
func normalizeBody(b string) string {
	b = sentryRe.ReplaceAllString(b, "")
	b = baggageRe.ReplaceAllString(b, "")
	b = uuidRe.ReplaceAllString(b, "")
	b = hexRunRe.ReplaceAllString(b, "")
	return digitRe.ReplaceAllString(b, "")
}

// isLoopbackTarget reports whether the scope target is a loopback
// host (localhost, 127.0.0.0/8, ::1), with an optional port.
func isLoopbackTarget(target string) bool {
	host := strings.TrimSpace(target)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil {
		return ip.IsLoopback()
	}
	return false
}

// vhostDiffers reports whether a probed response differs from baseline
// in status or digit-normalised content. A probed status of 4xx/5xx
// is NOT a difference: it means the alternate host is not serving
// content (plan/39 smoke: Cloudflare returns 530 for an
// unconfigured admin./internal. host — "no such vhost", the secure
// outcome, not an alternate site). A candidate needs a 2xx/3xx
// probed response that differs from the baseline.
func vhostDiffers(baseline, probed *core.Result) (bool, string) {
	if baseline == nil || probed == nil {
		return false, "missing response"
	}
	if probed.Status >= 400 {
		return false, fmt.Sprintf("probed host returns %d — no vhost serving content", probed.Status)
	}
	if baseline.Status != probed.Status {
		return true, fmt.Sprintf("status differs: baseline=%d probed=%d", baseline.Status, probed.Status)
	}
	if normalizeBody(baseline.Body) == normalizeBody(probed.Body) {
		return false, "same content modulo digits"
	}
	return true, fmt.Sprintf("content differs (baseline %d bytes, probed %d bytes; digit-normalised)", baseline.BodyLength, probed.BodyLength)
}

// vhostNames derives alternate hosts from the target domain itself
// only — never third-party hosts.
func vhostNames(target string) []string {
	host := strings.TrimSpace(target)
	if h, _, err := net.SplitHostPort(host); err == nil {
		host = h
	}
	return []string{"admin." + host, "internal." + host, "localhost"}
}

// Run sends a real alternate-Host probe (GetWithHost) on the first
// endpoints. A diff vs baseline is a Low candidate; a no-diff result
// is recorded as a skip note (inconclusive for hosts the server may
// route identically), never as proof of clean.
//
// "localhost" is only probed when the target itself is loopback:
// the client guard (core doLimit) refuses a Host: localhost
// override for any other target, so probing it there used to emit
// one "probe failed for Host localhost" line per endpoint (plan/50
// — pure noise on kuashal.tech). It is skipped once, with a reason.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n := 0
	loopback := isLoopbackTarget(scope.Target)
	names := vhostNames(scope.Target)
	if !loopback {
		filtered := names[:0]
		for _, vh := range names {
			if vh != "localhost" {
				filtered = append(filtered, vh)
			}
		}
		names = filtered
		skips = append(skips, "virtual-hosts: Host localhost not probed — the client guard allows it only for loopback targets (target is "+scope.Target+")")
	}
	for _, ep := range spec.FirstEndpoints(inv, 3) {
		if !strings.EqualFold(ep.Method, "GET") {
			continue
		}
		baseline, err := c.Get(ep.URL)
		if err != nil || baseline == nil {
			skips = append(skips, "virtual-hosts: baseline fetch failed: "+ep.URL)
			continue
		}
		for _, vh := range names {
			probed, err := c.GetWithHost(ep.URL, vh)
			if err != nil || probed == nil {
				skips = append(skips, "virtual-hosts: probe failed for Host "+vh+": "+ep.URL+" ("+errString(err)+")")
				continue
			}
			if hit, why := vhostDiffers(baseline, probed); hit {
				n++
				out = append(out, spec.Cand(spec.IDFor("BC41", n), "bc_virtual-hosts",
					"Virtual host serves different content (candidate)", ep.URL,
					"Low", "Medium", "OWASP:2025 A01", "CWE-200",
					fmt.Sprintf("GET %s with Host: %s — %s. Baseline status %d, probed status %d. The Host header was really sent (GetWithHost); confirm the vhost is unintended before reporting.", ep.URL, vh, why, baseline.Status, probed.Status)))
			}
		}
	}
	if len(out) == 0 {
		skips = append(skips, "virtual-hosts: no Host-driven diff on probed endpoints (inconclusive for identically-routed hosts, not proof of clean)")
	}
	return out, skips
}

// Reconfirm re-sends the baseline + each alternate Host and reports
// whether any diff reproduces.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	baseline, err := c.Get(cd.URL)
	if err != nil || baseline == nil {
		return false, "re-probe request failed: " + errString(err)
	}
	for _, vh := range vhostNames(c.Scope.Target) {
		probed, err := c.GetWithHost(cd.URL, vh)
		if err != nil || probed == nil {
			continue
		}
		if hit, why := vhostDiffers(baseline, probed); hit {
			return true, "reproduced diff for Host " + vh + ": " + why
		}
	}
	return false, "no vhost diff on re-probe"
}

func errString(err error) string {
	if err == nil {
		return "empty response"
	}
	return err.Error()
}
