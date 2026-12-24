// Package infodisclosure implements PSW04: information disclosure
// via verbose errors / stack traces (PortSwigger: Information
// disclosure - error messages, debug data, stack traces). Benign
// GET only; no error-forcing payloads without approval (manual).
// It never requests backup files, .env or .git paths (BC26).
//
// Remaining-B: tiered signatures - strong (Traceback+File line,
// Java frames, goroutine/panic, SQLSTATE, Whoops, stack frames
// with paths) mint Medium; weak (stack trace / database error /
// on line) alone is an Info lead and needs a 500 status or a
// path/version co-signal for Low. Docs prose no longer flags
// Medium. Cap+dedup, state-changing-looking GETs skipped,
// homepage baseline kills site-wide footer text, proof claims a
// re-GET only because Run actually re-fetches to confirm
// persistence, CWE-209 (information exposure through an error
// message) instead of generic CWE-200.
package infodisclosure

import (
	"fmt"
	"net/url"
	"regexp"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for PSW04.
type Hunter struct{}

// Meta returns the PSW04 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "PSW04", Slug: "information-disclosure", Name: "Information Disclosure (Verbose Errors)",
		CWE: "CWE-209", Ceiling: "Medium", Mode: "probe",
		Summary: "GET inventory endpoints; tiered verbose-error signatures (strong=Medium, weak=Info/Low with co-signal).",
	}
}

var strongSignatures = []string{
	"traceback (most recent call last)",
	"uncaught exception",
	"fatal error:",
	"failed to open stream",
	"sqlstate",
	"whoops, looks like something went wrong",
	"goroutine ",
	"panic:",
	"django debug",
	"server error in '/' application",
	"warning: include",
	"warning: require",
	"/var/www/",
	`c:\inetpub\`,
}

var weakSignatures = []string{
	"stack trace",
	"database error",
	"sql syntax",
	"on line ",
}

// disclosureSignatures kept as the union for compatibility.
var disclosureSignatures = append(append([]string{}, strongSignatures...), weakSignatures...)

var javaFrameRe = regexp.MustCompile(`(?m)^\s*at\s+[\w.$]+\([\w.$]+\.java:\d+\)`)
var pathLineRe = regexp.MustCompile(`(?i)(/[a-z0-9_.-]+)+\.(php|py|rb|java|go|js|cs):\d+`)

// detectDisclosureTier returns (signature, tier) or ("","").
// Strong signatures and frame/path shapes are tier "strong";
// weak phrases are tier "weak".
func detectDisclosureTier(body, baseline string) (string, string) {
	l := strings.ToLower(body)
	lb := strings.ToLower(baseline)
	for _, sig := range strongSignatures {
		if strings.Contains(l, sig) && !strings.Contains(lb, sig) {
			// "panic:"/"goroutine " need a frame-ish co-signal so
			// prose about panics does not flag.
			if (sig == "panic:" || sig == "goroutine ") && !strings.Contains(l, ".go:") {
				continue
			}
			return sig, "strong"
		}
	}
	if javaFrameRe.MatchString(body) && !javaFrameRe.MatchString(baseline) {
		return "java stack frame", "strong"
	}
	if pathLineRe.MatchString(body) && !pathLineRe.MatchString(baseline) {
		return "source path:line", "strong"
	}
	for _, sig := range weakSignatures {
		if strings.Contains(l, sig) && !strings.Contains(lb, sig) {
			return sig, "weak"
		}
	}
	return "", ""
}

// detectDisclosure returns the matching signature, or "".
func detectDisclosure(body, baseline string) string {
	sig, _ := detectDisclosureTier(body, baseline)
	return sig
}

func stateChangingPath(path string) bool {
	return spec.HasSegment(path, "delete", "remove", "logout", "destroy", "drop", "reset", "approve", "reject", "cancel")
}

// Run GETs non-static inventory endpoints (cap 40, deduped) and
// scans bodies against a homepage baseline.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n, checked, eligible := 0, 0, 0
	seen := map[string]bool{}
	// Homepage baseline: site-wide footer/debug text present here
	// cannot flag every endpoint.
	baseline := ""
	for _, ep := range inv.Endpoints {
		if u, err := url.Parse(ep.URL); err == nil && u.Scheme != "" && u.Host != "" {
			if res, err := c.Get(u.Scheme + "://" + u.Host + "/"); err == nil && res != nil {
				baseline = res.Body
			}
			break
		}
	}
	for _, ep := range inv.Endpoints {
		if ep.Kind == "static" || stateChangingPath(ep.Path) {
			continue
		}
		u := spec.StripQueryFrag(ep.URL)
		if seen[u] {
			continue
		}
		seen[u] = true
		eligible++
		if checked >= 40 {
			continue
		}
		checked++
		res, err := c.Get(ep.URL)
		if err != nil || res == nil {
			continue
		}
		sig, tier := detectDisclosureTier(res.Body, baseline)
		if sig == "" {
			continue
		}
		// Confirm persistence with an actual re-GET (proof says so).
		again, err := c.Get(ep.URL)
		if err != nil || again == nil {
			continue
		}
		if sig2, _ := detectDisclosureTier(again.Body, baseline); sig2 == "" {
			continue
		}
		sev, conf := "Info", "Low"
		if tier == "strong" {
			sev, conf = "Medium", "Medium"
		} else if res.Status >= 500 {
			sev = "Low"
		}
		n++
		out = append(out, spec.Cand(spec.IDFor("PSW04", n), "psw_information-disclosure",
			"Verbose error disclosure ("+tier+"): "+sig, u,
			sev, conf, "A05:2021-Security Misconfiguration", "CWE-209",
			fmt.Sprintf("probe: GET %s status=%d; %s disclosure signature %q present, absent from homepage baseline, persisted on re-GET in Run; excerpt withheld (hash-only evidence discipline)", u, res.Status, tier, sig)))
	}
	if eligible > checked {
		skips = append(skips, spec.CapNote("psw04", eligible, checked))
	}
	if len(out) == 0 {
		skips = append(skips, "information-disclosure: no verbose-error signature in probed responses")
	}
	return out, skips
}

// Reconfirm re-GETs the candidate URL and re-runs the detector
// against measured baselines (fixwave Lane C B2): the homepage
// and a guaranteed-nonexistent calibration path on the same
// origin are the benign controls -- the signature must be
// absent from both (site-wide footer/debug text or a catch-all
// error shell is not an endpoint disclosure). Only a STRONG
// signature confirms; a weak phrase alone stays needs-review.
// Static assets never re-confirm (framework text in a shipped
// chunk is not a disclosure).
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	if strings.Contains(cd.URL, "/_next/static/") || strings.HasSuffix(cd.URL, ".js") || strings.HasSuffix(cd.URL, ".css") {
		return false, "static asset - framework text in a shipped chunk is not a server error disclosure"
	}
	res, err := c.Get(cd.URL)
	if err != nil || res == nil {
		return false, "re-probe request failed: " + errString(err)
	}
	sig, tier := detectDisclosureTier(res.Body, "")
	if sig == "" {
		return false, "no disclosure signature on re-probe"
	}
	if tier != "strong" {
		return false, "needs-review: weak disclosure signature \"" + sig + "\" only - weak phrase alone never confirms"
	}
	u, err := url.Parse(cd.URL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false, "needs-review: control unmeasured - candidate URL unparseable"
	}
	origin := u.Scheme + "://" + u.Host
	for _, ctrl := range []struct{ name, url string }{
		{"homepage", origin + "/"},
		{"calibration nonexistent path", origin + "/shikari-calibration-nonexistent-7x9"},
	} {
		if ctrl.url == cd.URL {
			continue
		}
		cres, err := c.Get(ctrl.url)
		if err != nil || cres == nil {
			return false, "needs-review: control unmeasured - " + ctrl.name + " baseline fetch failed"
		}
		if csig, _ := detectDisclosureTier(cres.Body, ""); csig != "" {
			return false, "needs-review: control failed - " + ctrl.name + " baseline also carries disclosure signature \"" + csig + "\" (site-wide/catch-all text)"
		}
	}
	return true, "reproduced: strong disclosure signature \"" + sig + "\" still present on re-probe; control: signature absent from homepage and calibration baselines on same origin"
}

func errString(err error) string {
	if err == nil {
		return "empty response"
	}
	return err.Error()
}
