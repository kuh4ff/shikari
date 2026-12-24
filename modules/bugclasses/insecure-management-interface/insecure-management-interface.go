// Package insecmgmt implements BC24: insecure management interface
// (CWE-749). Safe GET on management paths (/admin, /actuator,
// /manager) on every in-scope origin plus management paths the
// inventory already found. 200 without auth AND a management
// marker in the body = candidate; 401/403/404/redirect-to-login
// = not exposed. (.git/config belongs to BC26, not this module.)
//
// Batch14: was apex-only (first inventory host, which could be a
// referenced out-of-scope host) and only 3 root paths, so an
// exposed /actuator/env on a subdomain was starved; a fetch
// failure read as "no management interface exposed" (false
// clean); "admin dashboard" docs and a public health JSON minted
// Medium. Strong markers stay Medium, weak markers are Low, and
// all-fetch-failed is inconclusive, never clean.
package insecmgmt

import (
	"fmt"
	"net/url"
	"sort"
	"strconv"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for BC24.
type Hunter struct{}

// Meta returns the BC24 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC24", Slug: "insecure-management-interface", Name: "Insecure Management Interface",
		CWE: "CWE-749", Ceiling: "Medium", Mode: "probe",
		Summary: "Safe GET on /admin, /actuator, /manager; 200 without auth AND a management-interface marker in the body = candidate. A bare 200 (e.g. a public profile page) is not enough.",
	}
}

var mgmtPaths = []string{"/admin", "/actuator", "/manager"}

// Strong markers: a real management interface self-describing.
// Weak markers: a dashboard title or a health JSON, which can be
// public by design - Low, and the proof says so.
var strongMarkers = []string{
	"spring boot actuator",
	"tomcat web application manager",
	"tomcat manager application",
	"list applications",
	`"/actuator/health"`,
	`"/actuator/env"`,
	`"/actuator/metrics"`,
}
var weakMarkers = []string{
	"admin dashboard",
	`{"status":"up"`,
	`{"status": "up"`,
}

// looksLikeManagementInterface returns (matched, marker).
func looksLikeManagementInterface(body string) (bool, string) {
	ok, marker, _ := managementMarker(body)
	return ok, marker
}

func managementMarker(body string) (bool, string, bool) {
	l := strings.ToLower(body)
	for _, m := range strongMarkers {
		if strings.Contains(l, m) {
			return true, m, true
		}
	}
	if strings.Contains(l, `"_links"`) && strings.Contains(l, "actuator") {
		return true, `"_links" + actuator`, true
	}
	for _, m := range weakMarkers {
		if strings.Contains(l, m) {
			return true, m, false
		}
	}
	return false, "", false
}

// looksLikeLoginPage: a password form is a login wall whatever
// its title says. "Sign in" link text alone is not: a real admin
// dashboard carries a sign-in/out link too.
func looksLikeLoginPage(body string) bool {
	l := strings.ToLower(body)
	if strings.Contains(l, "password") && strings.Contains(l, "<form") {
		return true
	}
	return strings.Contains(l, "sign in") || strings.Contains(l, "log in")
}

func hasPasswordForm(body string) bool {
	l := strings.ToLower(body)
	return strings.Contains(l, "<form") && (strings.Contains(l, `type="password"`) || strings.Contains(l, "type='password'") || strings.Contains(l, "type=password"))
}

// probeURLs builds the deduped, capped URL set: management paths
// on each in-scope origin (cap 5 origins) plus inventory rows
// whose path is management-shaped. Out-of-scope referenced hosts
// are never probed.
func probeURLs(inv discovery.Inventory, scope *core.Scope) ([]string, int) {
	origins := map[string]bool{}
	var originList []string
	addOrigin := func(raw string) {
		u, err := url.Parse(raw)
		if err != nil || u.Scheme == "" || u.Host == "" {
			return
		}
		if !scope.HostAllowed(u.Hostname()) {
			return
		}
		origin := u.Scheme + "://" + u.Host
		if !origins[origin] {
			origins[origin] = true
			originList = append(originList, origin)
		}
	}
	if scope != nil && scope.Target != "" {
		addOrigin(spec.BaseURL(scope))
	}
	for _, ep := range inv.Endpoints {
		addOrigin(ep.URL)
	}
	sort.Strings(originList)
	seen := map[string]bool{}
	var urls []string
	total := 0
	add := func(u string) {
		u = spec.StripQueryFrag(u)
		if seen[strings.ToLower(u)] {
			return
		}
		seen[strings.ToLower(u)] = true
		total++
		if len(urls) < 15 {
			urls = append(urls, u)
		}
	}
	for i, origin := range originList {
		if i >= 5 {
			break
		}
		for _, p := range mgmtPaths {
			add(origin + p)
		}
	}
	for _, ep := range inv.Endpoints {
		if ep.Kind == "static" {
			continue
		}
		if spec.HasSegment(ep.Path, "admin", "actuator", "manager", "console", "management") {
			if scope != nil {
				if u, err := url.Parse(ep.URL); err == nil && u.Hostname() != "" && !scope.HostAllowed(u.Hostname()) {
					continue
				}
			}
			add(ep.URL)
		}
	}
	return urls, total
}

// checkPath GETs one management URL (no redirect following, so a
// 302 to /login is visible as auth, not a 200). One manual hop is
// followed only to the trailing-slash variant of the same path.
func checkPath(c *core.Client, u string) (exposed bool, status int, body string, marker string, strong bool) {
	res, err := c.GetNoRedirect(u)
	if err != nil || res == nil {
		return false, 0, "", "", false
	}
	if res.Status >= 300 && res.Status < 400 {
		loc := res.Headers.Get("Location")
		if lu, err := url.Parse(loc); err == nil {
			pu, _ := url.Parse(u)
			if pu != nil && (lu.Path == pu.Path+"/" || lu.Path == pu.Path) && (lu.Host == "" || lu.Host == pu.Host) {
				next := pu.Scheme + "://" + pu.Host + lu.Path
				if r2, err := c.GetNoRedirect(next); err == nil && r2 != nil {
					res = r2
				}
			}
		}
	}
	if res.Status != 200 {
		return false, res.Status, res.Body, "", false
	}
	if hasPasswordForm(res.Body) {
		return false, res.Status, res.Body, "", false
	}
	if ok, m, st := managementMarker(res.Body); ok {
		if !st && looksLikeLoginPage(res.Body) {
			return false, res.Status, res.Body, "", false
		}
		return true, res.Status, res.Body, m, st
	}
	return false, res.Status, res.Body, "", false
}

// Run probes the management URLs.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	urls, total := probeURLs(inv, scope)
	var out []core.Candidate
	var skips []string
	n, fetched, failed := 0, 0, 0
	for _, u := range urls {
		exposed, status, _, marker, strong := checkPath(c, u)
		if status == 0 {
			failed++
			continue
		}
		fetched++
		if exposed {
			n++
			sev, conf := "Low", "Low"
			note := "weak marker only - a dashboard title/health JSON can be public by design; confirm the interface is administrative and unauthenticated before reporting"
			if strong {
				sev, conf = "Medium", "Medium"
				note = "strong management marker; confirm what the interface exposes (env/metrics/actions) before reporting - presence alone is not end-to-end impact"
			}
			out = append(out, spec.Cand(spec.IDFor("BC24", n), "bc_insecure-management-interface",
				"Management interface exposed without auth ("+u+")", u,
				sev, conf, "OWASP:2025 A01", "CWE-749",
				"probe: GET "+u+" returned 200 without auth, body carries management marker "+strconv.Quote(marker)+"; "+note))
		} else if status == 200 {
			skips = append(skips, u+" returned 200 but no management-interface marker in body - not flagged")
		}
	}
	if total > len(urls) {
		skips = append(skips, fmt.Sprintf("insecure-management-interface: %d management URLs, probes capped at %d", total, len(urls)))
	}
	if len(out) == 0 {
		if fetched == 0 {
			skips = append(skips, fmt.Sprintf("insecure-management-interface: inconclusive - all %d management probes failed to fetch, exposure unmeasured (not clean)", failed))
		} else {
			skips = append(skips, "no management interface exposed without auth on probed URLs")
		}
	}
	return out, skips
}

// calibrationOK measures the benign control for BC24 (fixwave
// Lane C B2): a guaranteed-nonexistent path on the same origin
// must NOT return 200 with a management marker. A catch-all /
// SPA shell carrying the marker site-wide makes the exposure
// signal meaningless. Returns (measured, clean).
func calibrationOK(c *core.Client, rawURL string) (bool, bool) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false, false
	}
	res, err := c.GetNoRedirect(u.Scheme + "://" + u.Host + "/shikari-calibration-nonexistent-7x9")
	if err != nil || res == nil {
		return false, false
	}
	if res.Status == 200 {
		if ok, _ := looksLikeManagementInterface(res.Body); ok {
			return true, false
		}
	}
	return true, true
}

// Reconfirm re-GETs the URL and checks the same status + marker,
// with the calibration control measured.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	exposed, status, _, marker, _ := checkPath(c, cd.URL)
	if exposed {
		measured, clean := calibrationOK(c, cd.URL)
		if !measured {
			return false, "needs-review: control unmeasured - calibration path fetch failed on same origin"
		}
		if !clean {
			return false, "needs-review: control failed - calibration nonexistent path also returns 200 with a management marker (catch-all host)"
		}
		return true, "reproduced: " + cd.URL + " still returns 200 without auth, marker " + strconv.Quote(marker) + "; control: calibration nonexistent path on same origin carries no management marker"
	}
	if status == 0 {
		return false, "inconclusive on re-probe: " + cd.URL + " (fetch failed)"
	}
	return false, fmt.Sprintf("no longer exposed on re-probe: %s returned %d without a management-interface marker", cd.URL, status)
}
