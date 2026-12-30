// Package insecsrcmgmt implements BC26: insecure source code
// management (CWE-538). Safe GET for exposed .git/HEAD, .git/config,
// .svn/entries, .env, and backup files (*.bak, *.old) derived from
// inventoried paths. 200 + shape-anchored content = candidate.
//
// Remaining-B deep fix: markers are anchored/shape-based (the old
// unanchored substrings fired on "dir" inside "redirect" and any
// "ref:" in prose); .env needs >=2 KEY=value lines and only key
// NAMES+count are recorded (never values); a random-path soft-404
// baseline per host kills catch-all FPs; fetches do not follow
// redirects; coverage is per in-scope host (cap 3) plus backup
// variants of the top inventoried file paths; severity is tiered
// (.env with secret-shaped keys / .git = High, config/backup
// source = Medium, svn = Low) instead of flat Medium.
package insecsrcmgmt

import (
	"fmt"
	"net/url"
	"regexp"
	"sort"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for BC26.
type Hunter struct{}

// Meta returns the BC26 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC26", Slug: "insecure-source-code-management", Name: "Insecure Source Code Management",
		CWE: "CWE-538", Ceiling: "High", Mode: "probe",
		Summary: "Safe GET for exposed .git/.svn/.env/backup files; shape-anchored markers, soft-404 baseline, tiered severity.",
	}
}

var (
	gitHeadRe   = regexp.MustCompile(`(?m)^(ref:\s*refs/|[0-9a-f]{40}\s*$)`)
	gitCfgRe    = regexp.MustCompile(`(?m)^\s*(#.*)?\n?\s*\[core\]`)
	envLineRe   = regexp.MustCompile(`(?m)^[A-Za-z_][A-Za-z0-9_]*\s*=`)
	envKeyRe    = regexp.MustCompile(`(?m)^([A-Za-z_][A-Za-z0-9_]*)\s*=`)
	secretKeyRe = regexp.MustCompile(`(?i)(secret|password|passwd|token|api[_-]?key|private|credential|aws_|db_pass)`)
)

// envKeys returns key NAMES only (values never recorded).
func envKeys(body string) []string {
	var keys []string
	for _, m := range envKeyRe.FindAllStringSubmatch(body, -1) {
		keys = append(keys, m[1])
	}
	return keys
}

// markerFor reports whether body has the anchored shape for path.
func markerFor(path, body string) bool {
	switch {
	case strings.HasSuffix(path, ".git/HEAD"):
		return gitHeadRe.MatchString(body)
	case strings.HasSuffix(path, ".git/config"):
		return gitCfgRe.MatchString(body) || strings.HasPrefix(strings.TrimSpace(body), "[core]")
	case strings.HasSuffix(path, ".svn/entries"):
		// entries format: numeric version line + dir/file lines.
		lines := strings.Split(strings.TrimSpace(body), "\n")
		if len(lines) < 2 {
			return false
		}
		first := strings.TrimSpace(lines[0])
		numeric := first != ""
		for _, r := range first {
			if r < '0' || r > '9' {
				numeric = false
			}
		}
		if !numeric {
			return false
		}
		for _, l := range lines[1:] {
			l = strings.TrimSpace(l)
			if l == "dir" || l == "file" {
				return true
			}
		}
		return false
	case strings.HasSuffix(path, ".env"):
		return len(envLineRe.FindAllString(body, -1)) >= 2
	case strings.HasSuffix(path, ".bak"), strings.HasSuffix(path, ".old"):
		// A backup must not just be the site's HTML shell / 404 page.
		return len(strings.TrimSpace(body)) > 0 && !strings.Contains(strings.ToLower(body), "<html")
	}
	return false
}

// severityFor tiers exposure by what actually leaked.
func severityFor(path, body string) string {
	switch {
	case strings.HasSuffix(path, ".env"):
		for _, k := range envKeys(body) {
			if secretKeyRe.MatchString(k) {
				return "High"
			}
		}
		return "Medium"
	case strings.HasSuffix(path, ".git/HEAD"):
		return "High" // full repo reconstruction surface
	case strings.HasSuffix(path, ".svn/entries"):
		return "Low"
	default:
		return "Medium"
	}
}

// hostsFromInv returns distinct in-scope scheme://host bases
// (cap 4, seed origin first). NEXT137: sorted cap 3 ne main
// twin base ko kaat diya jab inventory me alag-service roots
// (CMS/Next/IIS ports) badhe -- .git seed kabhi probe hi nahi
// hua. Seed origin asal target hai, wo kabhi cap se bahar
// nahi jayega; baki sorted distinct service roots.
func hostsFromInv(inv discovery.Inventory, scope *core.Scope) []string {
	seen := map[string]bool{}
	var out []string
	for _, ep := range inv.Endpoints {
		u, err := url.Parse(ep.URL)
		if err != nil || u.Scheme == "" || u.Host == "" {
			continue
		}
		if !scope.HostAllowed(u.Hostname()) {
			continue
		}
		base := u.Scheme + "://" + u.Host
		if !seen[base] {
			seen[base] = true
			out = append(out, base)
		}
	}
	sort.Strings(out)
	if scope != nil && scope.SeedOrigin != "" {
		for i, b := range out {
			if b == strings.TrimSuffix(scope.SeedOrigin, "/") && i > 0 {
				out = append([]string{b}, append(out[:i], out[i+1:]...)...)
				break
			}
		}
	}
	if len(out) > 4 {
		out = out[:4]
	}
	if len(out) == 0 && scope != nil && scope.Target != "" {
		out = append(out, spec.BaseURL(scope))
	}
	return out
}

// probeTargets builds the fixed list plus backup variants of the
// top inventoried file paths (cap 3 files).
func probeTargets(inv discovery.Inventory) []string {
	targets := []string{"/.git/HEAD", "/.git/config", "/.svn/entries", "/.env"}
	seen := map[string]bool{}
	files := 0
	for _, ep := range inv.Endpoints {
		p := ep.Path
		if files >= 3 {
			break
		}
		if strings.Contains(p, ".") && !strings.HasSuffix(p, "/") && !strings.Contains(p, "?") && !seen[p] {
			seen[p] = true
			files++
			targets = append(targets, p+".bak", p+".old")
		}
	}
	return targets
}

// fetchOne GETs without following redirects; a redirect to a login
// or home page is not exposure.
func fetchOne(c *core.Client, u string) (string, bool) {
	res, err := c.GetNoRedirect(u)
	if err != nil || res == nil || res.Status != 200 {
		return "", false
	}
	return res.Body, true
}

func checkOne(c *core.Client, u string) bool {
	body, ok := fetchOne(c, u)
	return ok && markerFor(u, body)
}

// Run probes the exposure paths per host with a soft-404 baseline.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n := 0
	targets := probeTargets(inv)
	for _, base := range hostsFromInv(inv, scope) {
		// Random-path baseline: if a nonsense path also answers
		// 200 with a marker-shaped body, the host is a catch-all
		// and every hit on it is suspect.
		catchAll := false
		if body, ok := fetchOne(c, base+"/shikari-nonexistent-"+spec.UniqueMarker()); ok {
			catchAll = markerFor("/.git/HEAD", body) || markerFor("/.env", body)
		}
		for _, p := range targets {
			u := base + p
			body, ok := fetchOne(c, u)
			if !ok || !markerFor(p, body) {
				continue
			}
			if catchAll {
				skips = append(skips, "bc26: "+u+" marker-shaped but host is a catch-all (random path also marker-shaped) - not minted")
				continue
			}
			n++
			proof := "probe: GET " + u + " returned 200 with the anchored content shape for " + p + "; random-path baseline on this host is not marker-shaped"
			if strings.HasSuffix(p, ".env") {
				keys := envKeys(body)
				proof += fmt.Sprintf("; %d KEY=value lines, key names only: %s (values never recorded)", len(keys), strings.Join(keys, ","))
			}
			out = append(out, spec.Cand(spec.IDFor("BC26", n), "bc_insecure-source-code-management",
				"Exposed source/config file ("+p+")", u,
				severityFor(p, body), "High", "OWASP:2025 A01", "CWE-538", proof))
		}
	}
	if len(out) == 0 {
		skips = append(skips, "no exposed .git/.svn/.env/backup files found")
	}
	return out, skips
}

// calibrationOK measures the benign control for BC26 (fixwave
// Lane C B2): a guaranteed-nonexistent path on the same origin
// must NOT return 200 with a marker-shaped body. A catch-all /
// SPA shell that answers every path marker-shaped makes the
// exposure signal meaningless. Returns (measured, clean).
func calibrationOK(c *core.Client, rawURL string) (bool, bool) {
	u, err := url.Parse(rawURL)
	if err != nil || u.Scheme == "" || u.Host == "" {
		return false, false
	}
	res, err := c.GetNoRedirect(u.Scheme + "://" + u.Host + "/shikari-calibration-nonexistent-7x9")
	if err != nil || res == nil {
		return false, false
	}
	if res.Status == 200 && (markerFor("/.git/HEAD", res.Body) || markerFor("/.env", res.Body) || markerFor("/.git/config", res.Body)) {
		return true, false
	}
	return true, true
}

// Reconfirm re-GETs the path and checks the same anchored shape,
// with the calibration control measured. For .env the shape
// check only counts lines; values are never stored or compared.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	if !checkOne(c, cd.URL) {
		return false, "no longer exposed on re-probe: " + cd.URL
	}
	measured, clean := calibrationOK(c, cd.URL)
	if !measured {
		return false, "needs-review: control unmeasured - calibration path fetch failed on same origin"
	}
	if !clean {
		return false, "needs-review: control failed - calibration nonexistent path also returns 200 marker-shaped (catch-all host)"
	}
	return true, "reproduced: " + cd.URL + " still returns 200 with the anchored content shape; control: calibration nonexistent path on same origin is not marker-shaped"
}
