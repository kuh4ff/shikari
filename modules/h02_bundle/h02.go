// Package h02_bundle implements H02 Bundle Miner Pro as a hunter
// (see plan/04-TEST-ENGINE.md and plan/13-WAVE2-PLAN.md).
// It takes the deep-JS inventory slice - endpoints found only via
// JS chunks / katana, never via crawl - and GETs each as guest.
// A 200 on a JS-only endpoint is a candidate (hidden endpoint,
// live, unauthenticated). JS extraction itself lives in
// discovery.ExtractJSAPIs; this hunter only probes what discovery
// already found.
//
// Batch14: the old probe GET every js-chunk/katana row uncapped
// and undeduped (static assets, POST routes, and duplicates
// included), minted IDs with gaps, and flagged SPA catch-all
// shells and login pages answering 200 for any path. Now: dedup,
// static/non-GET skipped, capped at 60 with API-shaped paths
// first, a per-origin catch-all baseline control, login-shell
// and empty-body rejection, and sensitive query values withheld
// from the candidate URL.
package h02_bundle

import (
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"net/url"
	"sort"
	"strings"

	"shikari/core"
	"shikari/discovery"
)

const h02ProbeCap = 60

func bodyHash(body string) string {
	sum := sha256.Sum256([]byte(body))
	return hex.EncodeToString(sum[:8])
}

// looksLikeHTMLDocument reports an HTML page (SPA shell)
// rather than API data. next5: 0.156 needs-review 5/5 were
// h02 /api/* guest-200 rows, 4 at the 64KiB body cap - the
// SPA shell answering for API paths, catch-all baseline hash
// differed so it passed. An API-shaped path returning an
// HTML document is shell behaviour, not hidden data.
func looksLikeHTMLDocument(contentType, body string) bool {
	if strings.Contains(strings.ToLower(contentType), "text/html") {
		return true
	}
	b := strings.TrimSpace(strings.ToLower(body))
	if len(b) > 512 {
		b = b[:512]
	}
	return strings.HasPrefix(b, "<!doctype html") || strings.HasPrefix(b, "<html")
}

func looksLikeLoginShell(body string) bool {
	l := strings.ToLower(body)
	return strings.Contains(l, "<form") &&
		(strings.Contains(l, `type="password"`) || strings.Contains(l, "type='password'"))
}

// redactSensitiveQuery withholds token/code/secret query values
// from evidence URLs; the path identity stays.
func redactSensitiveQuery(raw string) string {
	u, err := url.Parse(raw)
	if err != nil {
		return raw
	}
	q := u.Query()
	for k := range q {
		lk := strings.ToLower(k)
		if strings.Contains(lk, "token") || strings.Contains(lk, "secret") ||
			strings.Contains(lk, "code") || strings.Contains(lk, "key") ||
			strings.Contains(lk, "password") || strings.Contains(lk, "otp") {
			q.Set(k, "withheld")
		}
	}
	u.RawQuery = q.Encode()
	u.Fragment = ""
	return u.String()
}

// HiddenEndpointProbe probes JS-only endpoints as guest.
func HiddenEndpointProbe(c *core.Client, inv discovery.Inventory) []core.Candidate {
	type point struct {
		ep       discovery.Endpoint
		priority int
	}
	seen := map[string]bool{}
	var points []point
	for _, ep := range inv.Endpoints {
		if ep.Source != "js-chunk" && ep.Source != "katana" {
			continue
		}
		if ep.Kind == "static" || discovery.IsStaticAsset(ep.Path) {
			continue
		}
		if m := strings.ToUpper(strings.TrimSpace(ep.Method)); m != "" && m != "GET" {
			continue
		}
		key := strings.ToLower(ep.URL)
		if ep.URL == "" || seen[key] {
			continue
		}
		seen[key] = true
		prio := 1
		lp := strings.ToLower(ep.Path)
		for _, seg := range []string{"/api/", "/admin", "/internal", "/private", "/debug", "/graphql", "/account", "/settings", "/dashboard", "/billing", "/users/", "/user/"} {
			if strings.Contains(lp, seg) {
				prio = 0
				break
			}
		}
		points = append(points, point{ep: ep, priority: prio})
	}
	sort.SliceStable(points, func(i, j int) bool { return points[i].priority < points[j].priority })
	if len(points) > h02ProbeCap {
		points = points[:h02ProbeCap]
	}
	// Per-origin catch-all baseline: an SPA shell answering 200
	// with the same body for a nonexistent path proves nothing
	// about a hidden endpoint answering the same shell.
	catchAll := map[string]string{}
	baselineFor := func(raw string) string {
		u, err := url.Parse(raw)
		if err != nil || u.Host == "" {
			return ""
		}
		origin := u.Scheme + "://" + u.Host
		if h, ok := catchAll[origin]; ok {
			return h
		}
		h := ""
		if res, err := c.Get(origin + "/shikari-nonexistent-7x9q"); err == nil && res != nil && res.Status == 200 {
			h = bodyHash(res.Body)
		}
		catchAll[origin] = h
		return h
	}
	var out []core.Candidate
	n := 0
	for _, pt := range points {
		ep := pt.ep
		res, err := c.Get(ep.URL)
		if err != nil || res == nil || res.Status != 200 || core.IsBlocked(res) {
			continue
		}
		if res.BodyLength < 2 || looksLikeLoginShell(res.Body) {
			continue
		}
		ct := ""
		if res.Headers != nil {
			ct = res.Headers.Get("Content-Type")
		}
		if pt.priority == 0 && looksLikeHTMLDocument(ct, res.Body) {
			continue
		}
		if h := baselineFor(ep.URL); h != "" && h == bodyHash(res.Body) {
			continue
		}
		n++
		// next2 triage: guest 200 on a public-content path
		// (blog/images/landing/invite-accept) is public by
		// design, not a hidden-endpoint lead. 0.148: 11 such
		// rows parked needs-review. Sensitive segments keep
		// Low candidate grade; the rest are Info advisory.
		sev := "Info"
		if pt.priority == 0 {
			sev = "Low"
		}
		out = append(out, core.Candidate{
			ID:         fmt.Sprintf("EV-H02-%03d", n),
			Module:     "h02_bundle",
			Title:      "Hidden endpoint (JS-only) returns 200 unauthenticated (candidate)",
			URL:        redactSensitiveQuery(ep.URL),
			Severity:   sev,
			Confidence: "Low",
			OWASP:      "OWASP:2025 A01",
			CWE:        "CWE-862",
			Proof: fmt.Sprintf("GET %s as guest -> HTTP 200, %d bytes, content-type %q. "+
				"Endpoint was found only via %s, never via crawl; catch-all baseline, login-shell and HTML-shell controls passed. "+
				"Requires validation: is the data sensitive, or public by design?",
				redactSensitiveQuery(ep.URL), res.BodyLength, ct, ep.Source),
		})
	}
	return out
}
