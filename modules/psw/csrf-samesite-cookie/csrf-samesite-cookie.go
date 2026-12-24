// Package samesite implements PSW07: CSRF - missing SameSite on
// session cookies (PortSwigger: CSRF / Bypassing SameSite cookie
// restrictions). This hunter GETs inventory endpoints (auth/API
// shaped first) and inspects Set-Cookie headers: a session cookie
// with no SameSite attribute, or SameSite=None, is a candidate.
// It reads headers only and never submits a form.
//
// Batch14: FirstEndpoints(5) starved the cookie-setting row;
// only the first missing cookie per response was reported;
// session-name matching was substring ("author_prefs", "inside"
// fired, the anti-CSRF cookie counted as the session); a cookie
// VALUE containing "samesite=" suppressed the check; SameSite=None
// (explicitly cross-site) was missed; redirects were followed so
// Set-Cookie on a 302 was lost; and the proof claimed a
// cross-site request "would carry it" although a missing
// SameSite defaults to Lax in modern browsers. All fixed; the
// wording is honest about Lax-by-default.
package samesite

import (
	"fmt"
	"net/url"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for PSW07.
type Hunter struct{}

// Meta returns the PSW07 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "PSW07", Slug: "csrf-samesite-cookie", Name: "CSRF (Session Cookie Without SameSite)",
		CWE: "CWE-352", Ceiling: "Low", Mode: "probe",
		Summary: "Session cookie set without a SameSite attribute; the cookie can ride a cross-site request.",
	}
}

// cookieFinding is one session cookie with a SameSite problem.
type cookieFinding struct {
	Name string
	Kind string // "missing" | "none"
}

// detectSameSiteIssues returns every session cookie in the header
// set whose SameSite is missing or None. Attributes are parsed;
// values never count as attributes.
func detectSameSiteIssues(setCookies []string) []cookieFinding {
	var out []cookieFinding
	seen := map[string]bool{}
	for _, sc := range setCookies {
		name, attrs := spec.ParseSetCookie(sc)
		if name == "" || !spec.SessionCookieName(name) {
			continue
		}
		kind := ""
		if v, ok := attrs["samesite"]; !ok {
			kind = "missing"
		} else if strings.EqualFold(v, "none") {
			kind = "none"
		}
		if kind == "" {
			continue
		}
		key := strings.ToLower(name) + "|" + kind
		if seen[key] {
			continue
		}
		seen[key] = true
		out = append(out, cookieFinding{Name: name, Kind: kind})
	}
	return out
}

// detectMissingSameSite kept for the pure unit test: first
// missing-SameSite session cookie name, else "".
func detectMissingSameSite(setCookies []string) string {
	for _, f := range detectSameSiteIssues(setCookies) {
		if f.Kind == "missing" {
			return f.Name
		}
	}
	return ""
}

// Run GETs relevant inventory endpoints and checks Set-Cookie.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	points, total := spec.OrderedPoints(inv, 12, func(ep discovery.Endpoint) (string, bool, bool) {
		relevant := spec.HasSegment(ep.Path, "login", "signin", "auth", "api", "token", "session", "account")
		return "", relevant, true
	})
	if len(points) == 0 {
		return nil, []string{"csrf-samesite-cookie: no GET endpoint in inventory (no-surface) - skipped"}
	}
	var out []core.Candidate
	var skips []string
	seen := map[string]bool{}
	n, fetched, failed := 0, 0, 0
	for _, pt := range points {
		ep := pt.Endpoint
		if scope != nil {
			if u, err := url.Parse(ep.URL); err == nil && u.Hostname() != "" && !scope.HostAllowed(u.Hostname()) {
				continue
			}
		}
		res, err := c.GetNoRedirect(ep.URL)
		if err != nil || res == nil {
			failed++
			continue
		}
		fetched++
		host := ""
		if u, err := url.Parse(ep.URL); err == nil {
			host = u.Hostname()
		}
		for _, f := range detectSameSiteIssues(res.Headers.Values("Set-Cookie")) {
			key := strings.ToLower(host + "|" + f.Name + "|" + f.Kind)
			if seen[key] || len(out) >= 10 {
				continue
			}
			seen[key] = true
			n++
			if f.Kind == "none" {
				out = append(out, spec.Cand(spec.IDFor("PSW07", n), "psw_csrf-samesite-cookie",
					"Session cookie with SameSite=None: "+f.Name, spec.StripQueryFrag(ep.URL),
					"Low", "Medium", "A01:2021-Broken Access Control", "CWE-352",
					"probe: GET "+spec.StripQueryFrag(ep.URL)+"; Set-Cookie "+f.Name+" carries SameSite=None (value withheld) - the cookie is explicitly sent cross-site, so CSRF defence rests entirely on tokens/Origin checks"))
			} else {
				out = append(out, spec.Cand(spec.IDFor("PSW07", n), "psw_csrf-samesite-cookie",
					"Session cookie without SameSite: "+f.Name, spec.StripQueryFrag(ep.URL),
					"Low", "Low", "A01:2021-Broken Access Control", "CWE-352",
					"probe: GET "+spec.StripQueryFrag(ep.URL)+"; Set-Cookie "+f.Name+" has no SameSite attribute (value withheld). Modern browsers default a missing SameSite to Lax, so this is defence-in-depth unless a cross-site flow (older browser, Lax-Allow-Unsafe window, top-level GET action) is shown"))
			}
		}
	}
	if total > len(points) {
		skips = append(skips, fmt.Sprintf("csrf-samesite-cookie: %d GET endpoints in inventory, %d probed (auth/API-shaped first)", total, len(points)))
	}
	if len(out) == 0 {
		if fetched == 0 {
			skips = append(skips, fmt.Sprintf("csrf-samesite-cookie: inconclusive - all %d probes failed to fetch (not clean)", failed))
		} else {
			skips = append(skips, "csrf-samesite-cookie: no session cookie without SameSite (or with SameSite=None) on probed endpoints")
		}
	}
	return out, skips
}

// sameSiteControlOK measures the benign control for PSW07
// (fixwave Lane C B2): control cookies that must NOT fire the
// detector -- a session cookie with SameSite=Lax, one with
// SameSite=Strict, a non-session analytics cookie with no
// SameSite, and a session cookie whose VALUE contains
// "samesite=" while the attribute is Lax -- are run through the
// same detector. Any control firing means the detector cannot
// discriminate and the candidate must not confirm.
func sameSiteControlOK() bool {
	controls := []string{
		"session=control; Path=/; SameSite=Lax; HttpOnly",
		"auth_token=control; Path=/; SameSite=Strict; HttpOnly",
		"_ga=control; Path=/",
		"session=samesite=none; Path=/; SameSite=Lax",
	}
	return len(detectSameSiteIssues(controls)) == 0
}

// Reconfirm re-GETs the candidate URL and re-checks the SAME
// cookie named in the title, with the benign control measured.
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	if !sameSiteControlOK() {
		return false, "needs-review: control failed - SameSite=Lax/Strict or non-session control cookie fired the detector"
	}
	res, err := c.GetNoRedirect(cd.URL)
	if err != nil || res == nil {
		return false, "re-probe request failed: " + errString(err)
	}
	want := ""
	if i := strings.LastIndex(cd.Title, ": "); i >= 0 {
		want = strings.TrimSpace(cd.Title[i+2:])
	}
	for _, f := range detectSameSiteIssues(res.Headers.Values("Set-Cookie")) {
		if want == "" || strings.EqualFold(f.Name, want) {
			return true, "reproduced: session cookie " + f.Name + " still has SameSite " + f.Kind + " on re-probe; control: SameSite=Lax/Strict + non-session control cookies did not fire the detector"
		}
	}
	return false, "no session cookie SameSite issue on re-probe"
}

func errString(err error) string {
	if err == nil {
		return "empty response"
	}
	return core.Redact(err.Error())
}
