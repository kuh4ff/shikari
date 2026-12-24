// Package dos implements BC13: denial of service (CWE-400).
// IDENTIFY ONLY, severity Info. NEVER a flood, never heavy
// traffic - ordinary GETs only.
//
// Batch13 (P162): relevant-first whole-inventory selection (was
// FirstEndpoints(3): homepage/static rows with no rate-limit
// headers minted an Info on nearly every site), error/redirect
// responses excluded from the missing count, candidate URL is
// the first actually-missing endpoint (was checked[0] even when
// it had headers), wider header variants, and honest wording:
// absent headers do NOT prove absent rate limiting (server-side
// limiting without headers is common), upload size limit is
// unknown, not "no signal anywhere".
package dos

import (
	"net/http"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

type Hunter struct{}

func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC13", Slug: "denial-of-service", Name: "Denial of Service",
		CWE: "CWE-400", Ceiling: "Low", Mode: "identify",
		Summary: "Identify only: missing rate-limit headers / unbounded-upload hints; never a flood.",
	}
}

func hasRateLimitHeaders(h http.Header) bool {
	for _, name := range []string{
		"X-RateLimit-Limit", "X-RateLimit-Remaining", "RateLimit",
		"RateLimit-Limit", "RateLimit-Remaining", "Retry-After",
		"X-Rate-Limit-Limit", "X-Rate-Limit-Remaining",
	} {
		if h.Get(name) != "" {
			return true
		}
	}
	return false
}

// relevantDoS: surfaces where limiting matters (auth/api/upload/
// search), preferred over homepage/static rows.
func relevantDoS(ep discovery.Endpoint) bool {
	return ep.Kind == "api" || spec.HasSegment(ep.Path,
		"api", "login", "signin", "auth", "upload", "search", "otp", "register", "password")
}

func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var pref, rest []discovery.Endpoint
	seen := map[string]bool{}
	for _, ep := range inv.Endpoints {
		if !spec.EligibleGET(ep) || seen[ep.URL] {
			continue
		}
		seen[ep.URL] = true
		if relevantDoS(ep) {
			pref = append(pref, ep)
		} else {
			rest = append(rest, ep)
		}
	}
	ordered := append(pref, rest...)
	if len(ordered) == 0 {
		return nil, []string{"denial-of-service: no-surface (no eligible GET endpoint in inventory)"}
	}
	const capReq = 8
	var checked, missing []string
	excluded := 0
	for _, ep := range ordered {
		if len(checked)+excluded >= capReq {
			break
		}
		res, err := c.GetNoRedirect(ep.URL)
		if err != nil || res == nil {
			excluded++
			continue
		}
		// 429 is limiting in action; 4xx/5xx/redirect shells say
		// nothing about limiting on the real surface.
		if res.Status == 429 {
			checked = append(checked, ep.URL)
			continue
		}
		if res.Status < 200 || res.Status >= 300 {
			excluded++
			continue
		}
		checked = append(checked, ep.URL)
		if !hasRateLimitHeaders(res.Headers) {
			missing = append(missing, ep.URL)
		}
	}
	if len(checked) == 0 {
		return nil, []string{"denial-of-service: no 2xx endpoint responses fetched (" + spec.Itoa(excluded) + " excluded) - identification skipped, not a clean verdict"}
	}
	if len(missing) == 0 {
		return nil, []string{"rate-limit headers present on all " + spec.Itoa(len(checked)) + " checked endpoints - no DoS identification note"}
	}
	upload := false
	for _, ep := range inv.Endpoints {
		if spec.HasSegment(ep.Path, "upload", "uploads") {
			upload = true
			break
		}
	}
	note := "no rate-limit headers observed on " + spec.Itoa(len(missing)) + "/" + spec.Itoa(len(checked)) + " checked endpoints"
	if upload {
		note += "; upload endpoint present in inventory (upload size limit unknown)"
	}
	return []core.Candidate{spec.Cand(spec.IDFor("BC13", 1), "bc_denial-of-service",
			"DoS surface (identify only): "+note, missing[0],
			"Info", "Low", "OWASP:2025 A04", "CWE-400",
			"identification only - no flood sent; "+note+"; absent headers do not prove absent server-side limiting; checked: "+strings.Join(checked, ", "))},
		[]string{"denial-of-service: checked " + spec.Itoa(len(checked)) + " endpoints (cap 8, relevant-first), " + spec.Itoa(excluded) + " excluded"}
}

func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	return false, "identification only \u2014 no re-probe"
}
