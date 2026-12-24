package spec

import (
	"net/url"
	"strings"

	"shikari/discovery"
)

// Batch12 shared probe-point selection (P141-P152). The old hunters
// took FirstEndpoints(inv, 8) regardless of relevance, so a relevant
// endpoint at position 9+ was silently starved, invented a query
// param when the inventory had none, and could pick a sensitive
// auth param (token/otp/code) as the probe point. OrderedPoints
// scans the WHOLE inventory, prefers relevant points, dedupes by
// URL+param, skips static/non-GET rows, and reports the eligible
// total so truncation is named in skips, never silent.

// Point is one probe point: an endpoint plus the param to probe
// (Param may be "" for header/path hunters like PSW05).
type Point struct {
	Endpoint  discovery.Endpoint
	Param     string
	Preferred bool
}

// EligibleGET reports whether an inventory row is a GET surface a
// probe hunter may request: not static, method GET or unset.
func EligibleGET(ep discovery.Endpoint) bool {
	if ep.URL == "" || ep.Kind == "static" {
		return false
	}
	m := strings.ToUpper(strings.TrimSpace(ep.Method))
	return m == "" || m == "GET"
}

// PickParam chooses a probe param: a preferred name first, else the
// first listed param. Sensitive auth params are never picked, and
// no param is invented when the inventory lists none.
func PickParam(ep discovery.Endpoint, preferred []string) (string, bool) {
	for _, want := range preferred {
		for _, p := range ep.Params {
			if strings.EqualFold(p, want) && !IsSensitiveAuthParam(p) {
				return p, true
			}
		}
	}
	for _, p := range ep.Params {
		if !IsSensitiveAuthParam(p) {
			return p, false
		}
	}
	return "", false
}

// OrderedPoints returns up to limit probe points, preferred points
// first (inventory order preserved inside each tier), plus the
// total eligible count for honest truncation skips. pick returns
// (param, preferred, ok) for an endpoint.
func OrderedPoints(inv discovery.Inventory, limit int, pick func(ep discovery.Endpoint) (string, bool, bool)) ([]Point, int) {
	var pref, rest []Point
	seen := map[string]bool{}
	eligible := 0
	for _, ep := range inv.Endpoints {
		if !EligibleGET(ep) {
			continue
		}
		param, preferred, ok := pick(ep)
		if !ok {
			continue
		}
		key := ep.URL + "|" + strings.ToLower(param)
		if seen[key] {
			continue
		}
		seen[key] = true
		eligible++
		pt := Point{Endpoint: ep, Param: param, Preferred: preferred}
		if preferred {
			pref = append(pref, pt)
		} else {
			rest = append(rest, pt)
		}
	}
	all := append(pref, rest...)
	if limit > 0 && len(all) > limit {
		all = all[:limit]
	}
	return all, eligible
}

// StripParam returns rawURL with only param removed (other query
// params a baseline may need are preserved).
func StripParam(rawURL, param string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return rawURL
	}
	q := u.Query()
	q.Del(param)
	u.RawQuery = q.Encode()
	return u.String()
}

// CandidateParam finds the query param whose value contains any
// needle (the probe marker/value a candidate URL carries).
func CandidateParam(rawURL string, needles ...string) string {
	u, err := url.Parse(rawURL)
	if err != nil {
		return ""
	}
	for k, vs := range u.Query() {
		for _, v := range vs {
			for _, n := range needles {
				if n != "" && strings.Contains(v, n) {
					return k
				}
			}
		}
	}
	return ""
}

// RobotsShape reports whether body looks like robots.txt content:
// a User-agent line plus at least one more directive. A lone
// "User-agent:" mention (docs/blog/SEO text) is not robots.txt.
func RobotsShape(body string) bool {
	if !strings.Contains(body, "User-agent:") {
		return false
	}
	for _, d := range []string{"Disallow:", "Allow:", "Sitemap:", "Crawl-delay:"} {
		if strings.Contains(body, d) {
			return true
		}
	}
	return false
}

// PathSegments splits a path into lowercase segments.
func PathSegments(path string) []string {
	return strings.FieldsFunc(strings.ToLower(path), func(r rune) bool {
		return r == '/' || r == '-' || r == '_' || r == '.'
	})
}

// HasSegment reports whether any path segment equals a wanted word
// (segment match, not substring: /managerial-blog is not /admin).
func HasSegment(path string, wants ...string) bool {
	for _, seg := range PathSegments(path) {
		for _, w := range wants {
			if seg == w {
				return true
			}
		}
	}
	return false
}
