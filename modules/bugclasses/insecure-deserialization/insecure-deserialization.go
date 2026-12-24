// Package insecuredeser implements BC23: insecure deserialization
// (CWE-502). IDENTIFY ONLY, severity Info. Gadget chains are never
// sent and no serialized payload is ever crafted.
//
// Batch13 (P158): whole-inventory scan (was FirstEndpoints(5),
// and JS/CSS rows consumed the budget so 0 responses scanned
// still reported "no markers" = false clean); strong markers
// only (__proto__ is prototype pollution, not deserialization;
// java.io.Serializable in a doc/stack-trace minted Info noise);
// PHP shape generalised beyond O:8:"stdClass"; pickle base64
// added; inventory URL param values scanned with no request
// (brains promise params/cookies/bodies; only bodies+cookies
// were scanned); tier in proof (cookie/param > body mention);
// dedup + scanned-count skip.
package insecuredeser

import (
	"net/http"
	"net/url"
	"regexp"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

type Hunter struct{}

func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "BC23", Slug: "insecure-deserialization", Name: "Insecure Deserialization",
		CWE: "CWE-502", Ceiling: "Medium", Mode: "identify",
		Summary: "Identify only: serialized-object markers in params/cookies/bodies; never sends gadget chains.",
	}
}

var phpSerializedRe = regexp.MustCompile(`O:\d+:"[A-Za-z0-9_\\]+":\d+:\{`)

// strongMarkers: shapes that indicate an actual serialized blob,
// not a word mention. rO0AB needs base64 continuation so a doc
// sentence "rO0AB is the java magic" does not mint.
func strongMarkers(hay string) []string {
	var out []string
	add := func(name string, hit bool) {
		if hit {
			out = append(out, name)
		}
	}
	javaB64 := false
	for i := 0; i+12 <= len(hay); i++ {
		if hay[i:i+5] == "rO0AB" {
			rest := hay[i+5:]
			n := 0
			for n < len(rest) && n < 20 && isB64(rest[n]) {
				n++
			}
			if n >= 7 {
				javaB64 = true
				break
			}
		}
	}
	add("java-serialized-base64", javaB64)
	add("java-serialized-hex", strings.Contains(hay, "ACED0005"))
	add("python-pickle-reduce", strings.Contains(hay, "__reduce__"))
	add("python-pickle-setstate", strings.Contains(hay, "__setstate__"))
	add("python-pickle-base64", strings.Contains(hay, "gASV"))
	add("php-serialized", phpSerializedRe.MatchString(hay))
	return out
}

func isB64(b byte) bool {
	return b >= 'A' && b <= 'Z' || b >= 'a' && b <= 'z' || b >= '0' && b <= '9' || b == '+' || b == '/' || b == '='
}

type markerHit struct{ name, tier string }

// findMarkersTier returns marker+tier: a Set-Cookie blob is a
// stronger surface than a body mention.
func findMarkersTier(body string, h http.Header) []markerHit {
	seen := map[string]bool{}
	var out []markerHit
	for _, sc := range h.Values("Set-Cookie") {
		for _, m := range strongMarkers(sc) {
			if !seen[m] {
				seen[m] = true
				out = append(out, markerHit{m, "cookie"})
			}
		}
	}
	for _, m := range strongMarkers(body) {
		if !seen[m] {
			seen[m] = true
			out = append(out, markerHit{m, "body"})
		}
	}
	return out
}

// findMarkers kept as the name-only view.
func findMarkers(body string, h http.Header) []string {
	var out []string
	for _, hit := range findMarkersTier(body, h) {
		out = append(out, hit.name)
	}
	return out
}

func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n := 0
	seenCand := map[string]bool{}
	add := func(marker, tier, epURL string) {
		key := marker + "|" + epURL
		if seenCand[key] || len(out) >= 5 {
			return
		}
		seenCand[key] = true
		n++
		out = append(out, spec.Cand(spec.IDFor("BC23", n), "bc_insecure-deserialization",
			"Serialized-object marker ("+marker+") tier="+tier+" (identify only)", epURL,
			"Info", "Low", "OWASP:2025 A08", "CWE-502",
			"identification only - tier="+tier+" marker "+marker+" present at "+epURL+"; value not recorded; no gadget chain sent, no payload crafted"))
	}
	// 1) Inventory param values: no request, value never recorded.
	for _, ep := range inv.Endpoints {
		u, err := url.Parse(ep.URL)
		if err != nil {
			continue
		}
		for _, vs := range u.Query() {
			for _, v := range vs {
				for _, m := range strongMarkers(v) {
					add(m, "inventory-param", ep.URL)
				}
			}
		}
	}
	// 2) Response scan: eligible GET non-static, API/param rows
	// first, capped requests with honest scanned count.
	var eps []discovery.Endpoint
	for _, ep := range inv.Endpoints {
		if spec.EligibleGET(ep) {
			eps = append(eps, ep)
		}
	}
	if len(eps) == 0 && len(out) == 0 {
		return nil, []string{"insecure-deserialization: no-surface (no eligible GET endpoint to scan; not a clean verdict)"}
	}
	// Stable relevant-first: api kind / params present first.
	var pref, rest []discovery.Endpoint
	seenURL := map[string]bool{}
	for _, ep := range eps {
		if seenURL[ep.URL] {
			continue
		}
		seenURL[ep.URL] = true
		if ep.Kind == "api" || len(ep.Params) > 0 || spec.HasSegment(ep.Path, "api") {
			pref = append(pref, ep)
		} else {
			rest = append(rest, ep)
		}
	}
	ordered := append(pref, rest...)
	const capReq = 12
	scanned := 0
	for _, ep := range ordered {
		if scanned >= capReq || len(out) >= 5 {
			break
		}
		res, err := c.GetNoRedirect(ep.URL)
		scanned++
		if err != nil || res == nil {
			skips = append(skips, "fetch failed: "+ep.URL)
			continue
		}
		for _, hit := range findMarkersTier(res.Body, res.Headers) {
			add(hit.name, hit.tier, ep.URL)
		}
	}
	skips = append(skips, "insecure-deserialization: scanned "+spec.Itoa(scanned)+" of "+spec.Itoa(len(ordered))+" eligible responses (cap 12)")
	if len(out) == 0 {
		skips = append(skips, "no serialized-object markers in scanned responses")
	}
	return out, skips
}

func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	return false, "identification only \u2014 no re-probe"
}
