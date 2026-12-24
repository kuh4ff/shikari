// Package cachepoison implements PSW11: web cache poisoning via
// unkeyed-input reflection (PortSwigger: Web cache poisoning —
// identify unkeyed inputs, elicit a harmful response, get it
// cached).
//
// H13 covers cache DECEPTION (a response that becomes cacheable
// only with a marker header). This hunter covers POISONING: the
// marker is sent in an unkeyed header, reflected into the body,
// and a SECOND baseline request (no marker) returns the poisoned
// body from cache.
//
// phase374 PSW11 SAFETY (ship-blocker): the old shape probed the
// CANONICAL URL with a fixed marker and no approve gate - success
// meant poisoning the shared cache entry real visitors receive.
// Now: explicit payload approval required, EVERY request (baseline,
// probe, marker-free re-fetch) carries a unique cache-buster query
// so only SHIKARI's own orphaned cache key can be poisoned, the
// marker is unique per endpoint, and the response must look
// publicly cacheable before any probe is sent. Shared-key impact
// is inferred in the proof, never demonstrated on the real key.
package cachepoison

import (
	"strconv"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

// Hunter implements spec.Hunter for PSW11.
type Hunter struct{}

// Meta returns the PSW11 entry.
func (Hunter) Meta() spec.Entry {
	return spec.Entry{
		ID: "PSW11", Slug: "web-cache-poisoning", Name: "Web Cache Poisoning (Unkeyed Input)",
		CWE: "CWE-444", Ceiling: "Medium", Mode: "probe",
		Summary: "Marker in an unkeyed header is reflected, then a marker-free baseline returns the poisoned body.",
	}
}

// poisonHeader is an unkeyed-header name; the value is the inert
// spec marker, never a real payload.
const poisonHeader = "X-PSW-Cache"

// detectPoison reports whether the unique marker was reflected by
// the probe and then served to a marker-free baseline on the SAME
// buster key, while the pre-probe baseline was clean.
func detectPoison(marker, probeBody, baseAfter, baseBefore string) bool {
	if marker == "" || !strings.Contains(probeBody, marker) {
		return false
	}
	if strings.Contains(baseBefore, marker) {
		return false
	}
	return strings.Contains(baseAfter, marker)
}

// cacheablePrecondition reports whether a baseline response looks
// publicly cacheable (shared-cache storage plausible) and is not
// private/no-store/personalised. Probing a private or Set-Cookie
// response for shared-cache poisoning is both unsafe-shaped and
// unprovable, so it is skipped.
func cacheablePrecondition(res *core.Result) bool {
	if res == nil {
		return false
	}
	if len(res.Headers.Values("Set-Cookie")) > 0 {
		return false
	}
	cc := strings.ToLower(res.Headers.Get("Cache-Control"))
	if strings.Contains(cc, "private") || strings.Contains(cc, "no-store") || strings.Contains(cc, "no-cache") {
		return false
	}
	if strings.Contains(cc, "public") || strings.Contains(cc, "s-maxage=") {
		return true
	}
	for _, part := range strings.Split(cc, ",") {
		part = strings.TrimSpace(part)
		if strings.HasPrefix(part, "max-age=") {
			if n, err := strconv.Atoi(strings.TrimPrefix(part, "max-age=")); err == nil && n > 0 {
				return true
			}
		}
	}
	if strings.Contains(strings.ToLower(res.Headers.Get("X-Cache")), "hit") ||
		strings.EqualFold(strings.TrimSpace(res.Headers.Get("CF-Cache-Status")), "HIT") ||
		strings.EqualFold(strings.TrimSpace(res.Headers.Get("X-Vercel-Cache")), "HIT") {
		return true
	}
	if age := strings.TrimSpace(res.Headers.Get("Age")); age != "" {
		if n, err := strconv.Atoi(age); err == nil && n > 0 {
			return true
		}
	}
	return false
}

// probeBustered runs baseline -> marker probe -> marker-free
// re-fetch, all on one unique buster key. Returns the buster URL
// and whether poisoning reproduced on that own key.
func probeBustered(c *core.Client, rawURL string) (string, bool) {
	marker := spec.UniqueMarker()
	buster := spec.CacheBusterURL(spec.StripCacheBuster(rawURL), spec.UniqueMarker())
	before, err := c.Get(buster)
	if err != nil || before == nil || !cacheablePrecondition(before) {
		return buster, false
	}
	if strings.Contains(before.Body, marker) {
		return buster, false
	}
	probe, err := c.GetWithHeaders(buster, map[string]string{poisonHeader: marker})
	if err != nil || probe == nil || !strings.Contains(probe.Body, marker) {
		return buster, false
	}
	after, err := c.Get(buster)
	if err != nil || after == nil {
		return buster, false
	}
	return buster, detectPoison(marker, probe.Body, after.Body, before.Body)
}

// Run probes the first 10 endpoints, buster-isolated and gated.
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	if !spec.PayloadsApproved() {
		return nil, []string{spec.GateSkip("web-cache-poisoning")}
	}
	var out []core.Candidate
	var skips []string
	n := 0
	for _, ep := range spec.FirstEndpoints(inv, 10) {
		buster, hit := probeBustered(c, ep.URL)
		if !hit {
			continue
		}
		n++
		out = append(out, spec.Cand(spec.IDFor("PSW11", n), "psw_web-cache-poisoning",
			"Web cache poisoning: unique marker cached on buster key and served marker-free", buster,
			"Medium", "Low", "A04:2021-Insecure Design", "CWE-444",
			"probe: buster-isolated URL (canonical URL never probed) with "+poisonHeader+": <unique marker> reflected; marker-free re-fetch of the SAME buster key returned the marker; pre-probe baseline clean and publicly cacheable. Shared-cache impact on the canonical key is inferred, never demonstrated."))
	}
	if len(out) == 0 {
		skips = append(skips, "web-cache-poisoning: no publicly-cacheable endpoint served a buster-keyed poisoned marker to a marker-free request")
	}
	return out, skips
}

// Reconfirm mints a FRESH buster key and unique marker and repeats
// the full clean sequence. It never re-probes the canonical URL
// and never confirms its own prior poison (phase374 P9).
func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	if !spec.PayloadsApproved() {
		return false, "needs-review: " + spec.GateSkip("web-cache-poisoning")
	}
	_, hit := probeBustered(c, cd.URL)
	if hit {
		return true, "reproduced: fresh buster key + unique marker reflected and served marker-free"
	}
	return false, "no buster-isolated cache poisoning on re-probe"
}

func errString(err error) string {
	if err == nil {
		return "empty response"
	}
	return err.Error()
}
