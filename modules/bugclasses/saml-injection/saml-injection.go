// Package samlinjection implements BC36: SAML injection (CWE-347).
// IDENTIFY ONLY, severity Info. Assertions are NEVER forged, no
// signature check is attempted, and no SAMLResponse value is ever
// stored (candidate URLs are query-stripped).
package samlinjection

import (
	"fmt"
	"sort"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

type Hunter struct{}

func (Hunter) Meta() spec.Entry {
	return spec.Entry{ID: "BC36", Slug: "saml-injection", Name: "SAML Injection",
		CWE: "CWE-347", Ceiling: "Medium", Mode: "identify",
		Summary: "Identify only: SAML endpoints + metadata/signature surface; assertions never forged."}
}

var samlSurfaceMarkers = []string{"SAMLResponse", "SAMLRequest", "RelayState", "samlp:", "urn:oasis:names:tc:SAML", "SingleSignOnService"}

func findSAML(text string) []string {
	var out []string
	for _, m := range samlSurfaceMarkers {
		if strings.Contains(text, m) {
			out = append(out, m)
		}
	}
	return out
}

var samlFieldNames = map[string]bool{"samlresponse": true, "samlrequest": true, "relaystate": true, "samlart": true, "samlencoding": true}

// isSAMLEndpoint: Batch15 segment match, not substring (/samland,
// /blog/saml-guide are not SAML), and form inputs / JSON fields
// count, not only query params (the ACS POST form is the surface).
func isSAMLEndpoint(ep discovery.Endpoint) bool {
	if spec.HasPathSegment(ep.Path, "saml", "saml2", "samlp") {
		return true
	}
	if spec.HasPathSegment(ep.Path, "acs") && spec.HasPathSegment(ep.Path, "sso", "auth", "login") {
		return true
	}
	for _, p := range ep.Params {
		if samlFieldNames[strings.ToLower(strings.TrimSpace(p))] {
			return true
		}
	}
	for _, f := range ep.Forms {
		for _, in := range f.Inputs {
			if samlFieldNames[strings.ToLower(strings.TrimSpace(in))] {
				return true
			}
		}
	}
	for _, jf := range ep.JSONFields {
		if samlFieldNames[strings.ToLower(strings.TrimSpace(jf))] {
			return true
		}
	}
	return false
}

// Run: whole-inventory deduped surfaces, out-of-scope counted not
// noted, cap named; marker arm fetches SAML rows then login/auth
// pages (old: first 2 rows whatever they were, one candidate per
// marker, silent fetch failures, assertion stored in URL/proof).
func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n := 0
	seen := map[string]bool{}
	surfaces, oos := 0, 0
	var fetchRows []discovery.Endpoint
	for _, ep := range inv.Endpoints {
		if !isSAMLEndpoint(ep) || ep.URL == "" {
			continue
		}
		key := strings.ToLower(spec.StripQueryFrag(ep.URL))
		if seen[key] {
			continue
		}
		seen[key] = true
		if !spec.InScopeURL(scope, ep.URL) {
			oos++
			continue
		}
		surfaces++
		fetchRows = append(fetchRows, ep)
		if n >= 5 {
			continue
		}
		n++
		u := spec.StripQueryFrag(ep.URL)
		out = append(out, spec.Cand(spec.IDFor("BC36", n), "bc_saml-injection",
			"SAML endpoint present (identify only)", u, "Info", "Low", "OWASP:2025 A07", "CWE-347",
			"identification only — SAML endpoint "+u+" in inventory; assertions never forged, no signature check attempted; manual own-account IdP flow is the follow-up"))
	}
	sort.SliceStable(fetchRows, func(a, b int) bool { return fetchRows[a].URL < fetchRows[b].URL })
	pages, eligible, _ := spec.PageEndpoints(inv, scope, 0)
	for _, ep := range pages {
		if len(fetchRows) >= 6 {
			break
		}
		key := strings.ToLower(spec.StripQueryFrag(ep.URL))
		if !seen[key] && spec.HasPathSegment(ep.Path, "login", "signin", "sign-in", "sso", "auth") {
			seen[key] = true
			fetchRows = append(fetchRows, ep)
		}
	}
	if len(fetchRows) > 6 {
		fetchRows = fetchRows[:6]
	}
	fetched, failed := 0, 0
	for _, ep := range fetchRows {
		res, err := c.Get(spec.StripQueryFrag(ep.URL))
		if err != nil || res == nil {
			failed++
			continue
		}
		fetched++
		markers := findSAML(res.Body)
		if len(markers) == 0 {
			continue
		}
		if len(markers) == 1 && markers[0] == "RelayState" && !isSAMLEndpoint(ep) {
			continue // lone RelayState mention is weak evidence
		}
		u := spec.StripQueryFrag(ep.URL)
		already := false
		for _, cd := range out {
			if cd.URL == u {
				already = true
			}
		}
		if already || n >= 8 {
			continue
		}
		n++
		out = append(out, spec.Cand(spec.IDFor("BC36", n), "bc_saml-injection",
			"SAML surface markers ("+strings.Join(markers, ", ")+") in response (identify only)", u,
			"Info", "Low", "OWASP:2025 A07", "CWE-347",
			"identification only — markers "+strings.Join(markers, ", ")+" in response from "+u+"; assertions never forged, marker values not stored"))
	}
	if surfaces > 5 {
		skips = append(skips, spec.CapNote("bc36", surfaces, 5))
	}
	if oos > 0 {
		skips = append(skips, fmt.Sprintf("bc36: %d SAML surface(s) on out-of-scope hosts not noted or fetched", oos))
	}
	if len(out) == 0 {
		if failed > 0 && fetched == 0 && len(fetchRows) > 0 {
			skips = append(skips, fmt.Sprintf("bc36: inconclusive — all %d SAML/login page fetch(es) failed, surface not ruled out", failed))
		} else {
			skips = append(skips, fmt.Sprintf("bc36: no SAML endpoints or markers found (scanned %d inventory rows, %d eligible pages, fetched %d)", len(inv.Endpoints), eligible, fetched))
		}
	} else if failed > 0 {
		skips = append(skips, fmt.Sprintf("bc36: %d page fetch(es) failed; marker arm partial", failed))
	}
	return out, skips
}

func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	return false, "identification only — no re-probe"
}
