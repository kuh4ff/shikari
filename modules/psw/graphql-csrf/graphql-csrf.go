// Package graphqlcsrf implements PSW13: GraphQL CSRF. Identify
// only: one benign GET query ({__typename}) per GraphQL endpoint.
// No mutation is ever sent, and query-over-GET does NOT prove
// mutation-over-GET (many servers reject mutations over GET) —
// that stays a manual own-account check.
package graphqlcsrf

import (
	"encoding/json"
	"fmt"
	"strings"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
)

type Hunter struct{}

func (Hunter) Meta() spec.Entry {
	return spec.Entry{ID: "PSW13", Slug: "graphql-csrf", Name: "GraphQL CSRF (Queries Over GET)",
		CWE: "CWE-352", Ceiling: "Medium", Mode: "identify",
		Summary: "GraphQL endpoint answers a benign query over GET; mutations would be equally link-triggerable."}
}

// isGraphQL: Batch15 segment match — /graphql-docs and
// /blog/graphql are documentation, not endpoints.
func isGraphQL(ep discovery.Endpoint) bool {
	if ep.Protocol == "graphql" {
		return true
	}
	return spec.HasPathSegment(ep.Path, "graphql", "gql")
}

// detectGraphQLGET: parse JSON and require the __typename answer.
// The old `"data"` substring fired on error messages and HTML
// pages containing the word.
func detectGraphQLGET(status int, body string) bool {
	if status != 200 {
		return false
	}
	var m struct {
		Data map[string]interface{} `json:"data"`
	}
	if json.Unmarshal([]byte(body), &m) != nil || m.Data == nil {
		return false
	}
	tn, ok := m.Data["__typename"].(string)
	return ok && tn != ""
}

func (Hunter) Run(c *core.Client, inv discovery.Inventory, scope *core.Scope) ([]core.Candidate, []string) {
	var out []core.Candidate
	var skips []string
	n := 0
	seen := map[string]bool{}
	eligible, oos, probed, failed, authwalled := 0, 0, 0, 0, 0
	for _, ep := range inv.Endpoints {
		if !isGraphQL(ep) || ep.URL == "" || ep.Kind == "static" {
			continue
		}
		base := spec.StripQueryFrag(ep.URL)
		key := strings.ToLower(base)
		if seen[key] {
			continue
		}
		seen[key] = true
		if !spec.InScopeURL(scope, ep.URL) {
			oos++
			continue
		}
		eligible++
		if probed >= 5 {
			continue
		}
		probed++
		// Strip any inventory query first: appending ?query= to a
		// URL that already carries one replayed its params
		// (possibly a code/token) and produced a malformed probe.
		probeURL := spec.ProbeURL(base, "query", "{__typename}")
		res, err := c.GetNoRedirect(probeURL)
		if err != nil || res == nil {
			failed++
			continue
		}
		if res.Status == 401 || res.Status == 403 {
			authwalled++
			continue
		}
		if !detectGraphQLGET(res.Status, res.Body) {
			continue
		}
		n++
		out = append(out, spec.Cand(spec.IDFor("PSW13", n), "psw_graphql-csrf",
			"GraphQL endpoint executes queries over GET (CSRF surface)", base,
			"Info", "Low", "A01:2021-Broken Access Control", "CWE-352",
			"probe: GET "+base+"?query={__typename} returned 200 with a __typename data payload; the query was benign, no mutation sent; mutation-over-GET is NOT proven (servers often reject it) — manual own-account check; identification only"))
	}
	if eligible > probed {
		skips = append(skips, spec.CapNote("psw13", eligible, probed))
	}
	if oos > 0 {
		skips = append(skips, fmt.Sprintf("psw13: %d GraphQL surface(s) on out-of-scope hosts not probed", oos))
	}
	if len(out) == 0 {
		switch {
		case eligible == 0:
			skips = append(skips, "psw13: no GraphQL endpoint in inventory (no-surface)")
		case failed == probed && probed > 0:
			skips = append(skips, fmt.Sprintf("psw13: inconclusive — all %d GraphQL GET probe(s) failed", failed))
		case authwalled == probed && probed > 0:
			skips = append(skips, "psw13: inconclusive — GraphQL endpoint(s) auth-walled (401/403), GET execution not ruled out")
		default:
			skips = append(skips, fmt.Sprintf("psw13: no GraphQL endpoint answered a query over GET (%d probed)", probed))
		}
	}
	return out, skips
}

func (Hunter) Reconfirm(c *core.Client, cd core.Candidate) (bool, string) {
	return false, "identification only — no re-probe"
}
