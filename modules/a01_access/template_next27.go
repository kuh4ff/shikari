package a01_access

import (
	"strings"

	"shikari/core"
	"shikari/core/authz"
	"shikari/discovery"
)

// NEXT27 path-template expansion: SPA bundles name object routes
// as /api/chats/{id}/messages. The slot is not an object; testing
// it literally proves nothing, and skipping it silently starves
// chat/file BOLA. Expansion harvests OWN object ids from the
// sibling list endpoint (/api/chats) under each own session —
// ids an own account was shown, never guessed or neighbour ids —
// and substitutes them into the template. No harvested id means
// the template stays, named skipped in the report.
func expandTemplateCandidates(c *core.Client, cands []IDORCandidate, sessions []core.Session) []IDORCandidate {
	known := map[string]bool{}
	for _, cand := range cands {
		known[cand.Endpoint.URL] = true
	}
	var out []IDORCandidate
	for _, cand := range cands {
		if cand.Kind != "path-template" {
			out = append(out, cand)
			continue
		}
		listURL := cand.Endpoint.URL
		if i := strings.Index(listURL, "/{id}"); i >= 0 {
			listURL = listURL[:i]
		}
		ids := map[string]bool{}
		for _, sess := range sessions {
			res, err := getAs(c, listURL, sess, "", "")
			if err != nil || res.Status != 200 || core.IsBlocked(res) {
				continue
			}
			for _, obj := range authz.HarvestBodyObjects(res.Body, "", sess.Role, "") {
				if obj.ID != "" {
					ids[obj.ID] = true
				}
			}
		}
		expanded := 0
		for id := range ids {
			if expanded >= 10 {
				break
			}
			u := strings.Replace(cand.Endpoint.URL, "{id}", id, 1)
			if known[u] {
				continue
			}
			known[u] = true
			expanded++
			ep := cand.Endpoint
			ep.URL = u
			ep.Path = strings.Replace(cand.Endpoint.Path, "{id}", id, 1)
			ep.Source = "idor-template-harvest"
			kind, param, _ := classifyIDOR(discovery.Endpoint{Path: ep.Path})
			if kind == "" {
				kind = "path-numeric"
			}
			out = append(out, IDORCandidate{Endpoint: ep, Kind: kind, Param: param,
				Note: "own object id harvested from sibling list " + listURL + " (template " + cand.Endpoint.Path + ")"})
		}
		if expanded == 0 {
			out = append(out, cand) // stays, named skipped downstream
		}
	}
	return out
}
