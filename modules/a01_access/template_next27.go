package a01_access

import (
	"sort"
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
//
// NEXT32 method-aware expansion: dedup is method+URL, never URL
// alone. GET /api/chats/{id}/share and POST /api/chats/{id}/share
// are different rows with different risk; the old URL-only known
// set let whichever expanded first swallow the other (the POST
// row stayed path-template, named-skipped, never gated-probed).
// Duplicate template rows with the SAME method+path collapse to
// one expansion set. Expanded state-changing rows (POST/PUT/
// PATCH/DELETE) get kind "template-write": expansion itself only
// ever GETs the sibling list, and the write probe runs solely
// behind the approve gate in DeepReplayWithOpts — without it the
// expanded row is named gated-not-run, ran 0. The literal {id}
// slot is never probed for any method.
func expandTemplateCandidates(c *core.Client, cands []IDORCandidate, sessions []core.Session) []IDORCandidate {
	known := map[string]bool{}
	for _, cand := range cands {
		known[methodOf(cand.Endpoint)+" "+cand.Endpoint.URL] = true
	}
	seenTemplate := map[string]bool{}
	var out []IDORCandidate
	for _, cand := range cands {
		if cand.Kind != "path-template" {
			out = append(out, cand)
			continue
		}
		method := methodOf(cand.Endpoint)
		tkey := method + " " + cand.Endpoint.URL
		if seenTemplate[tkey] {
			continue // same method+path duplicate row: one expansion set
		}
		seenTemplate[tkey] = true
		listURL := cand.Endpoint.URL
		if i := strings.Index(listURL, "/{id}"); i >= 0 {
			listURL = listURL[:i]
		}
		// Own-id harvest: sibling list under each own session
		// only. Roles that were shown each id are recorded for
		// audit; ids are never guessed or enumerated.
		ids := map[string]map[string]bool{}
		for _, sess := range sessions {
			res, err := getAs(c, listURL, sess, "", "")
			if err != nil || res.Status != 200 || core.IsBlocked(res) {
				continue
			}
			for _, obj := range authz.HarvestBodyObjects(res.Body, "", sess.Role, "") {
				if obj.ID == "" {
					continue
				}
				if ids[obj.ID] == nil {
					ids[obj.ID] = map[string]bool{}
				}
				ids[obj.ID][sess.Role] = true
			}
		}
		sorted := make([]string, 0, len(ids))
		for id := range ids {
			sorted = append(sorted, id)
		}
		sort.Strings(sorted)
		expanded := 0
		for _, id := range sorted {
			if expanded >= 10 {
				break
			}
			u := strings.Replace(cand.Endpoint.URL, "{id}", id, 1)
			if strings.Contains(u, "{id}") {
				continue // multi-slot template: never probe a literal slot
			}
			key := method + " " + u
			if known[key] {
				continue
			}
			known[key] = true
			expanded++
			ep := cand.Endpoint
			ep.Method = method
			ep.URL = u
			ep.Path = strings.Replace(cand.Endpoint.Path, "{id}", id, 1)
			ep.Source = "idor-template-harvest"
			kind, param, _ := classifyIDOR(discovery.Endpoint{Path: ep.Path})
			if kind == "" {
				kind = "path-numeric"
			}
			if isStateChangingMethod(method) {
				kind = "template-write"
			}
			roles := make([]string, 0, len(ids[id]))
			for r := range ids[id] {
				roles = append(roles, r)
			}
			sort.Strings(roles)
			out = append(out, IDORCandidate{Endpoint: ep, Kind: kind, Param: param,
				Note: method + " template " + cand.Endpoint.Path + ": own object id harvested from sibling list " + listURL + " (shown to " + strings.Join(roles, ",") + ")"})
		}
		if expanded == 0 {
			out = append(out, cand) // stays, named skipped downstream
		}
	}
	return out
}
