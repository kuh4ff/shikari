// chain.go — chain builder (DESIGN.md §9.3): combine low
// findings into multi-step chains (open redirect + SSRF
// fetcher, info leak + IDOR, stored-XSS plant + authz gap).
//
// v1 cap: chains of at most 3 steps (Q-R7-3). Each step must
// be a two-signal-confirmed finding (re-checked here with
// detect.Confirm — the builder does not trust a Confirmed
// flag on the finding alone); each link is justified by a
// shared object, endpoint, or session. A combination of 4
// linked findings is NOT chained: it exceeds the v1 cap and
// is reported as unchained with a note.
//
// Combined impact is reported as a QUESTION for the user,
// never an inflated severity — the severity of a chain is
// his call (DESIGN §9.3).
package planner

import (
	"fmt"
	"sort"
	"strings"

	"shikari/core/detect"
)

// MaxChainSteps is the v1 chain cap (DESIGN §9.3.3,
// Q-R7-3).
const MaxChainSteps = 3

// Finding is one two-signal-confirmed finding offered to
// the chain builder. ObjectID / SessionID are the shared
// links: two findings chain when they share an object, an
// endpoint, or a session (empty values never link).
type Finding struct {
	ID           string          `json:"id"`
	HypothesisID string          `json:"hypothesis_id"`
	Endpoint     string          `json:"endpoint"`
	ObjectID     string          `json:"object_id,omitempty"`
	SessionID    string          `json:"session_id,omitempty"`
	Signals      []detect.Signal `json:"signals"`
	EvidenceRefs []string        `json:"evidence_refs"`
}

// Chain is one multi-step chain: 2 or 3 confirmed findings
// in order, each link justified, and the combined impact
// phrased as a question — never a severity.
type Chain struct {
	Steps          []Finding `json:"steps"`
	Links          []string  `json:"links"` // one per step after the first: what justifies the link
	ImpactQuestion string    `json:"impact_question"`
}

// isConfirmed re-runs the two-signal confirmation from the
// finding's recorded evidence. A finding whose evidence
// carries fewer than two independent signals is not a chain
// step, whatever its source claimed.
func isConfirmed(cfg detect.ConfirmConfig, f Finding) bool {
	return detect.Confirm(cfg, f.Signals, f.EvidenceRefs).Verdict == "confirmed"
}

// linkReason names the shared attribute that justifies a
// link between two findings, in priority order:
// object > endpoint > session. "" means no link.
func linkReason(a, b Finding) string {
	if a.ObjectID != "" && a.ObjectID == b.ObjectID {
		return fmt.Sprintf("shares object %s", a.ObjectID)
	}
	if a.Endpoint != "" && a.Endpoint == b.Endpoint {
		return fmt.Sprintf("shares endpoint %s", a.Endpoint)
	}
	if a.SessionID != "" && a.SessionID == b.SessionID {
		return fmt.Sprintf("shares session %s", a.SessionID)
	}
	return ""
}

// linked reports whether two findings share a link.
func linked(a, b Finding) bool {
	return linkReason(a, b) != ""
}

// BuildChains combines two-signal-confirmed findings into
// chains of 2 or 3 steps. Findings are grouped into
// connected components by shared object/endpoint/session
// (deterministic order: sorted by finding id). A component
// of 2 or 3 yields exactly one chain; a component of 1
// yields nothing; a component of 4 or more yields no chain
// — the combination exceeds the v1 cap — and is named in
// the returned notes so the user can see what was not
// chained and why.
//
// The second return value is notes (unchained oversized
// components); it is empty when every component chained or
// was a singleton.
func BuildChains(cfg detect.ConfirmConfig, findings []Finding) ([]Chain, []string) {
	confirmed := make([]Finding, 0, len(findings))
	seenID := map[string]bool{}
	for _, f := range findings {
		// Distinct findings only (backend next7): the same
		// finding offered twice chained with itself (f-1+f-1).
		if f.ID != "" {
			if seenID[f.ID] {
				continue
			}
			seenID[f.ID] = true
		}
		if isConfirmed(cfg, f) {
			confirmed = append(confirmed, f)
		}
	}
	sort.Slice(confirmed, func(i, j int) bool { return confirmed[i].ID < confirmed[j].ID })

	// Connected components by shared link (union-find over
	// sorted findings — deterministic).
	parent := make([]int, len(confirmed))
	for i := range parent {
		parent[i] = i
	}
	var find func(int) int
	find = func(x int) int {
		for parent[x] != x {
			parent[x] = parent[parent[x]]
			x = parent[x]
		}
		return x
	}
	union := func(a, b int) {
		ra, rb := find(a), find(b)
		if ra != rb {
			parent[rb] = ra
		}
	}
	for i := 0; i < len(confirmed); i++ {
		for j := i + 1; j < len(confirmed); j++ {
			if linked(confirmed[i], confirmed[j]) {
				union(i, j)
			}
		}
	}
	components := map[int][]Finding{}
	for i, f := range confirmed {
		root := find(i)
		components[root] = append(components[root], f)
	}
	// Deterministic component order: by first finding id.
	roots := make([]int, 0, len(components))
	for root := range components {
		roots = append(roots, root)
	}
	sort.Slice(roots, func(i, j int) bool {
		return components[roots[i]][0].ID < components[roots[j]][0].ID
	})

	var chains []Chain
	var notes []string
	for _, root := range roots {
		members := components[root]
		switch {
		case len(members) == 1:
			// Singleton: no chain, no note — a lone
			// finding is not a chain candidate.
		case len(members) <= MaxChainSteps:
			// Order so every consecutive pair actually shares
			// a link (backend next7): ID order emitted empty
			// link justifications for A-B/B-C components
			// sorted A,C,B. A connected component of <=3
			// always has such a Hamiltonian path.
			steps := orderChainMembers(members)
			links := make([]string, 0, len(steps)-1)
			for i := 1; i < len(steps); i++ {
				links = append(links, linkReason(steps[i-1], steps[i]))
			}
			ids := make([]string, len(steps))
			eps := make([]string, len(steps))
			for i, s := range steps {
				ids[i] = s.ID
				eps[i] = s.Endpoint
			}
			chains = append(chains, Chain{
				Steps: steps,
				Links: links,
				ImpactQuestion: fmt.Sprintf("Chain of %d confirmed findings (%s) across %s: if an attacker runs these steps in order, what is the combined impact? Severity is your call — this chain carries no severity.",
					len(steps), strings.Join(ids, " + "), strings.Join(eps, " -> ")),
			})
		default:
			notes = append(notes, fmt.Sprintf("%d findings share a link (%s) — exceeds the v1 chain cap of %d steps, not chained", len(members), members[0].ID, MaxChainSteps))
		}
	}
	return chains, notes
}

// orderChainMembers returns members in an order where every
// consecutive pair is linked, searching permutations in
// deterministic (input) order. Input is ID-sorted and at most
// MaxChainSteps long, so the search is trivially bounded.
// Falls back to input order if no such path exists (cannot
// happen for a connected component of <=3, but never invent
// a link: linkReason then honestly returns "").
func orderChainMembers(members []Finding) []Finding {
	used := make([]bool, len(members))
	var path []Finding
	var walk func() bool
	walk = func() bool {
		if len(path) == len(members) {
			return true
		}
		for i, m := range members {
			if used[i] {
				continue
			}
			if len(path) > 0 && !linked(path[len(path)-1], m) {
				continue
			}
			used[i] = true
			path = append(path, m)
			if walk() {
				return true
			}
			path = path[:len(path)-1]
			used[i] = false
		}
		return false
	}
	if walk() {
		return append([]Finding(nil), path...)
	}
	return append([]Finding(nil), members...)
}
