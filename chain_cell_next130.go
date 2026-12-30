package main

// NEXT130 chain wave C1 (prep design C2): cell ledger -> chain
// hop evidence / refutation. Before this lane the NEXT124 cell
// ledger and the 22-chain DAG never spoke: a candidate cell
// (signal named, control answered) evidenced no hop, and a
// proven-clean cell refuted nothing, so the engine's refuted
// state was never fed and a chain could re-hypothesise a hop
// the ledger had already proved clean on every owned endpoint.
//
// Rules (prep design exactly):
//   - Candidate cell -> related hop evidenced, proof ref =
//     cell ID + record hash. Never confirmed: validate decides.
//   - Signal shape gates evidence: only the method that proves
//     the position counts (ssrf marker-fetch, open-redirect
//     redirect-chain). A candidate cell of a mapped class with
//     a different method evidences nothing and is counted
//     named -- title/signal jhooth bole to chain na jude.
//   - Proven-clean cell -> refuted-for-endpoint record. One
//     clean endpoint never refutes the chain (another endpoint
//     may open the hop); the hop is refuted only when EVERY
//     owned cell of that class on the host closed proven-clean
//     (no candidate, no not-tested/degraded gap).
//   - Not-tested/degraded cell -> blocked-gap record with the
//     cell reason named. Gap is never refutation and never
//     clean.
//   - Cell classes with no hop in the 22-chain DAG (ssi, ssti,
//     ldap, nosql, xpath, crlf, hpp today) map to nothing and
//     are counted unmapped by class, never guessed into a hop.
//   - Impact still claimed only when every hop is confirmed
//     (engine rule, untouched). A cell can evidence or refute,
//     never confirm, so hunt-phase impact stays structurally 0.
//
// C2 (prep design C3) first sach hissa lives here too: a queued
// hypothesised next hop becomes a chain-source hypothesis in
// hypotheses.jsonl (chain/step, position wajah, payoff rank
// wajah, falsification condition), deduped across hunt/validate
// re-runs. Named baki: hypothesis rank se runner order/budget
// allocation (prep C4), generation loop (prep C5), chain
// hypothesis ka cell-close agle hunt me.

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"net/url"
	"os"
	"path/filepath"
	"sort"
	"strings"

	"shikari/core"
	"shikari/core/hunters"
	"shikari/core/planner"
)

// chainCellRule maps one wired cell class to the exact hops its
// candidate cells may evidence/refute. Allowlist, same honesty
// as chainClassRules: an SSRF cell evidences only confirm-ssrf,
// never the metadata hop behind it.
type chainCellRule struct {
	Class string
	// CandidateMethods are method substrings that prove the
	// position (signal shape). Candidate cells whose method
	// matches none evidence nothing.
	CandidateMethods []string
	Hops             []string // "chainID/stepID"
	// CandidatePredicates a candidate cell proves;
	// SurfacePredicates any owned cell (clean/gap too) proves
	// about the entry surface, so the engine's Requires check
	// sees the surface the ledger actually tested.
	CandidatePredicates []string
	SurfacePredicates   []string
}

var chainCellRules = []chainCellRule{
	{Class: "ssrf", CandidateMethods: []string{"marker-fetch"},
		Hops:                []string{"chain.ssrf-cloud/confirm-ssrf", "chain.ssrf-internal/confirm-ssrf"},
		CandidatePredicates: []string{"candidate:ssrf"},
		SurfacePredicates:   []string{"endpoint:url-like-param"}},
	{Class: "open-redirect", CandidateMethods: []string{"redirect-chain"},
		Hops:                []string{"chain.redirect-oauth/confirm-redirect"},
		CandidatePredicates: []string{"candidate:open-redirect"},
		SurfacePredicates:   []string{"endpoint:redirect-param"}},
}

func chainCellRuleFor(class string) (chainCellRule, bool) {
	for _, r := range chainCellRules {
		if r.Class == class {
			return r, true
		}
	}
	return chainCellRule{}, false
}

// chainCellHopRecord is one cell-derived hop verdict in
// chains.json: what the ledger said about one hop, with proof
// refs, distinct from candidate-derived evidence.
type chainCellHopRecord struct {
	ChainID   string   `json:"chain_id"`
	StepID    string   `json:"step_id"`
	State     string   `json:"state"` // evidenced|refuted|refuted-for-endpoint|blocked-gap
	ProofRefs []string `json:"proof_refs,omitempty"`
	Endpoints []string `json:"endpoints,omitempty"`
	Reason    string   `json:"reason"`
}

// chainCellFold is the per-host result of folding the ledger.
type chainCellFold struct {
	Records []chainCellHopRecord
	// Evidence additions per chainID/stepID (evidenced|refuted).
	Evidence map[string]map[string]hunters.HopOutcome
	// Predicates: pred -> distinct keys.
	Predicates map[string][]string
	AssetKeys  []string
	// EvidenceEndpoint: "chainID/stepID" -> endpoint+param the
	// position was evidenced on (chain hypothesis target).
	EvidenceEndpoint map[string]chainEvidencePoint
	// Distinct counts.
	CellsDistinct     int
	CandidateMapped   int
	CandidateShapeOff int // mapped class, method does not prove position
	CleanCells        int
	GapCells          int
	UnmappedCells     int
	UnmappedByClass   map[string]int
}

type chainEvidencePoint struct {
	Endpoint string
	Param    string
	ProofRef string
}

func cellProofRef(c core.CellRecord) string {
	h := c.RecordHash
	if len(h) > 12 {
		h = h[:12]
	}
	if c.ID != "" && h != "" {
		return c.ID + "@" + h
	}
	if c.ID != "" {
		return c.ID
	}
	return c.Endpoint + " " + c.Class + "/" + c.Method
}

// foldChainCells folds folded distinct cells for one host into
// hop evidence/refutation. Pure: no requests, no file IO.
func foldChainCells(cells []core.CellRecord, host, target string) chainCellFold {
	out := chainCellFold{
		Evidence:         map[string]map[string]hunters.HopOutcome{},
		Predicates:       map[string][]string{},
		EvidenceEndpoint: map[string]chainEvidencePoint{},
		UnmappedByClass:  map[string]int{},
	}
	type classWork struct {
		rule     chainCellRule
		cand     []core.CellRecord
		shapeOff []core.CellRecord
		clean    []core.CellRecord
		gap      []core.CellRecord
	}
	byClass := map[string]*classWork{}
	for _, c := range core.FoldCells(cells) {
		if chainHostOf(c.Endpoint, target) != host {
			continue
		}
		out.CellsDistinct++
		rule, ok := chainCellRuleFor(c.Class)
		if !ok {
			out.UnmappedCells++
			out.UnmappedByClass[c.Class]++
			continue
		}
		cw := byClass[c.Class]
		if cw == nil {
			cw = &classWork{rule: rule}
			byClass[c.Class] = cw
		}
		switch c.Verdict {
		case core.CellCandidate:
			shape := false
			for _, m := range rule.CandidateMethods {
				if strings.Contains(c.Method, m) {
					shape = true
				}
			}
			if shape {
				cw.cand = append(cw.cand, c)
			} else {
				cw.shapeOff = append(cw.shapeOff, c)
			}
		case core.CellProvenClean:
			cw.clean = append(cw.clean, c)
		default: // not-tested | degraded
			cw.gap = append(cw.gap, c)
		}
	}
	classes := make([]string, 0, len(byClass))
	for cl := range byClass {
		classes = append(classes, cl)
	}
	sort.Strings(classes)
	for _, cl := range classes {
		cw := byClass[cl]
		out.CandidateMapped += len(cw.cand)
		out.CandidateShapeOff += len(cw.shapeOff)
		out.CleanCells += len(cw.clean)
		out.GapCells += len(cw.gap)
		// Surface predicates from every owned cell: the ledger
		// tested this entry surface, whatever the verdict.
		for _, c := range append(append(append([]core.CellRecord{}, cw.cand...), cw.clean...), cw.gap...) {
			for _, pred := range cw.rule.SurfacePredicates {
				out.Predicates[pred] = append(out.Predicates[pred],
					"cell:"+c.Endpoint+"?"+c.Param)
			}
		}
		for _, c := range cw.cand {
			for _, pred := range cw.rule.CandidatePredicates {
				out.Predicates[pred] = append(out.Predicates[pred], "cell:"+cellProofRef(c))
			}
			out.AssetKeys = append(out.AssetKeys, host+"|"+c.Endpoint+"|"+cl+"-cell")
		}
		endpointsOf := func(recs []core.CellRecord) []string {
			seen := map[string]bool{}
			var eps []string
			for _, c := range recs {
				ep := c.Endpoint
				if c.Param != "" {
					ep += "?" + c.Param
				}
				if !seen[ep] {
					seen[ep] = true
					eps = append(eps, ep)
				}
			}
			sort.Strings(eps)
			return eps
		}
		refsOf := func(recs []core.CellRecord) []string {
			var refs []string
			for _, c := range recs {
				refs = append(refs, cellProofRef(c))
			}
			sort.Strings(refs)
			return refs
		}
		gapReasons := map[string]bool{}
		for _, c := range cw.gap {
			gapReasons[c.Verdict+": "+c.Reason] = true
		}
		var gapReasonList []string
		for r := range gapReasons {
			gapReasonList = append(gapReasonList, r)
		}
		sort.Strings(gapReasonList)

		for _, hop := range cw.rule.Hops {
			parts := strings.SplitN(hop, "/", 2)
			chainID, stepID := parts[0], parts[1]
			setEvidence := func(o hunters.HopOutcome) {
				if out.Evidence[chainID] == nil {
					out.Evidence[chainID] = map[string]hunters.HopOutcome{}
				}
				// Evidenced wins over refuted for the same hop.
				if out.Evidence[chainID][stepID] != hunters.HopEvidenced {
					out.Evidence[chainID][stepID] = o
				}
			}
			switch {
			case len(cw.cand) > 0:
				setEvidence(hunters.HopEvidenced)
				out.Records = append(out.Records, chainCellHopRecord{
					ChainID: chainID, StepID: stepID, State: "evidenced",
					ProofRefs: refsOf(cw.cand), Endpoints: endpointsOf(cw.cand),
					Reason: fmt.Sprintf("%d candidate %s cell(s) with position-proving method (%s), signal named, control record in ledger; candidate evidences, never confirms",
						len(cw.cand), cl, strings.Join(cw.rule.CandidateMethods, "/")),
				})
				if _, ok := out.EvidenceEndpoint[hop]; !ok {
					c := cw.cand[0]
					out.EvidenceEndpoint[hop] = chainEvidencePoint{
						Endpoint: c.Endpoint, Param: c.Param, ProofRef: cellProofRef(c)}
				}
				// Clean endpoints beside a candidate endpoint:
				// refuted there, evidenced here -- both records,
				// neither swallows the other.
				candEP := map[string]bool{}
				for _, ep := range endpointsOf(cw.cand) {
					candEP[ep] = true
				}
				var cleanOnly []core.CellRecord
				for _, c := range cw.clean {
					ep := c.Endpoint
					if c.Param != "" {
						ep += "?" + c.Param
					}
					if !candEP[ep] {
						cleanOnly = append(cleanOnly, c)
					}
				}
				if len(cleanOnly) > 0 {
					out.Records = append(out.Records, chainCellHopRecord{
						ChainID: chainID, StepID: stepID, State: "refuted-for-endpoint",
						ProofRefs: refsOf(cleanOnly), Endpoints: endpointsOf(cleanOnly),
						Reason: fmt.Sprintf("%d proven-clean %s cell(s) on other endpoint(s); hop refuted there only, candidate endpoint still evidences it",
							len(cleanOnly), cl),
					})
				}
			case len(cw.clean) > 0 && len(cw.gap) == 0 && len(cw.shapeOff) == 0:
				setEvidence(hunters.HopRefuted)
				out.Records = append(out.Records, chainCellHopRecord{
					ChainID: chainID, StepID: stepID, State: "refuted",
					ProofRefs: refsOf(cw.clean), Endpoints: endpointsOf(cw.clean),
					Reason: fmt.Sprintf("all %d owned %s cell(s) on this host proven-clean against answering benign control, no candidate, no gap cell; hop refuted, next hop not queued",
						len(cw.clean), cl),
				})
			case len(cw.clean) > 0 || len(cw.gap) > 0 || len(cw.shapeOff) > 0:
				// Partial truth: clean beside gap/shape-off is
				// blocked-gap, never refutation.
				reason := fmt.Sprintf("%d proven-clean, %d not-tested/degraded, %d candidate-shape-off %s cell(s); partial coverage does not refute the hop",
					len(cw.clean), len(cw.gap), len(cw.shapeOff), cl)
				if len(gapReasonList) > 0 {
					reason += "; gap wajah: " + strings.Join(gapReasonList, "; ")
				}
				if len(cw.shapeOff) > 0 {
					reason += "; shape-off candidate method(s) do not prove the position, evidence 0"
				}
				out.Records = append(out.Records, chainCellHopRecord{
					ChainID: chainID, StepID: stepID, State: "blocked-gap",
					ProofRefs: refsOf(append(append([]core.CellRecord{}, cw.clean...), cw.gap...)),
					Endpoints: endpointsOf(append(append([]core.CellRecord{}, cw.clean...), cw.gap...)),
					Reason:    reason,
				})
			}
		}
	}
	sort.Slice(out.Records, func(i, j int) bool {
		a, b := out.Records[i], out.Records[j]
		if a.ChainID != b.ChainID {
			return a.ChainID < b.ChainID
		}
		if a.StepID != b.StepID {
			return a.StepID < b.StepID
		}
		return a.State < b.State
	})
	return out
}

// chainHypothesisFor builds the chain-source hypothesis for one
// hypothesised (ready) next hop. Endpoint/param come from the
// evidence point where the predecessor position was granted --
// nishana wahi, spray nahi. Payoff by chain impact tier.
func chainHypothesisFor(host string, ch hunters.Chain, step hunters.ChainStep, prevStep hunters.ChainStep, pt chainEvidencePoint) planner.Hypothesis {
	endpoint := "GET /"
	param := pt.Param
	if pt.Endpoint != "" {
		if u, err := url.Parse(pt.Endpoint); err == nil && u.Path != "" {
			endpoint = "GET " + u.Path
		}
	}
	class, payoff, engine := planner.ClassInjection, planner.PayoffInjection, planner.EngineR4
	switch ch.Impact {
	case "account-takeover", "privilege-escalation", "authz-bypass", "authenticated-action", "authenticated-xss":
		class, payoff, engine = planner.ClassAuthz, planner.PayoffAuthz, planner.EngineR2
	case "api-auth-exposure":
		class, payoff, engine = planner.ClassAPISurface, planner.PayoffAPISurface, planner.EngineR8
	}
	sum := sha256.Sum256([]byte(host + "|" + ch.ID + "|" + step.ID + "|" + endpoint + "|" + param))
	grants := strings.Join(prevStep.Grants, ",")
	claim := fmt.Sprintf("chain %s hop %s (hunter %s) on %s %s: predecessor hop %s evidenced position %s on this host (proof %s), so %s is reachable -- rank wajah: chain impact %s, payoff %d; stop guard: %s; own test accounts only, approve-gated class bina approve ran 0",
		ch.ID, step.ID, step.Hunter, host, endpoint, prevStep.ID, grants, pt.ProofRef, step.ID, ch.Impact, payoff,
		firstNonEmpty(step.Stop, "scope andar, apna account"))
	if pt.ProofRef == "" {
		claim = fmt.Sprintf("chain %s hop %s (hunter %s) on %s %s: predecessor hop %s evidenced position %s on this host, so %s is reachable -- rank wajah: chain impact %s, payoff %d; stop guard: %s; own test accounts only, approve-gated class bina approve ran 0",
			ch.ID, step.ID, step.Hunter, host, endpoint, prevStep.ID, grants, step.ID, ch.Impact, payoff,
			firstNonEmpty(step.Stop, "scope andar, apna account"))
	}
	// NEXT142 F3/I3 fix: chain-source hypothesis chain-entry
	// demand hai -- flag + asal hop family production raaste
	// se lagta hai, allocator floor isi se ginta hai.
	hyp := planner.Hypothesis{
		ID:       "hyp-chain-" + hex.EncodeToString(sum[:])[:12],
		Endpoint: endpoint, Class: class, Param: param,
		Claim:         claim,
		Falsification: fmt.Sprintf("hop %s cell proven-clean against answering benign control on every owned endpoint (cell ledger), or validate refutes the predecessor; candidate cell evidences only, confirm sirf validate se", step.ID),
		PayoffRank:    payoff, Engine: engine, Status: planner.StatusOpen,
	}
	markChainEntry142(&hyp, chainFamily142(ch.ID))
	return hyp
}

// appendChainHypotheses journals chain-source hypotheses planned,
// deduped by ID against hypotheses.jsonl rows already planned
// with source "chain" (hunt then validate must not double-plan
// the same hop). Returns (planned, deduped).
func appendChainHypotheses(runDir string, hyps []planner.Hypothesis) (int, int, error) {
	if len(hyps) == 0 || runDir == "" {
		return 0, 0, nil
	}
	seen := map[string]bool{}
	if data, err := os.ReadFile(filepath.Join(runDir, "hypotheses.jsonl")); err == nil {
		for _, line := range strings.Split(string(data), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			var ev hypothesisEvent
			if json.Unmarshal([]byte(line), &ev) == nil &&
				ev.Source == "chain" && ev.Event == "planned" {
				seen[ev.Hypothesis.ID] = true
			}
		}
	}
	var fresh []planner.Hypothesis
	deduped := 0
	for _, h := range hyps {
		if seen[h.ID] {
			deduped++
			continue
		}
		seen[h.ID] = true
		fresh = append(fresh, h)
	}
	if err := appendHypothesisEvents(runDir, "chain", fresh, "planned"); err != nil {
		return 0, deduped, err
	}
	return len(fresh), deduped, nil
}
