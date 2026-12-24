package hunters

// Wave9 Phase 4: validate/report feedback, starved-hunter naming,
// signal install triggers, OAST late-hit chain reopen, and the AI
// chain-proposal compiler gate. These close the tool-to-tool loop:
// tool output -> asset -> hunter -> candidate -> validate verdict
// -> chain edge state -> report evidence -> next-move plan.

import (
	"fmt"
	"sort"
	"strings"
)

// StarvedHunters names hunters whose consumed asset kind existed
// in the store but who received 0 assets — a router/parser bug
// until proven clean target. received maps hunter ID -> assets.
func StarvedHunters(state StoreState, received map[string]int) []string {
	contracts, _ := HunterContracts()
	kindPresent := map[string]bool{}
	for pred, n := range state.Predicates {
		if n <= 0 {
			continue
		}
		kindPresent[pred] = true
		if strings.HasPrefix(pred, "endpoint:") {
			// Only the generic kind is implied. Marking every
			// endpoint:* subkind present inflated the starved
			// list with false positives (lane C S3.2).
			kindPresent["Endpoint"] = true
		}
		if strings.HasPrefix(pred, "candidate:") {
			kindPresent["Candidate"] = true
		}
		if strings.HasPrefix(pred, "host:") {
			kindPresent["Host"] = true
		}
	}
	if state.Sessions >= 2 {
		kindPresent["SessionPair"] = true
	}
	var starved []string
	for _, c := range contracts {
		if received[c.ID] > 0 {
			continue
		}
		for _, cons := range c.Consumes {
			present := kindPresent[cons]
			if strings.HasPrefix(cons, "Endpoint[paramClass:") {
				present = kindPresent["Endpoint"]
			}
			if present {
				starved = append(starved, c.ID+"("+c.Family+")")
				break
			}
		}
	}
	sort.Strings(starved)
	return starved
}

// ApplyValidateVerdicts folds validate verdicts back into chain
// evidence: verdicts maps "chainID/stepID" -> confirmed|refuted|
// needs-review. Confirmed/refuted update hop outcomes; needs-review
// leaves the hop evidenced (never claimed). Returns updated
// evidence plus report lines carrying chain evidence.
func ApplyValidateVerdicts(evidence map[string]map[string]HopOutcome, verdicts map[string]string) (map[string]map[string]HopOutcome, []string) {
	out := map[string]map[string]HopOutcome{}
	for k, v := range evidence {
		out[k] = map[string]HopOutcome{}
		for kk, vv := range v {
			out[k][kk] = vv
		}
	}
	var lines []string
	keys := make([]string, 0, len(verdicts))
	for k := range verdicts {
		keys = append(keys, k)
	}
	sort.Strings(keys)
	for _, k := range keys {
		parts := strings.SplitN(k, "/", 2)
		if len(parts) != 2 {
			lines = append(lines, "validate verdict ignored (bad key): "+k)
			continue
		}
		chainID, stepID := parts[0], parts[1]
		if out[chainID] == nil {
			out[chainID] = map[string]HopOutcome{}
		}
		switch verdicts[k] {
		case "confirmed":
			out[chainID][stepID] = HopConfirmed
			lines = append(lines, fmt.Sprintf("chain evidence: %s hop %s CONFIRMED by validate", chainID, stepID))
		case "refuted":
			out[chainID][stepID] = HopRefuted
			lines = append(lines, fmt.Sprintf("chain evidence: %s hop %s REFUTED by validate (no impact claim)", chainID, stepID))
		default:
			if out[chainID][stepID] == "" {
				out[chainID][stepID] = HopEvidenced
			}
			lines = append(lines, fmt.Sprintf("chain evidence: %s hop %s needs-review (evidenced, not claimed)", chainID, stepID))
		}
	}
	return out, lines
}

// SignalPack is an on-demand install offer triggered by a detected
// tech/service signal. Building offers never installs anything;
// approval is required per pack and size is shown before download
// (unknown size is stated, never invented).
type SignalPack struct {
	Signal   string
	Tools    []string
	Reason   string
	Approval bool
	// SizeNote states download/dataset size when known from
	// research, else "size unknown - shown at install plan".
	// Lane names windows/wsl so a WSL pack is never offered as
	// a native install. Building an offer installs nothing.
	SizeNote string
	Lane     string
}

// SignalPacks maps detected signals to tool packs (design §2.4
// signal trigger). Only signals present in the store produce
// offers; absent tech produces no offer and no install prompt.
func SignalPacks(state StoreState) []SignalPack {
	var packs []SignalPack
	add := func(signal string, tools []string, reason string) {
		packs = append(packs, SignalPack{Signal: signal, Tools: tools, Reason: reason, Approval: true})
	}
	if state.Tech["wordpress"] {
		add("tech:wordpress", []string{"wpprobe", "wpscan"}, "WordPress detected: wp fingerprint + scanner feed wordpress-hunters")
	}
	if state.Tech["nextjs"] || state.Tech["next.js"] {
		add("tech:nextjs", []string{"nextr4y"}, "Next.js detected: route discovery feeds endpoint inventory")
	}
	if state.Tech["graphql"] || state.Predicates["endpoint:graphql"] > 0 {
		packs = append(packs, SignalPack{Signal: "endpoint:graphql", Tools: []string{"kiterunner"}, Reason: "GraphQL/API endpoint: API route discovery feeds graphql-idor chain", Approval: true, SizeNote: "routes dataset ~40MB compressed / ~183MB decompressed (lane B S10) - warn before download", Lane: "either"})
	}
	if state.Predicates["host:dangling-cname"] > 0 {
		add("host:dangling-cname", []string{"subzy"}, "Dangling CNAME: takeover corroboration for dnsx candidate")
	}
	return packs
}

// OASTReopen maps a late OAST hit (correlation id = chainID/stepID
// that emitted the token) to the exact chain step to re-open.
// Unknown correlation ids reopen nothing — counted, never sprayed.
func OASTReopen(correlationID string) (chainID, stepID string, ok bool) {
	parts := strings.SplitN(correlationID, "/", 2)
	if len(parts) != 2 {
		return "", "", false
	}
	for _, ch := range Chains() {
		if ch.ID != parts[0] {
			continue
		}
		for _, st := range ch.Steps {
			if st.ID == parts[1] {
				return ch.ID, st.ID, true
			}
		}
	}
	return "", "", false
}

// CompileAIChainProposal is the deterministic compiler gate for
// AI-proposed chains: every hunter must exist in the registry,
// every granted position must be a known position shape, and no
// step may grant its own requirement. Rejections carry receipts;
// AI never invents a chain edge. Accepted proposals are returned
// unchanged for strategy scoring (advisory only).
func CompileAIChainProposal(proposed Chain) (Chain, []string) {
	var receipts []string
	contracts, _ := HunterContracts()
	known := map[string]bool{}
	for _, c := range contracts {
		known[c.ID] = true
	}
	if proposed.ID == "" || len(proposed.Steps) == 0 {
		receipts = append(receipts, "rejected: empty chain id or steps")
	}
	if len(proposed.Steps) < 2 {
		receipts = append(receipts, "rejected: chain needs >=2 hops (single hop is a finding, not a chain)")
	}
	seenStep := map[string]bool{}
	for _, st := range proposed.Steps {
		if seenStep[st.ID] {
			receipts = append(receipts, fmt.Sprintf("rejected: duplicate step %q", st.ID))
		}
		seenStep[st.ID] = true
		if !known[st.Hunter] {
			receipts = append(receipts, fmt.Sprintf("rejected: step %s invented hunter %q", st.ID, st.Hunter))
		}
		if len(st.Grants) == 0 && !strings.HasPrefix(st.ID, "validate-") {
			receipts = append(receipts, fmt.Sprintf("rejected: step %s grants nothing and is not validate-*", st.ID))
		}
		for _, g := range st.Grants {
			if !ValidPositions[g] {
				receipts = append(receipts, fmt.Sprintf("rejected: step %s grants %q outside closed position enum", st.ID, g))
			}
			for _, r := range st.Requires {
				if g == r {
					receipts = append(receipts, fmt.Sprintf("rejected: step %s grants its own requirement %s", st.ID, g))
				}
			}
		}
	}
	if len(receipts) > 0 {
		return Chain{}, receipts
	}
	return proposed, []string{"accepted: all hunters registry-known, edges information-increasing"}
}

// PlanBudget estimates requests for selected (unblocked) chains
// against the per-host limiter budget. Estimate only, labelled.
func PlanBudget(plans []ChainPlan, ratePerSec, seconds int) (estimatedRequests, budget int, over bool) {
	for _, p := range plans {
		if len(p.Blocked) == 0 {
			estimatedRequests += len(p.Chain.Steps) * 20 // hop probe estimate
		}
	}
	budget = ratePerSec * seconds
	return estimatedRequests, budget, estimatedRequests > budget
}
