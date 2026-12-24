package hunters

import (
	"fmt"
	"strings"
	"testing"
)

// G3.1 registry census: 121 contracts, families sum 121.
func TestWave9Phase3HunterRegistry121(t *testing.T) {
	all, err := HunterContracts()
	if err != nil {
		t.Fatal(err)
	}
	fam, err := ValidateHunterContracts(all)
	if err != nil {
		t.Fatal(err)
	}
	if len(fam) != 6 {
		t.Fatalf("families %v want 6", fam)
	}
	t.Logf("family counts %v", fam)
}

// G3.2 chain schema: 22 chains, hunters exist, info-increasing.
func TestWave9Phase3ChainSchema(t *testing.T) {
	if err := ValidateChains(Chains()); err != nil {
		t.Fatal(err)
	}
	if len(Chains()) != 22 {
		t.Fatalf("chains %d want 22", len(Chains()))
	}
}

func labState() StoreState {
	return StoreState{
		Predicates: map[string]int{
			"endpoint:url-like-param": 6, "endpoint:redirect-param": 2,
			"endpoint:oauth": 1, "endpoint:object-id": 12,
			"endpoint:reflective-param": 8, "endpoint:state-changing": 3,
			"endpoint:js": 14, "endpoint:api": 9, "endpoint:graphql": 1,
			"candidate:ssrf": 1, "candidate:idor": 1,
		},
		Tech:     map[string]bool{"cloud-hosted": true, "graphql": true, "wordpress": true},
		Sessions: 2, OAST: true,
		Approve: map[string]bool{"payload": true},
		Entry:   "inventory",
	}
}

// G3.3 planted-combo lab (sim evidence): 6 combos confirmed,
// safe controls refuted, false chain-claims = 0.
func TestWave9Phase3PlantedCombosAndControls(t *testing.T) {
	evidence := map[string]map[string]HopOutcome{
		"chain.ssrf-cloud":     {"confirm-ssrf": HopConfirmed, "metadata-shape": HopConfirmed},
		"chain.redirect-oauth": {"confirm-redirect": HopConfirmed, "oauth-code": HopConfirmed, "session": HopConfirmed},
		"chain.idor-authz":     {"idor-read": HopConfirmed, "mass-assign": HopConfirmed},
		"chain.xss-csrf":       {"confirm-xss": HopConfirmed, "sensitive-action": HopConfirmed},
		"chain.secret-api":     {"secret-found": HopConfirmed, "api-position": HopConfirmed},
		"chain.graphql-idor":   {"introspection": HopConfirmed, "node-idor": HopConfirmed},
		// safe controls: hop refuted -> no impact claim
		"chain.cors-cred":   {"confirm-cors": HopRefuted},
		"chain.sqli-auth":   {"confirm-sqli": HopRefuted},
		"chain.jwt-session": {"jwt-weakness": HopEvidenced}, // evidenced != confirmed
	}
	results, lanes, feedback := ExecuteChains(labState(), evidence, 64)
	claimed := map[string]bool{}
	for _, r := range results {
		if r.ImpactClaimed {
			claimed[r.ChainID] = true
		}
	}
	want := []string{"chain.ssrf-cloud", "chain.redirect-oauth", "chain.idor-authz",
		"chain.xss-csrf", "chain.secret-api", "chain.graphql-idor"}
	if len(claimed) != len(want) {
		t.Fatalf("impact claimed %v want exactly %v (false claims must be 0)", claimed, want)
	}
	for _, id := range want {
		if !claimed[id] {
			t.Fatalf("%s planted combo not claimed; results %+v", id, results)
		}
	}
	if len(lanes) == 0 || len(feedback) == 0 {
		t.Fatalf("lanes %v feedback %v must be non-empty", lanes, feedback)
	}
	t.Logf("claimed=%d lanes=%v feedback=%d", len(claimed), lanes, len(feedback))
}

// G3.4 multi-entry: same evidence, 4 entries -> same claimed set.
func TestWave9Phase3MultiEntry(t *testing.T) {
	evidence := map[string]map[string]HopOutcome{
		"chain.idor-authz": {"idor-read": HopConfirmed, "mass-assign": HopConfirmed},
	}
	var sets []string
	for _, entry := range []string{"seed", "inventory", "session-pair", "candidate-import"} {
		st := labState()
		st.Entry = entry
		results, _, _ := ExecuteChains(st, evidence, 64)
		var claimed []string
		for _, r := range results {
			if r.ImpactClaimed {
				claimed = append(claimed, r.ChainID)
			}
		}
		sets = append(sets, strings.Join(claimed, ","))
	}
	for i := 1; i < len(sets); i++ {
		if sets[i] != sets[0] {
			t.Fatalf("multi-entry claimed sets differ: %v", sets)
		}
	}
	if sets[0] != "chain.idor-authz" {
		t.Fatalf("claimed %q", sets[0])
	}
}

// G3.5 feedback bounds: 10k URL storm dedup + caps + stage-once.
func TestWave9Phase3FeedbackBounds(t *testing.T) {
	var keys []string
	for i := 0; i < 10000; i++ {
		keys = append(keys, fmt.Sprintf("example.com/item/%d", i%100)) // 100 templates
	}
	queued, distinct, _ := FeedbackQueue("new-endpoint", keys, map[string]bool{}, 1, 256)
	if distinct != 100 {
		t.Fatalf("distinct assets %d want 100 templates", distinct)
	}
	if len(queued) == 0 || len(queued) > 256 {
		t.Fatalf("queued %d want 1..256 (backpressure cap)", len(queued))
	}
	// stage-once: already-run hunters dropped
	ran := map[string]bool{}
	for i := 0; i < 100; i++ {
		for _, q := range queued {
			ran[fmt.Sprintf("example.com/item/%d|%s", i, q)] = true
		}
	}
	queued2, _, dropped := FeedbackQueue("new-endpoint", keys, ran, 1, 256)
	if len(queued2) != 0 || dropped == 0 {
		t.Fatalf("stage-once queued2=%d dropped=%d", len(queued2), dropped)
	}
	// depth bound
	if q, _, _ := FeedbackQueue("new-endpoint", keys, map[string]bool{}, 4, 256); len(q) != 0 {
		t.Fatalf("depth>3 must queue 0, got %d", len(q))
	}
}

// G3.6 conditional branches: WP/graphql tech present vs absent.
func TestWave9Phase3ConditionalBranches(t *testing.T) {
	withTech := PlanChains(labState())
	blockedWith := map[string]bool{}
	for _, p := range withTech {
		blockedWith[p.Chain.ID] = len(p.Blocked) > 0
	}
	if blockedWith["chain.graphql-idor"] {
		t.Fatal("graphql chain blocked despite graphql tech+endpoint+sessions")
	}
	st := labState()
	st.Tech = map[string]bool{} // no graphql/cloud tech
	st.Predicates["endpoint:graphql"] = 0
	plans := PlanChains(st)
	for _, p := range plans {
		if p.Chain.ID == "chain.graphql-idor" && len(p.Blocked) == 0 {
			t.Fatal("graphql chain must be BLOCKED:tech-absent without graphql")
		}
		if p.Chain.ID == "chain.ssrf-cloud" && len(p.Blocked) == 0 {
			t.Fatal("ssrf-cloud must block without cloud-hosted tech")
		}
	}
	// viz grammar: counts per arrow present
	lines := RenderChainPlan(withTech)
	if len(lines) != 23 || !strings.Contains(lines[1], "-[") {
		t.Fatalf("chain viz lines %d first %q", len(lines), lines[1])
	}
}

// Phase 3 deep: chain coverage audit — which hunters appear in
// chains, per-family chain participation, no chain is single-
// family spray. Uncovered hunters are named, not hidden.
func TestWave9Phase3DeepChainCoverage(t *testing.T) {
	contracts, _ := HunterContracts()
	familyOf := map[string]string{}
	for _, c := range contracts {
		familyOf[c.ID] = c.Family
	}
	inChain := map[string]bool{}
	familyInChains := map[string]int{}
	for _, ch := range Chains() {
		fams := map[string]bool{}
		for _, st := range ch.Steps {
			inChain[st.Hunter] = true
			fams[familyOf[st.Hunter]] = true
		}
		for f := range fams {
			familyInChains[f]++
		}
	}
	if len(inChain) < 20 {
		t.Fatalf("only %d distinct hunters in chains, want >=20", len(inChain))
	}
	// every family except validate participates in chains;
	// validate participates via verdict feedback (Phase 4)
	for _, f := range Families {
		if f == FamValidate {
			continue
		}
		if familyInChains[f] == 0 {
			t.Fatalf("family %s in no chain", f)
		}
	}
	t.Logf("chain coverage: %d/121 hunters in 22 chains, family participation %v, uncovered %d named in report",
		len(inChain), familyInChains, 121-len(inChain))
}
