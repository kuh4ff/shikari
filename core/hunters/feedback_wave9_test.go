package hunters

import (
	"strings"
	"testing"

	"shikari/core/oast"
)

func TestWave9Phase4ValidateFeedbackAndStarved(t *testing.T) {
	evidence := map[string]map[string]HopOutcome{
		"chain.idor-authz": {"idor-read": HopEvidenced, "mass-assign": HopEvidenced},
	}
	updated, lines := ApplyValidateVerdicts(evidence, map[string]string{
		"chain.idor-authz/idor-read":   "confirmed",
		"chain.idor-authz/mass-assign": "needs-review",
	})
	results, _, _ := ExecuteChains(labState(), updated, 64)
	for _, r := range results {
		if r.ChainID == "chain.idor-authz" && r.ImpactClaimed {
			t.Fatal("needs-review hop must not claim impact")
		}
	}
	if len(lines) != 2 || !strings.Contains(lines[0], "CONFIRMED") {
		t.Fatalf("report lines %v", lines)
	}
	// refuted verdict kills claim
	updated2, _ := ApplyValidateVerdicts(updated, map[string]string{
		"chain.idor-authz/mass-assign": "refuted",
	})
	results, _, _ = ExecuteChains(labState(), updated2, 64)
	for _, r := range results {
		if r.ChainID == "chain.idor-authz" && r.ImpactClaimed {
			t.Fatal("refuted hop must not claim impact")
		}
	}
	// starved: endpoint surface exists, nobody received -> named
	starved := StarvedHunters(labState(), map[string]int{})
	if len(starved) == 0 {
		t.Fatal("starved hunters must be named when surface exists and 0 received")
	}
	// everyone received -> none starved
	received := map[string]int{}
	contracts, _ := HunterContracts()
	for _, c := range contracts {
		received[c.ID] = 1
	}
	if s := StarvedHunters(labState(), received); len(s) != 0 {
		t.Fatalf("starved %v want none", s)
	}
}

func TestWave9Phase4SignalPacksOASTAndAICompiler(t *testing.T) {
	packs := SignalPacks(labState()) // wordpress+graphql in lab state
	found := map[string]bool{}
	for _, p := range packs {
		found[p.Signal] = true
		if !p.Approval || len(p.Tools) == 0 {
			t.Fatalf("pack %+v must need approval and name tools", p)
		}
	}
	if !found["tech:wordpress"] || !found["endpoint:graphql"] {
		t.Fatalf("signal packs %v want wordpress+graphql", packs)
	}
	if packs := SignalPacks(StoreState{Predicates: map[string]int{}, Tech: map[string]bool{}}); len(packs) != 0 {
		t.Fatalf("no signal must offer no pack, got %v", packs)
	}
	// OAST late hit reopens exact step only
	chainID, stepID, ok := OASTReopen(oast.Record{ChainID: "chain.ssrf-cloud", StepID: "confirm-ssrf"})
	if !ok || chainID != "chain.ssrf-cloud" || stepID != "confirm-ssrf" {
		t.Fatalf("oast reopen %s/%s ok=%v", chainID, stepID, ok)
	}
	if _, _, ok := OASTReopen(oast.Record{ChainID: "chain.invented", StepID: "nope"}); ok {
		t.Fatal("unknown correlation must reopen nothing")
	}
	// AI compiler rejects invented hunter/edge with receipts
	_, receipts := CompileAIChainProposal(Chain{
		ID: "chain.ai-invented", Entries: []string{"candidate:x"}, Impact: "x",
		Steps: []ChainStep{{ID: "s1", Hunter: "H99", Requires: []string{"position:a"}, Grants: []string{"position:a"}}},
	})
	if len(receipts) < 2 {
		t.Fatalf("receipts %v want invented-hunter + self-grant rejections", receipts)
	}
	accepted, receipts := CompileAIChainProposal(Chains()[0])
	if accepted.ID == "" || len(receipts) != 1 {
		t.Fatalf("valid chain rejected: %v", receipts)
	}
	// budget estimate labelled, over-budget flagged
	est, budget, over := PlanBudget(PlanChains(labState()), 5, 60)
	if budget != 300 || est < 0 || (est > 300) != over {
		t.Fatalf("budget est=%d budget=%d over=%v", est, budget, over)
	}
}
