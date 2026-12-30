package main

// NEXT135 generation loop proof: agla hop usi hunt me, rank
// order, reserve budget, approve-gated ran 0, impact 0.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
)

func genHop135(chain, step, hunter string, rank int) chainNextHop {
	return chainNextHop{ChainID: chain, StepID: step, Hunter: hunter,
		State: "hypothesised", PayoffRank: rank,
		HypothesisID: "hyp-" + step, Endpoint: "http://127.0.0.1:18135/api/fetch?url=x",
		Param: "url", PrevStepID: "confirm-ssrf"}
}

func TestNext135GenerationLoopRankReserveAndNextGen(t *testing.T) {
	dir := t.TempDir()
	initial := chainLoopReport{Phase: "hunt", Hosts: []chainHostReport{{
		Host: "127.0.0.1",
		NextHops: []chainNextHop{
			genHop135("chain.proto-pollution", "dom-xss-shape", "H16", 2),
			genHop135("chain.sqli-auth", "validate-data-position", "H12", 1),
			{ChainID: "chain.ssrf-cloud", StepID: "metadata-shape", Hunter: "H07",
				State: "blocked", Blocked: []string{"tech:cloud-hosted"}},
		},
	}}}
	var order []string
	exec := func(hop chainGenerationHop, budget int) chainGenerationProbe {
		order = append(order, hop.Hop.StepID)
		if budget <= 0 || budget > 24 {
			t.Errorf("budget %d, want 1..24 per-hop cap", budget)
		}
		probes := 10
		if probes > budget {
			probes = budget // NEXT142 per-hop cap table (cache cap 6)
		}
		return chainGenerationProbe{Probes: probes, Outcome: "probed-clean",
			Reason: "evidence endpoint par targeted probe, cell journal me",
			Candidates: []core.Candidate{{ID: "GEN-" + hop.Hop.StepID,
				Module: "gen", Title: "generation candidate", URL: hop.Hop.Endpoint}}}
	}
	recompute := func(cands []core.Candidate) chainLoopReport {
		// Generation 2: pehle hop ke candidate se naya hop khula.
		return chainLoopReport{Phase: "hunt", ImpactClaimed: 0, Hosts: []chainHostReport{{
			Host:     "127.0.0.1",
			NextHops: []chainNextHop{genHop135("chain.cache-xss", "poison-xss", "PSW11", 2)},
		}}}
	}
	rep := runChainGenerations(chainGenerationInput{
		RunDir: dir, Reserve: 35, MaxGenerations: 3, PerHopCap: 24,
		Approved: map[string]bool{"payloads": true},
		Initial:  initial, Execute: exec, Recompute: recompute,
	})
	// Rank order: payoff 1 pehle, fir 2; generation 2 ka hop baad me.
	want := "validate-data-position,dom-xss-shape,poison-xss"
	if strings.Join(order, ",") != want {
		t.Fatalf("order = %v, want %s", order, want)
	}
	if rep.Generations != 2 || rep.Probed != 3 {
		t.Fatalf("generations=%d probed=%d, want 2/3", rep.Generations, rep.Probed)
	}
	if rep.ReserveSpent != 26 || rep.ReserveLeft != 9 {
		t.Fatalf("reserve spent=%d left=%d, want 26/9 NEXT142 cap table (10+10+6, reserve se bahar kharch 0)",
			rep.ReserveSpent, rep.ReserveLeft)
	}
	if rep.Final.ImpactClaimed != 0 {
		t.Fatalf("impact claimed %d, hunt me har hop confirmed bina 0 hona chahiye", rep.Final.ImpactClaimed)
	}
	data, err := os.ReadFile(filepath.Join(dir, "chain-generations.jsonl"))
	if err != nil || !strings.Contains(string(data), "validate-data-position") {
		t.Fatalf("generation journal nahi: err=%v data=%s", err, data)
	}
	for _, r := range rep.Records {
		if r.Reason == "" {
			t.Fatalf("khaali wajah record: %+v", r)
		}
	}
}

func TestNext135GenerationApproveGateRanZero(t *testing.T) {
	dir := t.TempDir()
	initial := chainLoopReport{Phase: "hunt", Hosts: []chainHostReport{{
		Host: "127.0.0.1",
		NextHops: []chainNextHop{
			genHop135("chain.race-financial", "race", "H08", 1),
			genHop135("chain.graphql-idor", "introspection", "H06", 1),
			genHop135("chain.proto-pollution", "dom-xss-shape", "H16", 2),
		},
	}}}
	ran := 0
	rep := runChainGenerations(chainGenerationInput{
		RunDir: dir, Reserve: 100, MaxGenerations: 3, PerHopCap: 24,
		Approved: map[string]bool{}, // koi approve nahi
		Initial:  initial,
		Execute: func(hop chainGenerationHop, budget int) chainGenerationProbe {
			ran++
			return chainGenerationProbe{Probes: 1, Outcome: "probed", Reason: "x"}
		},
		Recompute: func(cands []core.Candidate) chainLoopReport { return initial },
	})
	if ran != 0 || rep.Probed != 0 || rep.ReserveSpent != 0 {
		t.Fatalf("bina approve ran=%d probed=%d spent=%d, want sab 0", ran, rep.Probed, rep.ReserveSpent)
	}
	if rep.BlockedApprove != 3 {
		t.Fatalf("blocked-approve=%d, want 3 named", rep.BlockedApprove)
	}
}

func TestNext135GenerationReserveEmptyNamed(t *testing.T) {
	initial := chainLoopReport{Phase: "hunt", Hosts: []chainHostReport{{
		Host:     "127.0.0.1",
		NextHops: []chainNextHop{genHop135("chain.proto-pollution", "dom-xss-shape", "H16", 1)},
	}}}
	ran := 0
	rep := runChainGenerations(chainGenerationInput{
		RunDir: t.TempDir(), Reserve: 0, MaxGenerations: 3, PerHopCap: 24,
		Approved: map[string]bool{"payloads": true}, Initial: initial,
		Execute: func(hop chainGenerationHop, budget int) chainGenerationProbe {
			ran++
			return chainGenerationProbe{Probes: 1, Outcome: "probed", Reason: "x"}
		},
		Recompute: func(cands []core.Candidate) chainLoopReport { return initial },
	})
	if ran != 0 || rep.Probed != 0 {
		t.Fatalf("reserve 0 par probe chala ran=%d", ran)
	}
	found := false
	for _, r := range rep.Records {
		if strings.Contains(r.Reason, "budget-reserve") {
			found = true
		}
	}
	if !found {
		t.Fatalf("reserve-empty wajah named nahi: %+v", rep.Records)
	}
}
