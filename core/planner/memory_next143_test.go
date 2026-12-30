package planner

import (
	"testing"
	"time"
)

// NEXT143 Seam D: boost same-payoff tie-break hi hai, band
// kabhi nahi todega. Boosted injection (payoff 2) unboosted
// authz (payoff 1) se upar nahi ja sakti.
func TestMemoryBoostNeverCrossesPayoffRank(t *testing.T) {
	st, _ := openTestStore(t)
	seedConfirmed(t, st, EngineR4, "e-commerce", time.Now())
	hyps := []Hypothesis{
		{ID: "hyp-inj", Endpoint: "GET /search", Class: ClassInjection, PayoffRank: PayoffInjection, Engine: EngineR4, Status: StatusOpen},
		{ID: "hyp-authz", Endpoint: "GET /api/user/123", Class: ClassAuthz, PayoffRank: PayoffAuthz, Engine: EngineR2, Status: StatusOpen},
	}
	mem := Memory{Enabled: true, History: st, TargetType: "e-commerce"}
	ordered := mem.Prioritise(hyps, nil)
	if err := st.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}
	if len(ordered) != 2 || ordered[0].ID != "hyp-authz" {
		t.Fatalf("boost crossed payoff band: order %s,%s want hyp-authz first (authz payoff 1 < injection 2)", ordered[0].ID, ordered[1].ID)
	}
}

func patternHyp(id, pat string, rank int) Hypothesis {
	return Hypothesis{ID: id, Endpoint: "GET /x/" + id, Class: ClassInjection, PayoffRank: rank, Engine: EngineR4, Status: StatusOpen, PatternID: pat}
}

func TestMemoryPatternCandidateBoostsWithinBand(t *testing.T) {
	now := time.Now()
	hyps := []Hypothesis{
		patternHyp("hyp-plain", "", PayoffInjection),
		patternHyp("hyp-pat", "pat.x", PayoffInjection),
		patternHyp("hyp-authz", "", PayoffAuthz),
	}
	out, reasons := ReorderByPatternMemory(hyps, []PatternOutcome{{PatternID: "pat.x", Outcome: "candidate", TS: now}}, now)
	if out[0].ID != "hyp-authz" {
		t.Fatalf("band toota: pehla %s want hyp-authz", out[0].ID)
	}
	if out[1].ID != "hyp-pat" || out[2].ID != "hyp-plain" {
		t.Fatalf("band ke andar candidate pattern upar nahi: %s,%s", out[1].ID, out[2].ID)
	}
	if len(reasons) != 1 {
		t.Fatalf("wajah named 1 chahiye, mili %v", reasons)
	}
}

func TestMemoryPatternFalsifiedDemotesWithinBandNotDeleted(t *testing.T) {
	now := time.Now()
	hyps := []Hypothesis{
		patternHyp("hyp-fals", "pat.y", PayoffInjection),
		patternHyp("hyp-open", "pat.z", PayoffInjection),
		patternHyp("hyp-plain", "", PayoffInjection),
	}
	out, _ := ReorderByPatternMemory(hyps, []PatternOutcome{
		{PatternID: "pat.y", Outcome: "falsified", TS: now},
		{PatternID: "pat.z", Outcome: "still-open", TS: now},
	}, now)
	if len(out) != 3 {
		t.Fatalf("delete hua: %d want 3", len(out))
	}
	if out[2].ID != "hyp-fals" {
		t.Fatalf("sirf-falsified neeche nahi: order %s,%s,%s", out[0].ID, out[1].ID, out[2].ID)
	}
}

func TestMemoryPatternAgedOutNoEffect(t *testing.T) {
	now := time.Now()
	hyps := []Hypothesis{
		patternHyp("hyp-aaa", "", PayoffInjection),
		patternHyp("hyp-zzz", "pat.old", PayoffInjection),
	}
	out, reasons := ReorderByPatternMemory(hyps, []PatternOutcome{
		{PatternID: "pat.old", Outcome: "candidate", TS: now.Add(-31 * 24 * time.Hour)},
	}, now)
	if out[0].ID != "hyp-aaa" || len(reasons) != 0 {
		t.Fatalf("aged-out row ne asar kiya: %s reasons=%v", out[0].ID, reasons)
	}
}

func TestMemoryDeferredCountedNotHidden(t *testing.T) {
	hyps := Generate(fixtureInventory(), nil)
	ledger := []LedgerRow{
		{HypothesisID: "hyp-prev-1", Engine: EngineR5, Verdict: "refused"},
		{HypothesisID: "hyp-prev-2", Engine: EngineR5, Verdict: "refused"},
	}
	mem := Memory{Enabled: true, TargetType: "e-commerce"}
	ordered := mem.Prioritise(hyps, ledger)
	if len(ordered) != len(hyps) {
		t.Fatalf("deferred delete hue: %d want %d", len(ordered), len(hyps))
	}
	n := CountDeferred(ordered)
	if n == 0 {
		t.Fatal("deferred gin-ti 0 — chhupa hisaab")
	}
	for _, h := range ordered {
		if h.Status == StatusDeferredByMemory && h.CloseReason == "" {
			t.Fatalf("deferred %s bina wajah", h.ID)
		}
	}
}
