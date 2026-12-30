package planner

// NEXT133 budget allocator proof: reserve chain/authz ke
// liye, lease floor 75%, zyada value kam kata, kul hisaab
// judta hai, hypothesis na ho to inactive named.

import (
	"strings"
	"testing"
)

func TestNext133BudgetAllocatorReserveAndFloor(t *testing.T) {
	hyps := []Hypothesis{
		{Class: ClassAuthz, PayoffRank: PayoffAuthz, ProfileScore: 10, Families: []string{"idor-bola", "authz"}},
		{Class: ClassInjection, PayoffRank: PayoffInjection, ProfileScore: 15, Families: []string{"xss", "sqli"}},
		{Class: ClassInjection, PayoffRank: PayoffInjection, ProfileScore: 5, Families: []string{"xss", "sqli"}},
		{Class: ClassRace, PayoffRank: PayoffRace, Families: []string{"race"}},
	}
	runners := []BudgetRunner{
		{Name: "sqli-deep", Families: []string{"sqli"}, BaseCap: 1200},
		{Name: "xss-deep", Families: []string{"xss"}, BaseCap: 600},
		{Name: "xpath-deep", Families: []string{"xpath"}, BaseCap: 200},
	}
	plan := AllocateBudget(hyps, runners)
	if plan.Total != 2000 {
		t.Fatalf("total=%d want 2000", plan.Total)
	}
	if plan.Reserve <= 0 || plan.Reserve > 200 {
		t.Fatalf("reserve=%d want 0<reserve<=200 (kul ka 10%%)", plan.Reserve)
	}
	sum := plan.Reserve
	lease := map[string]int{}
	for _, a := range plan.Allocations {
		sum += a.Lease
		lease[a.Name] = a.Lease
		if a.Lease < a.BaseCap*3/4 {
			t.Fatalf("%s lease %d floor 75%% (%d) se neeche", a.Name, a.Lease, a.BaseCap*3/4)
		}
		if a.Lease > a.BaseCap {
			t.Fatalf("%s lease %d base %d se zyada -- volume badha", a.Name, a.Lease, a.BaseCap)
		}
		if strings.TrimSpace(a.Reason) == "" {
			t.Fatalf("%s khaali wajah", a.Name)
		}
	}
	if sum != plan.Total {
		t.Fatalf("hisaab nahi judta: leases+reserve=%d total=%d", sum, plan.Total)
	}
	// Zyada value (sqli) ka katauti-anupaat kam value (xpath)
	// se kam ya barabar.
	sqliTrimPct := float64(1200-lease["sqli-deep"]) / 1200
	xpathTrimPct := float64(200-lease["xpath-deep"]) / 200
	if sqliTrimPct > xpathTrimPct {
		t.Fatalf("zyada value zyada kata: sqli %.3f xpath %.3f", sqliTrimPct, xpathTrimPct)
	}
	// Value order: sqli/xss xpath se upar.
	if plan.Allocations[len(plan.Allocations)-1].Name != "xpath-deep" {
		t.Fatalf("value order galat: %+v", plan.Allocations)
	}
	if !strings.Contains(plan.ReserveReason, "reserve") {
		t.Fatalf("reserve wajah named nahi: %q", plan.ReserveReason)
	}
	// Determinism.
	again := AllocateBudget(hyps, runners)
	if again.Reserve != plan.Reserve || again.LeaseFor("sqli-deep") != plan.LeaseFor("sqli-deep") {
		t.Fatalf("determinism fail: %+v vs %+v", again, plan)
	}
}

func TestNext133BudgetAllocatorInactiveNamed(t *testing.T) {
	plan := AllocateBudget(nil, []BudgetRunner{{Name: "sqli-deep", BaseCap: 1200}})
	if plan.Reserve != 0 || plan.LeaseFor("sqli-deep") != 1200 {
		t.Fatalf("inactive allocator ne cap badla: %+v", plan)
	}
	if !strings.Contains(plan.ReserveReason, "inactive") {
		t.Fatalf("inactive wajah named nahi: %q", plan.ReserveReason)
	}
	// Sirf injection hypothesis: reserve demand nahi, katauti 0.
	plan2 := AllocateBudget(
		[]Hypothesis{{Class: ClassInjection, PayoffRank: PayoffInjection, Families: []string{"sqli"}}},
		[]BudgetRunner{{Name: "sqli-deep", Families: []string{"sqli"}, BaseCap: 1200}})
	if plan2.Reserve != 0 || plan2.LeaseFor("sqli-deep") != 1200 {
		t.Fatalf("bina authz demand katauti hui: %+v", plan2)
	}
}
