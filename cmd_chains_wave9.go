package main

// `shikari chains` — wave9 Phase 3: 122 hunters interconnected
// (6 families) + 22 bug-combination chains DAG. Read-only plan
// view: registry census, family counts, chain graph with counts
// per arrow against an empty store (blocked preconditions named).
// A hypothesised chain is a hunting plan, never a finding; impact
// is claimed only when every hop is confirmed in a real hunt.

import (
	"fmt"
	"sort"

	"shikari/core/hunters"
)

func cmdChains(args []string) error {
	contracts, err := hunters.HunterContracts()
	if err != nil {
		return err
	}
	fam, err := hunters.ValidateHunterContracts(contracts)
	if err != nil {
		return err
	}
	if err := hunters.ValidateChains(hunters.Chains()); err != nil {
		return err
	}
	fmt.Printf("hunters: %d contracts (61 H + 46 BC + 15 PSW), empty consumes/emits 0\n", len(contracts))
	var fams []string
	for f := range fam {
		fams = append(fams, f)
	}
	sort.Strings(fams)
	for _, f := range fams {
		fmt.Printf("  %s: %d\n", f, fam[f])
	}
	fmt.Printf("chains: %d bug-combination flows, impact claimed only when every hop confirmed\n", len(hunters.Chains()))
	plans := hunters.PlanChains(hunters.StoreState{
		Predicates: map[string]int{}, Tech: map[string]bool{},
		Approve: map[string]bool{}, Entry: "seed",
	})
	for _, line := range hunters.RenderChainPlan(plans) {
		fmt.Println(line)
	}
	fmt.Println(hunters.PlanBudgetLine(plans)) // NEXT146 K2 PlanBudget consumer
	return nil
}
