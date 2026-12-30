package main

// Budget allocator hunt wire (NEXT133, design 4): hypothesis
// rank se deep-runner lease + chain/authz reserve. Lease
// RunOptions.BudgetLease se runner tak jata hai (DeepCap use
// sirf ghata sakta hai); plan budget.jsonl me journal hota
// hai wajah ke saath. NEXT146: execution order table-driven
// rank hai (10 rank + 1 hpp phase-pinned named, 11/11 rank
// daava nahi), reserve kharch ek ReserveLedger se teen
// class me (chain/authz-api-race/release-back asal dusri
// pass); injection runner reserve kha nahi sakte.

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"time"

	"shikari/core"
	"shikari/core/planner"
	"shikari/modules/pack"
)

// budgetRunnerSpecs deep runner + unke family + base cap.
// Base cap runner ke apne const se -- do jagah number nahi.
func budgetRunnerSpecs() []planner.BudgetRunner {
	return []planner.BudgetRunner{
		{Name: "ssrf-deep", Families: []string{"ssrf"}, BaseCap: pack.SSRFDeepCap},
		{Name: "open-redirect-deep", Families: []string{"open-redirect"}, BaseCap: pack.H15DeepCap},
		{Name: "sqli-deep", Families: []string{"sqli"}, BaseCap: pack.SQLIDeepCap},
		{Name: "xss-deep", Families: []string{"xss"}, BaseCap: pack.XSSDeepCap},
		{Name: "crlf-deep", Families: []string{"crlf"}, BaseCap: pack.CRLFDeepCap},
		{Name: "ssti-deep", Families: []string{"ssti"}, BaseCap: pack.SSTIDeepCap},
		{Name: "ldap-deep", Families: []string{"ldap"}, BaseCap: pack.LDAPDeepCap},
		{Name: "nosql-deep", Families: []string{"nosqli", "nosql"}, BaseCap: pack.NoSQLDeepCap},
		{Name: "ssi-deep", Families: []string{"ssi"}, BaseCap: pack.SSIDeepCap},
		{Name: "xpath-deep", Families: []string{"xpath"}, BaseCap: pack.XPathDeepCap},
		{Name: "hpp-deep", Families: []string{"hpp"}, BaseCap: pack.HPPDeepCap},
	}
}

// computeBudgetPlan allocator chalata hai + budget.jsonl
// journal. Journal fail hunt fail nahi karta, naam se bolta hai.
func computeBudgetPlan(runDir string, hyps []planner.Hypothesis) *planner.BudgetPlan {
	plan := planner.AllocateBudget(hyps, budgetRunnerSpecs())
	row := map[string]any{
		"ts": time.Now().Format(time.RFC3339), "event": "budget-plan",
		"total": plan.Total, "reserve": plan.Reserve,
		"reserve_reason": plan.ReserveReason, "allocations": plan.Allocations,
		"allocator_active": plan.Active, "reserve_chain_cap": plan.ReserveChainCap,
		"reserve_authz_api_race_cap": plan.ReserveAuthzCap,
	}
	if err := os.MkdirAll(runDir, 0o700); err == nil {
		if f, err := os.OpenFile(filepath.Join(runDir, "budget.jsonl"),
			os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600); err == nil {
			_ = json.NewEncoder(f).Encode(row)
			_ = f.Close()
		} else {
			fmt.Println("hunt: budget journal write failed (lease hisaab not recorded):", core.Redact(err.Error()))
		}
	}
	fmt.Printf("hunt: budget allocator: kul %d, chain/authz reserve %d (%s)\n",
		plan.Total, plan.Reserve, plan.ReserveReason)
	for _, a := range plan.Allocations {
		fmt.Printf("hunt: budget %s lease %d/%d value %d -- %s\n",
			a.Name, a.Lease, a.BaseCap, a.Value, a.Reason)
	}
	return &plan
}

// budgetLeaseOpts opts ki copy par runner ka lease lagata
// hai. Aggressive me lease bhi 5x (DeepCap ka scale waisa
// hi, reserve ka anupaat waisa hi).
func budgetLeaseOpts(opts core.RunOptions, plan *planner.BudgetPlan, runner string) core.RunOptions {
	lease := plan.LeaseFor(runner)
	if lease > 0 && opts.Aggressive {
		lease *= 5
	}
	opts.BudgetLease = lease
	return opts
}

// budgetSectionMD report bundle me budget hisaab: kul,
// reserve, har runner lease wajah ke saath. Absent journal
// = named gap (pre-NEXT133 run). NEXT139: model se
// (epoch-sliced plan+spend), RunDir dobara nahi; sum na
// jude to section me NAHI JUDTA + assertion fail bhi.
func budgetSectionMD(m *bundleModel) string {
	var b strings.Builder
	b.WriteString("## Budget allocator -- hypothesis-value lease (NEXT133)\n\n")
	d := m.Ledgers.Budget
	if !d.Present || !d.PlanPresent {
		b.WriteString("- budget: not-recorded -- budget.jsonl absent ya is cycle ke slice me budget-plan row nahi (pre-NEXT133 run ya purana plan reuse 0); fixed per-runner cap chala hoga, value allocation sabit nahi.\n")
		if d.PlannerOrderPresent {
			fmt.Fprintf(&b, "- planner-module-order: changed=%v modules %s -- %s (plan row nahi hai, lease hisaab isse sabit nahi).\n",
				d.PlannerOrderChanged, strings.Join(d.PlannerModules, ","), redactBundleText(d.PlannerOrderNote))
		}
		b.WriteString(ledgerPrevLine(d.ledgerCommon, "budget row"))
		b.WriteString("\n")
		return b.String()
	}
	if d.PlannerOrderPresent {
		fmt.Fprintf(&b, "- planner-module-order: changed=%v modules %s -- %s\n",
			d.PlannerOrderChanged, strings.Join(d.PlannerModules, ","), redactBundleText(d.PlannerOrderNote))
	}
	sum := d.Reserve
	for _, a := range d.Allocations {
		sum += a.Lease
	}
	fmt.Fprintf(&b, "- Kul budget %d, chain/authz reserve %d, leases+reserve=%d (hisaab %s). %s\n",
		d.Total, d.Reserve, sum,
		map[bool]string{true: "judta hai", false: "NAHI JUDTA"}[sum == d.Total],
		d.ReserveReason)
	for _, a := range d.Allocations {
		fmt.Fprintf(&b, "- %s lease %d/%d value %d -- %s\n", a.Name, a.Lease, a.BaseCap, a.Value, a.Reason)
	}
	fmt.Fprintf(&b, "- Chain generation reserve kharch (NEXT135): %d probe, %d generation, %d hop probed usi hunt me (journal chain-generations.jsonl); reserve left %d.\n", d.ReserveByClass["chain"], d.Generations, d.Probed, d.Reserve-d.Spent)
	// NEXT146 order line K4 assertion ke andar hai.
	if d.OrderPresent {
		var parts []string
		for _, pr := range d.Planned {
			part := fmt.Sprintf("%s(v%d,lease%d,phase%d", pr.Name, pr.Value, pr.Lease, pr.Phase)
			if pr.PinReason != "" {
				part += ",pin: " + pr.PinReason
			}
			parts = append(parts, part+")")
		}
		fmt.Fprintf(&b, "- execution-order: planned %s; executed %d/%d; allocator_active=%v; 10 rank + 1 hpp phase-pinned wajah ke saath (11/11 rank daava nahi); payload-probe phase0 pin, post/ws phase2 pin, unka volume kul ke bahar seema named; kul volume %d.\n",
			strings.Join(parts, " -> "), d.Executed, len(d.Planned), d.OrderActive, d.TotalVolume)
	} else {
		b.WriteString("- execution-order: not-recorded -- budget.jsonl me execution-order row nahi (pre-NEXT146 run); rank order sabit nahi, daava 0.\n")
	}
	if d.ReconcilePresent {
		fmt.Fprintf(&b, "- reserve teen class reconcile: chain %d + authz-api-race %d + release-back %d + left %d = reserve %d; blocked %v; release %v; budget approve ka badal nahi.\n",
			d.ReserveByClass["chain"], d.ReserveByClass["authz-api-race"], d.ReserveByClass["release-back"],
			d.ReserveLeft, d.ReconcileReserve, d.BlockedOutcomes, d.ReleaseOutcomes)
	}
	b.WriteString("- Lease base cap sirf ghata sakta hai, volume kabhi nahi badhta; reserve kharch kul budget ke andar hai.\n")
	b.WriteString(ledgerPrevLine(d.ledgerCommon, "budget row"))
	b.WriteString("\n")
	return b.String()
}
