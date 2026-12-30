package planner

// Value-based budget allocator (NEXT133, advanced-approach
// design 4, 29 Dec 2026).
//
// Pehle har deep runner ka fixed cap tha (sqli 1200, xss 600,
// baki 200) -- homepage param-heavy ho ya payment endpoint,
// budget ki nazar me farak sirf order ka tha. Allocator hunt
// budget (sab base cap ka jod, volume kabhi nahi badhta) ko
// hypothesis value par baantta hai:
//
//   - Runner value = uske families se milti hypothesis ka
//     payoff-weight + profile-score. Injection hypothesis
//     har injection runner ko thoda base value deti hai
//     (family naksha adhoora hai -- crlf/hpp family route
//     table me hai hi nahi, isliye zero-value par runner
//     bhooka nahi marega).
//   - Chain/authz reserve: authz/logic/api/race hypothesis
//     ho to kul budget ka 10% reserve banta hai jo injection
//     runner kha hi nahi sakte. Reserve kam-value runner se
//     zyada kat-ta hai, zyada-value se kam; kisi runner ka
//     lease base ke 75% se neeche kabhi nahi (sasta triage
//     sab par).
//   - Hypothesis hi na ho to allocator inactive named:
//     lease = base cap waisa hi, reserve 0.
//   - Deterministic: same hypothesis + same runner = same
//     lease har baar. Har lease wajah ke saath.
//
// NEXT146: reserve class-wise bantwara (chain floor 77 +
// authz-api-race demand share, kul wahi), execution order
// table-driven rank (10 rank + 1 hpp phase-pin), reserve
// kharch ek ReserveLedger se teen class me + release-back
// asal dusri pass. Cap starvation cell-level journal cell
// ledger budget-cap wajah se bolta hai.

import (
	"fmt"
	"sort"
)

// BudgetRunner is one deep runner asking for a lease.
type BudgetRunner struct {
	Name     string   `json:"name"`
	Families []string `json:"families,omitempty"`
	BaseCap  int      `json:"base_cap"`
}

// BudgetAllocation is one runner's lease + wajah.
type BudgetAllocation struct {
	Name    string `json:"name"`
	BaseCap int    `json:"base_cap"`
	Lease   int    `json:"lease"`
	Value   int    `json:"value"`
	Reason  string `json:"reason"`
}

// BudgetPlan is the whole hunt allocation hisaab.
type BudgetPlan struct {
	Total         int                `json:"total"`
	Reserve       int                `json:"reserve"`
	ReserveReason string             `json:"reserve_reason"`
	Allocations   []BudgetAllocation `json:"allocations"` // value order, zyada pehle
	// NEXT146: allocator active/inactive named + reserve
	// class split. ReserveChainCap + ReserveAuthzCap =
	// Reserve hamesha; release-back pool unspent hisse se
	// banta hai, plan-time teesra hissa nahi kata jata.
	Active             bool `json:"allocator_active"`
	ReserveChainCap    int  `json:"reserve_chain_cap"`
	ReserveAuthzCap    int  `json:"reserve_authz_api_race_cap"`
	ReserveChainDemand int  `json:"reserve_chain_demand,omitempty"`
	ReserveAuthzDemand int  `json:"reserve_authz_demand,omitempty"`
}

// AllocationFor returns one runner's allocation, if present.
func (p *BudgetPlan) AllocationFor(name string) (BudgetAllocation, bool) {
	if p == nil {
		return BudgetAllocation{}, false
	}
	for _, a := range p.Allocations {
		if a.Name == name {
			return a, true
		}
	}
	return BudgetAllocation{}, false
}

// LeaseFor returns the lease for one runner (0 = no lease,
// caller apna base cap rakhe).
func (p *BudgetPlan) LeaseFor(name string) int {
	if p == nil {
		return 0
	}
	for _, a := range p.Allocations {
		if a.Name == name {
			return a.Lease
		}
	}
	return 0
}

// AllocateBudget baantta hai. Pure function.
func AllocateBudget(hyps []Hypothesis, runners []BudgetRunner) BudgetPlan {
	plan := BudgetPlan{Active: len(hyps) > 0}
	for _, r := range runners {
		plan.Total += r.BaseCap
	}
	if len(hyps) == 0 || len(runners) == 0 || plan.Total == 0 {
		for _, r := range runners {
			plan.Allocations = append(plan.Allocations, BudgetAllocation{
				Name: r.Name, BaseCap: r.BaseCap, Lease: r.BaseCap,
				Reason: "allocator inactive named: hypothesis nahi, fixed base cap waisa hi",
			})
		}
		plan.ReserveReason = "reserve 0: hypothesis nahi, allocator inactive named"
		sortAllocations(plan.Allocations)
		return plan
	}
	// Value hisaab.
	values := make([]int, len(runners))
	reserveDemand := 0
	chainEntryDemand := 0
	chainDemand := 0
	authzDemand := 0
	for _, h := range hyps {
		w := (6-h.PayoffRank)*10 + min(h.ProfileScore, 20)
		if w < 0 {
			w = 0
		}
		switch h.Class {
		case ClassAuthz, ClassLogic, ClassAPISurface, ClassRace:
			reserveDemand += w
			authzDemand += w
		}
		// NEXT142 (c): chain-entry hypothesis reserve demand
		// me gine (flag ya cors/jwt/cache/upload/secret/
		// oauth/cookie family), sirf injection hunt me bhi.
		if h.ChainEntry || chainEntryFamily142(h.Families) {
			chainEntryDemand++
			chainDemand += w
		}
		for i, r := range runners {
			if h.Class == ClassInjection {
				values[i] += 5 // base value: family naksha adhoora hai
			}
			for _, f := range h.Families {
				for _, rf := range r.Families {
					if f == rf {
						values[i] += w
					}
				}
			}
		}
	}
	// Reserve target: authz/logic/api/race demand ho tabhi;
	// chain-entry demand par minimum floor 77 (9 mapped hop
	// cap jod), floor se upar target 360 cap waisa hi,
	// kul volume waisa hi.
	target := 0
	if authzDemand > 0 {
		target = plan.Total / 10
	}
	if chainEntryDemand > 0 && target < 77 {
		target = 77
	}
	// Trim kam-value se zyada: weight = base/(1+value/100).
	type trimInfo struct {
		idx    int
		weight float64
		max    int // base ka 25%
	}
	var infos []trimInfo
	weightSum := 0.0
	for i, r := range runners {
		maxTrim := r.BaseCap / 4
		w := float64(r.BaseCap) / (1 + float64(values[i])/100)
		infos = append(infos, trimInfo{i, w, maxTrim})
		weightSum += w
	}
	trims := make([]int, len(runners))
	if target > 0 && weightSum > 0 {
		for _, in := range infos {
			t := int(float64(target) * in.weight / weightSum)
			if t > in.max {
				t = in.max
			}
			trims[in.idx] = t
			plan.Reserve += t
		}
	}
	// NEXT142 floor top-up: chain-entry demand par reserve
	// kam se kam 77, katauti runner lease se waisi hi
	// (75% floor kabhi nahi tootta, maxTrim cap waisa hi).
	if chainEntryDemand > 0 && plan.Reserve < 77 {
		for plan.Reserve < 77 {
			best := -1
			for _, in := range infos {
				if trims[in.idx] < in.max && (best < 0 || in.weight > infos[best].weight) {
					best = in.idx
				}
			}
			if best < 0 {
				break
			}
			// infos index runner index se mel khata hai.
			trims[best]++
			plan.Reserve++
		}
	}
	for i, r := range runners {
		lease := r.BaseCap - trims[i]
		reason := fmt.Sprintf("hypothesis value %d (families %v); lease base %d ka %d%%", values[i], r.Families, r.BaseCap, lease*100/r.BaseCap)
		if trims[i] > 0 {
			reason += fmt.Sprintf("; chain/authz reserve me %d kata (kam value zyada kata, floor 75%%)", trims[i])
		} else if target > 0 {
			reason += "; reserve kata 0 (value zyada)"
		}
		plan.Allocations = append(plan.Allocations, BudgetAllocation{
			Name: r.Name, BaseCap: r.BaseCap, Lease: lease,
			Value: values[i], Reason: reason,
		})
	}
	if target > 0 {
		plan.ReserveReason = fmt.Sprintf("chain/authz reserve %d/%d (target %d = kul ka 10%%, authz/logic/api/race hypothesis value %d); injection runner ye hissa kha nahi sakte, asal kharch design 7 named baki",
			plan.Reserve, plan.Total, target, reserveDemand)
		if chainEntryDemand > 0 {
			plan.ReserveReason += fmt.Sprintf("; chain-entry demand %d hypothesis, minimum floor 77 (9 mapped hop cap jod), kul %d wahi, bacha reserve journal me named (release-back NEXT146)", chainEntryDemand, plan.Total)
		}
	} else {
		plan.ReserveReason = "reserve 0: authz/logic/api/race/chain-entry hypothesis nahi, katauti ki wajah nahi"
	}
	// NEXT146 demand-share split: kul reserve wahi, lease
	// hisaab purana hi. Chain hissa NEXT142(c) floor 77 se
	// (mapped hop cap jod; usse zyada chain kharch mapped
	// seema se ho hi nahi sakta), demand share usse upar
	// ho to share wala. Authz-api-race hissa bacha hua;
	// consumer apne hisse se zyada nahi kharch sakta,
	// bacha release pool me jata hai (journal wajah ke
	// saath, chup-chaap transfer nahi).
	plan.ReserveChainDemand = chainDemand
	plan.ReserveAuthzDemand = authzDemand
	if plan.Reserve > 0 {
		chainCap := 0
		switch {
		case authzDemand == 0:
			chainCap = plan.Reserve
		case chainDemand > 0:
			chainCap = plan.Reserve * chainDemand / (chainDemand + authzDemand)
			if chainCap < 77 {
				chainCap = 77
			}
		default:
			chainCap = 77
		}
		if chainCap > plan.Reserve {
			chainCap = plan.Reserve
		}
		plan.ReserveChainCap = chainCap
		plan.ReserveAuthzCap = plan.Reserve - chainCap
		plan.ReserveReason += fmt.Sprintf("; NEXT146 class split chain cap %d (floor 77, demand %d) + authz-api-race cap %d (demand %d) = reserve %d, release-back pool unspent se", plan.ReserveChainCap, chainDemand, plan.ReserveAuthzCap, authzDemand, plan.Reserve)
	}
	sortAllocations(plan.Allocations)
	return plan
}

func sortAllocations(a []BudgetAllocation) {
	sort.Slice(a, func(i, j int) bool {
		if a[i].Value != a[j].Value {
			return a[i].Value > a[j].Value
		}
		return a[i].Name < a[j].Name
	})
}

// chainEntryFamily142 NEXT142 A-batch family pehchan.
func chainEntryFamily142(families []string) bool {
	for _, f := range families {
		switch f {
		case "cors", "jwt", "cache", "upload", "secret", "oauth", "cookie", "cookie-scope", "chain-entry":
			return true
		}
	}
	return false
}
