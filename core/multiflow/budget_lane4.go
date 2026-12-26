package multiflow

// Budget/priority policy (multiflow-all Lane 4). Census
// sach: the 58-variant table costs 435 units one job each
// (cost 1..100, two cost-100 wide variants), priorities
// 10..60, MaxJobs up to 300 on single flows. The old
// budget (200 + 10/variant, hard cap 800) is a single
// pool: at 586 variants one job each would cost ~4400
// units, so the cap forces choice -- but nothing stops
// one tool, one target, one flow (MaxJobs 300) or the
// first checkpoint from eating the whole pool while
// higher-value distinct flows defer. Run() is sequential,
// so budget is also wall-clock: unbounded job count at
// 300-900s timeouts is how a hunt gets eaten.
//
// Policy shape: total stays bounded and grows sublinearly
// with table size; fairness caps (per-tool spent,
// per-target spent, per-flow jobs, wide-job count) force
// spread; checkpoint allowance is cumulative so early
// checkpoints cannot spend the validate reserve; every
// refusal is a named deferred record, retryable on a
// later checkpoint/second pass. Priority still decides
// order inside the caps; optional aging stops low
// priority starving forever behind fresh triggers.

import "fmt"

// BudgetPolicy bounds a Worklist beyond the total pool.
// Zero fields disable that cap. A nil policy in Options
// keeps the exact legacy behaviour (single pool only).
type BudgetPolicy struct {
	PerToolSpentCap    int  // max cost units one tool may spend per hunt
	PerTargetSpentCap  int  // max cost units spent on one target
	PerFlowJobCap      int  // max jobs one flow may run/observe (tightens Variant.MaxJobs, never loosens)
	WideCostThreshold  int  // cost >= this is a wide job (default 50)
	WideJobCap         int  // max wide jobs per hunt
	Aging              bool // queued jobs gain effective priority as iterations pass
	CheapFirstTieBreak bool // same priority: cheaper job first (more distinct flows per unit)
	// DistinctToolFirst (NEXT8): a tool that has not run yet
	// in this hunt outranks repeat jobs of an already-ran
	// tool by a flat ordering penalty on the repeat. Hunt-
	// next7 lab4: ffuf/feroxbuster/gobuster deferred at the
	// checkpoint deadline while repeat jobs of already-ran
	// tools consumed the window -- distinct coverage lost
	// to depth. The penalty is ordering only: gates, budget
	// caps and deferral names are untouched, and a repeat
	// job whose priority beats a distinct job by more than
	// the penalty still runs first (chain value wins).
	DistinctToolFirst bool
}

// distinctToolRepeatPenalty is the NEXT8 ordering penalty
// for a job whose tool already spent budget this hunt.
// Priority scale is 10..60; 15 lets a distinct mid-priority
// tool (ffuf content-precision 30) beat repeat jobs up to
// priority 44, while a top-priority repeat (60) still wins.
const distinctToolRepeatPenalty = 15

// BudgetForTable sizes the total pool for a variant table:
// 10 units per distinct variant, floor 200, cap 1200.
// At 58 variants = 580 (near the old 660); at 586 = 1200,
// i.e. roughly the top quarter by priority/cost runs and
// the rest defer by name for a second pass -- the hunt is
// protected by the cap, coverage honesty by the deferred
// records, not by pretending 586 variants fit one hunt.
func BudgetForTable(variants []Variant) int {
	distinct, _ := DistinctFlowIDs(variants)
	total := 10 * distinct
	if total < 200 {
		total = 200
	}
	if total > 1200 {
		total = 1200
	}
	return total
}

// DefaultPolicy derives fairness caps from the total:
// one tool at most ~1/6 of the pool, one target at most
// ~1/3, one flow at most 25 jobs, at most 4 wide jobs.
// Floors keep small pilot tables usable.
func DefaultPolicy(total int) *BudgetPolicy {
	perTool := total / 6
	if perTool < 50 {
		perTool = 50
	}
	perTarget := total / 3
	if perTarget < 80 {
		perTarget = 80
	}
	return &BudgetPolicy{
		PerToolSpentCap:    perTool,
		PerTargetSpentCap:  perTarget,
		PerFlowJobCap:      25,
		WideCostThreshold:  50,
		WideJobCap:         4,
		Aging:              true,
		CheapFirstTieBreak: true,
		DistinctToolFirst:  true,
	}
}

// CheckpointAllowance returns the cumulative budget that
// may be spent by the end of checkpoint idx (0-based) of
// n checkpoints: 40% / 75% / 100% for the hunt's three
// checkpoints (hunt-start, post-modules, pre-external),
// so checkpoint 1 cannot spend the pre-external reserve.
// Wire tops the worklist up with AddBudget per checkpoint
// instead of granting the whole pool at creation.
func CheckpointAllowance(total, idx, n int) int {
	if n <= 1 || idx >= n-1 {
		return total
	}
	frac := []int{40, 75, 100}
	pct := 100
	if idx < len(frac) {
		pct = frac[idx]
	} else {
		pct = 40 + 60*(idx+1)/n
	}
	return total * pct / 100
}

// policyRefusal names why policy defers a job, or "".
// spentByTool/spentByTarget/flowRan/wideRan are worklist
// counters of jobs that ran or were observed (would-run
// in observe mode counts the same, so observe hisaab
// matches on-mode).
func (p *BudgetPolicy) refusal(job Job, spentByTool, spentByTarget map[string]int, flowRan map[string]int, wideRan int) string {
	if p == nil {
		return ""
	}
	if p.PerFlowJobCap > 0 && flowRan[job.FlowID] >= p.PerFlowJobCap {
		return fmt.Sprintf("budget:flow-job-cap:%s %d jobs", job.FlowID, p.PerFlowJobCap)
	}
	if p.PerToolSpentCap > 0 && spentByTool[job.Tool]+job.Cost > p.PerToolSpentCap {
		return fmt.Sprintf("budget:tool-cap:%s spent %d + cost %d > cap %d",
			job.Tool, spentByTool[job.Tool], job.Cost, p.PerToolSpentCap)
	}
	if p.PerTargetSpentCap > 0 && spentByTarget[job.Target]+job.Cost > p.PerTargetSpentCap {
		return fmt.Sprintf("budget:target-cap:%s spent %d + cost %d > cap %d",
			job.Target, spentByTarget[job.Target], job.Cost, p.PerTargetSpentCap)
	}
	threshold := p.WideCostThreshold
	if threshold <= 0 {
		threshold = 50
	}
	if p.WideJobCap > 0 && job.Cost >= threshold && wideRan >= p.WideJobCap {
		return fmt.Sprintf("budget:wide-cap:%d wide jobs (cost>=%d)", p.WideJobCap, threshold)
	}
	return ""
}

func (p *BudgetPolicy) isWide(cost int) bool {
	if p == nil {
		return false
	}
	threshold := p.WideCostThreshold
	if threshold <= 0 {
		threshold = 50
	}
	return cost >= threshold
}
