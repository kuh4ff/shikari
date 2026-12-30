package planner

// NEXT143 Seam D: pattern accounting padhna. Pichli hunt ki
// patterns.jsonl rows (30-din window) per-PatternID distinct
// hisaab me badal kar re-rank sirf payoff band ke ANDAR:
// candidate-wala pattern upar, sirf-falsified neeche,
// still-open beech me. Band kabhi nahi tootta, hypothesis
// kabhi delete nahi, PatternID khaali par asar 0. Ye engine
// memory (Prioritise) se alag hai — ise target type nahi
// chahiye, isliye hunt me memory named-off hote hue bhi ye
// chal sakta hai.

import (
	"fmt"
	"sort"
	"time"
)

// PatternOutcome ek patterns.jsonl row ka planner-roop.
type PatternOutcome struct {
	PatternID string
	Outcome   string // candidate|falsified|still-open
	TS        time.Time
}

// PatternTier: 0 candidate-wala, 1 beech (still-open/mixed/
// koi pattern nahi), 2 sirf-falsified.
func patternTiers(outcomes []PatternOutcome, now time.Time) map[string]int {
	type tally struct{ cand, fals, open bool }
	by := map[string]*tally{}
	for _, o := range outcomes {
		if o.PatternID == "" {
			continue
		}
		if !o.TS.IsZero() && now.Sub(o.TS) > DefaultMaxAge {
			continue // aged-out: asar 0
		}
		t := by[o.PatternID]
		if t == nil {
			t = &tally{}
			by[o.PatternID] = t
		}
		switch o.Outcome {
		case "candidate":
			t.cand = true
		case "falsified":
			t.fals = true
		case "still-open":
			t.open = true
		}
	}
	tiers := map[string]int{}
	for id, t := range by {
		switch {
		case t.cand:
			tiers[id] = 0
		case t.fals && !t.open:
			tiers[id] = 2
		default:
			tiers[id] = 1
		}
	}
	return tiers
}

// ReorderByPatternMemory band-ke-andar re-rank karta hai aur
// har asar-wali hypothesis ki wajah named deta hai (journal
// ke liye). Kram: deferred-band -> PayoffRank -> pattern tier
// -> ProfileScore -> Endpoint -> ID.
func ReorderByPatternMemory(hyps []Hypothesis, outcomes []PatternOutcome, now time.Time) ([]Hypothesis, []string) {
	out := make([]Hypothesis, len(hyps))
	copy(out, hyps)
	tiers := patternTiers(outcomes, now)
	tierOf := func(h Hypothesis) int {
		if h.PatternID == "" {
			return 1
		}
		if t, ok := tiers[h.PatternID]; ok {
			return t
		}
		return 1
	}
	sort.SliceStable(out, func(i, j int) bool {
		di, dj := out[i].Status == StatusDeferredByMemory, out[j].Status == StatusDeferredByMemory
		if di != dj {
			return !di
		}
		if out[i].PayoffRank != out[j].PayoffRank {
			return out[i].PayoffRank < out[j].PayoffRank
		}
		if ti, tj := tierOf(out[i]), tierOf(out[j]); ti != tj {
			return ti < tj
		}
		if out[i].ProfileScore != out[j].ProfileScore {
			return out[i].ProfileScore > out[j].ProfileScore
		}
		if out[i].Endpoint != out[j].Endpoint {
			return out[i].Endpoint < out[j].Endpoint
		}
		return out[i].ID < out[j].ID
	})
	var reasons []string
	for _, h := range out {
		if h.PatternID == "" {
			continue
		}
		switch tierOf(h) {
		case 0:
			reasons = append(reasons, fmt.Sprintf("pattern-memory: %s pichli hunt candidate — band ke andar upar (hyp %s payoff %d)", h.PatternID, h.ID, h.PayoffRank))
		case 2:
			reasons = append(reasons, fmt.Sprintf("pattern-memory: %s sirf falsified — band ke andar neeche, delete nahi (hyp %s payoff %d)", h.PatternID, h.ID, h.PayoffRank))
		}
	}
	return out, reasons
}

// CountDeferred distinct deferred-by-memory gin-ti hai —
// deferred chupe nahi, budget/journal me alag dikhe.
func CountDeferred(hyps []Hypothesis) int {
	seen := map[string]bool{}
	n := 0
	for _, h := range hyps {
		if h.Status != StatusDeferredByMemory || seen[h.ID] {
			continue
		}
		seen[h.ID] = true
		n++
	}
	return n
}
