// memory.go — cross-hunt memory (DESIGN.md §9.3).
//
// Memory reads the strategy history (what worked on
// hostinger-like targets: which strategies confirmed, which
// returned empty, aged 30 days) and the finding ledger, and
// writes the next hunt's prioritisation (which hypotheses go
// first). It is ADVISORY ONLY — it reorders, never deletes.
// A skipped hypothesis is recorded as deferred-by-memory,
// with the reason, so the user can see what was not tried.
//
// Memory reads history through the same LookupStrategyAged
// funnel the strategy engine uses (Brain v2 C3/C4); it never
// writes strategy_history directly — outcomes flow through
// the existing recordStrategyOutcome funnels (DESIGN §11).
// Memory never writes the store at all: it only reads.
//
// v1 keying decision (recorded — no pinned mapping exists):
// the R-engines (r2/r3/r4/r5/r8) are not Brain v2 tools and
// have no strategy profiles, so history is keyed by the
// engine name as the tool (e.g. tool "r2", target type the
// plan's target type). A confirmed row for (engine,
// target-type) inside the 30-day window boosts that
// engine's hypotheses; an aged-out row does not.
//
// The store is opened by the caller and closed EXPLICITLY
// by the caller before TempDir cleanup, never via defer
// (store.Close is not idempotent — Brain v2 fixround-3/C4
// lessons). Memory itself never opens or closes a store.
package planner

import (
	"fmt"
	"sort"
	"time"

	"shikari/core/store"
)

// DefaultMaxAge is the history window (DESIGN §9.3 / Brain
// v2 C3: 30 days). Rows older than this do not move a
// hypothesis.
const DefaultMaxAge = 30 * 24 * time.Hour

// History is the read-only slice of the store Memory needs:
// the same LookupStrategyAged the strategy engine calls
// (core/store/strategy_history.go:255). *store.Store
// satisfies it.
type History interface {
	LookupStrategyAged(tool, targetType, strategyHash string, maxAge time.Duration) (store.StrategyRecord, bool, error)
}

// Memory is cross-hunt memory for one target type. Enabled
// false means no memory: the fixed payoff order runs
// unchanged.
type Memory struct {
	Enabled    bool
	History    History
	TargetType string
	MaxAge     time.Duration
}

// maxAge returns the configured window, defaulting to 30 days.
func (m Memory) maxAge() time.Duration {
	if m.MaxAge <= 0 {
		return DefaultMaxAge
	}
	return m.MaxAge
}

// Prioritise reorders hypotheses using memory. The input list
// must already be in fixed payoff order (Generate sorts it);
// the output keeps that order when memory is disabled or has
// nothing to say.
//
//   - An engine with a confirmed strategy row inside the
//     window moves its hypotheses UP (ahead of
//     same-payoff-rank hypotheses without a confirmed row —
//     boost is a tie-break above payoff rank, never a
//     payoff rewrite: an authz hypothesis still outranks an
//     injection one).
//   - An engine whose previous ledger has rows but ZERO
//     confirmed (all refused) has its hypotheses marked
//     deferred-by-memory with the reason recorded —
//     reordered to the end, never deleted.
//   - An aged-out confirmed row (older than the window)
//     moves nothing.
func (m Memory) Prioritise(hyps []Hypothesis, ledger []LedgerRow) []Hypothesis {
	out := make([]Hypothesis, len(hyps))
	copy(out, hyps)
	if !m.Enabled {
		SortHypotheses(out)
		return out
	}

	// Confirmed engines: one LookupStrategyAged per distinct
	// engine present (empty strategy hash: rule 2 of
	// LookupStrategyAged — most recent confirmed row for the
	// (tool, target-type), with the recency guard — is what
	// answers "did this engine confirm here recently").
	engines := map[string]bool{}
	for _, h := range out {
		engines[h.Engine] = true
	}
	boosted := map[string]bool{}
	if m.History != nil {
		for engine := range engines {
			rec, found, err := m.History.LookupStrategyAged(engine, m.TargetType, "", m.maxAge())
			if err != nil || !found {
				continue
			}
			if rec.Outcome == store.StrategyConfirmed {
				boosted[engine] = true
			}
		}
	}

	// Ledger-driven deferral: per engine, count the previous
	// hunt's ledger rows. Rows exist but none confirmed means
	// the engine produced nothing last time — defer its
	// hypotheses (with reason), do not delete them.
	ledgerByEngine := map[string][]LedgerRow{}
	for _, row := range ledger {
		ledgerByEngine[row.Engine] = append(ledgerByEngine[row.Engine], row)
	}
	// Hypothesis -> engine is recorded on the ledger row; for
	// rows that only name a hypothesis id, resolve via the
	// hypothesis list.
	byID := map[string]Hypothesis{}
	for _, h := range out {
		byID[h.ID] = h
	}
	for i, row := range ledger {
		if row.Engine == "" {
			if h, ok := byID[row.HypothesisID]; ok {
				ledgerByEngine[h.Engine] = append(ledgerByEngine[h.Engine], ledger[i])
			}
		}
	}
	deferred := map[string]string{}
	for engine, rows := range ledgerByEngine {
		confirmed := 0
		for _, row := range rows {
			if row.Verdict == StatusConfirmed {
				confirmed++
			}
		}
		if len(rows) > 0 && confirmed == 0 {
			deferred[engine] = fmt.Sprintf("engine %s produced 0 confirmed / %d refused in the previous hunt on target type %q — deferred by memory, not deleted", engine, len(rows), m.TargetType)
		}
	}

	for i := range out {
		if reason, ok := deferred[out[i].Engine]; ok {
			_ = CloseHypothesis(&out[i], StatusDeferredByMemory, reason)
		}
	}

	// Final order: non-deferred first (boosted engines ahead
	// of unboosted within the same payoff rank), deferred
	// last. Within each band the fixed payoff order holds.
	// NEXT143 sort fix: deferred-band -> PayoffRank -> boosted
	// -> ProfileScore -> Endpoint -> ID. Boost same-payoff
	// tie-break hi hai; pehle boosted PayoffRank se pehle tha
	// aur boosted injection authz se upar ja sakti thi
	// (comment ke khilaf). SortHypotheses ka payoff-pehle
	// kram hi sach hai.
	sort.SliceStable(out, func(i, j int) bool {
		di, dj := out[i].Status == StatusDeferredByMemory, out[j].Status == StatusDeferredByMemory
		if di != dj {
			return !di
		}
		if out[i].PayoffRank != out[j].PayoffRank {
			return out[i].PayoffRank < out[j].PayoffRank
		}
		bi, bj := boosted[out[i].Engine], boosted[out[j].Engine]
		if bi != bj {
			return bi
		}
		if out[i].ProfileScore != out[j].ProfileScore {
			return out[i].ProfileScore > out[j].ProfileScore
		}
		if out[i].Endpoint != out[j].Endpoint {
			return out[i].Endpoint < out[j].Endpoint
		}
		return out[i].ID < out[j].ID
	})
	return out
}
