package planner

import (
	"path/filepath"
	"testing"
	"time"

	"shikari/core/store"
)

// openTestStore opens a store in a temp dir. The caller
// closes it EXPLICITLY before any assertion that needs the
// store closed (store.Close is not idempotent — never via
// defer).
func openTestStore(t *testing.T) (*store.Store, string) {
	t.Helper()
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "shikari.db"))
	if err != nil {
		t.Fatalf("store.Open: %v", err)
	}
	return st, dir
}

func seedConfirmed(t *testing.T, st *store.Store, tool, targetType string, at time.Time) {
	t.Helper()
	rec := store.StrategyRecord{
		Tool: tool, TargetType: targetType, Variants: []string{"v1"},
		Outcome: store.StrategyConfirmed, Attempts: 1,
		RecordedAt: at.UTC().Format(time.RFC3339),
	}
	if err := st.RecordStrategy(rec); err != nil {
		t.Fatalf("RecordStrategy: %v", err)
	}
}

func TestMemoryConfirmedMovesHypothesesUp(t *testing.T) {
	st, _ := openTestStore(t)
	seedConfirmed(t, st, EngineR5, "e-commerce", time.Now())
	hyps := Generate(fixtureInventory(), nil)
	// Baseline: the first hypothesis is authz (r2, payoff 1);
	// race (r5, payoff 5) is last.
	if hyps[0].Engine != EngineR2 {
		t.Fatalf("baseline first engine = %s, want r2", hyps[0].Engine)
	}
	mem := Memory{Enabled: true, History: st, TargetType: "e-commerce"}
	ordered := mem.Prioritise(hyps, nil)
	// NEXT143: boost same-payoff tie-break hi hai, band kabhi
	// nahi tootta — confirmed r5 (payoff 5) authz (payoff 1)
	// se upar nahi ja sakta. Purana daava (r5 sabse pehle)
	// sort bug tha, comment ke khilaf.
	if ordered[0].Engine != EngineR2 {
		t.Fatalf("memory first engine = %s, want r2 (boost band nahi todta)", ordered[0].Engine)
	}
	// Band ke andar boost kaam karta hai: r5 hypotheses apne
	// payoff band me sabse pehle hain (band me akeli engine).
	for _, h := range ordered {
		if h.PayoffRank == PayoffRace && h.Engine != EngineR5 {
			t.Fatalf("race band me ajnabi engine %s", h.Engine)
		}
	}
	// The store is closed EXPLICITLY before TempDir cleanup.
	if err := st.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}
}

func TestMemoryAgedOutRowDoesNotMove(t *testing.T) {
	st, _ := openTestStore(t)
	// 31 days old: outside the 30-day window.
	seedConfirmed(t, st, EngineR5, "e-commerce", time.Now().Add(-31*24*time.Hour))
	hyps := Generate(fixtureInventory(), nil)
	mem := Memory{Enabled: true, History: st, TargetType: "e-commerce"}
	ordered := mem.Prioritise(hyps, nil)
	if ordered[0].Engine != EngineR2 {
		t.Fatalf("aged-out row moved hypotheses: first engine = %s, want r2 (fixed payoff order)", ordered[0].Engine)
	}
	if err := st.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}
}

func TestMemoryDisabledKeepsFixedPayoffOrder(t *testing.T) {
	st, _ := openTestStore(t)
	seedConfirmed(t, st, EngineR5, "e-commerce", time.Now())
	hyps := Generate(fixtureInventory(), nil)
	mem := Memory{Enabled: false, History: st, TargetType: "e-commerce"}
	ordered := mem.Prioritise(hyps, nil)
	if ordered[0].Engine != EngineR2 {
		t.Fatalf("memory disabled: first engine = %s, want r2 (fixed payoff order)", ordered[0].Engine)
	}
	for i := range hyps {
		if ordered[i].ID != hyps[i].ID {
			t.Fatalf("memory disabled changed order at %d: %s vs %s", i, ordered[i].ID, hyps[i].ID)
		}
	}
	if err := st.Close(); err != nil {
		t.Fatalf("store.Close: %v", err)
	}
}

func TestMemoryLedgerDeferral(t *testing.T) {
	hyps := Generate(fixtureInventory(), nil)
	// The previous hunt's ledger: r5 rows, all refused, none
	// confirmed — so the r5 hypotheses are deferred by
	// memory, with the reason recorded, never deleted.
	ledger := []LedgerRow{
		{HypothesisID: "hyp-prev-1", Engine: EngineR5, Verdict: "refused", Signals: []string{"timing"}},
		{HypothesisID: "hyp-prev-2", Engine: EngineR5, Verdict: "refused", Signals: []string{"timing"}},
	}
	mem := Memory{Enabled: true, TargetType: "e-commerce"}
	ordered := mem.Prioritise(hyps, ledger)
	var deferred, kept int
	for _, h := range ordered {
		if h.Engine == EngineR5 {
			if h.Status != StatusDeferredByMemory {
				t.Errorf("r5 hypothesis %s status = %q, want deferred-by-memory", h.ID, h.Status)
			}
			if h.CloseReason == "" {
				t.Errorf("r5 hypothesis %s has no deferral reason", h.ID)
			}
			deferred++
		} else {
			if h.Status != StatusOpen {
				t.Errorf("non-r5 hypothesis %s status = %q, want open", h.ID, h.Status)
			}
			kept++
		}
	}
	if deferred == 0 {
		t.Fatal("no r5 hypothesis was deferred")
	}
	if kept == 0 {
		t.Fatal("deferral removed every hypothesis — memory must reorder, never delete")
	}
	// Deferred hypotheses sort last.
	if ordered[len(ordered)-1].Status != StatusDeferredByMemory {
		t.Fatalf("last hypothesis status = %q, want deferred-by-memory at the end", ordered[len(ordered)-1].Status)
	}
	// And they do not appear as open.
	if len(OpenHypotheses(ordered)) != kept {
		t.Fatalf("OpenHypotheses = %d, want %d", len(OpenHypotheses(ordered)), kept)
	}
}
