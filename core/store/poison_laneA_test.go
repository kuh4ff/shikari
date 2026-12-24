package store

// Lane A T4 (19 Dec 2026): pre-cutoff poison "empty" rows are
// ignored by learning; post-cutoff empty still demotes;
// degraded/error/skipped are neutral; productive promotes.

import (
	"path/filepath"
	"testing"
)

func TestPoisonEmptyHistoryIgnoredLaneA(t *testing.T) {
	s, err := Open(filepath.Join(t.TempDir(), "shikari.db"))
	if err != nil {
		t.Fatal(err)
	}
	defer s.Close()
	variants := []string{"S1", "S2"}
	hash := StrategyHash(variants)
	rec := func(outcome, at string) {
		t.Helper()
		if err := s.RecordStrategy(StrategyRecord{
			Tool: "katana", TargetType: "e-commerce", Variants: variants,
			Outcome: outcome, RecordedAt: at,
		}); err != nil {
			t.Fatal(err)
		}
	}
	// Pre-cutoff poison empty: exact lookup must not return it.
	rec(StrategyEmpty, "2026-12-19T10:00:00Z")
	if _, ok, err := s.LookupStrategy("katana", "e-commerce", hash); err != nil || ok {
		t.Errorf("pre-cutoff empty returned: ok=%v err=%v", ok, err)
	}
	// Confirmed older than poison empty: poison must not veto.
	rec(StrategyConfirmed, "2026-12-18T10:00:00Z")
	if r, ok, _ := s.LookupStrategy("katana", "e-commerce", hash); !ok || r.Outcome != StrategyConfirmed {
		t.Errorf("confirmed vetoed by poison: %+v ok=%v", r, ok)
	}
	// Post-cutoff empty: demotes (exact lookup returns it).
	rec(StrategyEmpty, "2026-12-20T01:00:00Z")
	if r, ok, _ := s.LookupStrategy("katana", "e-commerce", hash); !ok || r.Outcome != StrategyEmpty {
		t.Errorf("post-cutoff empty not returned: %+v ok=%v", r, ok)
	}
	// Neutral rows never returned, never veto: fresh tool.
	v2 := []string{"S9"}
	for _, o := range []string{StrategyDegraded, StrategyError, StrategySkipped} {
		if err := s.RecordStrategy(StrategyRecord{
			Tool: "hakrevdns", TargetType: "e-commerce", Variants: v2,
			Outcome: o, RecordedAt: "2026-12-20T02:00:00Z",
		}); err != nil {
			t.Fatal(err)
		}
	}
	if _, ok, _ := s.LookupStrategy("hakrevdns", "e-commerce", StrategyHash(v2)); ok {
		t.Errorf("neutral outcome returned by lookup")
	}
	// Productive promotes same-type and cross-type.
	if err := s.RecordStrategy(StrategyRecord{
		Tool: "unfurl", TargetType: "e-commerce", Variants: v2,
		Outcome: StrategyProductive, RecordedAt: "2026-12-20T03:00:00Z",
	}); err != nil {
		t.Fatal(err)
	}
	if r, ok, _ := s.LookupStrategy("unfurl", "e-commerce", StrategyHash(v2)); !ok || r.Outcome != StrategyProductive {
		t.Errorf("productive exact lookup: %+v ok=%v", r, ok)
	}
	if r, ok, _ := s.LookupConfirmedTool("unfurl"); !ok || r.Outcome != StrategyProductive {
		t.Errorf("productive cross-type lookup: %+v ok=%v", r, ok)
	}
}
