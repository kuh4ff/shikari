package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core/planner"
	"shikari/core/store"
)

// NEXT143 D clean/trap twin: store absent (pehli hunt) par
// memory named-off line, fixed payoff band, pattern re-rank
// band ke andar phir bhi. Store open fail par bhi hunt fail
// nahi, named-off sach.
func TestMemoryHuntWireNamedOffWithoutStore(t *testing.T) {
	dir := t.TempDir()
	now := time.Now().Format(time.RFC3339)
	rows := `{"ts":"` + now + `","pattern_id":"pat.x","endpoint":"GET /search","outcome":"candidate","reason":"twin","hypothesis_id":"hyp-pat"}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "patterns.jsonl"), []byte(rows), 0o600); err != nil {
		t.Fatal(err)
	}
	hyps := []planner.Hypothesis{
		{ID: "hyp-plain", Endpoint: "GET /a", Class: planner.ClassInjection, PayoffRank: planner.PayoffInjection, Engine: planner.EngineR4, Status: planner.StatusOpen},
		{ID: "hyp-pat", Endpoint: "GET /search", Class: planner.ClassInjection, PayoffRank: planner.PayoffInjection, Engine: planner.EngineR4, Status: planner.StatusOpen, PatternID: "pat.x"},
		{ID: "hyp-authz", Endpoint: "GET /api/user/123", Class: planner.ClassAuthz, PayoffRank: planner.PayoffAuthz, Engine: planner.EngineR2, Status: planner.StatusOpen},
	}
	ordered, note := applyHuntMemory143(dir, hyps)
	if !strings.Contains(note, "memory off: target type hypothesis samay par uplabdh nahi") {
		t.Fatalf("named-off line gayab: %s", note)
	}
	if !strings.Contains(note, "deferred-by-memory gin-ti 0") {
		t.Fatalf("deferred gin-ti named nahi: %s", note)
	}
	if ordered[0].ID != "hyp-authz" || ordered[1].ID != "hyp-pat" {
		t.Fatalf("band/pattern kram galat: %s,%s,%s", ordered[0].ID, ordered[1].ID, ordered[2].ID)
	}
	// Store open fail: DefaultPath par directory bana do.
	dir2 := t.TempDir()
	if err := os.MkdirAll(store.DefaultPath(dir2), 0o700); err != nil {
		t.Fatal(err)
	}
	ordered2, note2 := applyHuntMemory143(dir2, hyps)
	if !strings.Contains(note2, "store open fail") || !strings.Contains(note2, "memory named-off") {
		t.Fatalf("store-fail named-off nahi: %s", note2)
	}
	if len(ordered2) != 3 || ordered2[0].ID != "hyp-authz" {
		t.Fatalf("store-fail par kram bigda: %+v", ordered2)
	}
}
