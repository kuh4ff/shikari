package h05_flow

import "testing"

// NEXT163: detailed observations = distinct transitions,
// legal + illegal, deduped with counts; candidates unchanged.
func TestNext163CheckTraceDetailed(t *testing.T) {
	// created->funded (legal), funded->released (illegal skip),
	// then repeat the whole cycle: counts bump, distinct stays 2
	// for the first pair plus released->created (illegal).
	p := writeHAR(t, []string{
		"https://example.test/api/deals/create?token=secret1",
		"https://example.test/api/deals/fund",
		"https://example.test/api/deals/release",
		"https://example.test/api/deals/create",
		"https://example.test/api/deals/fund",
		"https://example.test/api/deals/release",
	})
	cands, obs := CheckTraceDetailed(p, escrowDef())
	if len(cands) != 2 {
		t.Fatalf("want 2 distinct illegal candidates, got %d: %+v", len(cands), cands)
	}
	if len(obs) != 3 {
		t.Fatalf("want 3 distinct transitions, got %d: %+v", len(obs), obs)
	}
	byKey := map[string]TraceObservation{}
	for _, o := range obs {
		byKey[o.From+"->"+o.To] = o
		if o.URL == "" || o.Count < 1 {
			t.Fatalf("observation incomplete: %+v", o)
		}
	}
	legal := byKey["created->funded"]
	if !legal.Legal || legal.Count != 2 {
		t.Fatalf("created->funded want legal count 2, got %+v", legal)
	}
	illegal := byKey["funded->released"]
	if illegal.Legal || illegal.Count != 2 {
		t.Fatalf("funded->released want illegal count 2, got %+v", illegal)
	}
	// Query secret redacted from observation URLs.
	for _, o := range obs {
		if o.FromURL == "https://example.test/api/deals/create?token=secret1" {
			t.Fatalf("query not redacted: %+v", o)
		}
	}
	// Wrapper parity: CheckTrace returns the same candidates.
	if got := CheckTrace(p, escrowDef()); len(got) != len(cands) {
		t.Fatalf("CheckTrace parity: %d vs %d", len(got), len(cands))
	}
	// Legal-only trace: observations present, candidates 0.
	p2 := writeHAR(t, []string{
		"https://example.test/api/deals/create",
		"https://example.test/api/deals/fund",
		"https://example.test/api/deals/deliver",
		"https://example.test/api/deals/release",
	})
	c2, o2 := CheckTraceDetailed(p2, escrowDef())
	if len(c2) != 0 || len(o2) != 3 {
		t.Fatalf("legal trace: cands %d obs %d, want 0/3", len(c2), len(o2))
	}
	for _, o := range o2 {
		if !o.Legal {
			t.Fatalf("legal trace has illegal obs: %+v", o)
		}
	}
}
