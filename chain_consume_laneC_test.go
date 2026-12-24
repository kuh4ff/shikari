package main

// Root-cause lane C chain-consumption tests: chains.json is
// read back, ready hops reprioritise selected modules (never
// add), and Info presence-notes evidence no hop.

import (
	"os"
	"path/filepath"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestConsumeChainNextHopsReordersSelectedOnly(t *testing.T) {
	dir := t.TempDir()
	rep := chainLoopReport{Hosts: []chainHostReport{{
		Host: "example.test",
		NextHops: []chainNextHop{
			{ChainID: "chain.ssrf-cloud", StepID: "metadata-shape", Hunter: "BC45", State: "hypothesised"},
			{ChainID: "chain.idor-authz", StepID: "idor-read", Hunter: "H01", State: "blocked", Blocked: []string{"session:pair"}},
		},
	}}}
	if err := writeJSON(filepath.Join(dir, "chains.json"), rep); err != nil {
		t.Fatal(err)
	}
	mods := consumeChainNextHops(dir, []string{"a01", "a05", "bugclasses"})
	if len(mods) != 3 {
		t.Fatalf("mods = %v, want same 3 modules (never added/removed)", mods)
	}
	if mods[0] != "bugclasses" {
		t.Errorf("mods = %v, want bugclasses first (ready BC45 hop)", mods)
	}
	// No chains.json: order untouched.
	mods = consumeChainNextHops(t.TempDir(), []string{"a01", "bugclasses"})
	if mods[0] != "a01" {
		t.Errorf("mods without chains.json = %v, want untouched", mods)
	}
	// Corrupt chains.json: order untouched, no failure.
	bad := t.TempDir()
	if err := os.WriteFile(filepath.Join(bad, "chains.json"), []byte("{nope"), 0o644); err != nil {
		t.Fatal(err)
	}
	mods = consumeChainNextHops(bad, []string{"a01", "bugclasses"})
	if mods[0] != "a01" {
		t.Errorf("mods with corrupt chains.json = %v, want untouched", mods)
	}
}

func TestChainLoopInfoNotesEvidenceNothing(t *testing.T) {
	dir := t.TempDir()
	rep, err := runChainLoop(chainLoopInput{
		RunDir: dir, Target: "https://example.test", Phase: "hunt",
		Candidates: []core.Candidate{
			{ID: "EV-INFO-1", Module: "h15_oauth", Title: "OAuth endpoint present", URL: "https://example.test/oauth", Severity: "Info", Proof: "oauth discovery document present"},
			{ID: "EV-SSRF-1", Module: "h07_ssrf", Title: "SSRF candidate", URL: "https://example.test/fetch?url=x", Severity: "High", Proof: "callback observed param=url"},
		},
		Inventory: discovery.Inventory{Target: "example.test"},
	})
	if err != nil {
		t.Fatal(err)
	}
	if rep.InfoExcluded != 1 {
		t.Errorf("InfoExcluded = %d, want 1", rep.InfoExcluded)
	}
	if rep.MappedCandidates != 1 {
		t.Errorf("MappedCandidates = %d, want 1 (only the SSRF candidate)", rep.MappedCandidates)
	}
}
