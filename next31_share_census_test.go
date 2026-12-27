package main

import (
	"strings"
	"testing"

	"shikari/core/hunters"
	"shikari/core/noskip"
	"shikari/tools"
)

// NEXT31: share-link hunter H61 is in the census everywhere it
// must be -- brain, contract, flow archetype, alternate, env
// (via HunterSpecs count pin), hunt families and the 274-row
// registry accounting -- with the candidate-module alias
// (share_link) resolving to the H61 row. Distinct hisaab:
// 152 tools + 122 hunters = 274; hunt-runnable families sum
// 112 (122 - 10 non-hunt-module).
func TestNext31ShareCensusJoin(t *testing.T) {
	reg, err := hunters.LoadEmbedded()
	if err != nil {
		t.Fatal(err)
	}
	if len(reg.Hunters) != 122 || reg.TruthTotal != 122 {
		t.Fatalf("brains %d truth_total %d, want 122/122", len(reg.Hunters), reg.TruthTotal)
	}
	b := reg.ByID("H61")
	if b == nil || b.Module != "share-link" || b.Slug != "share-link" ||
		b.Impl != "modules/share_link" || b.Mode != "probe" {
		t.Fatalf("H61 brain wrong: %+v", b)
	}
	if got := reg.ByModule("share-link"); len(got) != 1 || got[0].ID != "H61" {
		t.Fatalf("ByModule(share-link) = %v, want [H61]", got)
	}
	// Brain safety shape: write gate named optional approval,
	// no payloads, independent validation, named skips.
	if b.Payloads.Generator != "" || b.Payloads.Approval != "" {
		t.Fatalf("H61 payloads must be none: %+v", b.Payloads)
	}
	if !b.Validation.Independent {
		t.Fatal("H61 validation must be independent (two-signal + clean control)")
	}
	gateNamed := false
	for _, e := range b.Env {
		if e.Kind == "approval" && e.Name == "share-write" && e.Optional {
			gateNamed = true
		}
	}
	if !gateNamed {
		t.Fatalf("H61 env missing optional approval share-write: %+v", b.Env)
	}
	for _, code := range []string{"no-surface", "approval-missing", "out-of-scope-host"} {
		if b.SkipReason(code) == "" {
			t.Errorf("H61 missing named skip %s", code)
		}
	}
	// Contract: exact share shape, not generic authz spray.
	contracts, err := hunters.HunterContracts()
	if err != nil {
		t.Fatal(err)
	}
	if len(contracts) != 122 {
		t.Fatalf("contracts %d, want 122", len(contracts))
	}
	if _, err := hunters.ValidateHunterContracts(contracts); err != nil {
		t.Fatal(err)
	}
	var hc *hunters.HunterContract
	for i := range contracts {
		if contracts[i].ID == "H61" {
			hc = &contracts[i]
		}
	}
	if hc == nil || hc.Family != hunters.FamAuthz || hc.Approve != "write" ||
		hc.Sessions != "triple" || len(hc.ParamClasses) != 0 {
		t.Fatalf("H61 contract wrong: %+v", hc)
	}
	joined := strings.Join(hc.Consumes, ",") + "|" + strings.Join(hc.Emits, ",")
	if !strings.Contains(joined, "share-link-own") ||
		!strings.Contains(joined, "Candidate:share-scope") {
		t.Fatalf("H61 contract consumes/emits wrong: %s", joined)
	}
	// Flow archetype + alternate.
	if got := tools.HunterArchetypeSeeds["H61"]; len(got) != 2 ||
		got[0] != "F-ANON" || got[1] != "F-XAB" {
		t.Fatalf("H61 archetypes %v, want [F-ANON F-XAB]", got)
	}
	altFound := false
	for _, a := range tools.HunterAlternateSeeds {
		if a.HunterID == "H61" {
			altFound = true
			if a.GateClass != "manual" || !a.IdentifyOnly || a.Control == "" {
				t.Fatalf("H61 alternate must be manual identify-only with control: %+v", a)
			}
		}
	}
	if !altFound {
		t.Fatal("H61 alternate missing")
	}
	// Hunt families: share-link named, sum 112.
	sum, shareTotal := 0, -1
	for _, fam := range huntFamilies() {
		sum += fam.total
		if fam.name == "share-link" {
			shareTotal = fam.total
		}
	}
	if sum != 112 || shareTotal != 1 {
		t.Fatalf("huntFamilies sum %d share-link %d, want 112/1", sum, shareTotal)
	}
	// Registry accounting: 274 rows; a share_link candidate
	// lands on the H61 row as ran with candidate count (alias
	// join), never no-evidence.
	m := &bundleModel{Candidates: []bundleFinding{
		{ID: "EV-SHARE-001", Module: "share_link", Title: "seeded lab candidate"},
	}}
	rows := buildRegistryAccounting(m, &journalData{})
	if len(rows) != 274 {
		t.Fatalf("registry rows %d, want 274 (152 tools + 122 hunters)", len(rows))
	}
	var h61 *registryRow
	toolsN, huntersN := 0, 0
	for i := range rows {
		switch rows[i].Kind {
		case "tool":
			toolsN++
		case "hunter":
			huntersN++
		}
		if rows[i].ID == "H61" {
			h61 = &rows[i]
		}
	}
	if toolsN != 152 || huntersN != 122 {
		t.Fatalf("registry split tools %d hunters %d, want 152/122", toolsN, huntersN)
	}
	if h61 == nil || h61.Status != "ran" || h61.Candidates != 1 ||
		h61.Module != "share-link" {
		t.Fatalf("H61 registry row wrong (alias join): %+v", h61)
	}
	if got := canonicalModuleIdentity("share_link"); got != "H61" {
		t.Fatalf("canonicalModuleIdentity(share_link) = %q, want H61", got)
	}
}

// NEXT31: write probe gate census -- share-write is explicit
// per-run --approve only: no saved consent, named in the
// auto-approve gate classes (auto-approve ON is the user's
// explicit per-run opt-in for every gate) and in the strategy
// approve values. Without the flag it is not granted.
func TestNext31ShareWriteGateCensus(t *testing.T) {
	if approveHas(nil, "share-write") {
		t.Fatal("share-write granted with no flags")
	}
	if approveHas([]string{"--approve", "payloads"}, "share-write") {
		t.Fatal("share-write granted by a different approve class")
	}
	if !approveHas([]string{"--approve", "share-write"}, "share-write") {
		t.Fatal("explicit --approve share-write not granted")
	}
	if noskip.SaveableGates["share-write"] {
		t.Fatal("share-write must never be a saved consent")
	}
	if !noskip.NeverSaveable["share-write"] {
		t.Fatal("share-write must be named NeverSaveable")
	}
	found := false
	for _, g := range autoApproveGateClasses {
		if g == "share-write" {
			found = true
		}
	}
	if !found {
		t.Fatal("share-write missing from autoApproveGateClasses")
	}
	if !tools.KnownApproveValues["share-write"] {
		t.Fatal("share-write missing from KnownApproveValues")
	}
}
