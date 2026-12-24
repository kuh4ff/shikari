package tools

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func seedCatalogNames(t *testing.T) map[string]bool {
	t.Helper()
	flow, err := LoadFlow()
	if err != nil {
		t.Fatalf("LoadFlow: %v", err)
	}
	names := map[string]bool{}
	for _, e := range flow.Tools {
		names[e.Name] = true
	}
	if len(names) != 152 {
		t.Fatalf("catalog/flow entries = %d, want 152", len(names))
	}
	return names
}

func TestSeedFlowRegistryValidatesAgainstCatalog(t *testing.T) {
	reg := SeedFlowRegistry()
	if err := ValidateFlowRegistry(reg, seedCatalogNames(t)); err != nil {
		t.Fatalf("seed registry invalid: %v", err)
	}
	seededTools, seededFlows, total := FlowCoverage(reg, 152)
	if seededTools != 152 || seededFlows != 443 || total != 152 {
		t.Fatalf("coverage = %d tools %d flows of %d, want 152/594/253", seededTools, seededFlows, total)
	}
	for _, set := range reg.Sets {
		if len(set.Flows) == 0 {
			t.Fatalf("tool %s has zero flows", set.Tool)
		}
	}
}

func TestFlowRegistryJSONCannotInjectFlags(t *testing.T) {
	bad := []string{
		`{"sets":[{"tool":"nuclei","flows":[{"id":"nuclei.x","title":"x","phase":"hunt","gate":"auto","argv":["-etags",""],"argv_builder":"nuclei.shard","parser":"parseNucleiJSONL","consumer":"evidence"}]}]}`,
		`{"sets":[{"tool":"nuclei","flows":[{"id":"nuclei.x","title":"x","phase":"hunt","gate":"auto","shell":"nuclei -u evil","argv_builder":"nuclei.shard","parser":"parseNucleiJSONL","consumer":"evidence"}]}]}`,
		`{"sets":[{"tool":"nuclei","flows":[{"id":"nuclei.x","title":"x","phase":"hunt","gate":"auto","argv_builder":"evil.builder","parser":"parseNucleiJSONL","consumer":"evidence"}]}]}`,
	}
	for i, doc := range bad {
		reg, err := LoadFlowRegistryJSON([]byte(doc))
		if err == nil {
			err = ValidateFlowRegistry(reg, nil)
		}
		if err == nil {
			t.Fatalf("bad doc %d accepted", i)
		}
	}
}

func TestFlowRegistryValidationRejectsDrift(t *testing.T) {
	base := func() *FlowRegistry {
		return &FlowRegistry{Sets: []ToolFlowSet{{Tool: "nuclei", Platform: "either", Flows: []ToolFlow{
			{ID: "nuclei.a", Title: "a", Phase: "hunt", Gate: "auto", ArgvBuilder: "nuclei.shard", Parser: "parseNucleiJSONL", Consumer: "evidence"},
		}}}}
	}
	cases := map[string]func(*FlowRegistry){
		"zero flows":     func(r *FlowRegistry) { r.Sets[0].Flows = nil },
		"no consumer":    func(r *FlowRegistry) { r.Sets[0].Flows[0].Consumer = "" },
		"none no reason": func(r *FlowRegistry) { r.Sets[0].Flows[0].Consumer = "none" },
		"duplicate id":   func(r *FlowRegistry) { r.Sets[0].Flows = append(r.Sets[0].Flows, r.Sets[0].Flows[0]) },
		"manual no enum": func(r *FlowRegistry) { r.Sets[0].Flows[0].Gate = "manual" },
		"approve unbounded": func(r *FlowRegistry) {
			r.Sets[0].Flows[0].Gate = "approve:payloads"
			r.Sets[0].Flows[0].Evidence.Control = "c"
		},
		"approve no control": func(r *FlowRegistry) {
			r.Sets[0].Flows[0].Gate = "approve:payloads"
			r.Sets[0].Flows[0].Budget.MaxRequests = 10
		},
		"secret raw": func(r *FlowRegistry) {
			r.Sets[0].Flows[0].Evidence = FlowEvidence{Record: "raw", SecretHandling: "hash-only"}
		},
		"bad superseded": func(r *FlowRegistry) { r.Sets[0].Flows[0].SupersededBy = "nope.flow" },
	}
	for name, mutate := range cases {
		reg := base()
		mutate(reg)
		if err := ValidateFlowRegistry(reg, map[string]bool{"nuclei": true}); err == nil {
			t.Fatalf("case %q accepted", name)
		}
	}
	if err := ValidateFlowRegistry(base(), map[string]bool{"other": true}); err == nil {
		t.Fatal("tool outside catalog accepted")
	}
}

func TestSelectFlowsDeterministicGatedExplained(t *testing.T) {
	reg := SeedFlowRegistry()
	signals := FlowSignals{
		"host.resolved": 0.9, "host.live": 0.95, "port.open": 0.9,
		"endpoint.reflecting": 0.8, "port.login-service": 0.7,
	}
	first := SelectFlows(reg, signals, SelectOptions{})
	second := SelectFlows(reg, signals, SelectOptions{})
	if len(first) != 443 {
		t.Fatalf("decisions = %d, want 443 (every flow explained)", len(first))
	}
	for i := range first {
		if first[i].Flow.ID != second[i].Flow.ID || first[i].Reason != second[i].Reason {
			t.Fatalf("non-deterministic at %d: %s vs %s", i, first[i].Flow.ID, second[i].Flow.ID)
		}
		if first[i].Reason == "" {
			t.Fatalf("flow %s has empty decision_reason", first[i].Flow.ID)
		}
	}
	byID := map[string]FlowDecision{}
	for _, d := range first {
		byID[d.Flow.ID] = d
	}
	if !byID["nuclei.tech-shard"].Selected {
		t.Fatalf("nuclei.tech-shard not selected: %s", byID["nuclei.tech-shard"].Reason)
	}
	if byID["dalfox.reflected-ranked"].Selected || !strings.Contains(byID["dalfox.reflected-ranked"].Reason, "approve-required:payloads") {
		t.Fatalf("dalfox must wait for payload approval: %+v", byID["dalfox.reflected-ranked"])
	}
	if byID["hydra.default-cred-spray"].Selected {
		t.Fatal("hydra selected without bruteforce approval")
	}
	for _, id := range []string{"burpsuite.manual-proxy"} {
		if byID[id].Selected || !strings.HasPrefix(byID[id].Reason, "skipped:manual:") {
			t.Fatalf("manual flow %s selected or unexplained: %+v", id, byID[id])
		}
	}
	if byID["katana.auth-recrawl"].Selected || byID["katana.auth-recrawl"].Reason != "blocked:no-session" {
		t.Fatalf("auth flow without session must block named: %+v", byID["katana.auth-recrawl"])
	}
	// Approval unlocks exactly its class.
	approved := SelectFlows(reg, signals, SelectOptions{Approvals: map[string]bool{"payloads": true}})
	for _, d := range approved {
		if d.Flow.ID == "dalfox.reflected-ranked" && !d.Selected {
			t.Fatalf("dalfox not selected after payload approval: %s", d.Reason)
		}
		if d.Flow.ID == "hydra.default-cred-spray" && d.Selected {
			t.Fatal("payload approval unlocked bruteforce flow")
		}
	}
	// Selected block is score-ordered.
	prev := 1e18
	for _, d := range first {
		if d.Selected {
			if d.Score > prev {
				t.Fatalf("selected not score-ordered at %s", d.Flow.ID)
			}
			prev = d.Score
		}
	}
}

func TestRoutingFlagDefaultObserveLaneE(t *testing.T) {
	// Lane E: unset = observe default ON (selection/ledger/parse
	// work, execution gate withholds nothing); flows = enforce;
	// off/unknown = strict no-op rollback.
	t.Setenv("SHIKARI_ROUTING", "")
	if !RoutingEnabled() || RoutingMode() != RoutingModeObserve || RoutingEnforce() {
		t.Fatalf("unset must be observe: mode=%s enabled=%v enforce=%v",
			RoutingMode(), RoutingEnabled(), RoutingEnforce())
	}
	t.Setenv("SHIKARI_ROUTING", "flows")
	if !RoutingEnabled() || !RoutingEnforce() {
		t.Fatal("SHIKARI_ROUTING=flows must enforce")
	}
	for _, v := range []string{"off", "0", "none", "typo-value"} {
		t.Setenv("SHIKARI_ROUTING", v)
		if RoutingEnabled() || RoutingMode() != RoutingModeOff {
			t.Fatalf("SHIKARI_ROUTING=%q must be off, mode=%s", v, RoutingMode())
		}
	}
}

func TestLoadFlowRegistryDirStrict(t *testing.T) {
	dir := t.TempDir()
	doc := `{"tool":"nuclei","platform":"either","flows":[{"id":"nuclei.a","title":"a","phase":"hunt","gate":"auto","argv_builder":"nuclei.shard","parser":"parseNucleiJSONL","consumer":"evidence"}]}`
	if err := os.WriteFile(filepath.Join(dir, "nuclei.json"), []byte(doc), 0o644); err != nil {
		t.Fatal(err)
	}
	reg, err := LoadFlowRegistryDir(dir)
	if err != nil {
		t.Fatalf("dir load: %v", err)
	}
	if err := ValidateFlowRegistry(reg, map[string]bool{"nuclei": true}); err != nil {
		t.Fatalf("dir registry invalid: %v", err)
	}
	if _, err := LoadFlowRegistryDir(filepath.Join(dir, "missing")); err == nil {
		t.Fatal("missing dir must error, not empty registry")
	}
}

func TestHunterArchetypeSeedsResolve(t *testing.T) {
	if len(HunterArchetypeSeeds) != 121 {
		t.Fatalf("hunters seeded = %d, want 121", len(HunterArchetypeSeeds))
	}
	if len(HunterArchetypes) != 12 {
		t.Fatalf("archetypes = %d, want 12", len(HunterArchetypes))
	}
	for hunter, codes := range HunterArchetypeSeeds {
		for _, code := range codes {
			if _, ok := HunterArchetypes[code]; !ok {
				t.Fatalf("hunter %s archetype %s unknown", hunter, code)
			}
		}
	}
}
