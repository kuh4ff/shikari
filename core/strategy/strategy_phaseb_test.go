// Phase B tests: Plan v2 weights, budget gate, Picks, and the
// strategy.json audit (DESIGN.md §5/§6/§8 Phase B).
package strategy

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"testing"

	"shikari/core/targettype"
)

func TestPlanStrategiesAreOffered(t *testing.T) {
	// Every variant the plan names must be offered by the
	// tool's profile — a plan variant the profile does not
	// offer would be silently ignored by the engine (a bug
	// this test must catch). All 9 classes x 15 tools.
	// Offered = flat dimensions + grouped dimensions + group
	// tiers (msfconsole's dimensions live in groups; a
	// flat-only collection would reject every msf variant).
	profs := mustProfiles(t)
	for _, class := range targettype.AllClasses {
		for _, ts := range targettype.StrategiesFor(class) {
			prof, ok := profs.ProfileFor(ts.Tool)
			if !ok {
				t.Fatalf("class %q: no profile for tool %q", class, ts.Tool)
			}
			offered := map[string]bool{}
			for _, d := range prof.Dimensions {
				for _, v := range d.Values {
					offered[v] = true
				}
			}
			for _, g := range prof.Groups {
				offered[g.Tier] = true
				for _, d := range g.Dimensions {
					for _, v := range d.Values {
						offered[v] = true
					}
				}
			}
			for _, v := range ts.Variants {
				if !offered[v] {
					t.Errorf("class %q tool %q: plan variant %q is not offered by the profile", class, ts.Tool, v)
				}
			}
		}
	}
}

func TestWeightsFromPlan(t *testing.T) {
	profs := mustProfiles(t)
	plan := &targettype.Plan{Class: "e-commerce", Strategies: targettype.StrategiesFor("e-commerce")}
	w, ok := weightsFromPlan(plan, profs, "nuclei", "e-commerce")
	if !ok {
		t.Fatal("weightsFromPlan(nuclei, e-commerce) not ok")
	}
	// First listed variant of a dimension = weight 3, second = 2.
	if got := w.dims["template-set"]; len(got) != 2 || got[0] != "S96" || got[1] != "S97" {
		t.Errorf("template-set weights %v, want [S96 S97]", got)
	}
	if got := w.dims["severity"]; len(got) != 2 || got[0] != "sev-critical" || got[1] != "sev-high" {
		t.Errorf("severity weights %v, want [sev-critical sev-high]", got)
	}
	if got := w.dims["input-source"]; len(got) != 1 || got[0] != "S66" {
		t.Errorf("input-source weights %v, want [S66]", got)
	}
	// Mismatched class: the plan does not apply.
	if _, ok := weightsFromPlan(plan, profs, "nuclei", "api-only"); ok {
		t.Error("weightsFromPlan applied an e-commerce plan to an api-only invocation")
	}
	// Profiled tool with no plan entry: no weights. (Phase B used
	// dalfox here; in Phase C dalfox IS one of the 15 plan tools,
	// so the example moves to arjun — profiled, but the plan
	// covers only the 15 strategyTools.)
	if _, ok := weightsFromPlan(plan, profs, "arjun", "e-commerce"); ok {
		t.Error("weightsFromPlan returned weights for arjun, which has no plan entry")
	}
	// Unknown class: the generic mapping applies (plan class
	// "unknown" matches the invocation's "unknown").
	unknown := &targettype.Plan{Class: "unknown", Strategies: targettype.StrategiesFor("unknown")}
	w, ok = weightsFromPlan(unknown, profs, "nuclei", "unknown")
	if !ok {
		t.Fatal("weightsFromPlan(nuclei, unknown) not ok")
	}
	if got := w.dims["template-set"]; len(got) != 1 || got[0] != "S95" {
		t.Errorf("unknown template-set weights %v, want [S95] (generic)", got)
	}
}

func TestEnginePlanWeightsDeterministic(t *testing.T) {
	// Same (target, tool, runID, index) + same plan -> same
	// strategy, twice. Determinism is the replay guarantee.
	plan := &targettype.Plan{Class: "e-commerce", Strategies: targettype.StrategiesFor("e-commerce")}
	ctx := InvocationContext{Target: "hostinger.com", TargetType: "e-commerce", RunID: "run-1", Index: 0}
	e1 := mustEngine(t, nil, allApprovals())
	e1.Plan = plan
	s1, err := e1.Select("nuclei", ctx)
	if err != nil {
		t.Fatal(err)
	}
	e2 := mustEngine(t, nil, allApprovals())
	e2.Plan = plan
	s2, err := e2.Select("nuclei", ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s1.Key() != s2.Key() {
		t.Errorf("same seed + plan gave different strategies: %v vs %v", s1.Variants, s2.Variants)
	}
}

func TestEnginePlanBiasesSelection(t *testing.T) {
	// Pinned seed (regression pin, not a statistical claim):
	// for runID "exp-6" on class "unknown", the plan's generic
	// mapping (nuclei template-set S95, weight 3) pulls the draw
	// to S95, while the same seed without a plan draws S96.
	// Proves the plan is actually read, not just stored.
	plan := &targettype.Plan{Class: "unknown", Strategies: targettype.StrategiesFor("unknown")}
	ctx := InvocationContext{Target: "hostinger.com", TargetType: "unknown", RunID: "exp-6", Index: 0}
	with := mustEngine(t, nil, allApprovals())
	with.Plan = plan
	s1, err := with.Select("nuclei", ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s1.Picks["template-set"] != "S95" {
		t.Errorf("with-plan template-set %q, want S95 (generic mapping weight 3)", s1.Picks["template-set"])
	}
	without := mustEngine(t, nil, allApprovals())
	s2, err := without.Select("nuclei", ctx)
	if err != nil {
		t.Fatal(err)
	}
	if s2.Picks["template-set"] == "S95" {
		t.Errorf("without-plan template-set is also S95 — the pin no longer distinguishes plan vs no-plan")
	}
}

func TestSelectWithinBudget(t *testing.T) {
	e := mustEngine(t, nil, allApprovals())
	ctx := InvocationContext{Target: "hostinger.com", TargetType: "e-commerce", RunID: "run-1"}
	// Budget 3 (default): Index 0, 1, 2 get strategies; 3+ get nil.
	for i := 0; i < 3; i++ {
		ctx.Index = i
		s, err := e.SelectWithinBudget("nuclei", ctx)
		if err != nil {
			t.Fatalf("Index %d: %v", i, err)
		}
		if s == nil {
			t.Errorf("Index %d: budget returned nil, want a strategy", i)
		}
	}
	for i := 3; i < 5; i++ {
		ctx.Index = i
		s, err := e.SelectWithinBudget("nuclei", ctx)
		if err != nil {
			t.Fatalf("Index %d: %v", i, err)
		}
		if s != nil {
			t.Errorf("Index %d: budget returned a strategy %v, want nil (budget exhausted)", i, s.Variants)
		}
	}
}

func TestStrategyPicksPopulated(t *testing.T) {
	e := mustEngine(t, nil, allApprovals())
	s, err := e.Select("nuclei", InvocationContext{Target: "hostinger.com", TargetType: "e-commerce", RunID: "run-1", Index: 0})
	if err != nil {
		t.Fatal(err)
	}
	if len(s.Picks) == 0 {
		t.Fatal("strategy has no Picks")
	}
	// Picks is the dimension->value map: every pick is one of
	// the profile's values for that dimension, and it agrees
	// with the Variants list (one value per dimension).
	prof, _ := e.Profiles.ProfileFor("nuclei")
	if len(s.Picks) != len(prof.Dimensions) {
		t.Errorf("Picks has %d entries, want %d (one per dimension)", len(s.Picks), len(prof.Dimensions))
	}
	for _, d := range prof.Dimensions {
		v, ok := s.Picks[d.Name]
		if !ok {
			t.Errorf("Picks missing dimension %q", d.Name)
			continue
		}
		found := false
		for _, val := range d.Values {
			if val == v {
				found = true
			}
		}
		if !found {
			t.Errorf("Picks[%q] = %q, not a profile value", d.Name, v)
		}
	}
}

func TestWriteSelections(t *testing.T) {
	dir := t.TempDir()
	// Empty list writes nothing (no file created).
	if err := WriteSelections(dir, nil); err != nil {
		t.Fatalf("empty WriteSelections: %v", err)
	}
	if _, err := os.Stat(filepath.Join(dir, "strategy.json")); !os.IsNotExist(err) {
		t.Error("empty WriteSelections created strategy.json")
	}
	// Two selections -> one file, two flat records, same shape
	// as WriteStrategyRecord.
	e := mustEngine(t, nil, allApprovals())
	s, err := e.Select("nuclei", InvocationContext{Target: "hostinger.com", TargetType: "e-commerce", RunID: "run-1", Index: 0, Phase: "hunt"})
	if err != nil {
		t.Fatal(err)
	}
	sf, err := e.Select("ffuf", InvocationContext{Target: "hostinger.com", TargetType: "unknown", RunID: "run-1", Index: 0, Phase: "discover"})
	if err != nil {
		t.Fatal(err)
	}
	sels := []Selection{
		{Strategy: s, Context: InvocationContext{Tool: "nuclei", Phase: "hunt", Target: "hostinger.com", TargetType: "e-commerce", RunID: "run-1", Index: 0}, Outcome: "empty"},
		{Strategy: sf, Context: InvocationContext{Tool: "ffuf", Phase: "discover", Target: "hostinger.com", TargetType: "unknown", RunID: "run-1", Index: 0}, Outcome: "confirmed"},
	}
	if err := WriteSelections(dir, sels); err != nil {
		t.Fatalf("WriteSelections: %v", err)
	}
	// A hunt-phase record appends to the same file.
	if err := WriteStrategyRecord(dir, s, InvocationContext{Tool: "nuclei", Phase: "hunt", Target: "hostinger.com", TargetType: "e-commerce", RunID: "run-1", Index: 0}, "empty"); err != nil {
		t.Fatalf("WriteStrategyRecord: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "strategy.json"))
	if err != nil {
		t.Fatal(err)
	}
	var recs []map[string]any
	if err := json.Unmarshal(data, &recs); err != nil {
		t.Fatalf("strategy.json is not a record array: %v", err)
	}
	if len(recs) != 3 {
		t.Fatalf("strategy.json has %d records, want 3 (2 selections + 1 appended)", len(recs))
	}
	if recs[0]["tool"] != "nuclei" || recs[0]["outcome"] != "empty" {
		t.Errorf("record 0: %+v", recs[0])
	}
	if recs[1]["tool"] != "ffuf" || recs[1]["outcome"] != "confirmed" {
		t.Errorf("record 1: %+v", recs[1])
	}
	// Unknown outcome is rejected (no write).
	if err := WriteSelections(dir, []Selection{{Strategy: s, Outcome: "bogus"}}); err == nil {
		t.Error("WriteSelections accepted outcome \"bogus\"")
	}
}

func TestNewRunID(t *testing.T) {
	id := NewRunID()
	if !regexp.MustCompile(`^\d{8}-\d{6}$`).MatchString(id) {
		t.Errorf("NewRunID %q, want YYYYMMDD-HHMMSS", id)
	}
}
