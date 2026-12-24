package strategy

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"shikari/core/store"
	"shikari/tools"
)

// Brain v2 Phase A engine tests (DESIGN.md §8 Phase A).

func mustProfiles(t *testing.T) *tools.StrategyProfiles {
	t.Helper()
	p, err := tools.LoadStrategyProfiles()
	if err != nil {
		t.Fatalf("LoadStrategyProfiles: %v", err)
	}
	return p
}

// allApprovals grants every gate in the loader's closed set
// (tools.KnownApproveValues). Phase A granted only the 4 gates
// the pilots use; Phase C profiles gate on the other 13 too, and
// Select fails with "no gate-allowed values" when a profile's
// whole dimension is gated on an ungranted value.
func allApprovals() map[string]bool {
	out := map[string]bool{}
	for gate := range tools.KnownApproveValues {
		out[gate] = true
	}
	return out
}

func mustEngine(t *testing.T, history History, approvals map[string]bool) *Engine {
	t.Helper()
	e, err := NewEngine(mustProfiles(t), history, approvals, "", 0)
	if err != nil {
		t.Fatalf("NewEngine: %v", err)
	}
	return e
}

func TestNewEngineBudget(t *testing.T) {
	p := mustProfiles(t)
	e, err := NewEngine(p, nil, nil, "", 0)
	if err != nil || e.Budget != DefaultStrategyBudget {
		t.Fatalf("budget 0 -> %v, %v; want default %d", e.Budget, err, DefaultStrategyBudget)
	}
	if _, err := NewEngine(p, nil, nil, "", MaxStrategyBudget); err != nil {
		t.Fatalf("budget %d should be allowed: %v", MaxStrategyBudget, err)
	}
	if _, err := NewEngine(p, nil, nil, "", MaxStrategyBudget+1); err == nil {
		t.Errorf("budget %d passed (over max)", MaxStrategyBudget+1)
	}
	if _, err := NewEngine(p, nil, nil, "", -1); err == nil {
		t.Errorf("negative budget passed")
	}
	if _, err := NewEngine(nil, nil, nil, "", 0); err == nil {
		t.Errorf("nil profiles passed")
	}
}

func TestSelectDeterministic(t *testing.T) {
	e := mustEngine(t, nil, allApprovals())
	ctx := InvocationContext{Tool: "nuclei", Phase: "hunt", Target: "hostinger.com", TargetType: "e-commerce", RunID: "run-1", Index: 0}
	first, err := e.Select("nuclei", ctx)
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	// Same (target, tool, runID, index, history snapshot) -> same
	// strategy, 100 runs (seed stability).
	for i := 0; i < 100; i++ {
		got, err := e.Select("nuclei", ctx)
		if err != nil {
			t.Fatalf("Select run %d: %v", i, err)
		}
		if got.Key() != first.Key() || got.Seed != first.Seed || strings.Join(got.Argv, " ") != strings.Join(first.Argv, " ") {
			t.Fatalf("run %d: strategy changed: %+v vs %+v", i, got, first)
		}
	}
	if first.Pacing != "S60" && first.Pacing != "S61" && first.Pacing != "S62" {
		t.Fatalf("nuclei pacing %q is not an S60-S62 value", first.Pacing)
	}
	if len(first.Variants) != 5 {
		t.Fatalf("nuclei strategy has %d variants, want 5 (one per dimension)", len(first.Variants))
	}
	if len(first.Argv) == 0 || first.Argv[0] != "nuclei" {
		t.Fatalf("nuclei argv wrong: %v", first.Argv)
	}
}

func TestSelectRespectsGates(t *testing.T) {
	// No approvals: msfconsole falls back to the scanner tier
	// (the only ungated tier); john and sqlmap have no selectable
	// strategy at all (every variant is gated).
	none := mustEngine(t, nil, nil)
	ctx := InvocationContext{Target: "hostinger.com", TargetType: "e-commerce", RunID: "run-1", Index: 0}
	for i := 0; i < 20; i++ {
		ctx.Index = i
		s, err := none.Select("msfconsole", ctx)
		if err != nil {
			t.Fatalf("msfconsole without approvals: %v", err)
		}
		if s.Variants[0] != "S132" {
			t.Fatalf("msfconsole without approvals picked tier %q, want S132 (scanner)", s.Variants[0])
		}
	}
	if _, err := none.Select("john", ctx); err == nil {
		t.Errorf("john without --approve crack returned a strategy")
	}
	if _, err := none.Select("sqlmap", ctx); err == nil {
		t.Errorf("sqlmap without --approve sqli-exploit returned a strategy")
	}
	// Nuclei and ffuf are ungated: selectable with no approvals.
	if _, err := none.Select("nuclei", ctx); err != nil {
		t.Errorf("nuclei without approvals: %v", err)
	}
	if _, err := none.Select("ffuf", ctx); err != nil {
		t.Errorf("ffuf without approvals: %v", err)
	}
	// msf-auth granted, msf-exploit not: auth tier appears,
	// exploit tier never does.
	authOnly := mustEngine(t, nil, map[string]bool{"msf-auth": true})
	sawAuth := false
	for i := 0; i < 50; i++ {
		ctx.Index = i
		s, err := authOnly.Select("msfconsole", ctx)
		if err != nil {
			t.Fatalf("msfconsole with msf-auth: %v", err)
		}
		if s.Variants[0] == "S134" {
			t.Fatalf("msfconsole picked exploit tier S134 without --approve msf-exploit")
		}
		if s.Variants[0] == "S133" {
			sawAuth = true
		}
	}
	if !sawAuth {
		t.Errorf("msfconsole with --approve msf-auth never picked the auth tier in 50 seeds")
	}
	// All approvals: john and sqlmap select, and john's argv
	// carries --format nowhere (derived, never a dimension).
	all := mustEngine(t, nil, allApprovals())
	s, err := all.Select("john", InvocationContext{Target: "hostinger.com", TargetType: "auth-gated", RunID: "run-1", Index: 0})
	if err != nil {
		t.Fatalf("john with approvals: %v", err)
	}
	for _, tok := range s.Argv {
		if len(tok) > 9 && tok[:9] == "--format=" {
			t.Fatalf("john argv must never carry --format (derived): %v", s.Argv)
		}
	}
	if _, err := all.Select("sqlmap", ctx); err != nil {
		t.Errorf("sqlmap with approvals: %v", err)
	}
}

func TestSelectSeedChangesStrategy(t *testing.T) {
	e := mustEngine(t, nil, allApprovals())
	seen := map[string]bool{}
	for i := 0; i < 10; i++ {
		s, err := e.Select("nuclei", InvocationContext{
			Target: "hostinger.com", TargetType: "e-commerce",
			RunID: fmt.Sprintf("run-%d", i), Index: 0,
		})
		if err != nil {
			t.Fatalf("Select run-%d: %v", i, err)
		}
		seen[s.Key()] = true
	}
	// Different seeds -> different strategies (at least 2 distinct
	// in 10 seeds — the seed explores the space, it does not just
	// re-pick the mapping favourite).
	if len(seen) < 2 {
		t.Fatalf("10 different seeds gave only %d distinct nuclei strategies", len(seen))
	}
	// The seed override (--strategy-seed) changes the strategy too.
	e2, err := NewEngine(mustProfiles(t), nil, allApprovals(), "user-seed-1", 0)
	if err != nil {
		t.Fatal(err)
	}
	a, _ := e.Select("nuclei", InvocationContext{Target: "hostinger.com", TargetType: "e-commerce", RunID: "run-1", Index: 0})
	b, _ := e2.Select("nuclei", InvocationContext{Target: "hostinger.com", TargetType: "e-commerce", RunID: "run-1", Index: 0})
	if a.Key() == b.Key() {
		t.Fatalf("seed override did not change the strategy: %v", a.Variants)
	}
}

// TestStrategySpacePerTool is the 100+ proof (DESIGN.md §8.4),
// extended in Phase C to all 112 profiles: for a space >= 100
// profile, 200 seeds yield >= 50 distinct strategies; for an
// exception profile, the seeds yield >= min(50, space) distinct
// strategies. The engine explores the space, it does not just
// repeat 1-2 strategies.
//
// Seed count: exception profiles use max(200, 25*space) seeds.
// 200 seeds would make the four 48-space profiles a coin flip
// (coupon-collector: P(all 48 covered in 200 uniform draws) is
// ~0.49), so the seed count scales with the space; the BAR
// (>= min(50, space) distinct) is unchanged.
func TestStrategySpacePerTool(t *testing.T) {
	e := mustEngine(t, nil, allApprovals())
	if len(e.Profiles.Tools) != 112 {
		t.Fatalf("got %d profiles, want 112 (delete-catalog: 12 profiles deleted)", len(e.Profiles.Tools))
	}
	for _, prof := range e.Profiles.Tools {
		tool := prof.Name
		space := prof.ComputeSpace()
		if space >= 100 && prof.SpaceException != "" {
			t.Errorf("tool %s: space %d >= 100 but space_exception is set", tool, space)
		}
		if space < 100 && prof.SpaceException == "" {
			t.Errorf("tool %s: space %d < 100 with no space_exception", tool, space)
		}
		want := 50
		seeds := 200
		if space < 100 {
			want = space
			if 25*space > seeds {
				seeds = 25 * space
			}
		}
		seen := map[string]bool{}
		for i := 0; i < seeds; i++ {
			s, err := e.Select(tool, InvocationContext{
				Target: "hostinger.com", TargetType: "e-commerce",
				RunID: fmt.Sprintf("run-%d", i), Index: 0,
			})
			if err != nil {
				t.Fatalf("tool %s seed %d: %v", tool, i, err)
			}
			seen[s.Key()] = true
		}
		if len(seen) < want {
			t.Errorf("tool %s: %d seeds gave only %d distinct strategies (want >=%d, space %d)", tool, seeds, len(seen), want, space)
		} else {
			t.Logf("tool %s: space %d, %d seeds -> %d distinct strategies", tool, space, seeds, len(seen))
		}
	}
}

// fakeHistory is the History interface over canned records.
type fakeHistory struct {
	promote      *store.StrategyRecord // confirmed, returned for any LookupStrategy
	crossPromote *store.StrategyRecord // confirmed, returned for LookupConfirmedTool
	demoteCalls  int                   // first N LookupStrategy calls answer rejected
	calls        int
}

func (f *fakeHistory) LookupStrategy(tool, targetType, strategyHash string) (store.StrategyRecord, bool, error) {
	return f.LookupStrategyAged(tool, targetType, strategyHash, 0)
}

func (f *fakeHistory) LookupStrategyAged(tool, targetType, strategyHash string, maxAge time.Duration) (store.StrategyRecord, bool, error) {
	if f.promote != nil {
		return *f.promote, true, nil
	}
	if f.calls < f.demoteCalls {
		f.calls++
		return store.StrategyRecord{Tool: tool, TargetType: targetType, Strategy: strategyHash,
			Outcome: store.StrategyRejected}, true, nil
	}
	return store.StrategyRecord{}, false, nil
}

func (f *fakeHistory) LookupConfirmedTool(tool string) (store.StrategyRecord, bool, error) {
	return f.LookupConfirmedToolAged(tool, 0)
}

func (f *fakeHistory) LookupConfirmedToolAged(tool string, maxAge time.Duration) (store.StrategyRecord, bool, error) {
	if f.crossPromote != nil {
		return *f.crossPromote, true, nil
	}
	return store.StrategyRecord{}, false, nil
}

// HistoryAgedOut for the fake: the fake holds no rows, so
// nothing ever aged out.
func (f *fakeHistory) HistoryAgedOut(tool string, maxAge time.Duration) (float64, bool, error) {
	return 0, false, nil
}

func TestSelectUsesHistory(t *testing.T) {
	// A same-type confirmed strategy is promoted verbatim.
	confirmed := &store.StrategyRecord{Tool: "nuclei", TargetType: "e-commerce",
		Variants: []string{"S97", "sev-high", "tag-misconfig", "S66", "S61"},
		Outcome:  store.StrategyConfirmed}
	e := mustEngine(t, &fakeHistory{promote: confirmed}, allApprovals())
	s, err := e.Select("nuclei", InvocationContext{Target: "hostinger.com", TargetType: "e-commerce", RunID: "run-1", Index: 0})
	if err != nil {
		t.Fatalf("Select: %v", err)
	}
	if !s.HistoryUsed || s.Key() != store.StrategyHash(confirmed.Variants) {
		t.Fatalf("confirmed history was not promoted: history_used=%v variants=%v", s.HistoryUsed, s.Variants)
	}
	// A demoted candidate is retried with the next seed: the fake
	// rejects the first lookup only, so the returned strategy is
	// the retry-1 candidate (different seed, not the demoted one).
	e2 := mustEngine(t, &fakeHistory{demoteCalls: 1}, allApprovals())
	ctx := InvocationContext{Target: "hostinger.com", TargetType: "e-commerce", RunID: "run-1", Index: 0}
	first, _ := mustEngine(t, nil, allApprovals()).Select("nuclei", ctx)
	retried, err := e2.Select("nuclei", ctx)
	if err != nil {
		t.Fatalf("Select after demotion: %v", err)
	}
	if retried.Seed == first.Seed {
		t.Fatalf("demoted candidate was not retried with a new seed")
	}
	if retried.HistoryUsed {
		t.Fatalf("a demoted retry must not claim history_used")
	}
	// All demotion retries exhausted: the engine keeps the last
	// candidate and says so in the Reason.
	e3 := mustEngine(t, &fakeHistory{demoteCalls: 100}, allApprovals())
	exhausted, err := e3.Select("nuclei", ctx)
	if err != nil {
		t.Fatalf("Select with all-demoted history: %v", err)
	}
	if !containsStr(exhausted.Reason, "demotion retries exhausted") {
		t.Fatalf("exhausted demotion must be noted in the Reason: %q", exhausted.Reason)
	}
	// No same-type history, but a cross-type confirmed row exists:
	// it is used as a tie-break (history_used, cross-type noted).
	cross := &store.StrategyRecord{Tool: "ffuf", TargetType: "content-blog",
		Variants: []string{"S93", "S145", "status-200-301-302", "S143", "S148", "S53"},
		Outcome:  store.StrategyConfirmed}
	e4 := mustEngine(t, &fakeHistory{crossPromote: cross}, allApprovals())
	s4, err := e4.Select("ffuf", InvocationContext{Target: "hostinger.com", TargetType: "e-commerce", RunID: "run-1", Index: 0})
	if err != nil {
		t.Fatalf("Select cross-type: %v", err)
	}
	if !s4.HistoryUsed || s4.Key() != store.StrategyHash(cross.Variants) {
		t.Fatalf("cross-type confirmed history was not used: history_used=%v variants=%v", s4.HistoryUsed, s4.Variants)
	}
	if !containsStr(s4.Reason, "cross-type") {
		t.Fatalf("cross-type use must be noted in the Reason: %q", s4.Reason)
	}
}

func containsStr(s, sub string) bool { return strings.Contains(s, sub) }

func TestSelectGenericTool(t *testing.T) {
	e := mustEngine(t, nil, nil)
	s, err := e.Select("nosuchtool", InvocationContext{Target: "hostinger.com", TargetType: "unknown", RunID: "run-1", Index: 0})
	if err != nil {
		t.Fatalf("unknown tool should get the generic profile: %v", err)
	}
	if len(s.Variants) != 2 {
		t.Fatalf("generic strategy has %d variants, want 2 (timing + input-source)", len(s.Variants))
	}
	if !containsStr(s.Reason, "generic profile") {
		t.Fatalf("generic fallback must be noted in the Reason: %q", s.Reason)
	}
}

func TestPlanAllBasic(t *testing.T) {
	e := mustEngine(t, nil, allApprovals())
	plans, err := e.PlanAll("hostinger.com", "e-commerce", "run-1", []string{"nuclei", "ffuf", "sqlmap"})
	if err != nil {
		t.Fatalf("PlanAll: %v", err)
	}
	if len(plans) != 3 {
		t.Fatalf("PlanAll returned %d strategies, want 3", len(plans))
	}
	for i, tool := range []string{"nuclei", "ffuf", "sqlmap"} {
		if plans[i].Tool != tool {
			t.Errorf("PlanAll[%d].Tool = %q, want %q", i, plans[i].Tool, tool)
		}
		if plans[i].Seed == "" || plans[i].Reason == "" {
			t.Errorf("PlanAll[%d] missing seed/reason", i)
		}
	}
	if plans[0].Seed == plans[1].Seed || plans[1].Seed == plans[2].Seed {
		t.Errorf("PlanAll gave two tools the same seed (index must differ)")
	}
}
