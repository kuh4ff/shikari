package main

// Multiflow-all integration tests: dynamic bridge table in
// the wire, generic executor dispatch, accounting rows.
// Counts derive from the live census; the pinned numbers
// are today's registry (22 Dec 2026) and must be re-ginned,
// never weakened, when the catalog changes.

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/multiflow"
	"shikari/tools"
)

func TestMultiflowDynamicTableIntegration(t *testing.T) {
	variants, census := multiflowDynamicTable()
	distinct, dupes := multiflow.DistinctFlowIDs(variants)
	if len(dupes) != 0 {
		t.Fatalf("duplicate FlowIDs in dynamic table: %v", dupes)
	}
	seeded := tools.CensusSeededFlows()
	if census.SeededFlows != seeded.Flows {
		t.Fatalf("bridge census seeded %d != live census %d", census.SeededFlows, seeded.Flows)
	}
	// Every seeded flow job-driven exactly once, plus the
	// pilot-only ids that are not seeded.
	if distinct != seeded.Flows+census.ExistingOnly {
		t.Fatalf("distinct %d != seeded %d + existing-only %d", distinct, seeded.Flows, census.ExistingOnly)
	}
	if got := multiflowSeededCovered(variants); got != seeded.Flows {
		t.Fatalf("seeded covered %d/%d, want all", got, seeded.Flows)
	}
	if multiflowLegacyRemaining(seeded.Flows) != 0 {
		t.Fatal("legacy remaining must be 0 when all seeded covered")
	}
	// Combine pin: 443 seeded + 6 pilot-only = 449 distinct,
	// bridge 391, manual task cards 37 (NEXT124 re-gin).
	if seeded.Flows != 443 || distinct != 449 || census.Bridge != 391 || census.Manual != 37 {
		t.Fatalf("pin drift: seeded=%d distinct=%d bridge=%d manual=%d (re-gin, do not weaken)",
			seeded.Flows, distinct, census.Bridge, census.Manual)
	}
	if problems := multiflow.ValidateVariantTable(variants); len(problems) != 0 {
		t.Fatalf("dynamic table defects: %v", problems)
	}
	// All 12 seeded approve classes are grantable in wire.
	unhonoured := seeded.UnhonouredApproveClasses(multiflowApproveClasses)
	if len(unhonoured) != 0 {
		t.Fatalf("unhonoured approve classes remain: %v", unhonoured)
	}
	if len(multiflowApproveClasses) != 12 {
		t.Fatalf("approve classes %d, want 12", len(multiflowApproveClasses))
	}
}

func TestMultiflowBridgeManualTaskCardsObserve(t *testing.T) {
	variants, census := multiflowDynamicTable()
	wl := multiflow.New(variants, multiflow.Options{
		Budget:  multiflow.BudgetForTable(variants),
		Policy:  multiflow.DefaultPolicy(multiflow.BudgetForTable(variants)),
		Observe: true,
	})
	wl.Seed(multiflow.Signal{Kind: "scope.root", Target: "example.com",
		Fingerprint: multiflow.Fingerprint("example.com", "root")})
	wl.Run(func(multiflow.Job) multiflow.Result { return multiflow.Result{} })
	cards := map[string]bool{}
	for _, r := range wl.Records() {
		if r.State == multiflow.StateTaskCard {
			cards[r.Job.FlowID] = true
			if !strings.HasPrefix(r.Reason, "manual-task-card:") {
				t.Fatalf("task card reason %q", r.Reason)
			}
		}
		if r.State.Executed() {
			t.Fatalf("observe executed %s (%s)", r.Job.FlowID, r.State)
		}
	}
	if len(cards) != census.Manual {
		t.Fatalf("task cards %d, want manual census %d", len(cards), census.Manual)
	}
}

func TestMultiflowBridgeDispatchNamedGaps(t *testing.T) {
	scope := &core.Scope{Target: "example.com", InScope: []string{"example.com"}}
	runner := multiflowJobRunner(t.TempDir(), scope, nil, nil)
	// Bandit has a builder since ALLRUN Lane A; without a
	// staged python source dir the honest gap is
	// missing-input naming input_file, never no-builder
	// and never ran (successor lane1 expectation fix:
	// Lane M flagged this stale no-builder pin).
	res := runner(multiflow.Job{FlowID: "bandit.f1-exposed-source-flow",
		Tool: "bandit", Target: "example.com"})
	if !strings.HasPrefix(res.BlockedReason, "missing-input:") ||
		!strings.Contains(res.BlockedReason, "input_file") {
		t.Fatalf("bandit dispatch = %+v", res)
	}
	// Unknown unseeded flow: named no-variant-runner.
	res = runner(multiflow.Job{FlowID: "nope.f9-invented", Tool: "nope", Target: "example.com"})
	if !strings.Contains(res.BlockedReason, "no-variant-runner") {
		t.Fatalf("unknown dispatch = %+v", res)
	}
	// Approve bridge flow without its exact token: blocked
	// approve-required at the worklist gate (and executor
	// would refuse too). Find one dynamically.
	variants, _ := multiflowDynamicTable()
	var approveFlow string
	for _, v := range variants {
		if strings.HasPrefix(v.Gate, "approve:") && v.ManualReason == "" {
			// Bridge only: not in hand-tuned tables.
			if multiflowVariantCategory(v.FlowID, multiflow.PilotVariants(),
				multiflow.ReconVariants(), multiflow.ScanVariants()) == "" {
				approveFlow = v.FlowID
				break
			}
		}
	}
	if approveFlow == "" {
		t.Fatal("no bridge approve flow found")
	}
	tool, _, flow, ok := tools.LookupSeededFlow(tools.SeedFlowRegistry(), approveFlow)
	if !ok {
		t.Fatalf("lookup %s", approveFlow)
	}
	res = runner(multiflow.Job{FlowID: approveFlow, Tool: tool, Target: "example.com"})
	if !strings.HasPrefix(res.BlockedReason, "approve-required") {
		t.Fatalf("approve dispatch without token (%s gate %s) = %+v", approveFlow, flow.Gate, res)
	}
}

func TestMultiflowBridgeRecordSignalsScope(t *testing.T) {
	scope := &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com"}}
	job := multiflow.Job{FlowID: "x.f1", Tool: "x", Target: "example.com"}
	flow := tools.ToolFlow{Consumer: "candidate:exposed-path"}
	recs := []tools.ParsedRecord{
		{Kind: "host", Value: "api.example.com", Host: "api.example.com"},
		{Kind: "host", Value: "evil.other.com", Host: "evil.other.com"},
		{Kind: "candidate:exposure", Value: "https://example.com/.env", Host: "example.com"},
		{Kind: "observation", Value: "note"},
	}
	sigs := multiflowBridgeRecordSignals(job, flow, recs, scope)
	kinds := map[string]int{}
	for _, s := range sigs {
		kinds[s.Kind]++
		if strings.Contains(s.Target, "other.com") {
			t.Fatalf("out-of-scope signal minted: %+v", s)
		}
	}
	if kinds["host.candidate"] != 1 || kinds["candidate:exposure"] != 1 ||
		kinds["candidate:exposed-path"] != 1 {
		t.Fatalf("record signals = %v (%+v)", kinds, sigs)
	}
}

func TestMultiflowAccountingRowsDynamic(t *testing.T) {
	ctx := multiflow.AccountContext{
		HuntKind: "web",
		Signals:  map[string]bool{"scope.root": true, "host.live": true},
	}
	accounts := tools.SeededTerminalAccounts(nil, ctx, multiflowProducerMissingKinds)
	seeded := tools.CensusSeededFlows()
	if len(accounts) != seeded.Flows {
		t.Fatalf("accounting rows %d, want live census %d", len(accounts), seeded.Flows)
	}
	seen := map[string]bool{}
	for _, a := range accounts {
		if seen[a.FlowID] {
			t.Fatalf("duplicate accounting row %s", a.FlowID)
		}
		seen[a.FlowID] = true
		if a.Executed {
			t.Fatalf("executed claimed without job record: %s", a.FlowID)
		}
		if a.State == multiflow.StateLegacyOwned {
			t.Fatalf("legacy-owned remains after bridge: %s (%s)", a.FlowID, a.Reason)
		}
	}
}
