package main

import (
	"context"
	"testing"

	"shikari/core"
	"shikari/core/aiorch"
	"shikari/core/multiflow"
)

// Lane B wire: with AI off (config/ai.yaml enabled:false in
// the repo, the default), runMultiflowWorklist is the exact
// deterministic seed+Run path.
func TestAiorchWireAIOffDeterministic(t *testing.T) {
	variants := []multiflow.Variant{
		{FlowID: "a.fast", Tool: "a", TriggerKinds: []string{"host.live"}, Cost: 1},
		{FlowID: "b.gated", Tool: "b", Gate: "approve:bruteforce", TriggerKinds: []string{"host.live"}, Cost: 1},
	}
	seed := []multiflow.Signal{{Kind: "host.live", Target: "example.com"}}
	runner := func(j multiflow.Job) multiflow.Result { return multiflow.Result{} }

	oldWL, oldVariants := multiflowWL, aiorchVariants
	defer func() { multiflowWL, aiorchVariants = oldWL, oldVariants }()

	multiflowWL = multiflow.New(variants, multiflow.Options{})
	aiorchVariants = variants
	runMultiflowWorklist(t.TempDir(), "hunt-start", "on",
		&core.Scope{Target: "example.com"}, seed, nil, runner)
	recs := multiflowWL.Records()
	if len(recs) != 2 {
		t.Fatalf("records = %d, want 2", len(recs))
	}
	st := map[string]multiflow.State{}
	for _, r := range recs {
		st[r.Job.FlowID] = r.State
	}
	if st["a.fast"] != multiflow.StateRan || st["b.gated"] != multiflow.StateBlocked {
		t.Fatalf("states = %v", st)
	}
}

// Scope adapter: scheme/port/path stripped, OOS wins,
// nil scope fails closed.
func TestAiorchScopeOK(t *testing.T) {
	ok := aiorchScopeOK(&core.Scope{
		Target: "example.com", InScope: []string{"*.example.com"},
		OutOfScope: []string{"admin.example.com"},
	})
	for target, want := range map[string]bool{
		"example.com":                true,
		"https://api.example.com/x":  true,
		"api.example.com:443":        true,
		"admin.example.com":          false,
		"https://admin.example.com/": false,
		"evil.com":                   false,
		"example.com.evil.com":       false,
	} {
		if got := ok(target); got != want {
			t.Fatalf("scopeOK(%q) = %v, want %v", target, got, want)
		}
	}
	if aiorchScopeOK(nil)("example.com") {
		t.Fatal("nil scope must fail closed")
	}
}

// Live catalog census: the AI catalog built from the real
// dynamic table covers every scheduled flow/tool, with gate
// histogram matching the multiflow-all integration hisaab
// (manual task-card flows present, approve flows present).
func TestAiorchCatalogLiveTable(t *testing.T) {
	variants, _ := multiflowDynamicTable()
	cat := aiorch.NewCatalog(variants)
	distinct, _ := multiflow.DistinctFlowIDs(variants)
	if cat.Len() != distinct {
		t.Fatalf("catalog flows %d != distinct variants %d", cat.Len(), distinct)
	}
	hist := cat.GateHistogram()
	t.Logf("catalog: %d flows, %d tools, gates %v", cat.Len(), cat.Tools(), hist)
	// Combine2 census (post delete-catalog, live gin kar):
	// 449 distinct variants / 152 tools = auto 276 +
	// approve 134 + manual 37 + session 2 (NEXT124 re-gin:
	// ek flow manual se approve me gaya, live gin kar;
	// census 443/45/136/37 waisa hi). Pre-delete
	// 592/244 tha.
	if cat.Len() != 449 || cat.Tools() != 152 {
		t.Fatalf("catalog = %d flows/%d tools, want 449/152", cat.Len(), cat.Tools())
	}
	wantHist := map[string]int{"auto": 276, "approve": 134, "manual": 37, "session": 2}
	for k, v := range wantHist {
		if hist[k] != v {
			t.Errorf("gate %s = %d, want %d (hist %v)", k, hist[k], v, hist)
		}
	}
	if len(hist) != len(wantHist) {
		t.Errorf("gate kinds = %v, want exactly %v", hist, wantHist)
	}
	if got := cat.Query(aiorch.Query{Manual: &[]bool{true}[0]}); len(got) != hist["manual"] {
		t.Fatalf("manual query %d != histogram %d", len(got), hist["manual"])
	}
}

// Combine2 threading proof: the exact user --auto-approve
// token (autoApproveOn, same args the worklist is granted
// from) reaches the AI orchestrator; ON opens only the
// combine census 12 classes (deleted-tool extract stays
// closed even though ParseGate knows it, manual stays
// task-card) with source=auto-approve audit even when the
// worklist was pre-granted upstream; OFF (and the refused
// --auto-approve=true spelling) never opens the gate.
func TestAiorchAutoApproveThreadingCombine2(t *testing.T) {
	variants := []multiflow.Variant{
		{FlowID: "hydra.brute", Tool: "hydra", Gate: "approve:bruteforce",
			TriggerKinds: []string{"host.live"}, Cost: 1},
		{FlowID: "gone.extract", Tool: "gone", Gate: "approve:extract",
			TriggerKinds: []string{"host.live"}, Cost: 1},
		{FlowID: "burp.manual", Tool: "burp", Gate: "manual",
			ManualReason: "needs human", TriggerKinds: []string{"host.live"}, Cost: 1},
	}
	seed := []multiflow.Signal{{Kind: "host.live", Target: "example.com"}}
	pickAll := aiorch.ProviderFunc{Label: "fake", Fn: func(ctx context.Context, req aiorch.Request) (aiorch.Response, error) {
		var ds []aiorch.Decision
		for _, c := range req.Candidates {
			ds = append(ds, aiorch.Decision{FlowID: c.FlowID, Priority: 50,
				Rationale: "host.live present", TaskCard: "card"})
		}
		return aiorch.Response{Decisions: ds}, nil
	}}
	run := func(args []string) (map[string]multiflow.State, aiorch.Result, []string) {
		var ran []string
		runner := func(j multiflow.Job) multiflow.Result {
			ran = append(ran, j.FlowID)
			return multiflow.Result{}
		}
		// Same construction as maybeMultiflow + wire.
		wl := multiflow.New(variants, multiflow.Options{
			Approved: multiflowApprovedGates(args, 0)})
		opts := aiorch.Options{Enabled: true, Provider: pickAll, Mode: "on",
			ScopeOK:            func(h string) bool { return h == "example.com" },
			MinInterval:        -1,
			BatchJobs:          50,
			AutoApprove:        autoApproveOn(args),
			AutoApproveClasses: multiflowApproveClasses}
		res := aiorch.Run(context.Background(), variants, wl, seed, runner, opts)
		st := map[string]multiflow.State{}
		for _, r := range res.Records {
			st[r.Job.FlowID] = r.State
		}
		return st, res, ran
	}

	// ON: bruteforce (1 of 12) runs + audited; extract
	// (deleted class) and manual stay closed.
	if len(multiflowApproveClasses) != 12 {
		t.Fatalf("approve classes = %d, want combine census 12", len(multiflowApproveClasses))
	}
	st, res, ran := run([]string{"--auto-approve"})
	if st["hydra.brute"] != multiflow.StateRan {
		t.Fatalf("ON bruteforce state = %v, want ran (%v)", st["hydra.brute"], st)
	}
	if st["gone.extract"] != multiflow.StateBlocked || st["burp.manual"] != multiflow.StateTaskCard {
		t.Fatalf("ON extract/manual states = %v, want blocked/task-card", st)
	}
	auditOK := false
	for _, a := range res.Audit {
		if a.Kind == "auto-approve" && a.Gate == "approve:bruteforce" && a.Source == "auto-approve" {
			auditOK = true
		}
		if a.Gate == "approve:extract" && a.Kind == "auto-approve" {
			t.Fatal("deleted class extract auto-approved in AI audit")
		}
	}
	if !auditOK {
		t.Fatalf("ON auto-approve audit missing (pre-granted upstream): %+v", res.Audit)
	}
	for _, id := range ran {
		if id != "hydra.brute" {
			t.Fatalf("ON runner executed %s, want only hydra.brute", id)
		}
	}

	// OFF and refused spelling: gate never opens, card made.
	for _, args := range [][]string{nil, {"--auto-approve=true"}} {
		st, res, ran := run(args)
		if st["hydra.brute"] != multiflow.StateBlocked {
			t.Fatalf("args %v bruteforce state = %v, want blocked", args, st["hydra.brute"])
		}
		if len(ran) != 0 || len(res.AutoApprovedGates) != 0 || res.BlockedCards == 0 {
			t.Fatalf("args %v ran=%v autoGates=%v blockedCards=%d, want none/none/>0",
				args, ran, res.AutoApprovedGates, res.BlockedCards)
		}
	}
}
