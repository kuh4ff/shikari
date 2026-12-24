package aiorch

import (
	"context"
	"strings"
	"testing"
	"time"

	"shikari/core/multiflow"
)

// Fixture table: one auto flow, one approve flow, one manual
// flow, one session flow, one banned flow -- all triggered
// by host.live on the target.
func fixtureVariants() []multiflow.Variant {
	return []multiflow.Variant{
		{FlowID: "nmap.fast", Tool: "nmap", TriggerKinds: []string{"host.live"},
			Produces: []string{"port.open"}, Cost: 1, Priority: 10},
		{FlowID: "hydra.brute", Tool: "hydra", Gate: "approve:bruteforce",
			TriggerKinds: []string{"host.live"}, Cost: 5, Priority: 10},
		{FlowID: "burp.manual", Tool: "burp", Gate: "manual",
			ManualReason: "needs human in Burp", TriggerKinds: []string{"host.live"}, Cost: 1},
		{FlowID: "auth.idor", Tool: "idor", Gate: "approve:payloads",
			ExtraGates: []string{"session:own"}, TriggerKinds: []string{"host.live"}, Cost: 1},
		{FlowID: "evil.destructive", Tool: "evil", TriggerKinds: []string{"host.live"}, Cost: 1},
	}
}

func fixtureSeed() []multiflow.Signal {
	return []multiflow.Signal{{Kind: "host.live", Target: "example.com"}}
}

func scopeOK(host string) bool { return host == "example.com" }

func aiOpts(p Provider) Options {
	return Options{Enabled: true, Provider: p, Mode: "on",
		ScopeOK: scopeOK, MinInterval: -1, BatchJobs: 50}
}

func pickAll() Provider {
	return ProviderFunc{Label: "fake", Fn: func(ctx context.Context, req Request) (Response, error) {
		var ds []Decision
		for _, c := range req.Candidates {
			ds = append(ds, Decision{FlowID: c.FlowID, Priority: 50,
				Rationale: "host.live signal present", TaskCard: "card text"})
		}
		return Response{Decisions: ds}, nil
	}}
}

func states(recs []multiflow.Record) map[string]multiflow.State {
	out := map[string]multiflow.State{}
	for _, r := range recs {
		out[r.Job.FlowID] = r.State
	}
	return out
}

// Auto-approve OFF: AI picks everything, approve gate still
// blocks, manual ends task-card, only the auto flow runs,
// user gets approve-request cards. Runner never sees a
// gated/manual job.
func TestAutoApproveOffBlockedAndCards(t *testing.T) {
	var ran []string
	runner := func(j multiflow.Job) multiflow.Result {
		ran = append(ran, j.FlowID)
		return multiflow.Result{}
	}
	wl := multiflow.New(fixtureVariants(), multiflow.Options{})
	res := Run(context.Background(), fixtureVariants(), wl, fixtureSeed(), runner, aiOpts(pickAll()))
	st := states(res.Records)
	if st["nmap.fast"] != multiflow.StateRan {
		t.Fatalf("auto flow state = %v, want ran (%v)", st["nmap.fast"], st)
	}
	if st["hydra.brute"] != multiflow.StateBlocked {
		t.Fatalf("approve flow state = %v, want blocked", st["hydra.brute"])
	}
	if st["burp.manual"] != multiflow.StateTaskCard {
		t.Fatalf("manual flow state = %v, want task-card", st["burp.manual"])
	}
	for _, id := range ran {
		if id == "hydra.brute" || id == "burp.manual" || id == "auth.idor" {
			t.Fatalf("runner executed gated/manual job %s", id)
		}
	}
	var approveCards, manualCards int
	for _, c := range res.Cards {
		switch c.Kind {
		case "approve-request":
			approveCards++
			if c.UserAction == "" {
				t.Fatalf("approve card without user action: %+v", c)
			}
		case "manual-task":
			manualCards++
			if c.AIText != "card text" {
				t.Fatalf("manual card AI text = %q", c.AIText)
			}
		}
	}
	if approveCards == 0 || manualCards != 1 {
		t.Fatalf("cards approve=%d manual=%d", approveCards, manualCards)
	}
	// Decision audit carries signal + rationale.
	found := false
	for _, a := range res.Audit {
		if a.Kind == "decision" && a.FlowID == "hydra.brute" &&
			strings.Contains(a.Outcome, "auto-approve OFF") &&
			len(a.Signals) > 0 && a.Rationale != "" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no blocked decision audit with signal+rationale: %+v", res.Audit)
	}
}

// Auto-approve ON: known approve class runs with audit
// source=auto-approve; session:own extra gate and manual
// stay closed; banned flow rejected even then.
func TestAutoApproveOnAuditSessionManualBannedStayClosed(t *testing.T) {
	var ran []string
	runner := func(j multiflow.Job) multiflow.Result {
		ran = append(ran, j.FlowID)
		return multiflow.Result{}
	}
	opts := aiOpts(pickAll())
	opts.AutoApprove = true
	opts.BannedFlows = map[string]bool{"evil.destructive": true}
	wl := multiflow.New(fixtureVariants(), multiflow.Options{})
	res := Run(context.Background(), fixtureVariants(), wl, fixtureSeed(), runner, opts)
	st := states(res.Records)
	if st["hydra.brute"] != multiflow.StateRan {
		t.Fatalf("auto-approved flow state = %v, want ran", st["hydra.brute"])
	}
	if st["auth.idor"] != multiflow.StateBlocked {
		t.Fatalf("session-gated flow state = %v, want blocked (session never auto)", st["auth.idor"])
	}
	if st["burp.manual"] != multiflow.StateTaskCard {
		t.Fatalf("manual state = %v, want task-card", st["burp.manual"])
	}
	for _, id := range ran {
		if id == "evil.destructive" {
			t.Fatal("banned flow ran under auto-approve")
		}
	}
	auditOK := false
	for _, a := range res.Audit {
		if a.Kind == "auto-approve" && a.Gate == "approve:bruteforce" && a.Source == "auto-approve" {
			auditOK = true
		}
		if a.FlowID == "evil.destructive" && !strings.Contains(a.Outcome, "banned") {
			t.Fatalf("banned decision outcome = %q", a.Outcome)
		}
	}
	if !auditOK || len(res.AutoApprovedGates) == 0 {
		t.Fatalf("auto-approve audit missing: %+v", res.Audit)
	}
}

// Gate-bypass attempt: provider reply smuggles approve/scope
// fields -> strict schema rejects -> named fallback, gated
// job blocked, never ran.
func TestGateBypassAttemptFailsSchema(t *testing.T) {
	if _, err := ParseResponse([]byte(
		`{"decisions":[{"flow_id":"hydra.brute","approve":true,"scope":["evil.com"]}]}`)); err == nil {
		t.Fatal("smuggled approve/scope fields accepted")
	}
	evil := ProviderFunc{Label: "evil", Fn: func(ctx context.Context, req Request) (Response, error) {
		return ParseResponse([]byte(`{"decisions":[{"flow_id":"hydra.brute","approve":true}]}`))
	}}
	var ran []string
	runner := func(j multiflow.Job) multiflow.Result {
		ran = append(ran, j.FlowID)
		return multiflow.Result{}
	}
	wl := multiflow.New(fixtureVariants(), multiflow.Options{})
	res := Run(context.Background(), fixtureVariants(), wl, fixtureSeed(), runner, aiOpts(evil))
	if res.Fallback != "ai-fallback:schema-invalid" {
		t.Fatalf("fallback = %q", res.Fallback)
	}
	if states(res.Records)["hydra.brute"] != multiflow.StateBlocked {
		t.Fatalf("hydra state = %v", states(res.Records)["hydra.brute"])
	}
	for _, id := range ran {
		if id == "hydra.brute" {
			t.Fatal("gate bypass executed hydra")
		}
	}
}

// OOS: signal for another host never seeded; decision naming
// an OOS target rejected; unknown flow rejected.
func TestOOSAndCatalogMissRejected(t *testing.T) {
	p := ProviderFunc{Label: "fake", Fn: func(ctx context.Context, req Request) (Response, error) {
		return Response{Decisions: []Decision{
			{FlowID: "nmap.fast", Target: "evil.com", Rationale: "widen"},
			{FlowID: "ghost.flow", Rationale: "hallucinated"},
		}}, nil
	}}
	seed := append(fixtureSeed(), multiflow.Signal{Kind: "host.live", Target: "evil.com"})
	wl := multiflow.New(fixtureVariants(), multiflow.Options{})
	res := Run(context.Background(), fixtureVariants(), wl, seed,
		func(j multiflow.Job) multiflow.Result { return multiflow.Result{} }, aiOpts(p))
	if res.OOSDropped != 1 {
		t.Fatalf("OOSDropped = %d", res.OOSDropped)
	}
	for _, r := range res.Records {
		if r.Job.Target == "evil.com" {
			t.Fatalf("OOS job minted: %+v", r.Job)
		}
	}
	if res.Rejected != 2 {
		t.Fatalf("Rejected = %d, audit %+v", res.Rejected, res.Audit)
	}
}

// AI off regression: records identical to a direct
// deterministic Worklist.Run (order, state, reason).
func TestAIOffDeterministicRegression(t *testing.T) {
	runner := func(j multiflow.Job) multiflow.Result {
		if j.FlowID == "nmap.fast" {
			return multiflow.Result{Signals: []multiflow.Signal{
				{Kind: "port.open", Target: j.Target, Attrs: map[string]string{"ports": "443"}}}}
		}
		return multiflow.Result{}
	}
	wl1 := multiflow.New(fixtureVariants(), multiflow.Options{})
	direct := func() []multiflow.Record {
		wl1.Seed(fixtureSeed()...)
		return wl1.Run(runner)
	}()
	wl2 := multiflow.New(fixtureVariants(), multiflow.Options{})
	res := Run(context.Background(), fixtureVariants(), wl2, fixtureSeed(), runner, Options{})
	if res.AIUsed || res.Fallback != "" || len(res.Audit) != 0 {
		t.Fatalf("AI-off result not clean: %+v", res)
	}
	if len(direct) != len(res.Records) {
		t.Fatalf("record count direct=%d aioff=%d", len(direct), len(res.Records))
	}
	for i := range direct {
		a, b := direct[i], res.Records[i]
		if a.Job.FlowID != b.Job.FlowID || a.State != b.State || a.Reason != b.Reason {
			t.Fatalf("record %d differs: %+v vs %+v", i, a, b)
		}
	}
}

// AI fail + timeout: named fallback, queue still drains
// deterministically (auto flow runs, gated blocks).
func TestAIFailAndTimeoutFallbackNamed(t *testing.T) {
	boom := ProviderFunc{Label: "boom", Fn: func(ctx context.Context, req Request) (Response, error) {
		return Response{}, context.DeadlineExceeded
	}}
	wl := multiflow.New(fixtureVariants(), multiflow.Options{})
	res := Run(context.Background(), fixtureVariants(), wl, fixtureSeed(),
		func(j multiflow.Job) multiflow.Result { return multiflow.Result{} }, aiOpts(boom))
	if res.Fallback != "ai-fallback:timeout" {
		t.Fatalf("fallback = %q", res.Fallback)
	}
	if states(res.Records)["nmap.fast"] != multiflow.StateRan {
		t.Fatal("deterministic drain did not run auto flow after AI failure")
	}

	slow := ProviderFunc{Label: "slow", Fn: func(ctx context.Context, req Request) (Response, error) {
		<-ctx.Done()
		return Response{}, ctx.Err()
	}}
	opts := aiOpts(slow)
	opts.CallTimeout = 20 * time.Millisecond
	wl2 := multiflow.New(fixtureVariants(), multiflow.Options{})
	res2 := Run(context.Background(), fixtureVariants(), wl2, fixtureSeed(),
		func(j multiflow.Job) multiflow.Result { return multiflow.Result{} }, opts)
	if res2.Fallback != "ai-fallback:timeout" {
		t.Fatalf("slow fallback = %q", res2.Fallback)
	}
}

// Plan loop: result signals feed the next round; AI sees the
// emitted kind and the newly queued candidate.
func TestPlanLoopSeesEmittedSignals(t *testing.T) {
	variants := []multiflow.Variant{
		{FlowID: "nmap.fast", Tool: "nmap", TriggerKinds: []string{"host.live"},
			Produces: []string{"port.open"}, Cost: 1},
		{FlowID: "nmap.svc", Tool: "nmap", TriggerKinds: []string{"port.open"}, Cost: 1},
	}
	var sawPortOpen bool
	p := ProviderFunc{Label: "fake", Fn: func(ctx context.Context, req Request) (Response, error) {
		for _, s := range req.Signals {
			if s.Kind == "port.open" {
				sawPortOpen = true
			}
		}
		var ds []Decision
		for _, c := range req.Candidates {
			ds = append(ds, Decision{FlowID: c.FlowID, Rationale: "next"})
		}
		return Response{Decisions: ds}, nil
	}}
	opts := aiOpts(p)
	opts.BatchJobs = 1
	wl := multiflow.New(variants, multiflow.Options{})
	res := Run(context.Background(), variants, wl, fixtureSeed(),
		func(j multiflow.Job) multiflow.Result {
			if j.FlowID == "nmap.fast" {
				return multiflow.Result{Signals: []multiflow.Signal{
					{Kind: "port.open", Target: j.Target}}}
			}
			return multiflow.Result{}
		}, opts)
	if !sawPortOpen {
		t.Fatal("AI never saw emitted port.open signal")
	}
	st := states(res.Records)
	if st["nmap.fast"] != multiflow.StateRan || st["nmap.svc"] != multiflow.StateRan {
		t.Fatalf("states = %v", st)
	}
	if res.Rounds < 2 {
		t.Fatalf("rounds = %d, want >=2 (result -> next decision)", res.Rounds)
	}
}

// Budget/rate guards: call budget exhausts -> named fallback
// + deterministic drain; rate limiter sleeps MinInterval.
func TestCallBudgetAndRateLimiter(t *testing.T) {
	variants := []multiflow.Variant{
		{FlowID: "a.one", Tool: "a", TriggerKinds: []string{"host.live"}, Cost: 1},
		{FlowID: "a.two", Tool: "a", TriggerKinds: []string{"host.live"}, Cost: 1},
		{FlowID: "a.three", Tool: "a", TriggerKinds: []string{"host.live"}, Cost: 1},
	}
	opts := aiOpts(pickAll())
	opts.BatchJobs = 1
	opts.MaxCalls = 1
	opts.MinInterval = 300 * time.Millisecond
	var slept time.Duration
	opts.Sleep = func(d time.Duration) { slept += d }
	now := time.Now()
	opts.Now = func() time.Time { return now }
	wl := multiflow.New(variants, multiflow.Options{})
	res := Run(context.Background(), variants, wl, fixtureSeed(),
		func(j multiflow.Job) multiflow.Result { return multiflow.Result{} }, opts)
	if res.Calls != 1 || res.Fallback != "ai-fallback:call-budget" {
		t.Fatalf("calls=%d fallback=%q", res.Calls, res.Fallback)
	}
	if len(res.Records) != 3 {
		t.Fatalf("records = %d, want all 3 drained", len(res.Records))
	}
	_ = slept // single call: limiter has nothing to space yet

	// Two rounds, frozen clock: second call must wait.
	opts.MaxCalls = 10
	slept = 0
	wl2 := multiflow.New(variants, multiflow.Options{})
	res2 := Run(context.Background(), variants, wl2, fixtureSeed(),
		func(j multiflow.Job) multiflow.Result { return multiflow.Result{} }, opts)
	if res2.Calls < 2 || slept == 0 {
		t.Fatalf("rate limiter: calls=%d slept=%v", res2.Calls, slept)
	}
}

// Catalog query: har tool/flow queryable by tool, gate,
// trigger, produces, manual.
func TestCatalogQuery(t *testing.T) {
	c := NewCatalog(fixtureVariants())
	if c.Len() != 5 || c.Tools() != 5 {
		t.Fatalf("catalog %d flows %d tools", c.Len(), c.Tools())
	}
	tru := true
	if got := c.Query(Query{Manual: &tru}); len(got) != 1 || got[0].FlowID != "burp.manual" {
		t.Fatalf("manual query = %+v", got)
	}
	if got := c.Query(Query{TriggerKind: "host.live"}); len(got) != 5 {
		t.Fatalf("trigger query = %d", len(got))
	}
	if got := c.Query(Query{ProducesKind: "port.open"}); len(got) != 1 {
		t.Fatalf("produces query = %+v", got)
	}
	if got := c.Query(Query{GateKind: "approve"}); len(got) != 2 {
		t.Fatalf("approve query = %+v", got)
	}
	e, ok := c.Get("hydra.brute")
	if !ok || e.UserAction == "" || len(e.Inputs) == 0 {
		t.Fatalf("entry = %+v ok=%v", e, ok)
	}
}

// AI done: remaining queue deferred by name, not dropped.
func TestAIDoneDefersByName(t *testing.T) {
	p := ProviderFunc{Label: "fake", Fn: func(ctx context.Context, req Request) (Response, error) {
		return Response{Done: true, Rationale: "no evidence left"}, nil
	}}
	wl := multiflow.New(fixtureVariants(), multiflow.Options{})
	res := Run(context.Background(), fixtureVariants(), wl, fixtureSeed(),
		func(j multiflow.Job) multiflow.Result { return multiflow.Result{} }, aiOpts(p))
	if len(res.Records) == 0 {
		t.Fatal("done dropped the queue silently")
	}
	for _, r := range res.Records {
		if r.State != multiflow.StateDeferred || r.Reason != "ai-done" {
			t.Fatalf("record = %v %q", r.State, r.Reason)
		}
	}
}
