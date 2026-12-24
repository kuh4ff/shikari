package multiflow

import "testing"

// Lane B: Step one-by-one must produce exactly the records
// Run produces (same order/state/reason) when no boost is
// set -- the AI plan loop changes ordering only when it
// explicitly boosts, never the gate semantics.
func TestStepEqualsRunWithoutBoost(t *testing.T) {
	variants := []Variant{
		{FlowID: "a.fast", Tool: "a", TriggerKinds: []string{"host.live"}, Cost: 1, Priority: 5},
		{FlowID: "b.gated", Tool: "b", Gate: "approve:bruteforce", TriggerKinds: []string{"host.live"}, Cost: 1},
		{FlowID: "c.manual", Tool: "c", ManualReason: "human", TriggerKinds: []string{"host.live"}, Cost: 1},
		{FlowID: "a.svc", Tool: "a", TriggerKinds: []string{"port.open"}, Cost: 1},
	}
	runner := func(j Job) Result {
		if j.FlowID == "a.fast" {
			return Result{Signals: []Signal{{Kind: "port.open", Target: j.Target}}}
		}
		return Result{}
	}
	seed := []Signal{{Kind: "host.live", Target: "example.com"}}

	w1 := New(variants, Options{})
	w1.Seed(seed...)
	runRecs := w1.Run(runner)

	w2 := New(variants, Options{})
	w2.Seed(seed...)
	var stepRecs []Record
	for w2.QueueLen() > 0 {
		stepRecs = append(stepRecs, w2.Step(runner)...)
	}
	if len(runRecs) != len(stepRecs) {
		t.Fatalf("run %d records, step %d", len(runRecs), len(stepRecs))
	}
	for i := range runRecs {
		a, b := runRecs[i], stepRecs[i]
		if a.Job.FlowID != b.Job.FlowID || a.State != b.State || a.Reason != b.Reason {
			t.Fatalf("record %d: run %+v step %+v", i, a, b)
		}
	}
	// Emitted signals ride the ran record for the AI loop.
	found := false
	for _, r := range stepRecs {
		if r.Job.FlowID == "a.fast" && len(r.Emitted) == 1 && r.Emitted[0].Kind == "port.open" {
			found = true
		}
	}
	if !found {
		t.Fatal("ran record carries no Emitted signals")
	}
}

// Boost reorders but never opens a gate.
func TestBoostReordersNeverGrants(t *testing.T) {
	variants := []Variant{
		{FlowID: "a.low", Tool: "a", TriggerKinds: []string{"host.live"}, Cost: 1, Priority: 1},
		{FlowID: "b.gated", Tool: "b", Gate: "approve:exploit", TriggerKinds: []string{"host.live"}, Cost: 1, Priority: 1},
	}
	w := New(variants, Options{})
	w.Seed(Signal{Kind: "host.live", Target: "example.com"})
	w.SetPriorityBoost("b.gated", 50)
	if got := w.QueuedFlowIDs(); len(got) == 0 || got[0] != "b.gated" {
		t.Fatalf("queued order = %v", got)
	}
	recs := w.Step(func(j Job) Result { return Result{} })
	if len(recs) != 1 || recs[0].State != StateBlocked {
		t.Fatalf("boosted gated job = %+v, want blocked", recs)
	}
	if w.Approved("approve:exploit") {
		t.Fatal("boost granted a gate")
	}
	rest := w.DeferRemaining("ai-done")
	if len(rest) != 1 || rest[0].State != StateDeferred || rest[0].Reason != "ai-done" {
		t.Fatalf("defer remaining = %+v", rest)
	}
}
