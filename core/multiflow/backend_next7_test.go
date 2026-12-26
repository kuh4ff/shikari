package multiflow

import "testing"

// Superseded queued job must release its MaxJobs slot: it never
// ran, so a later distinct input for the same flow must mint.
func TestNext7SupersededQueuedReleasesMaxJobsSlot(t *testing.T) {
	variants := []Variant{
		{FlowID: "wide", Tool: "wide", TriggerKinds: []string{"wide-go"}, Supersedes: []string{"narrow"}, Priority: 10},
		{FlowID: "narrow", Tool: "narrow", TriggerKinds: []string{"go"}, MaxJobs: 1, Priority: 1},
	}
	w := New(variants, Options{})
	w.Seed(Signal{Kind: "go", Target: "example.test", Fingerprint: "in-1"},
		Signal{Kind: "wide-go", Target: "example.test", Fingerprint: "in-1"})
	ran := map[string]int{}
	w.Run(func(j Job) Result { ran[j.FlowID]++; return Result{} })
	if ran["wide"] != 1 || ran["narrow"] != 0 {
		t.Fatalf("ran=%v want wide=1 narrow=0 (superseded)", ran)
	}
	if w.flowJobs["narrow"] != 0 {
		t.Fatalf("flowJobs[narrow]=%d want 0 after supersede (slot leak)", w.flowJobs["narrow"])
	}
	// Later distinct input where wide does not trigger:
	// narrow must mint and run, not hit max-jobs forever.
	w.Seed(Signal{Kind: "go", Target: "other.test", Fingerprint: "in-2"})
	w.Run(func(j Job) Result { ran[j.FlowID]++; return Result{} })
	if ran["narrow"] != 1 {
		t.Fatalf("narrow ran=%d want 1 on later distinct input; records=%+v", ran["narrow"], w.Records())
	}
}

// Step mode: after iteration-cap drain, a later Seed+Step batch
// must run again (Run resets its counter; Step never did, so
// the worklist was permanently dead after one cap hit).
func TestNext7StepIterationCapNotPermanent(t *testing.T) {
	variants := []Variant{
		{FlowID: "a", Tool: "a", TriggerKinds: []string{"go"}},
		{FlowID: "b", Tool: "b", TriggerKinds: []string{"go"}},
		{FlowID: "c", Tool: "c", TriggerKinds: []string{"go"}},
	}
	w := New(variants, Options{MaxIterations: 1})
	w.Seed(Signal{Kind: "go", Target: "example.test", Fingerprint: "in-1"})
	ran := 0
	run := func(j Job) Result { ran++; return Result{} }
	for w.QueueLen() > 0 {
		w.Step(run)
	}
	first := ran
	if first == 0 {
		t.Fatal("first batch ran 0")
	}
	w.Seed(Signal{Kind: "go", Target: "example.test", Fingerprint: "in-2"})
	for w.QueueLen() > 0 {
		w.Step(run)
	}
	if ran == first {
		t.Fatalf("second batch ran 0 (total %d): iteration cap permanently killed Step mode", ran)
	}
}
