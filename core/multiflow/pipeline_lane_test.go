package multiflow

import "testing"

// Budget-deferred jobs must not eat MaxJobs slots: after a
// checkpoint top-up + re-seed the same jobs run, not max-jobs.
func TestPipelineMaxJobsRetryAfterTopUp(t *testing.T) {
	vs := []Variant{{FlowID: "tool.a", Tool: "tool", TriggerKinds: []string{"go"}, MaxJobs: 2, Cost: 10}}
	w := New(vs, Options{Budget: 5}) // cost 10 each: both defer
	w.Seed(Signal{Kind: "go", Target: "h1", Fingerprint: "1"},
		Signal{Kind: "go", Target: "h2", Fingerprint: "2"})
	w.Run(func(Job) Result { return Result{} })
	if s := w.Summary(); s[StateDeferred] != 2 {
		t.Fatalf("first pass summary = %v, want 2 deferred", s)
	}
	w.AddBudget(100)
	w.Seed(Signal{Kind: "go", Target: "h1", Fingerprint: "1"},
		Signal{Kind: "go", Target: "h2", Fingerprint: "2"})
	w.Run(func(Job) Result { return Result{} })
	if s := w.Summary(); s[StateRan] != 2 {
		t.Fatalf("after top-up summary = %v, want 2 ran (max-jobs must not kill retry)", s)
	}
}

// Sibling jobs from one signal get independent Attrs maps.
func TestPipelineSiblingAttrsIndependent(t *testing.T) {
	vs := []Variant{
		{FlowID: "tool.a", Tool: "tool", TriggerKinds: []string{"go"}},
		{FlowID: "tool.b", Tool: "tool", TriggerKinds: []string{"go"}},
	}
	w := New(vs, Options{})
	attrs := map[string]string{"tech": "wordpress"}
	w.Seed(Signal{Kind: "go", Target: "h1", Fingerprint: "1", Attrs: attrs})
	seen := map[string]map[string]string{}
	w.Run(func(j Job) Result {
		seen[j.FlowID] = j.Attrs
		j.Attrs["wordlist"] = "stamped-by-" + j.FlowID
		return Result{}
	})
	if seen["tool.a"]["wordlist"] == seen["tool.b"]["wordlist"] {
		t.Fatalf("sibling attrs leaked: %v", seen)
	}
	if _, ok := attrs["wordlist"]; ok {
		t.Fatalf("seed signal attrs mutated: %v", attrs)
	}
}
