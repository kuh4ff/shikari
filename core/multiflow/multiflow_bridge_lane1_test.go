package multiflow

import "testing"

// Bridge core semantics (multiflow-all Lane1): RequireKinds AND,
// ExtraGates, manual task-card terminal record.

func TestRequireKindsBlocksUntilAllSignalsSeen(t *testing.T) {
	// Bridge shape: primary kind triggers, all kinds required.
	v := Variant{FlowID: "wp.f1", Tool: "wp",
		TriggerKinds: []string{"host.live"},
		RequireKinds: []string{"host.live", "tech:wordpress"}}
	w := New([]Variant{v}, Options{})
	ran := 0
	runner := func(Job) Result { ran++; return Result{} }
	w.Seed(Signal{Kind: "host.live", Target: "example.com"})
	w.Run(runner)
	if ran != 0 {
		t.Fatalf("ran on half the preconditions")
	}
	recs := w.Records()
	if len(recs) != 1 || recs[0].State != StateBlocked || recs[0].Reason != "signal-absent:tech:wordpress" {
		t.Fatalf("records = %+v, want one blocked signal-absent:tech:wordpress", recs)
	}
	// Secondary signal alone does not mint (primary-only
	// trigger); the next checkpoint re-seed of the primary
	// fact re-mints (dedup key was released) and runs once.
	w.Seed(Signal{Kind: "tech:wordpress", Target: "example.com"})
	w.Seed(Signal{Kind: "host.live", Target: "example.com"})
	w.Run(runner)
	if ran != 1 {
		t.Fatalf("did not run after both signals seen, records=%+v", w.Records())
	}
}

func TestRequireKindsSameBatchSeedOrderFree(t *testing.T) {
	v := Variant{FlowID: "wp.f1", Tool: "wp",
		TriggerKinds: []string{"host.live"},
		RequireKinds: []string{"host.live", "tech:wordpress"}}
	w := New([]Variant{v}, Options{})
	ran := 0
	w.Seed(Signal{Kind: "tech:wordpress", Target: "example.com"},
		Signal{Kind: "host.live", Target: "example.com"})
	w.Run(func(Job) Result { ran++; return Result{} })
	if ran != 1 {
		t.Fatalf("same-batch facts must satisfy AND regardless of order, records=%+v", w.Records())
	}
}

func TestExtraGatesAllMustBeGranted(t *testing.T) {
	v := Variant{FlowID: "x.f1", Tool: "x", Gate: "approve:payloads",
		ExtraGates: []string{"session:own"}, TriggerKinds: []string{"host.live"}}
	w := New([]Variant{v}, Options{Approved: map[string]bool{"approve:payloads": true}})
	ran := 0
	runner := func(Job) Result { ran++; return Result{} }
	w.Seed(Signal{Kind: "host.live", Target: "example.com"})
	w.Run(runner)
	if ran != 0 {
		t.Fatalf("payloads approval alone unlocked a session-gated flow")
	}
	if recs := w.Records(); len(recs) != 1 || recs[0].Reason != "approve-required:session:own" {
		t.Fatalf("records = %+v, want blocked approve-required:session:own", recs)
	}
	w.Approve("session:own")
	w.Seed(Signal{Kind: "host.live", Target: "example.com"})
	w.Run(runner)
	if ran != 1 {
		t.Fatalf("did not run after both gates granted")
	}
}

func TestManualTaskCardTerminalOnceBothModes(t *testing.T) {
	for _, observe := range []bool{false, true} {
		v := Variant{FlowID: "mimikatz.manual-only", Tool: "mimikatz",
			ManualReason: "credential-dumping|class=terminal-manual",
			TriggerKinds: []string{"scope.root"}}
		w := New([]Variant{v}, Options{Observe: observe,
			Approved: map[string]bool{"approve:exploit": true, "approve:payloads": true}})
		ran := 0
		runner := func(Job) Result { ran++; return Result{} }
		sig := Signal{Kind: "scope.root", Target: "example.com", Attrs: map[string]string{"scope": "root"}}
		w.Seed(sig)
		w.Run(runner)
		w.Seed(sig) // checkpoint re-seed must dedup, not spam cards
		w.Run(runner)
		if ran != 0 {
			t.Fatalf("observe=%v: manual flow executed", observe)
		}
		var cards, deduped int
		for _, r := range w.Records() {
			switch r.State {
			case StateTaskCard:
				cards++
				if r.Reason != "manual-task-card:credential-dumping|class=terminal-manual" {
					t.Fatalf("observe=%v: card reason %q", observe, r.Reason)
				}
			case StateDeduped:
				deduped++
			default:
				t.Fatalf("observe=%v: unexpected state %s (%s)", observe, r.State, r.Reason)
			}
		}
		if cards != 1 || deduped != 1 {
			t.Fatalf("observe=%v: cards=%d deduped=%d, want 1/1", observe, cards, deduped)
		}
	}
}
