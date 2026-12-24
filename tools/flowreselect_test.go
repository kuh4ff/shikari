package tools

import (
	"strings"
	"testing"
)

// Mid-hunt surface growth flips signal-pending flows to
// newly-selected exactly once; already-ran flows dedupe by
// name; approvals are never inferred from new signals.
func TestReselectFlowsNewSurface(t *testing.T) {
	reg := SeedFlowRegistry()
	start := FlowSignals{"host.live": 0.9, "host.resolved": 0.9}
	prev := SelectFlows(reg, start, SelectOptions{})
	for _, d := range prev {
		if d.Flow.ID == "nmap.exact-port-version" && d.Selected {
			t.Fatal("nmap flow must not select before port.open")
		}
	}
	grown := MergeFlowSignals(start, FlowSignals{"port.open": 0.95})
	if got := NewFlowSignals(start, grown); len(got) != 1 || got[0] != "port.open" {
		t.Fatalf("new signals=%v want [port.open]", got)
	}
	decisions, newly, changes := ReselectFlows(reg, prev, grown,
		SelectOptions{}, nil, "surface:port.open")
	if len(decisions) != len(prev) {
		t.Fatalf("decisions=%d prev=%d (every flow exactly once)", len(decisions), len(prev))
	}
	found := false
	for _, d := range newly {
		if d.Flow.ID == "nmap.exact-port-version" {
			found = true
			if !strings.HasPrefix(d.Reason, "reselect:surface:port.open;") {
				t.Fatalf("newly-selected reason must carry trigger: %s", d.Reason)
			}
		}
		// Approve flows never flip on signal alone.
		if strings.HasPrefix(d.Flow.Gate, "approve:") {
			t.Fatalf("approve flow %s newly-selected without approval", d.Flow.ID)
		}
	}
	if !found {
		t.Fatalf("nmap.exact-port-version must newly-select on port.open; changes=%v", changes)
	}
	// Second re-selection with no growth: zero changes, zero
	// newly-selected (dedup against previous selection).
	_, newly2, changes2 := ReselectFlows(reg, decisions, grown,
		SelectOptions{}, nil, "surface:no-new-signals")
	if len(newly2) != 0 || len(changes2) != 0 {
		t.Fatalf("steady-state reselect must be empty: newly=%d changes=%v", len(newly2), changes2)
	}
	// Already-ran flow flipping eligible is deduped by name,
	// never re-queued.
	ran := map[string]bool{"nmap.exact-port-version": true}
	_, newly3, changes3 := ReselectFlows(reg, prev, grown,
		SelectOptions{}, ran, "surface:port.open")
	for _, d := range newly3 {
		if d.Flow.ID == "nmap.exact-port-version" {
			t.Fatal("already-ran flow must not re-queue")
		}
	}
	deduped := false
	for _, ch := range changes3 {
		if ch.FlowID == "nmap.exact-port-version" && ch.Kind == "already-ran-dedup" {
			deduped = true
		}
	}
	if !deduped {
		t.Fatalf("already-ran dedup change missing: %v", changes3)
	}
}

// Deselection is reported, not hidden, when a signal is
// retracted between selections.
func TestReselectFlowsDeselected(t *testing.T) {
	reg := SeedFlowRegistry()
	withPort := SelectFlows(reg, FlowSignals{"host.live": 0.9, "port.open": 0.95}, SelectOptions{})
	_, _, changes := ReselectFlows(reg, withPort,
		FlowSignals{"host.live": 0.9}, SelectOptions{}, nil, "surface:retracted")
	found := false
	for _, ch := range changes {
		if ch.FlowID == "nmap.exact-port-version" && ch.Kind == "deselected" {
			found = true
		}
	}
	if !found {
		t.Fatalf("deselected change missing: %v", changes)
	}
	if got := ReselectTriggerFromSignals(nil); got != "surface:no-new-signals" {
		t.Fatalf("empty trigger=%q", got)
	}
}
