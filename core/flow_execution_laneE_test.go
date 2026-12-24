package core

import (
	"strings"
	"testing"
)

// Lane E observe-default gate test: observe plan withholds
// nothing and names would-deny; enforce plan denies the same
// tool; counts bucket would-deny separately from allow-selected.
func TestFlowExecutionObserveLaneE(t *testing.T) {
	entries := []FlowExecutionEntry{
		{Tool: "mimikatz", FlowID: "mimikatz.manual-only", Gate: "manual",
			Reason: "skipped:manual:credential-dumping"},
		{Tool: "dalfox", FlowID: "dalfox.reflected-ranked", Gate: "approve:payloads",
			Reason: "skipped:approve-required:payloads"},
		{Tool: "katana", FlowID: "katana.standard-unauth", Gate: "auto",
			Selected: true, Reason: "selected:signals=host.live"},
		{Tool: "nmap", FlowID: "nmap.exact-port-version", Gate: "auto",
			Reason: "skipped:signal-absent:port.open"},
	}
	defer ClearFlowExecutionPlan()

	SetFlowExecutionPlanMode(entries, false)
	if FlowExecutionEnforce() {
		t.Fatal("observe plan must not report enforce")
	}
	for _, tool := range []string{"mimikatz", "dalfox", "katana", "nmap", "unseeded-tool"} {
		allow, _, reason := FlowExecutionVerdict(tool)
		if !allow {
			t.Fatalf("observe must allow %s: %s", tool, reason)
		}
		if err := FlowExecutionGate(tool); err != nil {
			t.Fatalf("observe gate must pass %s: %v", tool, err)
		}
	}
	_, _, reason := FlowExecutionVerdict("mimikatz")
	if !strings.Contains(reason, "observe-would-deny") ||
		!strings.Contains(reason, "credential-dumping") {
		t.Fatalf("would-deny reason must name basis: %s", reason)
	}
	sel, pending, deny := FlowExecutionCounts()
	if sel != 1 || pending != 1 || deny != 2 {
		t.Fatalf("observe counts sel=%d pending=%d would-deny=%d want 1/1/2", sel, pending, deny)
	}

	SetFlowExecutionPlanMode(entries, true)
	if !FlowExecutionEnforce() {
		t.Fatal("enforce plan must report enforce")
	}
	for _, tool := range []string{"mimikatz", "dalfox"} {
		if allow, _, _ := FlowExecutionVerdict(tool); allow {
			t.Fatalf("enforce must deny %s", tool)
		}
		if err := FlowExecutionGate(tool); err == nil {
			t.Fatalf("enforce gate must deny %s", tool)
		}
	}
	sel, pending, deny = FlowExecutionCounts()
	if sel != 1 || pending != 1 || deny != 2 {
		t.Fatalf("enforce counts sel=%d pending=%d deny=%d want 1/1/2", sel, pending, deny)
	}
}
