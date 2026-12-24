package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/tools"
)

// Lane E default-ON gate test: SHIKARI_ROUTING unset = observe.
// All 443 flows decided with reasons, ledger written, execution
// gate withholds nothing (would-deny named), and the measured
// would-deny set is counted distinct. Enforce (=flows) denies
// the same hard-gated tools; off is a strict no-op.
func TestFlowRoutingDefaultObserveLaneE(t *testing.T) {
	t.Setenv("SHIKARI_ROUTING", "")
	if tools.RoutingMode() != tools.RoutingModeObserve {
		t.Fatalf("unset routing mode=%s want observe", tools.RoutingMode())
	}
	dir := t.TempDir()
	if err := core.StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	defer core.StopCapture()
	defer core.ClearFlowExecutionPlan()
	defer clearFlowExecContext()
	decisions := maybeJournalFlowRouting(dir, flowRoutingTestInventory(),
		[]string{"--safe"}, 0)
	if len(decisions) != 443 {
		t.Fatalf("observe decisions=%d want 443 distinct flows", len(decisions))
	}
	seen := map[string]bool{}
	selected := 0
	for _, d := range decisions {
		if seen[d.Flow.ID] {
			t.Fatalf("flow decided twice: %s", d.Flow.ID)
		}
		seen[d.Flow.ID] = true
		if d.Reason == "" {
			t.Fatalf("flow %s decided without reason (silent skip)", d.Flow.ID)
		}
		if d.Selected {
			selected++
		}
	}
	if _, err := os.Stat(filepath.Join(dir, "flow-decisions.jsonl")); err != nil {
		t.Fatalf("observe must write ledger: %v", err)
	}
	if core.FlowExecutionEnforce() {
		t.Fatal("observe plan must not enforce")
	}
	// Hard-gated tools launch as before; would-deny is named.
	for _, tool := range []string{"wireshark", "dalfox", "curl", "sqlmap"} {
		allow, seeded, reason := core.FlowExecutionVerdict(tool)
		if !allow || !seeded {
			t.Fatalf("observe must allow seeded %s: allow=%v seeded=%v %s",
				tool, allow, seeded, reason)
		}
		if err := core.FlowExecutionGate(tool); err != nil {
			t.Fatalf("observe gate must pass %s: %v", tool, err)
		}
	}
	_, _, reason := core.FlowExecutionVerdict("wireshark")
	if !strings.Contains(reason, "observe-would-deny") {
		t.Fatalf("wireshark verdict must name would-deny: %s", reason)
	}
	sel, pending, wouldDeny := core.FlowExecutionCounts()
	t.Logf("observe: selectedFlows=%d toolVerdicts allow-selected=%d allow-pending=%d would-deny=%d (distinct tools, sum=%d)",
		selected, sel, pending, wouldDeny, sel+pending+wouldDeny)
	if sel+pending+wouldDeny != 152 {
		t.Fatalf("tool verdicts sum %d want 152 distinct seeded tools",
			sel+pending+wouldDeny)
	}
	if wouldDeny == 0 {
		t.Fatal("would-deny set must be measured, not zero by construction")
	}

	// Enforce mode denies the same hard-gated tools.
	t.Setenv("SHIKARI_ROUTING", "flows")
	maybeJournalFlowRouting(dir, flowRoutingTestInventory(),
		[]string{"--safe"}, 0)
	if !core.FlowExecutionEnforce() {
		t.Fatal("flows mode must enforce")
	}
	if err := core.FlowExecutionGate("wireshark"); err == nil {
		t.Fatal("enforce must deny wireshark (manual-only)")
	}

	// Off mode: strict no-op, plan cleared.
	t.Setenv("SHIKARI_ROUTING", "off")
	if got := maybeJournalFlowRouting(dir, flowRoutingTestInventory(),
		[]string{"--safe"}, 0); got != nil {
		t.Fatalf("off must return nil decisions, got %d", len(got))
	}
	if core.FlowExecutionPlanInstalled() {
		t.Fatal("off must clear execution plan")
	}
}
