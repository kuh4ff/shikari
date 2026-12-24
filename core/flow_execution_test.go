package core

import (
	"strings"
	"testing"
	"time"
)

func flowExecFixturePlan() []FlowExecutionEntry {
	return []FlowExecutionEntry{
		// Auto selected: may execute, stamp names the flow.
		{Tool: "nuclei", FlowID: "nuclei.tech-shard", Gate: "auto", Selected: true,
			Reason: "selected:signals=host.live;score=2.000;gate=auto;consumer=candidate:template-match"},
		{Tool: "nuclei", FlowID: "nuclei.dast-fuzz", Gate: "approve:payloads",
			Reason: "skipped:approve-required:payloads"},
		// Manual-only: never auto-executes under routing.
		{Tool: "mimikatz", FlowID: "mimikatz.manual-only", Gate: "manual",
			Reason: "skipped:manual:credential-dumping"},
		// Approve-only without the grant: denied even though the
		// selection reason names the absent signal first.
		{Tool: "dalfox", FlowID: "dalfox.reflected-ranked", Gate: "approve:payloads",
			Reason: "skipped:signal-absent:endpoint.reflecting"},
		{Tool: "dalfox", FlowID: "dalfox.blind-oast", Gate: "approve:payloads",
			Reason: "skipped:signal-absent:endpoint.stored-surface"},
		// Approve granted, signal absent at hunt start: pending,
		// a mid-hunt candidate may cure it.
		{Tool: "sqlmap", FlowID: "sqlmap.detect-benign", Gate: "approve:payloads",
			ApproveGranted: true, Reason: "skipped:signal-absent:endpoint.param:id"},
		{Tool: "sqlmap", FlowID: "sqlmap.blind-confirm", Gate: "approve:exploit",
			Reason: "skipped:signal-absent:candidate:sqli"},
		// Auto signal-pending plus approve hard: the auto flow
		// keeps the tool launchable (nmap after naabu ports).
		{Tool: "nmap", FlowID: "nmap.exact-port-version", Gate: "auto",
			Reason: "skipped:signal-absent:port.open"},
		{Tool: "nmap", FlowID: "nmap.scripted-service", Gate: "approve:portscan",
			Reason: "skipped:signal-absent:port.open"},
		// Session-blocked only: hard, sessions are fixed at
		// hunt start.
		{Tool: "authonly", FlowID: "authonly.replay", Gate: "auto",
			Reason: "blocked:no-session"},
		// Key-blocked only: hard.
		{Tool: "keyonly", FlowID: "keyonly.lookup", Gate: "auto",
			Reason: "blocked:key-missing:shodan"},
	}
}

// No plan (flag off, the default) is a strict pass-through for
// every tool, seeded or not.
func TestFlowExecutionNoPlanPassThrough(t *testing.T) {
	ClearFlowExecutionPlan()
	t.Cleanup(ClearFlowExecutionPlan)
	for _, tool := range []string{"nuclei", "mimikatz", "dalfox", "unseeded-tool", ""} {
		allow, seeded, _ := FlowExecutionVerdict(tool)
		if !allow || seeded {
			t.Fatalf("no plan: %q allow=%v seeded=%v, want pass-through", tool, allow, seeded)
		}
		if err := FlowExecutionGate(tool); err != nil {
			t.Fatalf("no plan: gate %q err=%v", tool, err)
		}
	}
	if FlowExecutionPlanInstalled() {
		t.Fatal("plan must not be installed after clear")
	}
}

func TestFlowExecutionVerdicts(t *testing.T) {
	SetFlowExecutionPlan(flowExecFixturePlan())
	t.Cleanup(ClearFlowExecutionPlan)

	cases := []struct {
		tool       string
		allow      bool
		seeded     bool
		reasonPart string
	}{
		{"nuclei", true, true, "selected nuclei.tech-shard"},
		{"mimikatz", false, true, "flow-routing gate: mimikatz not launched"},
		{"dalfox", false, true, "every seeded flow hard-gated"},
		{"sqlmap", true, true, "signal-pending"},
		{"nmap", true, true, "signal-pending"},
		{"authonly", false, true, "blocked:no-session"},
		{"keyonly", false, true, "blocked:key-missing:shodan"},
		// Unseeded tools are never blocked by routing.
		{"some-unseeded-tool", true, false, "pass-through"},
	}
	for _, c := range cases {
		allow, seeded, reason := FlowExecutionVerdict(c.tool)
		if allow != c.allow || seeded != c.seeded || !strings.Contains(reason, c.reasonPart) {
			t.Fatalf("%s: allow=%v seeded=%v reason=%q, want allow=%v seeded=%v containing %q",
				c.tool, allow, seeded, reason, c.allow, c.seeded, c.reasonPart)
		}
		err := FlowExecutionGate(c.tool)
		if c.allow && err != nil {
			t.Fatalf("%s: gate err=%v, want nil", c.tool, err)
		}
		if !c.allow && err == nil {
			t.Fatalf("%s: gate must deny", c.tool)
		}
	}
	// Deny reasons classify as blocked in the journal, not a
	// plain skip: the gate word is load-bearing.
	if got := ClassifyToolSkip("skipped: " + mustGateErr(t, "dalfox")); got != ToolStatusBlocked {
		t.Fatalf("deny reason classified %q, want blocked", got)
	}

	sel, pending, deny := FlowExecutionCounts()
	if sel != 1 || pending != 2 || deny != 4 {
		t.Fatalf("counts selected=%d pending=%d deny=%d, want 1/2/4 distinct tools", sel, pending, deny)
	}
}

func mustGateErr(t *testing.T, tool string) string {
	t.Helper()
	err := FlowExecutionGate(tool)
	if err == nil {
		t.Fatalf("gate %q must deny", tool)
	}
	return err.Error()
}

// The choke point itself: AcquireArgvLease denies a hard-gated
// tool before any budget work (even with no rate flag/host, so
// local argv cannot slip past), resolves WSL wrappers, and
// leaves allowed/unseeded argv exactly as before.
func TestFlowExecutionAcquireArgvLeaseGate(t *testing.T) {
	SetFlowExecutionPlan(flowExecFixturePlan())
	t.Cleanup(ClearFlowExecutionPlan)

	if _, _, err := AcquireArgvLease([]string{"dalfox", "url", "https://lab.example.test/?q=1"}, "", time.Second); err == nil ||
		!strings.Contains(err.Error(), "flow-routing gate: dalfox") {
		t.Fatalf("dalfox argv must be denied at lease choke point, err=%v", err)
	}
	if _, _, err := AcquireArgvLease([]string{"wsl", "-d", "kali-linux", "mimikatz", "sekurlsa::logonpasswords"}, "", time.Second); err == nil ||
		!strings.Contains(err.Error(), "flow-routing gate: mimikatz") {
		t.Fatalf("WSL-wrapped manual tool must be denied, err=%v", err)
	}
	// Allowed tools keep the old contract: no rate flag/host
	// means no lease and no error.
	for _, argv := range [][]string{
		{"nuclei", "-u", "https://lab.example.test"},
		{"nmap", "-Pn", "lab.example.test"},
		{"some-unseeded-tool", "--help"},
		{"wsl", "-d", "kali-linux", "some-unseeded-tool"},
	} {
		lease, hosts, err := AcquireArgvLease(argv, "", time.Second)
		if err != nil || lease != nil || hosts != nil {
			t.Fatalf("argv %v: lease=%v hosts=%v err=%v, want nil/nil/nil", argv, lease, hosts, err)
		}
	}

	// Clearing the plan (flag off / StopCapture) restores the
	// exact old behaviour for the same argv.
	ClearFlowExecutionPlan()
	if _, _, err := AcquireArgvLease([]string{"dalfox", "url", "https://lab.example.test/?q=1"}, "", time.Second); err != nil {
		t.Fatalf("cleared plan must pass through, err=%v", err)
	}
}
