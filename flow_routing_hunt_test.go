package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/tools"
)

func flowRoutingTestInventory() discovery.Inventory {
	return discovery.Inventory{
		Target: "lab.example.test",
		Endpoints: []discovery.Endpoint{
			{Subdomain: "lab.example.test", Method: "GET", Path: "/api/items",
				URL: "https://lab.example.test/api/items?id=1", Params: []string{"id"},
				Kind: "api", Protocol: "rest"},
			{Subdomain: "lab.example.test", Method: "GET", Path: "/",
				URL: "https://lab.example.test/", Kind: "route",
				Forms: []discovery.Form{{Action: "/comment", Method: "POST", Inputs: []string{"body"}}}},
			{Subdomain: "lab.example.test", Method: "GET", Path: "/static/app.js",
				URL: "https://lab.example.test/static/app.js", Kind: "static"},
		},
	}
}

func decisionByFlow(decisions []tools.FlowDecision, flowID string) (tools.FlowDecision, bool) {
	for _, d := range decisions {
		if d.Flow.ID == flowID {
			return d, true
		}
	}
	return tools.FlowDecision{}, false
}

// Mode off must be a strict no-op: no decisions, no ledger,
// no journal rows. (Lane E: unset is observe, not off.)
func TestFlowRoutingFlagOffIsNoOp(t *testing.T) {
	t.Setenv("SHIKARI_ROUTING", "off")
	// A stale plan from an earlier hunt in this process must
	// not survive a flag-off hunt: execution routing is off.
	core.SetFlowExecutionPlan([]core.FlowExecutionEntry{
		{Tool: "dalfox", FlowID: "dalfox.reflected-ranked", Gate: "approve:payloads",
			Reason: "skipped:approve-required:payloads"},
	})
	defer core.ClearFlowExecutionPlan()
	dir := t.TempDir()
	if err := core.StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	defer core.StopCapture()
	got := maybeJournalFlowRouting(dir, flowRoutingTestInventory(),
		[]string{"--safe", "--payloads", "--approve", "payloads"}, 1)
	if core.FlowExecutionPlanInstalled() {
		t.Fatal("flag off must clear any stale execution plan")
	}
	if err := core.FlowExecutionGate("dalfox"); err != nil {
		t.Fatalf("flag off gate must pass through: %v", err)
	}
	if got != nil {
		t.Fatalf("flag off must return nil decisions, got %d", len(got))
	}
	if _, err := os.Stat(filepath.Join(dir, "flow-decisions.jsonl")); !os.IsNotExist(err) {
		t.Fatalf("flag off must not write a ledger (stat err=%v)", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "toolruns.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.TrimSpace(string(data)) != "" {
		t.Fatalf("flag off must not journal rows, got %q", string(data))
	}
}

// Flag ON: every seeded flow is decided exactly once in the
// level-2 ledger with flow_id + decision_reason; no flow
// decision mints a toolruns row, and a selected flow's stamp
// lands on the tool's real execution row.
func TestFlowRoutingOnJournalsDecisions(t *testing.T) {
	t.Setenv("SHIKARI_ROUTING", "flows")
	dir := t.TempDir()
	if err := core.StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	decisions := maybeJournalFlowRouting(dir, flowRoutingTestInventory(),
		[]string{"--safe"}, 0)
	defer core.ClearFlowExecutionPlan()
	if len(decisions) == 0 {
		t.Fatal("flag on must decide the seeded flows")
	}
	seededTools, seededFlows, _ := tools.FlowCoverage(tools.SeedFlowRegistry(), 152)
	if len(decisions) != seededFlows {
		t.Fatalf("decisions=%d, seeded flows=%d (tools=%d)", len(decisions), seededFlows, seededTools)
	}
	seen := map[string]bool{}
	for _, d := range decisions {
		if seen[d.Flow.ID] {
			t.Fatalf("flow decided twice: %s", d.Flow.ID)
		}
		seen[d.Flow.ID] = true
		if d.Reason == "" {
			t.Fatalf("flow %s has no decision_reason", d.Flow.ID)
		}
	}

	// Auto hunt flow on a live host selects; payload-gated flow
	// without approval does not; manual never selects.
	if d, ok := decisionByFlow(decisions, "nuclei.tech-shard"); !ok || !d.Selected {
		t.Fatalf("nuclei.tech-shard must select on host.live: %+v ok=%v", d, ok)
	}
	if d, ok := decisionByFlow(decisions, "sqlmap.detect-benign"); !ok || d.Selected ||
		!strings.Contains(d.Reason, "approve-required:exploit") {
		t.Fatalf("sqlmap.detect-benign must skip approve-required without approval: %+v ok=%v", d, ok)
	}
	if d, ok := decisionByFlow(decisions, "wireshark.f1-gui-pcap-analysis"); !ok || d.Selected ||
		!strings.Contains(d.Reason, "manual") {
		t.Fatalf("wireshark manual flow must never select: %+v ok=%v", d, ok)
	}
	// No session was live-checked, so auth flows block by name.
	if d, ok := decisionByFlow(decisions, "katana.auth-recrawl"); ok && d.Selected {
		t.Fatalf("katana.auth-recrawl selected without a session: %+v", d)
	}

	// The selected nuclei flow's stamp lands on its real
	// execution row, not on a fabricated decision row.
	core.RecordToolRun(core.ToolRun{Tool: "nuclei", Module: "tools_nuclei",
		Argv: []string{"nuclei", "-u", "https://lab.example.test"}, ExitCode: 0,
		StdoutExcerpt: "clean"})
	core.StopCapture()

	ledger, err := os.ReadFile(filepath.Join(dir, "flow-decisions.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	ledgerRows := 0
	for _, line := range strings.Split(strings.TrimSpace(string(ledger)), "\n") {
		var rec flowDecisionRecord
		if err := json.Unmarshal([]byte(line), &rec); err != nil {
			t.Fatalf("ledger line not JSON: %v", err)
		}
		if rec.FlowID == "" || rec.DecisionReason == "" {
			t.Fatalf("ledger row missing flow_id/decision_reason: %+v", rec)
		}
		ledgerRows++
	}
	if ledgerRows != seededFlows {
		t.Fatalf("ledger rows=%d, want %d", ledgerRows, seededFlows)
	}
	if !strings.Contains(string(ledger), `"flow_id":"wireshark.f1-gui-pcap-analysis"`) ||
		!strings.Contains(string(ledger), `"flow_id":"sqlmap.detect-benign"`) ||
		!strings.Contains(string(ledger), "approve-required:exploit") {
		t.Fatalf("ledger must carry manual + approve-gated decisions: %s", string(ledger))
	}

	data, err := os.ReadFile(filepath.Join(dir, "toolruns.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var nucleiDone *core.ToolRun
	toolRows := 0
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var tr core.ToolRun
		if err := json.Unmarshal([]byte(line), &tr); err != nil {
			t.Fatal(err)
		}
		row := tr
		toolRows++
		if tr.Tool == "nuclei" && tr.Status == core.ToolStatusDone {
			nucleiDone = &row
		}
		if tr.FlowID == "wireshark.f1-gui-pcap-analysis" || tr.FlowID == "sqlmap.detect-benign" {
			t.Fatalf("non-selected flow minted a toolruns row: %+v", tr)
		}
		if tr.Status == core.ToolStatusDone && tr.FlowID != "" &&
			!strings.HasPrefix(tr.DecisionReason, "selected:") {
			t.Fatalf("done row carries a non-selected decision: %+v", tr)
		}
	}
	if nucleiDone == nil || !strings.HasPrefix(nucleiDone.FlowID, "nuclei.") ||
		!strings.HasPrefix(nucleiDone.DecisionReason, "selected:") {
		t.Fatalf("nuclei execution row must inherit flow stamp: %+v", nucleiDone)
	}
	if toolRows != 1 {
		t.Fatalf("toolruns rows=%d, want exactly the 1 real execution row", toolRows)
	}
}

// Approvals are explicit and never inferred across classes;
// payloads needs the --payloads pair, exactly like payloadArmed.
func TestFlowRoutingApprovalsExplicit(t *testing.T) {
	if got := flowRoutingApprovals([]string{"--approve", "payloads"}); got["payloads"] {
		t.Fatal("--approve payloads without --payloads must not grant payloads")
	}
	got := flowRoutingApprovals([]string{"--payloads", "--approve", "payloads"})
	if !got["payloads"] {
		t.Fatal("--payloads --approve payloads must grant payloads")
	}
	for _, class := range []string{"exploit", "bruteforce", "portscan", "verify-secret"} {
		if got[class] {
			t.Fatalf("payloads approval must not infer %s", class)
		}
	}
	got = flowRoutingApprovals([]string{"--approve=graphql,race", "--approve", "portscan"})
	if !got["graphql"] || !got["race"] || !got["portscan"] {
		t.Fatalf("comma + repeatable --approve must parse: %v", got)
	}

	// With payloads armed, sqlmap (exploit-class) still does
	// NOT select: payloads never unlocks exploitation.
	t.Setenv("SHIKARI_ROUTING", "flows")
	dir := t.TempDir()
	if err := core.StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	defer core.StopCapture()
	decisions := maybeJournalFlowRouting(dir, flowRoutingTestInventory(),
		[]string{"--safe", "--payloads", "--approve", "payloads"}, 1)
	defer core.ClearFlowExecutionPlan()
	if d, ok := decisionByFlow(decisions, "sqlmap.detect-benign"); !ok || d.Selected {
		t.Fatalf("sqlmap.detect-benign must NOT select on payloads approval: %+v ok=%v", d, ok)
	}
	if d, ok := decisionByFlow(decisions, "sqlmap.blind-confirm"); ok && d.Selected {
		t.Fatalf("sqlmap.blind-confirm must not select on payloads approval: %+v", d)
	}
	if d, ok := decisionByFlow(decisions, "katana.auth-recrawl"); ok && !d.Selected {
		t.Fatalf("katana.auth-recrawl must select with a live session: %+v", d)
	}
}

// Execution routing: flag ON installs the decisions as the
// execution plan the tool choke points consult. Hard-gated
// tools (manual-only, approve class ungranted) are withheld;
// selected and signal-pending tools execute; unseeded tools
// pass through. Flag OFF clears the plan again.
func TestFlowExecutionRoutingPlanInstalled(t *testing.T) {
	t.Setenv("SHIKARI_ROUTING", "flows")
	dir := t.TempDir()
	if err := core.StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	defer core.StopCapture()
	defer core.ClearFlowExecutionPlan()
	maybeJournalFlowRouting(dir, flowRoutingTestInventory(), []string{"--safe"}, 0)
	if !core.FlowExecutionPlanInstalled() {
		t.Fatal("flag on must install the execution plan")
	}
	verdict := func(tool string) (bool, bool, string) {
		return core.FlowExecutionVerdict(tool)
	}
	// Selected auto flow: nuclei executes.
	if allow, seeded, reason := verdict("nuclei"); !allow || !seeded ||
		!strings.Contains(reason, "selected nuclei.") {
		t.Fatalf("nuclei verdict allow=%v seeded=%v reason=%q", allow, seeded, reason)
	}
	// Manual-only and approve-ungranted tools are withheld.
	for _, tool := range []string{"metasploit", "hashcat", "commix",
		"dalfox", "sqlmap", "hydra"} {
		if allow, seeded, reason := verdict(tool); allow || !seeded ||
			!strings.Contains(reason, "flow-routing gate:") {
			t.Fatalf("%s must be deny-hard-gated without approval: allow=%v seeded=%v reason=%q",
				tool, allow, seeded, reason)
		}
		if err := core.FlowExecutionGate(tool); err == nil {
			t.Fatalf("%s gate must deny", tool)
		}
	}
	// nmap auto flow executes: NEXT32 specific-signal move
	// selects it outright (was signal-pending on port.open).
	if allow, seeded, reason := verdict("nmap"); !allow || !seeded ||
		!(strings.Contains(reason, "signal-pending") ||
			strings.Contains(reason, "selected nmap.")) {
		t.Fatalf("nmap verdict allow=%v seeded=%v reason=%q", allow, seeded, reason)
	}
	// Unseeded tool: routing knows nothing, pass-through.
	if allow, seeded, _ := verdict("definitely-unseeded-tool"); !allow || seeded {
		t.Fatalf("unseeded tool must pass through: allow=%v seeded=%v", allow, seeded)
	}
	// Distinct seeded tools split by verdict; the three buckets
	// sum to the seeded tool count, never to flow rows.
	seededTools, seededFlows, _ := tools.FlowCoverage(tools.SeedFlowRegistry(), 152)
	sel, pending, deny := core.FlowExecutionCounts()
	t.Logf("execution verdicts over %d seeded tools / %d flows: allow-selected=%d allow-signal-pending=%d deny-hard-gated=%d",
		seededTools, seededFlows, sel, pending, deny)
	if sel+pending+deny != seededTools {
		t.Fatalf("verdict buckets %d+%d+%d != seeded tools %d", sel, pending, deny, seededTools)
	}
	if deny == 0 || sel == 0 {
		t.Fatalf("want both deny and allow-selected buckets non-empty: sel=%d deny=%d", sel, deny)
	}

	// With payloads approved and a live session, payload
	// tools execute; sqlmap (exploit-class) stays gated.
	maybeJournalFlowRouting(dir, flowRoutingTestInventory(),
		[]string{"--safe", "--payloads", "--approve", "payloads"}, 1)
	for _, tool := range []string{"arjun", "dalfox"} {
		if allow, seeded, reason := verdict(tool); !allow || !seeded {
			t.Fatalf("%s must execute once payloads approved: allow=%v seeded=%v reason=%q",
				tool, allow, seeded, reason)
		}
	}
	if allow, _, _ := verdict("sqlmap"); allow {
		t.Fatal("sqlmap must stay denied: exploit not approved")
	}
	// Manual stays manual even with approvals and a session.
	if allow, _, _ := verdict("metasploit"); allow {
		t.Fatal("metasploit must stay deny-hard-gated with approvals")
	}
	// Bruteforce was not approved: hydra stays withheld
	// (payloads approval never infers another class).
	if allow, _, _ := verdict("hydra"); allow {
		t.Fatal("hydra must stay denied: bruteforce not approved")
	}
}
