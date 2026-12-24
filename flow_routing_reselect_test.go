package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// Flag OFF: re-selection is a strict no-op -- no ledger, no
// plan, nil decisions -- even with a grown asset store.
func TestReselectFlagOffIsNoOp(t *testing.T) {
	t.Setenv("SHIKARI_ROUTING", "off")
	core.ClearFlowExecutionPlan()
	dir := t.TempDir()
	got := maybeReselectFlowRouting(dir, "pre-external",
		flowRoutingTestInventory(), []string{"--safe"}, 0, nil)
	if got != nil {
		t.Fatalf("flag off must return nil, got %d decisions", len(got))
	}
	if _, err := os.Stat(filepath.Join(dir, "flow-decisions.jsonl")); !os.IsNotExist(err) {
		t.Fatalf("flag off must not write a ledger (stat err=%v)", err)
	}
	if core.FlowExecutionPlanInstalled() {
		t.Fatal("flag off must not install a plan")
	}
}

// Flag ON: hunt-start selection, then a mid-hunt asset store
// with an open service flips port.open flows; the ledger gains
// reselect lines with decision_reason, and a second checkpoint
// with no new surface appends nothing (dedup).
func TestReselectOnNewSurface(t *testing.T) {
	t.Setenv("SHIKARI_ROUTING", "flows")
	dir := t.TempDir()
	if err := core.StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	defer core.StopCapture()
	defer core.ClearFlowExecutionPlan()
	inv := flowRoutingTestInventory()
	decisions := maybeJournalFlowRouting(dir, inv, []string{"--safe"}, 0)
	if d, ok := decisionByFlow(decisions, "nmap.exact-port-version"); !ok || d.Selected {
		t.Fatalf("nmap flow must start unselected: %+v ok=%v", d, ok)
	}
	ledgerPath := filepath.Join(dir, "flow-decisions.jsonl")
	before, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}

	// Mid-hunt surface: asset store gains an in-scope open
	// service (naabu-shaped fact) after hunt start.
	st := discovery.NewAssetStore("lab.example.test")
	st.Hosts = []discovery.HostAsset{
		{Name: "lab.example.test", Live: true, InScope: true, Sources: []string{"httpx"}},
	}
	st.Services = []discovery.ServiceAsset{
		{Host: "lab.example.test", Port: 443, Proto: "tcp", Service: "https", InScope: true, Sources: []string{"naabu"}},
	}
	data, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "discovery"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "discovery", "assets.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}

	decisions = maybeReselectFlowRouting(dir, "pre-external", inv, []string{"--safe"}, 0, nil)
	if d, ok := decisionByFlow(decisions, "nmap.exact-port-version"); !ok || !d.Selected {
		t.Fatalf("nmap flow must select after port.open surface: %+v ok=%v", d, ok)
	}
	after, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(after) <= len(before) {
		t.Fatal("reselection must append change lines to the ledger")
	}
	if !strings.Contains(string(after), "reselect:pre-external;") ||
		!strings.Contains(string(after), "nmap.exact-port-version") {
		t.Fatalf("ledger must carry reselect decision_reason for nmap flow:\n%s", after[len(before):])
	}
	// Execution gate follows the new plan: nmap allowed.
	if err := core.FlowExecutionGate("nmap"); err != nil {
		t.Fatalf("nmap must pass execution gate after reselection: %v", err)
	}

	// Steady state: same surface again appends nothing.
	decisions = maybeReselectFlowRouting(dir, "pre-external", inv, []string{"--safe"}, 0, nil)
	again, err := os.ReadFile(ledgerPath)
	if err != nil {
		t.Fatal(err)
	}
	if len(again) != len(after) {
		t.Fatalf("steady-state reselection must not append: %d -> %d bytes", len(after), len(again))
	}
	_ = decisions
}
