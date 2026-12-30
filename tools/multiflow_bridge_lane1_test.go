package tools

import (
	"strings"
	"testing"

	"shikari/core/multiflow"
)

// No-miss accounting for the generic bridge (multiflow-all
// Lane1): every seeded flow exactly once across the existing
// hand-tuned table + bridge, distinct counts deduped.

func bridgeFixture(t *testing.T) (*FlowRegistry, []multiflow.Variant, []multiflow.Variant, BridgeCensus) {
	t.Helper()
	reg := SeedFlowRegistry()
	existing := multiflow.AllVariants()
	bridge, census := BridgeVariants(reg, existing)
	return reg, existing, bridge, census
}

func TestBridgeCensusDistinctCounts(t *testing.T) {
	_, _, bridge, c := bridgeFixture(t)
	if c.SeededTools != 152 || c.SeededFlows != 443 || len(c.Dupes) != 0 {
		t.Fatalf("seeded = %d tools %d flows dupes %v, want 152/443/[]", c.SeededTools, c.SeededFlows, c.Dupes)
	}
	if c.Existing != 58 || c.ExistingSeeded != 52 || c.ExistingOnly != 6 {
		t.Fatalf("existing = %d covered %d pilot-only %d, want 58/52/6", c.Existing, c.ExistingSeeded, c.ExistingOnly)
	}
	if c.Bridge != 391 || len(bridge) != 391 || c.ExistingSeeded+c.Bridge != c.SeededFlows {
		t.Fatalf("bridge = %d, want 391 and 52+391=443", c.Bridge)
	}
	if c.Manual != 37 || c.NonManual != 354 || c.Manual+c.NonManual != c.Bridge {
		t.Fatalf("manual/non-manual = %d/%d, want 37/354 (NEXT116 massdns conversion)", c.Manual, c.NonManual)
	}
	if c.ByGate["auto"] != 244 || c.ByGate["manual"] != 37 {
		t.Fatalf("gate split auto/manual = %d/%d, want 244/37 (approve rest 110)", c.ByGate["auto"], c.ByGate["manual"])
	}
	approve := 0
	for gate, n := range c.ByGate {
		if strings.HasPrefix(gate, "approve:") {
			approve += n
		}
	}
	if approve != 110 {
		t.Fatalf("approve bridge flows = %d, want 110", approve)
	}
	// Every census map must sum to the bridge total: no bucket
	// silently drops a flow.
	for name, m := range map[string]map[string]int{
		"gate": c.ByGate, "phase": c.ByPhase, "platform": c.ByPlatform,
		"argvBuilder": c.ByArgvBuilder, "parser": c.ByParser,
		"parserClass": c.ByParserClass, "consumerKind": c.ByConsumerKind,
	} {
		sum := 0
		for _, n := range m {
			sum += n
		}
		if sum != c.Bridge {
			t.Fatalf("census %s sums to %d, want %d", name, sum, c.Bridge)
		}
	}
	manualSum := 0
	for _, n := range c.ByManualClass {
		manualSum += n
	}
	if manualSum != c.Manual {
		t.Fatalf("manual class sums to %d, want %d", manualSum, c.Manual)
	}
	if c.BridgeTools != 144 {
		t.Fatalf("bridge tools = %d, want 144 (8 tools fully covered)", c.BridgeTools)
	}
	t.Logf("census: %+v", c)
}

func TestBridgeAccountingNoMissNoDupe(t *testing.T) {
	reg, existing, bridge, _ := bridgeFixture(t)
	if err := VerifyBridgeAccounting(reg, existing, bridge); err != nil {
		t.Fatal(err)
	}
	// Merged table distinct count: 58 existing + 391 bridge,
	// zero duplicate FlowIDs (Worklist.byFlow cannot shadow).
	merged := append(append([]multiflow.Variant{}, existing...), bridge...)
	distinct, dupes := multiflow.DistinctFlowIDs(merged)
	if distinct != 449 || len(dupes) != 0 {
		t.Fatalf("merged distinct = %d dupes %v, want 449/[] (443 seeded + 6 pilot-only)", distinct, dupes)
	}
	// Dropping one bridge variant must fail accounting by name.
	if err := VerifyBridgeAccounting(reg, existing, bridge[:len(bridge)-1]); err == nil ||
		!strings.Contains(err.Error(), "missed") {
		t.Fatalf("dropped variant not caught: %v", err)
	}
	// Inventing an id must fail too.
	bad := append(append([]multiflow.Variant{}, bridge...),
		multiflow.Variant{FlowID: "ghost.f1", Tool: "ghost", TriggerKinds: []string{"scope.root"}})
	if err := VerifyBridgeAccounting(reg, existing, bad); err == nil ||
		!strings.Contains(err.Error(), "not a seeded flow") {
		t.Fatalf("invented variant not caught: %v", err)
	}
}

func TestBridgeManualAllTaskCards(t *testing.T) {
	reg, _, bridge, _ := bridgeFixture(t)
	manual := 0
	for _, v := range bridge {
		_, _, f, ok := LookupSeededFlow(reg, v.FlowID)
		if !ok {
			t.Fatalf("bridge variant %q not in registry", v.FlowID)
		}
		if f.Gate != FlowGateManual {
			if v.ManualReason != "" {
				t.Fatalf("non-manual %q marked manual", v.FlowID)
			}
			continue
		}
		manual++
		if v.ManualReason == "" || v.Gate != "" || len(v.ExtraGates) > 0 {
			t.Fatalf("manual %q unlockable or unnamed: %+v", v.FlowID, v)
		}
		if len(v.TriggerKinds) != 1 || v.TriggerKinds[0] != "scope.root" {
			t.Fatalf("manual %q trigger = %v, want [scope.root] hunt-start card", v.FlowID, v.TriggerKinds)
		}
	}
	if manual != 37 {
		t.Fatalf("manual bridge variants = %d, want 37", manual)
	}
	// Worklist proof on the real bridge table: seed one root,
	// every manual flow gets exactly one task-card record and
	// nothing executes (runner must never see a manual job).
	var manualOnly []multiflow.Variant
	for _, v := range bridge {
		if v.ManualReason != "" {
			manualOnly = append(manualOnly, v)
		}
	}
	w := multiflow.New(manualOnly, multiflow.Options{Observe: true})
	w.Seed(multiflow.Signal{Kind: "scope.root", Target: "example.com",
		Attrs: map[string]string{"scope": "root"}})
	w.Run(func(job multiflow.Job) multiflow.Result {
		t.Errorf("manual job reached runner: %s", job.FlowID)
		return multiflow.Result{}
	})
	if got := w.Summary()[multiflow.StateTaskCard]; got != 37 {
		t.Fatalf("task-card records = %d, want 37 (summary %v)", got, w.Summary())
	}
}

func TestBridgeGatesVerbatimAndAuth(t *testing.T) {
	reg, _, bridge, c := bridgeFixture(t)
	classes := map[string]bool{}
	for _, v := range bridge {
		_, _, f, _ := LookupSeededFlow(reg, v.FlowID)
		if strings.HasPrefix(f.Gate, "approve:") {
			classes[f.Gate] = true
			if v.Gate != f.Gate {
				t.Fatalf("%q gate %q != registry %q (class remapped!)", v.FlowID, v.Gate, f.Gate)
			}
		}
	}
	// 12 approve classes post delete-catalog (extract gone);
	// the wire grants all 12 by exact token, none remapped.
	if len(classes) != 12 {
		t.Fatalf("approve classes = %v, want 12 distinct", classes)
	}
	if c.AuthGated == 0 {
		t.Fatalf("no auth-gated bridge flows counted")
	}
	t.Logf("approve classes %v authGated %d multiSignal %d", classes, c.AuthGated, c.MultiSignal)
}

func TestBridgeArgvCensusSumsAndNamesGaps(t *testing.T) {
	reg, _, bridge, _ := bridgeFixture(t)
	approvals := map[string]bool{}
	for _, v := range bridge {
		if strings.HasPrefix(v.Gate, "approve:") {
			approvals[strings.TrimPrefix(v.Gate, "approve:")] = true
		}
	}
	in := FlowArgvInput{
		Target: "example.com", BaseURL: "https://example.com",
		URL: "https://example.com/search?q=test&id=1", Host: "example.com",
		Domain: "example.com", InputFile: "/tmp/in.txt", OutputFile: "/tmp/out.txt",
		OutputBase: "/tmp/out", Wordlist: "/tmp/words.txt", Template: "cves/",
		Query: "test", Keyword: "test", Ports: "80,443", Service: "ssh",
		UserList: "/tmp/users.txt", PassList: "/tmp/pass.txt",
		HashFile: "/tmp/hash.txt", HashMode: "0",
		ScopeHosts: []string{"example.com"}, HostCapRate: 5,
		Targets: 1, UnitsPerTarget: 10, Approvals: approvals,
	}
	c := BridgeArgvCensusFor(reg, bridge, in)
	gaps := 0
	for _, n := range c.Gaps {
		gaps += n
	}
	if c.Total != 391 || c.Built+gaps != 391 {
		t.Fatalf("argv census total %d built %d gaps %d, want 391 = built+gaps", c.Total, c.Built, gaps)
	}
	if c.Gaps["manual"] != 37 {
		t.Fatalf("manual argv gap = %d, want 37 (manual never builds)", c.Gaps["manual"])
	}
	if c.BuiltVerified+c.BuiltUnverified != c.Built {
		t.Fatalf("verified split does not sum to built")
	}
	// No-builder flows are named, never counted built. Exact
	// count is logged for the lane report; the invariant is
	// that the named list matches the count.
	if len(c.GapFlows["no-builder"]) != c.Gaps["no-builder"] {
		t.Fatalf("no-builder named list %d != count %d", len(c.GapFlows["no-builder"]), c.Gaps["no-builder"])
	}
	t.Logf("argv census: built %d (verified %d unverified %d) gaps %v",
		c.Built, c.BuiltVerified, c.BuiltUnverified, c.Gaps)
}

func TestBridgeSignalGapsNamed(t *testing.T) {
	_, _, bridge, _ := bridgeFixture(t)
	// Producer inventory as of 0.152 wire (multiflow_signals*.go
	// + result signals). Anything else is producer-missing.
	produced := map[string]bool{}
	for _, kind := range []string{
		"scope.root", "host.candidate", "host.resolved", "host.live",
		"host.interesting", "port.open", "service.identified",
		"endpoint.selected", "endpoint.param:any", "endpoint.reflecting",
		"endpoint.stored-surface", "surface.api", "surface.spa",
		"js.bundle", "url.corpus", "oast.ready", "session.own",
		"yield.thin", "dns.srv-hint", "candidate:xss", "candidate:template-match",
	} {
		produced[kind] = true
	}
	gaps := BridgeSignalGaps(bridge, produced)
	flows := map[string]bool{}
	for _, ids := range gaps {
		for _, id := range ids {
			flows[id] = true
		}
	}
	if len(flows) == 0 {
		t.Fatalf("expected producer-missing flows to be named")
	}
	if len(gaps["file.staged:repo"]) == 0 {
		t.Fatalf("file.staged:repo gap not named: %v", gaps)
	}
	t.Logf("producer-missing: %d kinds, %d distinct bridge flows", len(gaps), len(flows))
}
