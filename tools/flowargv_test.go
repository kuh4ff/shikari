package tools

import (
	"strings"
	"testing"
)

func fullFlowArgvInput() FlowArgvInput {
	return FlowArgvInput{
		Target: "lab.example.test", BaseURL: "https://lab.example.test",
		URL:  "https://lab.example.test/api/items?id=1",
		Host: "lab.example.test", Domain: "lab.example.test",
		InputFile: "staged/input.txt", OutputFile: "staged/out.json",
		OutputBase: "staged/out", Wordlist: "staged/words.txt",
		Template: "templates/tech.yaml", Query: "lab",
		Keyword: "lab", Ports: "80,443", Service: "ssh",
		UserList: "staged/users.txt", PassList: "staged/pass.txt",
		HashFile: "staged/hash.txt", HashMode: "0", AppsFile: "staged/technologies.json",
		ResolversFile: "staged/resolvers.txt",
		HostsCSV:      "lab.example.test,api.lab.example.test",
		URLsCSV:       "https://lab.example.test/,https://lab.example.test/a",
		ScopeHosts:    []string{"example.test"}, HostCapRate: 5,
		Targets: 10, UnitsPerTarget: 100,
		Approvals: map[string]bool{
			"payloads": true, "exploit": true, "bruteforce": true,
			"portscan": true, "verify-secret": true,
			"offline-crack": true, "dns": true,
			"network-enum": true, "mail-send": true,
			"extract": true, "replay": true, "cloud-write": true,
			"capture": true,
		},
	}
}

func flowByID(t *testing.T, reg *FlowRegistry, id string) (string, ToolFlow) {
	t.Helper()
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			if f.ID == id {
				return set.Tool, f
			}
		}
	}
	t.Fatalf("flow %s not seeded", id)
	return "", ToolFlow{}
}

// Coverage accounting over the full 443-flow seed: every flow
// is built or a named gap, counts sum exactly, and the split
// is logged for the lane report (distinct flows, dedup first).
func TestFlowArgvCoverageSeed(t *testing.T) {
	reg := SeedFlowRegistry()
	_, seededFlows, _ := FlowCoverage(reg, 152)
	all := CountFlowArgvCoverage(reg, fullFlowArgvInput())
	t.Logf("all-approvals coverage: total=%d built=%d core=%d pipeline=%d verified=%d unverified=%d gaps=%v",
		all.Total, all.Built, all.BuiltCore, all.BuiltPipeline,
		all.BuiltVerified, all.BuiltUnverified, all.Gaps)
	if all.Total != seededFlows {
		t.Fatalf("coverage total %d != seeded flows %d", all.Total, seededFlows)
	}
	sum := all.Built
	for _, n := range all.Gaps {
		sum += n
	}
	if sum != all.Total {
		t.Fatalf("built+gaps=%d != total=%d", sum, all.Total)
	}
	if all.BuiltCore == 0 || all.BuiltPipeline == 0 {
		t.Fatalf("both core and pipeline builders must build: %+v", all)
	}
	// Manual gap = gate=manual OR builder=manual.taskCard.
	// The seed carries flows whose gate is auto/approve but
	// whose builder is the manual task card: they can never
	// build argv, and that seed inconsistency is named here
	// instead of silently counted as buildable.
	manualGate, manualBuilder, manualEither := 0, 0, 0
	var manualBuilderNonManualGate []string
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			g, b := f.Gate == FlowGateManual, f.ArgvBuilder == "manual.taskCard"
			if g {
				manualGate++
			}
			if b {
				manualBuilder++
			}
			if g || b {
				manualEither++
			}
			if b && !g {
				manualBuilderNonManualGate = append(manualBuilderNonManualGate, f.ID+"("+f.Gate+")")
			}
		}
	}
	t.Logf("manual split: gate=%d builder=%d either=%d builder-but-not-gate=%v missing-input=%v",
		manualGate, manualBuilder, manualEither, manualBuilderNonManualGate, all.GapFlows["missing-input"])
	if all.Gaps["manual"] != manualEither {
		t.Fatalf("manual gap=%d, want gate-or-builder %d", all.Gaps["manual"], manualEither)
	}
	// No-builder gap split by builder family + phase: the
	// honest Phase-4 remainder, countable per family.
	byBuilder := map[string]int{}
	byPhase := map[string]int{}
	flowIndex := map[string]ToolFlow{}
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			flowIndex[f.ID] = f
		}
	}
	for _, id := range all.GapFlows["no-builder"] {
		byBuilder[flowIndex[id].ArgvBuilder]++
		byPhase[flowIndex[id].Phase]++
	}
	t.Logf("no-builder by builder=%v by phase=%v", byBuilder, byPhase)
	// No approvals: approve flows become approve-required gaps,
	// manual count unchanged, built strictly drops.
	in := fullFlowArgvInput()
	in.Approvals = nil
	none := CountFlowArgvCoverage(reg, in)
	t.Logf("no-approvals coverage: built=%d gaps=%v", none.Built, none.Gaps)
	if none.Gaps["approve-required"] == 0 {
		t.Fatal("approve flows must gap approve-required without approvals")
	}
	if none.Built >= all.Built {
		t.Fatalf("built without approvals %d must be < with %d", none.Built, all.Built)
	}
	sum = none.Built
	for _, n := range none.Gaps {
		sum += n
	}
	if sum != none.Total {
		t.Fatalf("no-approval built+gaps=%d != total=%d", sum, none.Total)
	}
}

func TestFlowBudgetCoverageSeed(t *testing.T) {
	reg := SeedFlowRegistry()
	cov := CountFlowBudgetCoverage(reg, 5, 10, 100)
	t.Logf("budget coverage cap5 10x100: %+v", cov)
	if cov.Total != 443 {
		t.Fatalf("budget total=%d want 443", cov.Total)
	}
	if cov.Offline+cov.RateDerived != cov.Total {
		t.Fatalf("offline+rate=%d != total=%d", cov.Offline+cov.RateDerived, cov.Total)
	}
	if cov.RequestsKnown+cov.RequestsUnbounded != cov.Total {
		t.Fatalf("known+unbounded=%d != total=%d", cov.RequestsKnown+cov.RequestsUnbounded, cov.Total)
	}
	// Unknown host cap derives rate 1, never 5.
	_, f := flowByID(t, reg, "katana.standard-unauth")
	if b := DeriveFlowBudget(f, 0, 0, 0); b.RatePerSec != 1 {
		t.Fatalf("unknown host cap rate=%d want 1", b.RatePerSec)
	}
	// Nuclei lesson generalised: estimate is targets x units,
	// and exceeding the declared ceiling shards.
	_, nf := flowByID(t, reg, "nuclei.tech-shard")
	b := DeriveFlowBudget(nf, 5, 100, 1000)
	if b.EstimatedRequests != 100000 {
		t.Fatalf("estimate=%d want 100x1000=100000", b.EstimatedRequests)
	}
	if nf.Budget.MaxRequests > 0 && b.ShardCount <= 1 {
		t.Fatalf("estimate over ceiling must shard: %+v", b)
	}
	// Approve payloads caps rate at 2 even under host cap 5.
	_, df := flowByID(t, reg, "dalfox.reflected-ranked")
	if b := DeriveFlowBudget(df, 5, 1, 10); b.RatePerSec != 2 {
		t.Fatalf("payloads rate=%d want 2", b.RatePerSec)
	}
	// No work size and no declared ceiling: unbounded, named.
	cov0 := CountFlowBudgetCoverage(reg, 5, 0, 0)
	t.Logf("budget coverage cap5 no-work-size: %+v", cov0)
	if cov0.RequestsUnbounded == 0 {
		t.Fatal("flows without ceiling or work size must count unbounded-named")
	}
	// Offline: no rate, no lease.
	_, gf := flowByID(t, reg, "gitleaks.dir-scan")
	if b := DeriveFlowBudget(gf, 5, 1, 1); !b.Offline || b.RatePerSec != 0 {
		t.Fatalf("gitleaks budget must be offline rate 0: %+v", b)
	}
}

// Rate/parallelism rewriting: a template carrying -rl 5 /
// -c 10 under host cap 2 must come out at rate 2, par <= 2.
func TestBuildFlowArgvRateRewrite(t *testing.T) {
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, "nuclei.tech-shard")
	in := fullFlowArgvInput()
	in.HostCapRate = 2
	res, err := BuildFlowArgv(tool, f, in)
	if err != nil {
		t.Fatal(err)
	}
	joined := strings.Join(res.Argv, " ")
	if !strings.Contains(joined, "-rate-limit 2") {
		t.Fatalf("nuclei argv rate not rewritten to lease rate: %s", joined)
	}
	if strings.Contains(joined, "-c 10") || strings.Contains(joined, "-bs 10") {
		t.Fatalf("nuclei parallelism not capped: %s", joined)
	}
	if !strings.Contains(joined, "-etags intrusive,dos,fuzz,bruteforce,default-login") {
		t.Fatalf("auto nuclei shard must exclude intrusive etags: %s", joined)
	}
	// dalfox delay raised to >= 500ms at payloads rate 2.
	tool, f = flowByID(t, reg, "dalfox.reflected-ranked")
	res, err = BuildFlowArgv(tool, f, fullFlowArgvInput())
	if err != nil {
		t.Fatal(err)
	}
	joined = strings.Join(res.Argv, " ")
	if !strings.Contains(joined, "--delay 500") {
		t.Fatalf("dalfox delay must derive from rate 2: %s", joined)
	}
}

func TestBuildFlowArgvGatesAndScope(t *testing.T) {
	reg := SeedFlowRegistry()
	// Manual never builds, even with every approval.
	tool, f := flowByID(t, reg, "burpsuite.manual-proxy")
	if _, err := BuildFlowArgv(tool, f, fullFlowArgvInput()); err == nil ||
		!strings.Contains(err.Error(), "manual") {
		t.Fatalf("manual flow must gap manual, got %v", err)
	}
	// Approve class is exact: payloads does not grant bruteforce.
	tool, f = flowByID(t, reg, "hydra.default-cred-spray")
	in := fullFlowArgvInput()
	in.Approvals = map[string]bool{"payloads": true}
	if _, err := BuildFlowArgv(tool, f, in); err == nil ||
		!strings.Contains(err.Error(), "approve-required") {
		t.Fatalf("hydra without bruteforce approval must gap, got %v", err)
	}
	// Scope fail-closed: no scope hosts, and out-of-scope host.
	tool, f = flowByID(t, reg, "katana.standard-unauth")
	in = fullFlowArgvInput()
	in.ScopeHosts = nil
	if _, err := BuildFlowArgv(tool, f, in); err == nil ||
		!strings.Contains(err.Error(), "scope") {
		t.Fatalf("no scope must gap scope, got %v", err)
	}
	in = fullFlowArgvInput()
	in.BaseURL = "https://outside.invalid"
	if _, err := BuildFlowArgv(tool, f, in); err == nil ||
		!strings.Contains(err.Error(), "scope") {
		t.Fatalf("out-of-scope host must gap scope, got %v", err)
	}
	// nmap without naabu ports is a named missing input.
	tool, f = flowByID(t, reg, "nmap.exact-port-version")
	in = fullFlowArgvInput()
	in.Ports = ""
	if _, err := BuildFlowArgv(tool, f, in); err == nil ||
		!strings.Contains(err.Error(), "missing-input") {
		t.Fatalf("nmap without ports must gap missing-input, got %v", err)
	}
}

func TestValidateFlowArgvDangerous(t *testing.T) {
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, "sqlmap.detect-benign")
	b := DeriveFlowBudget(f, 5, 1, 10)
	scope := []string{"example.test"}
	approvals := map[string]bool{"payloads": true}
	cases := map[string][]string{
		"shell argv0":     {"bash", "-c", "sqlmap -u x"},
		"shell operator":  {"sqlmap", "-u", "https://lab.example.test/?id=1", ";", "id"},
		"os-shell":        {"sqlmap", "-u", "https://lab.example.test/?id=1", "--os-shell"},
		"dump no exploit": {"sqlmap", "-u", "https://lab.example.test/?id=1", "--dump"},
		"placeholder":     {"sqlmap", "-u", "{url}"},
		"out of scope":    {"sqlmap", "-u", "https://outside.invalid/?id=1"},
	}
	for name, argv := range cases {
		if err := ValidateFlowArgv(tool, f, argv, b, approvals, scope); err == nil {
			t.Fatalf("%s: dangerous argv validated clean: %v", name, argv)
		}
	}
	// Rate flag above derived lease rate rejects.
	tool, f = flowByID(t, reg, "katana.standard-unauth")
	b = DeriveFlowBudget(f, 2, 1, 10)
	if err := ValidateFlowArgv(tool, f,
		[]string{"katana", "-u", "https://lab.example.test", "-rl", "5"},
		b, nil, scope); err == nil {
		t.Fatal("rate flag above lease rate must reject")
	}
	// A built argv validates clean (round-trip).
	in := fullFlowArgvInput()
	res, err := BuildFlowArgv(tool, f, in)
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateFlowArgv(tool, f, res.Argv, res.Budget, in.Approvals, in.ScopeHosts); err != nil {
		t.Fatalf("built argv must validate: %v (%v)", err, res.Argv)
	}
}
