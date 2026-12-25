package discovery

import (
	"sort"
	"strings"
	"testing"

	"shikari/core"
	"shikari/tools"
)

// fullFlowExecTemplate mirrors tools.fullFlowArgvInput (same
// synthetic lab input) so Lane2 counts reconcile with the
// flowargv coverage counts instead of inventing a new input.
func fullFlowExecTemplate() FlowExecRequest {
	return FlowExecRequest{
		Scope: &core.Scope{Target: "example.test", InScope: []string{"*.example.test"}},
		Input: tools.FlowArgvInput{
			Target: "lab.example.test", BaseURL: "https://lab.example.test",
			URL:  "https://lab.example.test/api/items?id=1",
			Host: "lab.example.test", Domain: "lab.example.test",
			InputFile: "staged/input.txt", OutputFile: "staged/out.json",
			OutputBase: "staged/out", Wordlist: "staged/words.txt",
			Template: "templates/tech.yaml", Query: "lab",
			Keyword: "lab", Ports: "80,443", Service: "ssh",
			UserList: "staged/users.txt", PassList: "staged/pass.txt",
			HashFile: "staged/hash.txt", HashMode: "0",
			// Mirror tools.fullFlowArgvInput exactly (the
			// comment above): AppsFile was added there by
			// the FLOW-ARGV lane (webanalyze -apps
			// {apps_file}); without it the 3 webanalyze
			// flows read missing-input here while the
			// tools census built them — mirror drift, not
			// a flow change.
			AppsFile:   "staged/technologies.json",
			ScopeHosts: []string{"example.test"}, HostCapRate: 5,
			Targets: 10, UnitsPerTarget: 100,
		},
		Stdin: "lab.example.test\n",
		GOOS:  "linux",
	}
}

func allApprovals() map[string]bool {
	return map[string]bool{
		"payloads": true, "exploit": true, "bruteforce": true,
		"portscan": true, "verify-secret": true, "secret-validation": true,
		"offline-crack": true, "dns": true, "network-enum": true,
		"mail-send": true, "extract": true, "replay": true,
		"cloud-write": true, "capture": true,
	}
}

// Exact distinct counts per scenario (443 denominator,
// combine census 22 Dec 2026 post delete-catalog + gaps
// lane: builder built=363 incl 17 gaps builders; executor
// built 159 all-approve allowUnverified, lease-uncovered
// 204 -- deleted flows zyadaatar manual/no-builder the,
// lease gap asal me ab bhi sabse bada hai).
// next6 (23 Dec 2026): wfuzz/testssl/whatweb/sslscan pipeline
// flags VM --help exact-match se verified (nikto 2.1.5 mismatch,
// unverified raha) -- verified-only flags-unverified 80->66
// (14 flows), built 131->134, baki 11 lease-uncovered named;
// auto-only built 73->76, flags-unverified 49->42, lease
// 120->124. Lease koi jhootha nahi banaya.
// Suitefix-B (25 Dec 2026), denominator proof, total 443 har
// scenario me: (a) template mirror drift fixed above
// (webanalyze x3 missing-input -> lease-uncovered wapas);
// (b) FLOW-ARGV lane ke lab-verified flips graphql-cop f1/f2 +
// unew f1 unverified->verified: verified-only flags 66->63,
// built 134->135 (unew), lease 163->165 (graphql-cop x2);
// auto-only me sirf f1+unew dikhte hain (f2 approve:payloads
// gate par hai): flags -2, built +1, lease +1; (c) exploit-
// choke (flowexec 3b): auto-gated exploit-class flows
// swaks.f1 + zaproxy f1/f3/f5 ab approve-required hain
// (payloads/auto kabhi unlock nahi karta) — auto-only
// approve 131->135, unki purani categories flags x3
// (zaproxy) + no-builder x1 (swaks); not-confirmed me
// approve 131->135, lease 150->147, no-builder 29->28.
// All-approve-confirmed scenarios (allowUnverified linux/wsl,
// windows no-wsl) me koi delta nahi: choke wahan exact
// exploit approval+confirmation se pass hota hai.
func TestFlowExecClassifyCounts(t *testing.T) {
	scenarios := []struct {
		name  string
		mut   func(*FlowExecRequest)
		built int
		gaps  map[string]int
	}{
		{"auto-only linux", func(r *FlowExecRequest) {}, 77, map[string]int{"approve-required": 135, "flags-unverified": 37, "lease-uncovered": 125, "manual": 38, "missing-input": 3, "no-builder": 28}},
		{"all-approve confirmed linux allowUnverified", func(r *FlowExecRequest) {
			r.Approvals = allApprovals()
			r.ApproveConfirmed = true
			r.AllowUnverified = true
		}, 159, map[string]int{"lease-uncovered": 204, "manual": 38, "missing-input": 3, "no-builder": 38, "platform": 1}},
		{"all-approve confirmed linux verified-only", func(r *FlowExecRequest) {
			r.Approvals = allApprovals()
			r.ApproveConfirmed = true
		}, 135, map[string]int{"flags-unverified": 63, "lease-uncovered": 165, "manual": 38, "missing-input": 3, "no-builder": 38, "platform": 1}},
		{"all-approve NOT confirmed linux allowUnverified", func(r *FlowExecRequest) {
			r.Approvals = allApprovals()
			r.AllowUnverified = true
		}, 92, map[string]int{"approve-required": 135, "lease-uncovered": 147, "manual": 38, "missing-input": 3, "no-builder": 28}},
		{"all-approve confirmed windows no-wsl allowUnverified", func(r *FlowExecRequest) {
			r.Approvals = allApprovals()
			r.ApproveConfirmed = true
			r.AllowUnverified = true
			r.GOOS = "windows"
		}, 107, map[string]int{"lease-uncovered": 165, "manual": 38, "no-builder": 25, "platform": 108}},
		{"all-approve confirmed windows wsl allowUnverified", func(r *FlowExecRequest) {
			r.Approvals = allApprovals()
			r.ApproveConfirmed = true
			r.AllowUnverified = true
			r.GOOS = "windows"
			r.WSLAvailable = true
		}, 159, map[string]int{"lease-uncovered": 205, "manual": 38, "missing-input": 3, "no-builder": 38}},
	}
	for _, sc := range scenarios {
		req := fullFlowExecTemplate()
		sc.mut(&req)
		cls := ClassifySeededFlows(req)
		sum := cls.Built
		for _, n := range cls.ByGapKind {
			sum += n
		}
		t.Logf("%s: total=%d built=%d gaps=%v sum=%d", sc.name, cls.Total, cls.Built, cls.ByGapKind, sum)
		if cls.Total != 443 || cls.Built != sc.built {
			t.Fatalf("%s: total=%d built=%d, want 443/%d gaps=%v", sc.name, cls.Total, cls.Built, sc.built, cls.ByGapKind)
		}
		if len(cls.ByGapKind) != len(sc.gaps) {
			t.Fatalf("%s: gap kinds %v, want %v", sc.name, cls.ByGapKind, sc.gaps)
		}
		for kind, want := range sc.gaps {
			if cls.ByGapKind[kind] != want {
				t.Fatalf("%s: gap %s=%d want %d (all %v)", sc.name, kind, cls.ByGapKind[kind], want, cls.ByGapKind)
			}
		}
		if sum != cls.Total {
			t.Fatalf("%s: built+gaps=%d != total %d", sc.name, sum, cls.Total)
		}
	}
}

// Distinct-count audit dimensions the report quotes.
func TestFlowExecAuditDimensions(t *testing.T) {
	reg := tools.SeedFlowRegistry()
	toolsSeen := map[string]bool{}
	gateCount := map[string]int{}
	approveClass := map[string]int{}
	platformFlows := map[string]int{}
	builderFlows := map[string]int{}
	phaseFlows := map[string]int{}
	for _, set := range reg.Sets {
		toolsSeen[set.Tool] = true
		for _, f := range set.Flows {
			gateCount[f.Gate]++
			if strings.HasPrefix(f.Gate, "approve:") {
				approveClass[strings.TrimPrefix(f.Gate, "approve:")]++
			}
			platformFlows[set.Platform]++
			builderFlows[f.ArgvBuilder]++
			phaseFlows[f.Phase]++
		}
	}
	t.Logf("distinct tools=%d gates=%v", len(toolsSeen), gateCount)
	t.Logf("approve classes=%v", approveClass)
	t.Logf("platform flows=%v phases=%v distinct builders=%d", platformFlows, phaseFlows, len(builderFlows))

	// Built-argv collapse check under builder-only rules
	// (all approvals incl secret-validation): distinct argv
	// strings vs built flows.
	req := fullFlowExecTemplate()
	req.Approvals = allApprovals()
	req.ApproveConfirmed = true
	req.AllowUnverified = true
	cls := ClassifySeededFlows(req)
	argvSeen := map[string][]string{}
	binaryMismatch := []string{}
	stdinKinds := map[string]int{}
	offlineBuilt, leaseBuilt := 0, 0
	for _, out := range cls.Outcomes {
		if out.State != "dry-run-built" {
			continue
		}
		key := strings.Join(out.Argv, "\x00")
		argvSeen[key] = append(argvSeen[key], out.FlowID)
		if out.Binary != out.Tool {
			binaryMismatch = append(binaryMismatch, out.FlowID+"("+out.Tool+"->"+out.Binary+")")
		}
		stdinKinds[out.StdinKind]++
		if out.Offline {
			offlineBuilt++
		}
		if out.LeaseCovered {
			leaseBuilt++
		}
	}
	dupGroups, dupFlows := 0, 0
	var dupExamples []string
	for _, ids := range argvSeen {
		if len(ids) > 1 {
			dupGroups++
			dupFlows += len(ids)
			sort.Strings(ids)
			dupExamples = append(dupExamples, strings.Join(ids, ","))
		}
	}
	sort.Strings(dupExamples)
	sort.Strings(binaryMismatch)
	t.Logf("executor-built=%d distinct-argv=%d dup-groups=%d dup-flows=%d offline-built=%d lease-covered-built=%d stdin-kinds=%v",
		cls.Built, len(argvSeen), dupGroups, dupFlows, offlineBuilt, leaseBuilt, stdinKinds)
	t.Logf("binary!=tool built: %v", binaryMismatch)
	luRate, luPhase, luGate := map[string]int{}, map[string]int{}, map[string]int{}
	flowIdx := map[string]tools.ToolFlow{}
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			flowIdx[f.ID] = f
		}
	}
	for _, id := range cls.GapFlows["lease-uncovered"] {
		f := flowIdx[id]
		luRate[f.Budget.RateClass]++
		luPhase[f.Phase]++
		luGate[f.Gate]++
	}
	t.Logf("lease-uncovered by rateclass=%v phase=%v gate=%v", luRate, luPhase, luGate)
	// Builder-built distinct argv (all outcomes carrying argv,
	// incl lease/platform-held): collapse hisaab pure builder par.
	allArgv := map[string][]string{}
	manualReasons := map[string]int{}
	for _, out := range cls.Outcomes {
		if len(out.Argv) > 0 {
			k := strings.Join(out.Argv, "\x00")
			allArgv[k] = append(allArgv[k], out.FlowID)
		}
	}
	dg, df := 0, 0
	for _, ids := range allArgv {
		if len(ids) > 1 {
			dg++
			df += len(ids)
		}
	}
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			if f.Gate == tools.FlowGateManual {
				head := strings.Split(f.ManualReason, ":")[0]
				manualReasons[head]++
			}
		}
	}
	t.Logf("builder-built-with-argv distinct-argv=%d dup-groups=%d dup-flows=%d manual-reasons=%v missing=%v",
		len(allArgv), dg, df, manualReasons, cls.GapFlows["missing-input"])
	// Pinned audit numbers (distinct, deduped): seed shape,
	// executor-built collapse, builder-built collapse.
	if len(toolsSeen) != 152 || gateCount["auto"] != 274 ||
		gateCount[tools.FlowGateManual] != 38 || len(approveClass) != 12 ||
		platformFlows["wsl"] != 137 || platformFlows["either"] != 306 ||
		len(builderFlows) != 46 {
		t.Fatalf("seed shape drift: tools=%d gates=%v approveClasses=%d platform=%v builders=%d",
			len(toolsSeen), gateCount, len(approveClass), platformFlows, len(builderFlows))
	}
	if cls.Built != 159 || len(argvSeen) != 86 || dupGroups != 35 || dupFlows != 108 ||
		offlineBuilt != 40 || leaseBuilt != 120 || len(binaryMismatch) != 7 {
		t.Fatalf("executor-built drift: built=%d distinctArgv=%d dup=%d/%d offline=%d lease=%d binaryMismatch=%d",
			cls.Built, len(argvSeen), dupGroups, dupFlows, offlineBuilt, leaseBuilt, len(binaryMismatch))
	}
	if len(allArgv) != 166 || dg != 101 || df != 299 {
		t.Fatalf("builder collapse drift: distinctArgv=%d dupGroups=%d dupFlows=%d", len(allArgv), dg, df)
	}
	for _, e := range dupExamples {
		t.Logf("  dup argv: %s", e)
	}
}

// Safety gates: har gap named, kuch launch nahi hota.
func TestFlowExecSafetyGates(t *testing.T) {
	base := fullFlowExecTemplate()
	base.OutDir = t.TempDir()

	// Unknown flow.
	req := base
	req.FlowID = "nope.not-seeded"
	if out := ExecuteFlowExec(req); out.State != "gap" || out.GapKind != "unknown-flow" || out.Status.Ran {
		t.Fatalf("unknown: %+v", out)
	}

	// Manual never builds even with every approval confirmed.
	var manualID string
	for _, set := range tools.SeedFlowRegistry().Sets {
		for _, f := range set.Flows {
			if f.Gate == tools.FlowGateManual {
				manualID = f.ID
			}
		}
	}
	req = base
	req.FlowID = manualID
	req.Approvals = allApprovals()
	req.ApproveConfirmed = true
	req.AllowUnverified = true
	if out := ExecuteFlowExec(req); out.GapKind != "manual" || out.Argv != nil || out.Status.Ran {
		t.Fatalf("manual %s: %+v", manualID, out)
	}

	// Approve flow: no grant -> gap; grant without per-run
	// confirmation -> gap (never auto); wrong class -> gap;
	// exact class + confirmed -> dry-run-built.
	req = base
	req.FlowID = "nuclei.dast-fuzz"
	req.DryRun = true
	if out := PlanFlowExec(req); out.GapKind != "approve-required" {
		t.Fatalf("dast no grant: %+v", out)
	}
	req.Approvals = map[string]bool{"payloads": true}
	if out := PlanFlowExec(req); out.GapKind != "approve-required" ||
		!strings.Contains(out.Reason, "never auto-run") {
		t.Fatalf("dast grant-unconfirmed: %+v", out)
	}
	req.Approvals = map[string]bool{"exploit": true}
	req.ApproveConfirmed = true
	if out := PlanFlowExec(req); out.GapKind != "approve-required" {
		t.Fatalf("dast wrong class must not cross-grant: %+v", out)
	}
	req.Approvals = map[string]bool{"payloads": true}
	if out := PlanFlowExec(req); out.State != "dry-run-built" || !out.LeaseCovered {
		t.Fatalf("dast confirmed: %+v", out)
	}

	// Exploitation class (metasploit aux): confirmed exploit
	// approval still platform-gaps on linux (wsl wrapper argv),
	// and without confirmation it approve-gaps first.
	req = base
	req.FlowID = "metasploit.f3-aux-allowlist-check"
	req.DryRun = true
	req.Approvals = map[string]bool{"exploit": true}
	if out := PlanFlowExec(req); out.GapKind != "approve-required" {
		t.Fatalf("msf unconfirmed: %+v", out)
	}
	req.ApproveConfirmed = true
	if out := PlanFlowExec(req); out.GapKind != "platform" {
		t.Fatalf("msf linux wsl-wrapper: %+v", out)
	}

	// Scope fail-closed: nil scope, out-of-scope target.
	req = base
	req.FlowID = "httpx.live-fingerprint"
	req.DryRun = true
	req.Scope = nil
	req.Input.ScopeHosts = nil
	if out := PlanFlowExec(req); out.GapKind != "scope" {
		t.Fatalf("nil scope: %+v", out)
	}
	req = base
	req.FlowID = "httpx.live-fingerprint"
	req.DryRun = true
	req.Input.URL = "https://outside.invalid/"
	req.Input.BaseURL = "https://outside.invalid"
	req.Input.Target = "outside.invalid"
	req.Input.Host = "outside.invalid"
	if out := PlanFlowExec(req); out.GapKind != "scope" {
		t.Fatalf("oos target: %+v", out)
	}

	// Stdin: declared hosts list missing -> missing-input;
	// one OOS line blocks whole run.
	req = base
	req.FlowID = "dnsx.resolve-gate"
	req.DryRun = true
	req.Stdin = ""
	if out := PlanFlowExec(req); out.GapKind != "missing-input" ||
		!strings.Contains(out.Reason, "stdin:hosts") {
		t.Fatalf("stdin missing: %+v", out)
	}
	req.Stdin = "lab.example.test\noutside.invalid\n"
	if out := PlanFlowExec(req); out.GapKind != "scope" {
		t.Fatalf("stdin oos line: %+v", out)
	}
	req.Stdin = "lab.example.test\n"
	if out := PlanFlowExec(req); out.State != "dry-run-built" {
		t.Fatalf("stdin in-scope: %+v", out)
	}

	// Lease-uncovered network argv never launches.
	req = base
	req.FlowID = "gau.f1-apex-archive-sweep"
	req.AllowUnverified = true
	if out := ExecuteFlowExec(req); out.GapKind != "lease-uncovered" || out.Status.Ran {
		t.Fatalf("lease-uncovered: %+v", out)
	}

	// Platform: wsl tool on windows without WSL.
	req = base
	req.FlowID = "sqlmap.detect-benign"
	req.GOOS = "windows"
	req.WSLAvailable = false
	req.Approvals = allApprovals()
	req.ApproveConfirmed = true
	req.AllowUnverified = true
	req.DryRun = true
	if out := PlanFlowExec(req); out.GapKind != "platform" {
		t.Fatalf("windows no-wsl sqlmap: %+v", out)
	}
}

// Asal exec proof: offline gitleaks flow through the choke
// point on a staged temp dir (local only, no network).
func TestFlowExecOfflineRealRun(t *testing.T) {
	if _, ok := ResolveToolPath("gitleaks"); !ok {
		t.Skip("gitleaks not installed — offline exec proof needs the real binary (named skip, nothing faked)")
	}
	dir := t.TempDir()
	req := fullFlowExecTemplate()
	req.FlowID = "gitleaks.dir-scan"
	req.OutDir = dir
	req.Input.InputFile = dir
	req.Input.OutputFile = dir + "/out.json"
	req.Stdin = ""
	out := ExecuteFlowExec(req)
	if out.State != "ran" || !out.Status.Ran || !out.Offline {
		t.Fatalf("gitleaks offline exec: state=%s reason=%s status=%+v", out.State, out.Reason, out.Status)
	}
	if out.Binary != "gitleaks" || len(out.Argv) == 0 {
		t.Fatalf("argv/binary: %+v", out)
	}
}
