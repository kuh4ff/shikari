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
			AppsFile: "staged/technologies.json",
			// Successor lane1: {resolvers_file} split from
			// {input_file} (puredns/shuffledns -r); mirror
			// tools.fullFlowArgvInput.
			ResolversFile: "staged/resolvers.txt",
			// Lease next6 mirror: argv-visible bounded
			// comma lists (subzy/jsubfinder).
			HostsCSV:   "lab.example.test,api.lab.example.test",
			URLsCSV:    "https://lab.example.test/,https://lab.example.test/a",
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
// Lane L pin update (25 Dec 2026): purane pins (built 159,
// lease 204, flags 63) Lane A builders se pehle ke the --
// no-builder 38->0 aur missing-input drift dusri lanes ka hai,
// yahan absorb ho raha hai, chhupaya nahi. Lane L se pehle ka
// measured baseline (probe-before): all-approve built 192
// lease-uncovered 204, verified-only built 138
// flags-unverified 93, auto-only built 79. Lane L delta:
// lease 204->100, flags 93->13, built 192->296. Baki named:
// lease 100 (concurrency-only/DNS-bulk/sequential-no-pacing/
// local-no-host), flags 13 (nikto/grype/gosec/schemathesis/
// jwt_tool, wajah ALLRUN-LANE-L.md me).
// Successor Lane-2 pin update (25 Dec 2026): measured
// before (probe-before, parallel-lane drift ke saath:
// missing-input 8->14 shuffledns-side, lease 100->97):
// all-approve built 293 lease 97, verified-only built 281
// flags 13 lease 96, auto-only built 192 flags 7 lease 63.
// Lane-2 delta: lease -16 distinct (xsstrike pacing 2,
// wafw00f 2, graphql-cop 2, dnsrecon-crt 1, sdlookup 2,
// hakrevdns 2, gotator/mapcidr offline-seed 5), flags -7
// distinct (gosec 3, grype 3, schemathesis 1). After:
// all-approve built 309 lease 81, verified-only built 304
// flags 6 (nikto 4 + jwt_tool 2 named) lease 80, auto-only
// built 209 flags 1 lease 52. Approve 135 / manual 38
// har scenario me unchanged -- gate sacred proof.
// Parallel missing-input lane usi beech land hui: missing
// 14->8, unme se 3 supplied flows lease-uncovered nikle
// (lease 81->84, built 309->312).
// Next-lease lane (25 Dec): lease -2 distinct (graphw00f
// detect-only few-shot 1, xnlinkfinder f2 -rl crawl 1);
// jwt_tool f1 built-unverified -> secret-input gap (token
// never argv), f2 flags-verified lekin lease named; titus
// f2 --validate argv fix, lease named. All-approve built
// 312->313 lease 84->82 secret-input 1; verified-only flags
// 6->4 (nikto only) lease 83->82; auto built 211->213 lease
// 54->52 flags 1->0 secret-input 1. Approve 135 / manual 38
// har scenario me unchanged -- gate sacred proof.
// Lease next-tranche (25 Dec): lease -7 distinct (getJS
// single-page 2, cdncheck single-host passive 2, urlcrazy
// no-resolve list 1, testssl header single-check 1, subjack
// single-domain 1), sab auto gate. All-approve built
// 313->320 lease 82->75; auto 213->220 lease 52->45;
// windows no-wsl 240->245 lease 55->50 (2 cover WSL-side);
// wsl 313->320 lease 83->76. Approve 135 / manual 38 har
// scenario me unchanged -- gate sacred proof.
// Lease next3 (25 Dec): lease -3 distinct (subzy f2 verify
// single-target, jsubfinder f1 single-url, gowitness f2
// scan single), sab auto gate, teeno either-platform.
// All-approve built 320->323 lease 75->72; auto 220->223
// lease 45->42; windows no-wsl 245->248 lease 50->47;
// wsl 320->323 lease 76->73. Joomscan f2 component split
// title-sahi hai, lease named hi raha. Approve 135 /
// manual 38 har scenario me unchanged.
// Lease next4 (25 Dec): lease -17 distinct (bounded-stdin
// hakrawler 3 + jsleak 5 + gxss 3 + airixss 3 +
// hakip2host 2, bound derivation-enforced <=20 nominal
// sequential request; sslyze f3 --reneg variant 4-conn
// lab). All-approve built 323->340 lease 72->55; auto
// 223->234 lease 42->31 (11 auto cover, gxss/airixss 6
// approve:payloads); windows no-wsl 248->264 lease
// 47->31; wsl 323->340 lease 73->56. Approve 135 /
// manual 38 har scenario me unchanged.
// Lease next5 (26 Dec): lease -6 distinct (zaproxy 5
// ratelimit config, gowitness f1 bounded-stdin).
// All-approve built 340->346 lease 55->49; auto
// 234->235 lease 31->30 (zaproxy auto flows exploit-
// choke par approve-required hi, sirf gowitness auto
// cover); windows no-wsl 264->265 lease 31->30
// (zaproxy WSL-side); wsl 340->346 lease 56->50.
// Approve 135 / manual 38 unchanged.
// Lease next6 (26 Dec): lease -2 distinct (subzy f1
// comma-host-list, jsubfinder f2 comma-URL-list, bound
// 20 derivation-enforced, lab 1 request/item). All-approve
// built 346->348 lease 49->47; auto 235->237 lease 30->28;
// windows no-wsl 265->267 lease 30->28; wsl 346->348
// lease 50->48. Approve 135 / manual 38 unchanged.
// Lease next7 (26 Dec): lease -4 distinct (shuffledns f1
// stdin resolve, subjack f1 native stdin, SubOver f1/f2
// /dev/stdin bounded stdin, nominal bound <=20 derivation
// me). All-approve built 348->352 lease 47->43; auto
// 237->241 lease 28->24; windows no-wsl 267->271 lease
// 28->24; wsl 348->352 lease 48->44. Approve 135 /
// manual 38 unchanged.
// Hunt-next7 merge (26 Dec): interactsh-client 3 flows
// (dns-only/f3/token-watch) ab target ko OAST server
// stamp nahi karte — bina operator OAST named
// missing-input. Har scenario built -3, missing +3;
// lease 43/24/44, approve 135, manual 38 unchanged.
// Next9 (26 Dec): shuffledns f2/f3 bounded stdin
// wordlist (curated <=10, -w /dev/stdin, -t/-wt 1)
// lease cover -- lease 43->41 distinct, auto
// 24->23 (f3 auto, f2 approve:bruteforce waisa hi),
// windows no-wsl 24->22, wsl 44->42. Approve 135 /
// manual 38 unchanged -- gate sacred proof.
// NEXT35 (27 Dec): cewl.f1 offline-jhooth fix -- live
// spider ab phase discover + offline:false hai, isliye
// executor me offline-built ginne ke bajaye lease-
// uncovered named hai (spider graph unbounded, lease
// proof nahi). Har linux/wsl scenario built -1,
// lease-uncovered +1 (all-approve linux 40->41 sach,
// fake se ghata nahi); windows no-wsl waisa hi (cewl
// wsl platform gap pehle se tha). Approve 135 / manual
// 38 unchanged -- gate sacred proof.
// NEXT117 (28 Dec): sigsubs f2 -sE exact passive shape
// + subjs f1 bounded-stdin extraction variant cover
// (lab/help proof core/tool_budget_next117.go), lease
// 47->45 all-approve, auto 29->27; massdns + subjs f2
// honest named. Approve 136/manual 37 unchanged.
// NEXT37 (27 Dec): subjs f1/f2 + paramspider f1/f2
// offline-jhooth fix -- live fetch/archive query ab
// offline:false, lease-uncovered named (41->45 sach,
// fake se ghata nahi). Linux/wsl built -4, lease +4;
// auto built 238->234 lease 24->28. Approve 135 /
// manual 38 unchanged -- gate sacred proof.
// NEXT147 (30 Dec): lease AK4 chaaron proof-band
// (dnsrecon f1/f2 counting, jwt_tool f2 -rt 60, subjs f2
// bounded-stdin builder sach) -- all-approve lease
// 45->41 (= HF 41), built 347->351; auto 27->25 built
// 234->236 (dnsrecon f2 + subjs f2 auto); windows
// no-wsl lease 25->23 (dnsrecon WSL-side platform).
// Approve 136/manual 37 unchanged -- gate sacred proof.
func TestFlowExecClassifyCounts(t *testing.T) {
	scenarios := []struct {
		name  string
		mut   func(*FlowExecRequest)
		built int
		gaps  map[string]int
	}{
		{"auto-only linux", func(r *FlowExecRequest) {}, 236, map[string]int{"approve-required": 136, "lease-uncovered": 25, "manual": 37, "missing-input": 7, "no-builder": 1, "secret-input": 1}},
		{"all-approve confirmed linux allowUnverified", func(r *FlowExecRequest) {
			r.Approvals = allApprovals()
			r.ApproveConfirmed = true
			r.AllowUnverified = true
		}, 351, map[string]int{"lease-uncovered": 41, "manual": 37, "missing-input": 11, "no-builder": 1, "platform": 1, "secret-input": 1}},
		{"all-approve confirmed linux verified-only", func(r *FlowExecRequest) {
			r.Approvals = allApprovals()
			r.ApproveConfirmed = true
		}, 347, map[string]int{"flags-unverified": 5, "lease-uncovered": 40, "manual": 37, "missing-input": 11, "no-builder": 1, "platform": 1, "secret-input": 1}},
		{"all-approve NOT confirmed linux allowUnverified", func(r *FlowExecRequest) {
			r.Approvals = allApprovals()
			r.AllowUnverified = true
		}, 236, map[string]int{"approve-required": 136, "lease-uncovered": 25, "manual": 37, "missing-input": 7, "no-builder": 1, "secret-input": 1}},
		{"all-approve confirmed windows no-wsl allowUnverified", func(r *FlowExecRequest) {
			r.Approvals = allApprovals()
			r.ApproveConfirmed = true
			r.AllowUnverified = true
			r.GOOS = "windows"
		}, 269, map[string]int{"lease-uncovered": 23, "manual": 37, "missing-input": 4, "platform": 109, "secret-input": 1}},
		{"all-approve confirmed windows wsl allowUnverified", func(r *FlowExecRequest) {
			r.Approvals = allApprovals()
			r.ApproveConfirmed = true
			r.AllowUnverified = true
			r.GOOS = "windows"
			r.WSLAvailable = true
		}, 351, map[string]int{"lease-uncovered": 42, "manual": 37, "missing-input": 11, "no-builder": 1, "secret-input": 1}},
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
		gateCount[tools.FlowGateManual] != 37 || len(approveClass) != 12 ||
		platformFlows["wsl"] != 137 || platformFlows["either"] != 306 ||
		len(builderFlows) != 46 {
		t.Fatalf("seed shape drift: tools=%d gates=%v approveClasses=%d platform=%v builders=%d",
			len(toolsSeen), gateCount, len(approveClass), platformFlows, len(builderFlows))
	}
	// Lease next-tranche: built +7 lease-covered (getJS/
	// cdncheck dup pairs ab built: dup groups +2/flows +4;
	// urlcrazy/testssl/subjack variant splits distinct +3),
	// distinct argv 162->167, lease-covered 242->249.
	// Lease next3: built +3 (subzy verify/jsubfinder js/
	// gowitness single variant splits, dup groups same),
	// distinct argv 167->170, lease-covered 249->252.
	// Lease next4: built +17 (bounded-stdin dup argv
	// groups hakrawler/jsleak/gxss/airixss/hakip2host
	// ab built: dup 74/227->78/240; sslyze reneg split
	// distinct +1), distinct argv 170->178,
	// lease-covered 252->269.
	// Lease next5: built +6 (zaproxy 5 ek hi argv dup
	// group +1/+5, gowitness stdin argv distinct +1),
	// distinct argv 178->180, lease-covered 269->275.
	// Lease next6: built +2 (subzy comma-list +
	// jsubfinder comma-URL-list, dono distinct argv,
	// dup same), distinct argv 180->182,
	// lease-covered 275->277.
	// Lease next7: built +4 (SubOver dup pair +1 group/
	// +2 flows, subjack stdin + shuffledns stdin distinct
	// +2), distinct argv 182->185, dup 79/245->80/247,
	// lease-covered 277->281.
	// Hunt-next7 merge: interactsh 3 flows (ek hi argv
	// dup group) missing-input named — built 352->349,
	// distinct argv 185->184, dup 80/247->79/244,
	// lease-covered 281->278. Lease-uncovered 43 wahi.
	// Next10: dnsrecon brt bounded-stdin built +1 distinct
	// argv, lease-covered +1, lease-uncovered 41->40.
	// NEXT21 ffuf -noninteractive: one argv split from its
	// dup group (distinct 186->187, dup flows 246->245).
	// NEXT35 cewl.f1 offline-jhooth fix: built 352->351,
	// distinct argv 187->186, offline-built 72->71,
	// lease-covered 281 waisa hi (cewl lease-uncovered
	// named, cover daava nahi).
	// NEXT37 subjs/paramspider offline-jhooth: built
	// 351->347, distinct 186->184, dup 80/245->78/241,
	// offline-built 71->67, lease-covered 281 waisa.
	// NEXT39 openssl.f3 offline-jhooth: built 347->346
	// (no-builder named gap +1, lease-uncovered 45 waisa),
	// dup 78/241->78/240, offline-built 67->66,
	// lease-covered 281->280 (jhootha cover hata),
	// binaryMismatch 13->14 (testssl.sh title-sach).
	// NEXT114 getJS complete + ferox depth/resume distinct
	// argv: distinct 184->187, dup 78/240->76/235.
	// NEXT117: sigsubs f2 + subjs f1 built (distinct
	// argv +2, lease-covered +2, dup waisa hi).
	// NEXT116 P2: assetfinder/sigsubs/subEX/urlfinder
	// variant argv distinct +3, dup -3/-7; sigsubs f2
	// -sE lease derivation absent named (built -1,
	// lease-uncovered 45->47 massdns conversion ke saath,
	// manual 38->37, approve-required 135->136).
	// NEXT147 AK4: built 347->351, distinct argv 192->195,
	// dup 73/228->74/230, lease-covered 281->285.
	if cls.Built != 351 || len(argvSeen) != 195 || dupGroups != 74 || dupFlows != 230 ||
		offlineBuilt != 66 || leaseBuilt != 285 || len(binaryMismatch) != 14 {
		t.Fatalf("executor-built drift: built=%d distinctArgv=%d dup=%d/%d offline=%d lease=%d binaryMismatch=%d",
			cls.Built, len(argvSeen), dupGroups, dupFlows, offlineBuilt, leaseBuilt, len(binaryMismatch))
	}
	// Builder distinct +7 title-variant splits (urlcrazy/
	// testssl/subjack/shuffledns/crlfuzz +1 each, hakrawler
	// +2), dup groups 98->94. Lease next3 +4 splits
	// (subzy/jsubfinder/gowitness/joomscan), dup 94->91.
	// Lease next4 +1 split (sslyze renegotiation),
	// builder distinct 212->213, dup flows 275->274.
	// Hunt-next7 merge: interactsh argv ab banta hi nahi
	// (bina OAST missing-input) — builder distinct
	// 213->212, dup 91/274->90/271.
	if len(allArgv) != 221 || dg != 85 || df != 257 { // NEXT147 jwt argv -rt dup merge + subjs live variant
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

	// Lease-uncovered network argv never launches. (Lane L:
	// gau passive-lease covered; lease next4: gxss bounded-
	// stdin covered -- nextr4y JS-asset count target-
	// dependent named lease-uncovered hai, wahi example.)
	req = base
	req.FlowID = "nextr4y.f1-next-js-manifest-route"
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
