package tools

// NEXT37 tools applicability + fail-open parity (27 Dec
// 2026, VM lab only): generic-only 24 ek-ek dobara audit --
// specific move 0 sach (128/152, generic-only 24 exact,
// title-guess/census-gaming 0, external ran 28/152 fake se
// nahi badhaya). Fix classes jo count nahi badhate:
//  1. subjs f1/f2 + paramspider f1/f2 offline-jhooth
//     (cewl NEXT35 wali class): live-host fetch / archive
//     provider query offline=true tha, scope check + lease
//     derivation skip hota tha. OfflineBudget 82 -> 78.
//  2. Execution-side gate typo: NEXT36 ledger+bridge band
//     tha, par BuildFlowArgv/ValidateFlowArgv/
//     DangerousFlowArgvCheck me gate typo auto ban jata tha
//     (nuclei intrusive-etags / trufflehog verification
//     tak khul jata tha). Teeno fail-closed.
//  3. Approve-contract: unbounded / control-bina approve
//     flow validator ke baad bhi runtime me select/mint/
//     build ho jata tha. Ledger+bridge+argv fail-closed.
//  4. Confidence invalid: NaN threshold/signal confidence
//     fail-open tha. Ledger+bridge+validator fail-closed.
//  5. Bridge census/accounting sach: NoSignal jhootha 0,
//     AuthGated gate-invalid gin leta tha, manual task
//     card MaxTargets se cap ho jata tha, verify auth/
//     contract/invalid-gate shape check nahi karta tha.
//  6. Loader trailing data chupke se ignore hota tha.
// Saath me 2 title-sach: feroxbuster.f2 (generic-only 24
// ke dup-argv group ka bacha hua) + paramspider.f2.

import (
	"math"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext37CensusSach(t *testing.T) {
	generic := map[string]bool{"host.live": true, "scope.root": true,
		"host.resolved": true, "host.candidate": true,
		"endpoint.selected": true, "url.corpus": true, "port.open": true}
	seedRow := regexp.MustCompile(`\.(f\d|fb\d)-`)
	rows, toolsSeen := 0, map[string]bool{}
	specific := map[string]bool{}
	for _, set := range SeedFlowRegistry().Sets {
		for _, f := range set.Flows {
			if !seedRow.MatchString(f.ID) {
				continue
			}
			rows++
			toolsSeen[set.Tool] = true
			for _, sig := range f.Preconditions.Signals {
				if !generic[sig] {
					specific[set.Tool] = true
				}
			}
		}
	}
	if rows != 406 || len(toolsSeen) != 152 || len(specific) != 145 {
		t.Fatalf("rows=%d tools=%d specific=%d, want 406/152/145 (move 0 sach)",
			rows, len(toolsSeen), len(specific))
	}
	var genericOnly []string
	for tool := range toolsSeen {
		if !specific[tool] {
			genericOnly = append(genericOnly, tool)
		}
	}
	sort.Strings(genericOnly)
	want := []string{"pdtm",
		"traceroute", "unew",
		"urlcrazy", "uro", "wget",
		"whois"}
	if strings.Join(genericOnly, ",") != strings.Join(want, ",") {
		t.Fatalf("generic-only=%v, want exact %v", genericOnly, want)
	}
	// Seed contract sach pin: approve-contract gap 0,
	// MinConfidence sab valid, phase/offline mismatch ab
	// 14 (gotator/jsluice/mapcidr local-file offline sach
	// + manual pcap; subjs/paramspider ke 4 nikal gaye).
	mismatch := 0
	for _, set := range SeedFlowRegistry().Sets {
		for _, f := range set.Flows {
			if gap := approveContractGap(f); gap != "" {
				t.Errorf("%s approve-contract gap %q seed me", f.ID, gap)
			}
			if !validConfidence(f.Preconditions.MinConfidence) {
				t.Errorf("%s MinConfidence %v seed me invalid", f.ID, f.Preconditions.MinConfidence)
			}
			if (f.Phase == "offline") != f.Budget.Offline {
				mismatch++
			}
		}
	}
	if mismatch != 14 {
		t.Fatalf("phase/offline mismatch=%d, want 14 (18-4 offline-jhooth fix)", mismatch)
	}
	if c := CensusSeededFlows(); c.OfflineBudget != 78 {
		t.Fatalf("OfflineBudget=%d, want 78 (82-4)", c.OfflineBudget)
	}
}

func TestNext37OfflineJhoothSubjsParamspider(t *testing.T) {
	reg := SeedFlowRegistry()
	for _, id := range []string{
		"subjs.f1-js-url-extraction-from", "subjs.f2-live-check-js-urls",
		"paramspider.f1-auto-domain", "paramspider.f2-auto-list",
	} {
		tool, f := flowByID(t, reg, id)
		if f.Phase != "discover" || f.Budget.Offline {
			t.Errorf("%s phase=%s offline=%v, want discover/false (live fetch/archive query)",
				id, f.Phase, f.Budget.Offline)
		}
		if f.Gate != FlowGateAuto {
			t.Errorf("%s gate=%q, want auto waisa hi", id, f.Gate)
		}
		// Bina scope hosts argv scope-gap par rukta hai
		// (pehle offline hone se scope check skip tha).
		in := fullFlowArgvInput()
		in.ScopeHosts = nil
		if _, err := BuildFlowArgv(tool, f, in); err == nil ||
			!strings.Contains(err.Error(), "scope") {
			t.Errorf("%s bina scope argv err=%v, want scope gap", id, err)
		}
		// Scope ke saath argv banta hai, budget rate leta
		// hai (lease derivation ab offline nahi kehta).
		res, err := BuildFlowArgv(tool, f, fullFlowArgvInput())
		if err != nil {
			t.Fatalf("%s argv gap: %v", id, err)
		}
		if res.Budget.Offline || res.Budget.RatePerSec <= 0 {
			t.Errorf("%s budget offline=%v rate=%d, want live rate derivation",
				id, res.Budget.Offline, res.Budget.RatePerSec)
		}
	}
	// Local-file offline sach barkarar: gotator/jsluice/
	// mapcidr staged-file argv hai, offline=true sahi hai.
	for _, id := range []string{
		"gotator.f1-permutation-with-depth-numbers",
		"jsluice.f1-urls-mode", "mapcidr.f1-cidr-ip-expansion-capped",
	} {
		_, f := flowByID(t, reg, id)
		if !f.Budget.Offline {
			t.Errorf("%s offline=false ho gaya, want local-file offline sach", id)
		}
	}
}

func TestNext37GateTypoExecutionParity(t *testing.T) {
	reg := SeedFlowRegistry()
	approvals := map[string]bool{"payloads": true, "Pay Loads": true}
	for _, gate := range []string{"approve", "approve:", "auto-typo",
		"", "approve:Pay Loads", "manual-typo", "Auto"} {
		// nuclei.shard: gate typo pehle argv build kar deta
		// tha aur Gate!=auto hone se intrusive-etags
		// exclusion bhi gir jata tha.
		tool, f := flowByID(t, reg, "nuclei.tech-shard")
		f.Gate = gate
		in := fullFlowArgvInput()
		in.Approvals = approvals
		if _, err := BuildFlowArgv(tool, f, in); err == nil ||
			!strings.Contains(err.Error(), "gate-invalid") {
			t.Errorf("gate=%q nuclei BuildFlowArgv err=%v, want gate-invalid", gate, err)
		}
		b := DeriveFlowBudget(f, 5, 10, 100)
		if err := ValidateFlowArgv(tool, f,
			[]string{"nuclei", "-t", "templates/tech.yaml"}, b,
			approvals, []string{"example.test"}); err == nil ||
			!strings.Contains(err.Error(), "gate-invalid") {
			t.Errorf("gate=%q ValidateFlowArgv err=%v, want gate-invalid", gate, err)
		}
		if err := DangerousFlowArgvCheck(tool, f,
			[]string{"nuclei", "-t", "templates/tech.yaml"},
			approvals); err == nil ||
			!strings.Contains(err.Error(), "gate-invalid") {
			t.Errorf("gate=%q DangerousFlowArgvCheck err=%v, want gate-invalid", gate, err)
		}
		// trufflehog.scan: gate typo pehle --no-verification
		// gira kar live verification khol deta tha.
		ttool, tf := flowByID(t, reg, "trufflehog.no-verify-scan")
		tf.Gate = gate
		if _, err := BuildFlowArgv(ttool, tf, in); err == nil ||
			!strings.Contains(err.Error(), "gate-invalid") {
			t.Errorf("gate=%q trufflehog BuildFlowArgv err=%v, want gate-invalid", gate, err)
		}
	}
	// Sach gate waisa hi: nuclei auto etags exclusion ke
	// saath, trufflehog auto --no-verification ke saath.
	tool, f := flowByID(t, reg, "nuclei.tech-shard")
	res, err := BuildFlowArgv(tool, f, fullFlowArgvInput())
	if err != nil || !strings.Contains(strings.Join(res.Argv, " "), "-etags") {
		t.Errorf("nuclei auto argv=%v err=%v, want etags exclusion", res, err)
	}
	ttool, tf := flowByID(t, reg, "trufflehog.no-verify-scan")
	res, err = BuildFlowArgv(ttool, tf, fullFlowArgvInput())
	if err != nil || !strings.Contains(strings.Join(res.Argv, " "), "--no-verification") {
		t.Errorf("trufflehog auto argv=%v err=%v, want --no-verification", res, err)
	}
}

func TestNext37ApproveContractFailClosed(t *testing.T) {
	sig := FlowSignals{"scope.root": 0.9}
	approved := SelectOptions{Approvals: map[string]bool{"payloads": true}}
	cases := map[string]func(*ToolFlow){
		"unbounded": func(f *ToolFlow) {
			f.Gate = "approve:payloads"
			f.Budget.MaxRequests = 0
			f.Budget.Offline = false
		},
		"no-control": func(f *ToolFlow) {
			f.Gate = "approve:payloads"
			f.Evidence.Control = "  "
		},
	}
	for want, mut := range cases {
		reg := next36LabRegistry(mut)
		d := SelectFlows(reg, sig, approved)[0]
		if d.Selected || d.Reason != "skipped:approve-contract:"+want {
			t.Errorf("%s ledger approval ke saath = %+v, want approve-contract blocked", want, d)
		}
		bridge, _ := BridgeVariants(reg, nil)
		if bridge[0].Gate != "approve:payloads" ||
			!containsString(bridge[0].ExtraGates, "approve-contract:"+want) {
			t.Errorf("%s bridge Gate=%q Extra=%v, want ungranted approve-contract",
				want, bridge[0].Gate, bridge[0].ExtraGates)
		}
		if err := VerifyBridgeAccounting(reg, nil, bridge); err != nil {
			t.Errorf("%s verify bridge shape err=%v, want pass", want, err)
		}
		_, f := flowByID(t, reg, "labtool.f1-x")
		in := fullFlowArgvInput()
		in.Approvals = map[string]bool{"payloads": true}
		if _, err := BuildFlowArgv("labtool", f, in); err == nil ||
			!strings.Contains(err.Error(), "approve-contract") {
			t.Errorf("%s BuildFlowArgv approval ke saath err=%v, want approve-contract", want, err)
		}
		if err := DangerousFlowArgvCheck("labtool", f,
			[]string{"labtool"}, in.Approvals); err == nil ||
			!strings.Contains(err.Error(), "approve-contract") {
			t.Errorf("%s DangerousFlowArgvCheck err=%v, want approve-contract", want, err)
		}
	}
	// Sach approve contract waisa hi: bounded+control
	// approval ke saath selected, offline approve bhi
	// (MaxRequests 0 + Offline + control validator-sach).
	reg := next36LabRegistry(func(f *ToolFlow) { f.Gate = "approve:payloads" })
	if d := SelectFlows(reg, sig, approved)[0]; !d.Selected {
		t.Errorf("bounded+control approve selected nahi: %+v", d)
	}
	reg = next36LabRegistry(func(f *ToolFlow) {
		f.Gate = "approve:payloads"
		f.Budget.MaxRequests = 0
		f.Budget.Offline = true
	})
	if d := SelectFlows(reg, sig, approved)[0]; !d.Selected {
		t.Errorf("offline+control approve selected nahi: %+v", d)
	}
}

func TestNext37ConfidenceInvalidFailClosed(t *testing.T) {
	for _, minConf := range []float64{math.NaN(), -0.5, 1.5,
		math.Inf(1)} {
		reg := next36LabRegistry(func(f *ToolFlow) {
			f.Preconditions.MinConfidence = minConf
		})
		d := SelectFlows(reg, FlowSignals{"scope.root": 0.9},
			SelectOptions{})[0]
		if d.Selected ||
			d.Reason != "skipped:signal-low-confidence:invalid-threshold" {
			t.Errorf("MinConfidence=%v ledger = %+v, want invalid-threshold", minConf, d)
		}
		bridge, _ := BridgeVariants(reg, nil)
		if !containsString(bridge[0].RequireKinds, "invalid:min-confidence") {
			t.Errorf("MinConfidence=%v bridge Require=%v, want invalid kind",
				minConf, bridge[0].RequireKinds)
		}
		gaps := BridgeSignalGaps(bridge, map[string]bool{"scope.root": true})
		if len(gaps["invalid:min-confidence"]) != 1 {
			t.Errorf("MinConfidence=%v gap named nahi: %v", minConf, gaps)
		}
		if err := ValidateFlowRegistry(reg, nil); err == nil {
			t.Errorf("MinConfidence=%v validator pass ho gaya, want reject", minConf)
		}
	}
	// Signal confidence invalid: threshold ke saath bhi,
	// bina threshold bhi (score inflate bhi band).
	for _, conf := range []float64{math.NaN(), 1.5, -0.1} {
		for _, minConf := range []float64{0, 0.8} {
			reg := next36LabRegistry(func(f *ToolFlow) {
				f.Preconditions.MinConfidence = minConf
			})
			d := SelectFlows(reg, FlowSignals{"scope.root": conf},
				SelectOptions{})[0]
			if d.Selected ||
				d.Reason != "skipped:signal-confidence-invalid:scope.root" {
				t.Errorf("conf=%v minConf=%v ledger = %+v, want confidence-invalid",
					conf, minConf, d)
			}
		}
	}
	// Sach confidence waisa hi.
	reg := next36LabRegistry(func(f *ToolFlow) {
		f.Preconditions.MinConfidence = 0.8
	})
	if d := SelectFlows(reg, FlowSignals{"scope.root": 0.9},
		SelectOptions{})[0]; !d.Selected {
		t.Errorf("sach confidence selected nahi: %+v", d)
	}
}

func TestNext37BridgeCensusVerifyHonesty(t *testing.T) {
	// NoSignal/AuthGated sach synthetic: no-signal flow 1,
	// auth flow AuthGated 1, gate-invalid AuthGated nahi.
	noSig := next36LabRegistry(func(f *ToolFlow) {
		f.Preconditions.Signals = nil
	})
	_, c := BridgeVariants(noSig, nil)
	if c.NoSignal != 1 || c.AuthGated != 0 {
		t.Errorf("no-signal census NoSignal=%d AuthGated=%d, want 1/0",
			c.NoSignal, c.AuthGated)
	}
	authReg := next36LabRegistry(func(f *ToolFlow) {
		f.Preconditions.Auth = "own-session"
	})
	bridge, c := BridgeVariants(authReg, nil)
	if c.AuthGated != 1 || c.NoSignal != 0 {
		t.Errorf("auth census AuthGated=%d NoSignal=%d, want 1/0",
			c.AuthGated, c.NoSignal)
	}
	// Verify: session gate gir jaye to accounting fail.
	bad := bridge
	bad[0].ExtraGates = nil
	if err := VerifyBridgeAccounting(authReg, nil, bad); err == nil ||
		!strings.Contains(err.Error(), "session gate") {
		t.Errorf("session gate gira verify err=%v, want session gate fail", err)
	}
	gateReg := next36LabRegistry(func(f *ToolFlow) { f.Gate = "approve" })
	bridge, c = BridgeVariants(gateReg, nil)
	if c.AuthGated != 0 {
		t.Errorf("gate-invalid AuthGated=%d, want 0 (auth nahi hai)", c.AuthGated)
	}
	if err := VerifyBridgeAccounting(gateReg, nil, bridge); err != nil {
		t.Errorf("invalid-gate bridge verify err=%v, want shape pass", err)
	}
	bad = bridge
	bad[0].ExtraGates = nil
	if err := VerifyBridgeAccounting(gateReg, nil, bad); err == nil {
		t.Error("gate:invalid ExtraGate gira verify pass ho gaya, want fail")
	}
	// Seed census sach: bridge-existing-nil me NoSignal 1
	// (subfinder.passive-union fallback), AuthGated 19
	// (session gate wale bridge flow, pehle wala number
	// ab sahi wajah se).
	_, c = BridgeVariants(SeedFlowRegistry(), nil)
	if c.NoSignal != 1 || c.AuthGated != 19 {
		t.Errorf("seed bridge census NoSignal=%d AuthGated=%d, want 1/19",
			c.NoSignal, c.AuthGated)
	}
	// Manual task card MaxTargets se cap nahi hota;
	// non-manual cap/default waisa hi.
	manualReg := next36LabRegistry(func(f *ToolFlow) {
		f.Gate = FlowGateManual
		f.ManualReason = "gui-interactive"
		f.Budget.MaxTargets = 3
	})
	bridge, _ = BridgeVariants(manualReg, nil)
	if bridge[0].MaxJobs != 0 {
		t.Errorf("manual MaxJobs=%d, want 0 uncapped task card", bridge[0].MaxJobs)
	}
	capReg := next36LabRegistry(func(f *ToolFlow) {
		f.Budget.MaxTargets = 3
	})
	bridge, _ = BridgeVariants(capReg, nil)
	if bridge[0].MaxJobs != 3 {
		t.Errorf("non-manual MaxJobs=%d, want declared 3", bridge[0].MaxJobs)
	}
}

func TestNext37LoaderTrailingData(t *testing.T) {
	doc := `{"sets":[{"tool":"nuclei","flows":[{"id":"nuclei.a","title":"a","phase":"hunt","gate":"auto","argv_builder":"nuclei.shard","parser":"parseNucleiJSONL","consumer":"evidence"}]}]}`
	if _, err := LoadFlowRegistryJSON([]byte(doc + " \n")); err != nil {
		t.Errorf("sach doc whitespace ke saath err=%v, want pass", err)
	}
	for _, trailing := range []string{" {}", " garbage", "\n" + doc} {
		if _, err := LoadFlowRegistryJSON([]byte(doc + trailing)); err == nil ||
			!strings.Contains(err.Error(), "trailing") {
			t.Errorf("trailing %q load err=%v, want trailing reject", trailing, err)
		}
	}
	dir := t.TempDir()
	setDoc := `{"tool":"nuclei","platform":"either","flows":[{"id":"nuclei.a","title":"a","phase":"hunt","gate":"auto","argv_builder":"nuclei.shard","parser":"parseNucleiJSONL","consumer":"evidence"}]} {}`
	if err := os.WriteFile(filepath.Join(dir, "nuclei.json"),
		[]byte(setDoc), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := LoadFlowRegistryDir(dir); err == nil ||
		!strings.Contains(err.Error(), "trailing") {
		t.Errorf("dir trailing load err=%v, want trailing reject", err)
	}
}

func TestNext37TitleSachDuplicateArgv(t *testing.T) {
	reg := SeedFlowRegistry()
	cases := map[string]struct{ title, gate string }{
		"feroxbuster.f2-depth-bounded-filter-calibrated": {
			"depth variant argv", "approve:payloads"},
		"paramspider.f2-auto-list": {
			"list argv absent", FlowGateAuto},
	}
	for id, want := range cases {
		_, f := flowByID(t, reg, id)
		if !strings.Contains(f.Title, want.title) {
			t.Errorf("%s title=%q, want %q sach", id, f.Title, want.title)
		}
		if f.Gate != want.gate {
			t.Errorf("%s gate=%q, want %q waisa hi", id, f.Gate, want.gate)
		}
	}
	// NEXT114: ferox f1/f2 depth variant se alag hai,
	// duplicate pair sirf paramspider bacha.
	pairs := [][2]string{
		{"paramspider.f1-auto-domain", "paramspider.f2-auto-list"},
	}
	for _, pair := range pairs {
		toolA, fa := flowByID(t, reg, pair[0])
		toolB, fb := flowByID(t, reg, pair[1])
		ra, err := BuildFlowArgv(toolA, fa, fullFlowArgvInput())
		if err != nil {
			t.Fatalf("%s argv gap: %v", pair[0], err)
		}
		rb, err := BuildFlowArgv(toolB, fb, fullFlowArgvInput())
		if err != nil {
			t.Fatalf("%s argv gap: %v", pair[1], err)
		}
		if strings.Join(ra.Argv, " ") != strings.Join(rb.Argv, " ") ||
			ra.StdinKind != rb.StdinKind {
			t.Errorf("%s vs %s argv/stdin alag: %v/%q vs %v/%q",
				pair[0], pair[1], ra.Argv, ra.StdinKind, rb.Argv, rb.StdinKind)
		}
	}
}
