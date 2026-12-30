package tools

// NEXT36 tools applicability: generic-only 24 ek-ek dobara
// audit -- specific move 0 sach (128/152, generic-only 24
// exact, title-guess/census-gaming 0, external ran 28/152
// fake se nahi badhaya). Chaar fail-open parity fix mile
// jo count nahi badhate:
//  1. Gate typo: "approve" (bina class) / "auto-typo" / ""
//     ledger aur bridge dono me chupke se auto ban jata
//     tha -- approve typo matlab bina approval run.
//     Validator JSON load par reject karta hai, par seed
//     registry code se banta hai. Dono side fail-closed.
//  2. Auth typo: bridge me koi session ExtraGate hi nahi
//     lagta tha (sessionless), ledger blocked tha.
//  3. Blank precondition entry bridge dedup me gir jata
//     tha -- Signals [""] scope.root par mint hota tha,
//     ledger signal-absent tha. Ab named invalid kind.
//  4. MinConfidence bina signal: ledger select, bridge
//     confidence kind par blocked. Dono fail-closed.
// Saath me 6 title-sach: findomain.f2/sigsubs.f2/
// subEX.f2/urlfinder.f2/waybackurls.f3/f4 ka argv+stdin+
// source f1 se exact identical hai (probe se verify),
// title ab wahi kehta hai; gate/count waisa hi, manual
// flip merge lane ka faisla named baki.

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext36CensusSach(t *testing.T) {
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
	// Seed me gate/auth/precondition sab valid hai: chaaro
	// fail-closed fix census par 0 asar (pin).
	for _, set := range SeedFlowRegistry().Sets {
		for _, f := range set.Flows {
			if f.Gate != FlowGateAuto && f.Gate != FlowGateManual &&
				!validApproveGate(f.Gate) {
				t.Errorf("%s gate=%q seed me invalid", f.ID, f.Gate)
			}
			switch f.Preconditions.Auth {
			case "", "none", "own-session", "own-account", "test-account":
			default:
				t.Errorf("%s auth=%q seed me invalid", f.ID, f.Preconditions.Auth)
			}
			for _, group := range [][]string{f.Preconditions.Signals,
				f.Preconditions.Tech, f.Preconditions.ParamClass,
				f.Preconditions.Keys, f.Preconditions.Inputs} {
				for _, e := range group {
					if strings.TrimSpace(e) == "" {
						t.Errorf("%s blank precondition entry seed me", f.ID)
					}
				}
			}
		}
	}
}

func next36LabRegistry(mut func(*ToolFlow)) *FlowRegistry {
	f := ToolFlow{
		ID: "labtool.f1-x", Title: "x", Phase: "discover",
		Gate: FlowGateAuto, ArgvBuilder: "recon.passiveUnion",
		Parser: "parseHostLines", Consumer: "asset-store",
		Preconditions: FlowPreconditions{Signals: []string{"scope.root"}},
		Budget:        FlowBudget{MaxRequests: 100, TimeoutS: 60},
		Evidence:      FlowEvidence{Control: "lab-control"},
	}
	if mut != nil {
		mut(&f)
	}
	return &FlowRegistry{Sets: []ToolFlowSet{
		{Tool: "labtool", Platform: "either", Flows: []ToolFlow{f}}}}
}

func TestNext36GateTypoFailClosed(t *testing.T) {
	sig := FlowSignals{"scope.root": 0.9}
	for _, gate := range []string{"approve", "approve:", "auto-typo",
		"", "approve:Pay Loads", "manual-typo"} {
		reg := next36LabRegistry(func(f *ToolFlow) { f.Gate = gate })
		d := SelectFlows(reg, sig, SelectOptions{
			Approvals: map[string]bool{"payloads": true}})[0]
		if d.Selected || d.Reason != "skipped:gate-invalid:"+gate {
			t.Errorf("gate=%q ledger = %+v, want gate-invalid blocked", gate, d)
		}
		bridge, _ := BridgeVariants(reg, nil)
		if len(bridge) != 1 || bridge[0].Gate != "" ||
			strings.Join(bridge[0].ExtraGates, ",") != "gate:invalid:"+gate {
			t.Errorf("gate=%q bridge Gate=%q Extra=%v, want ungranted gate:invalid",
				gate, bridge[0].Gate, bridge[0].ExtraGates)
		}
	}
	// Sach gate waisa hi: auto selected, approve bina
	// approval blocked, approval ke saath selected.
	d := SelectFlows(next36LabRegistry(nil), sig, SelectOptions{})[0]
	if !d.Selected {
		t.Errorf("auto gate selected nahi: %+v", d)
	}
	reg := next36LabRegistry(func(f *ToolFlow) { f.Gate = "approve:payloads" })
	d = SelectFlows(reg, sig, SelectOptions{})[0]
	if d.Selected || d.Reason != "skipped:approve-required:payloads" {
		t.Errorf("approve bina approval = %+v, want approve-required", d)
	}
	d = SelectFlows(reg, sig, SelectOptions{
		Approvals: map[string]bool{"payloads": true}})[0]
	if !d.Selected {
		t.Errorf("approve approval ke saath selected nahi: %+v", d)
	}
	bridge, _ := BridgeVariants(reg, nil)
	if bridge[0].Gate != "approve:payloads" || len(bridge[0].ExtraGates) != 0 {
		t.Errorf("approve bridge Gate=%q Extra=%v, want verbatim",
			bridge[0].Gate, bridge[0].ExtraGates)
	}
}

func TestNext36AuthTypoBridgeFailClosed(t *testing.T) {
	reg := next36LabRegistry(func(f *ToolFlow) {
		f.Preconditions.Auth = "own-sessoin" // typo
	})
	// Ledger pehle se blocked tha (NEXT35), bridge ab bhi
	// sessionless nahi: ungranted session ExtraGate.
	d := SelectFlows(reg, FlowSignals{"scope.root": 0.9,
		"session.own": 0.9}, SelectOptions{})[0]
	if d.Selected || d.Reason != "blocked:no-session:own-sessoin" {
		t.Errorf("auth typo ledger = %+v, want blocked:no-session:own-sessoin", d)
	}
	bridge, _ := BridgeVariants(reg, nil)
	if strings.Join(bridge[0].ExtraGates, ",") != "session:own-sessoin" {
		t.Errorf("auth typo bridge Extra=%v, want [session:own-sessoin]",
			bridge[0].ExtraGates)
	}
	// Sach auth waisa hi: own-session -> session:own,
	// own-account -> session:own-account, none -> koi gate nahi.
	for auth, want := range map[string]string{
		"own-session": "session:own", "own-account": "session:own-account",
		"test-account": "session:test-account", "none": "", "": "",
	} {
		r := next36LabRegistry(func(f *ToolFlow) { f.Preconditions.Auth = auth })
		b, _ := BridgeVariants(r, nil)
		if got := strings.Join(b[0].ExtraGates, ","); got != want {
			t.Errorf("auth=%q bridge Extra=%q, want %q", auth, got, want)
		}
	}
}

func TestNext36BlankPreconditionFailClosed(t *testing.T) {
	// Signals [""] : ledger signal-absent, bridge invalid
	// kind -- scope.root fallback mint nahi.
	reg := next36LabRegistry(func(f *ToolFlow) {
		f.Preconditions.Signals = []string{""}
	})
	d := SelectFlows(reg, FlowSignals{"scope.root": 0.9, "": 0.9},
		SelectOptions{})[0]
	if d.Selected || d.Reason != "skipped:signal-absent:" {
		t.Errorf("blank signal ledger = %+v, want signal-absent", d)
	}
	bridge, _ := BridgeVariants(reg, nil)
	if strings.Join(bridge[0].RequireKinds, ",") != "invalid:empty-precondition" ||
		strings.Join(bridge[0].TriggerKinds, ",") != "invalid:empty-precondition" {
		t.Errorf("blank signal bridge Require=%v Trigger=%v, want invalid kind",
			bridge[0].RequireKinds, bridge[0].TriggerKinds)
	}
	gaps := BridgeSignalGaps(bridge, map[string]bool{"scope.root": true})
	if len(gaps["invalid:empty-precondition"]) != 1 {
		t.Errorf("blank signal gap named nahi: %v", gaps)
	}
	// Baaki group blank bhi dono side blocked.
	for name, mut := range map[string]func(*ToolFlow){
		"tech":  func(f *ToolFlow) { f.Preconditions.Tech = []string{" "} },
		"param": func(f *ToolFlow) { f.Preconditions.ParamClass = []string{""} },
		"key":   func(f *ToolFlow) { f.Preconditions.Keys = []string{""} },
		"input": func(f *ToolFlow) { f.Preconditions.Inputs = []string{""} },
	} {
		r := next36LabRegistry(mut)
		d = SelectFlows(r, FlowSignals{"scope.root": 0.9, "tech: ": 0.9,
			"endpoint.param:": 0.9, "key:": 0.9, "input:": 0.9},
			SelectOptions{})[0]
		if d.Selected {
			t.Errorf("blank %s ledger selected: %+v", name, d)
		}
		b, _ := BridgeVariants(r, nil)
		if !strings.Contains(strings.Join(b[0].RequireKinds, ","),
			"invalid:empty-precondition") {
			t.Errorf("blank %s bridge Require=%v, want invalid kind",
				name, b[0].RequireKinds)
		}
	}
}

func TestNext36MinConfidenceNoSignalFailClosed(t *testing.T) {
	reg := next36LabRegistry(func(f *ToolFlow) {
		f.Preconditions.Signals = nil
		f.Preconditions.Tech = []string{"wordpress"}
		f.Preconditions.MinConfidence = 0.8
	})
	d := SelectFlows(reg, FlowSignals{"tech:wordpress": 0.9},
		SelectOptions{})[0]
	if d.Selected ||
		d.Reason != "skipped:signal-low-confidence:none-declared" {
		t.Errorf("minconf bina signal ledger = %+v, want none-declared blocked", d)
	}
	bridge, _ := BridgeVariants(reg, nil)
	if !strings.Contains(strings.Join(bridge[0].RequireKinds, ","),
		"confidence>=0.80") {
		t.Errorf("minconf bridge Require=%v, want confidence kind",
			bridge[0].RequireKinds)
	}
	// Signal ke saath sach waisa hi (NEXT35 pin barkarar).
	reg2 := next36LabRegistry(func(f *ToolFlow) {
		f.Preconditions.MinConfidence = 0.8
	})
	d = SelectFlows(reg2, FlowSignals{"scope.root": 0.9},
		SelectOptions{})[0]
	if !d.Selected {
		t.Errorf("minconf signal ke saath selected nahi: %+v", d)
	}
}

func TestNext36TitleSachDuplicateArgv(t *testing.T) {
	reg := SeedFlowRegistry()
	cases := map[string]string{
		"findomain.f2-monitoring-diff-mode-on":  "diff producer absent",
		"sigsubs.f2-exclude-slow-sources-when":  "-sE chaos,github variant argv",
		"subEX.f2-engine-targeted-when-one":     "engine flag help me absent",
		"urlfinder.f2-source-targeted-when-one": "-s commoncrawl,alienvault",
		"waybackurls.f3-dated":                  "date argv absent",
		"waybackurls.f4-versions":               "version argv absent",
	}
	for id, want := range cases {
		_, f := flowByID(t, reg, id)
		if !strings.Contains(f.Title, want) {
			t.Errorf("%s title=%q, want %q sach", id, f.Title, want)
		}
		if f.Gate != FlowGateAuto {
			t.Errorf("%s gate=%q, want auto waisa hi (flip merge lane)",
				id, f.Gate)
		}
	}
	// NEXT116 ke baad duplicate argv saboot sirf findomain/
	// wayback baki hai: unka argv+stdin f1
	// se exact identical (probe wala input).
	pairs := [][2]string{
		{"findomain.f1-passive-multi-source-enum", "findomain.f2-monitoring-diff-mode-on"},
		{"waybackurls.f1-apex-sweep", "waybackurls.f3-dated"},
		{"waybackurls.f1-apex-sweep", "waybackurls.f4-versions"},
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
