package tools

// NEXT35 tools applicability: generic-only 24 ek-ek dobara
// audit -- specific move 0 sach (128/152, generic-only 24
// exact, title-guess/census-gaming 0, external ran 28/152
// fake se nahi badhaya). Teen correctness fix mile jo count
// nahi badhate:
//  1. cewl.f1 offline-jhooth: live spider phase offline +
//     offline:true tha, isliye BuildFlowArgv scope-host
//     fail-closed check skip karta tha aur budget rate/
//     host-lease deta hi nahi tha. Ab discover + online.
//  2. Auth parity: decideFlow har auth ko session.own par
//     select karta tha, bridge own-account/test-account ko
//     ungranted ExtraGate deta tha. Ab ledger bhi distinct
//     session.<auth> signal maangta hai, named blocked.
//  3. MinConfidence bridge: presence-only tha, decideFlow
//     low-confidence rokta tha par bridge job mint kar deta
//     tha. Ab RequireKinds me confidence>=<x>, producer 0
//     named fail-closed.
// Saath me assetfinder.f2/feroxbuster.f3 title-sach (argv
// variant absent hai, title ab wahi kehta hai; gate/count
// waisa hi, manual flip merge lane ka faisla named baki).

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext35CensusSach(t *testing.T) {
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
	// Seed me MinConfidence har flow par 0, auth sirf
	// own-session: dono parity fix census par 0 asar.
	for _, set := range SeedFlowRegistry().Sets {
		for _, f := range set.Flows {
			if f.Preconditions.MinConfidence != 0 {
				t.Errorf("%s MinConfidence=%v, want seed 0 pin",
					f.ID, f.Preconditions.MinConfidence)
			}
			if a := f.Preconditions.Auth; a != "" && a != "own-session" {
				t.Errorf("%s auth=%q, want seed own-session-only pin", f.ID, a)
			}
		}
	}
}

func TestNext35CewlLiveSpiderNotOffline(t *testing.T) {
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, "cewl.f1-target-derived-wordlist-from")
	if f.Phase != "discover" || f.Budget.Offline {
		t.Fatalf("cewl.f1 phase=%q offline=%v, want discover/false (live spider)",
			f.Phase, f.Budget.Offline)
	}
	if strings.Contains(f.Title, "offline") {
		t.Fatalf("cewl.f1 title ab bhi offline kehta hai: %q", f.Title)
	}
	if got := strings.Join(f.Preconditions.Signals, ","); got != "host.live,yield.thin" {
		t.Fatalf("cewl.f1 signals=%q, want host.live,yield.thin (NEXT116 thin-yield spider)", got)
	}
	// Budget ab rate/lease derivation leta hai, offline nahi.
	b := DeriveFlowBudget(f, 5, 10, 100)
	if b.Offline || b.RatePerSec <= 0 {
		t.Fatalf("cewl.f1 budget offline=%v rate=%d, want online rate>0",
			b.Offline, b.RatePerSec)
	}
	// Scope fail-closed ab lagta hai: bina scope hosts argv
	// nahi banta (pehle offline hone se ye check skip tha).
	in := fullFlowArgvInput()
	in.ScopeHosts = nil
	if _, err := BuildFlowArgv(tool, f, in); err == nil ||
		!strings.Contains(err.Error(), "scope") {
		t.Fatalf("cewl.f1 bina scope argv err=%v, want scope gap", err)
	}
	// Scope ke saath argv banta hai aur live base rakhta hai.
	res, err := BuildFlowArgv(tool, f, fullFlowArgvInput())
	if err != nil {
		t.Fatalf("cewl.f1 scope ke saath argv gap: %v", err)
	}
	if !strings.Contains(strings.Join(res.Argv, " "), "lab.example.test") {
		t.Fatalf("cewl.f1 argv=%v, want live base host", res.Argv)
	}
	// f2 auth sacred waisa hi: bina session blocked,
	// session ke saath selected.
	decide := func(signals FlowSignals) map[string]FlowDecision {
		out := map[string]FlowDecision{}
		for _, d := range SelectFlows(reg, signals, SelectOptions{}) {
			out[d.Flow.ID] = d
		}
		return out
	}
	d := decide(FlowSignals{"host.live": 0.9, "yield.thin": 0.9})
	if d["cewl.f2-depth-bounded-spider-wordlist"].Selected ||
		d["cewl.f2-depth-bounded-spider-wordlist"].Reason != "blocked:no-session" {
		t.Errorf("cewl.f2 bina session = %+v, want blocked:no-session",
			d["cewl.f2-depth-bounded-spider-wordlist"])
	}
	if !d["cewl.f1-target-derived-wordlist-from"].Selected {
		t.Errorf("cewl.f1 host.live+yield.thin par selected nahi: %+v",
			d["cewl.f1-target-derived-wordlist-from"])
	}
	d = decide(FlowSignals{"host.live": 0.9, "session.own": 0.9})
	if !d["cewl.f2-depth-bounded-spider-wordlist"].Selected {
		t.Errorf("cewl.f2 session ke saath selected nahi: %+v",
			d["cewl.f2-depth-bounded-spider-wordlist"])
	}
}

func TestNext35TitleSachArgvAbsent(t *testing.T) {
	reg := SeedFlowRegistry()
	_, af := flowByID(t, reg, "assetfinder.f2-related-roots-mode-only")
	if !strings.Contains(af.Title, "bina --subs-only variant argv") ||
		!strings.Contains(af.Title, "--subs-only") {
		t.Fatalf("assetfinder.f2 title=%q, want NEXT116 variant argv sach", af.Title)
	}
	if af.Gate != FlowGateAuto {
		t.Fatalf("assetfinder.f2 gate=%q, want auto waisa hi (flip merge lane)", af.Gate)
	}
	_, fx := flowByID(t, reg, "feroxbuster.f3-resume-state-file-long")
	// NEXT114: --resume-from help-verified, distinct argv sach.
	if !strings.Contains(fx.Title, "--resume-from") {
		t.Fatalf("feroxbuster.f3 title=%q, want resume-from sach", fx.Title)
	}
	if fx.Gate != "approve:payloads" {
		t.Fatalf("feroxbuster.f3 gate=%q, want approve:payloads sacred", fx.Gate)
	}
}

func TestNext35AuthParityDecideVsBridge(t *testing.T) {
	mk := func(auth string) *FlowRegistry {
		return &FlowRegistry{Sets: []ToolFlowSet{{Tool: "labtool", Flows: []ToolFlow{{
			ID: "labtool.f1-x", Title: "x", Phase: "discover", Gate: FlowGateAuto,
			ArgvBuilder: "recon.passiveUnion", Parser: "parseHostLines",
			Consumer:      "asset-store",
			Preconditions: FlowPreconditions{Signals: []string{"scope.root"}, Auth: auth},
		}}}}}
	}
	for _, auth := range []string{"own-account", "test-account"} {
		reg := mk(auth)
		// session.own akela ab select nahi karta (pehle karta
		// tha, bridge phir bhi blocked rehta tha).
		d := SelectFlows(reg, FlowSignals{"scope.root": 0.9, "session.own": 0.9},
			SelectOptions{})[0]
		if d.Selected || d.Reason != "blocked:no-session:"+auth {
			t.Errorf("auth=%s session.own par = %+v, want blocked:no-session:%s",
				auth, d, auth)
		}
		// Distinct signal mile to select (producer aane par
		// raasta khula, fake presence nahi).
		d = SelectFlows(reg, FlowSignals{"scope.root": 0.9, "session." + auth: 0.9},
			SelectOptions{})[0]
		if !d.Selected {
			t.Errorf("auth=%s distinct signal par selected nahi: %+v", auth, d)
		}
		// Bridge side wahi naam ExtraGate me rakhta hai.
		bridge, _ := BridgeVariants(reg, nil)
		if len(bridge) != 1 ||
			strings.Join(bridge[0].ExtraGates, ",") != "session:"+auth {
			t.Errorf("auth=%s bridge ExtraGates=%v, want [session:%s]",
				auth, bridge[0].ExtraGates, auth)
		}
	}
	// own-session reason exact waisa hi.
	d := SelectFlows(mk("own-session"), FlowSignals{"scope.root": 0.9},
		SelectOptions{})[0]
	if d.Selected || d.Reason != "blocked:no-session" {
		t.Errorf("own-session bina session = %+v, want blocked:no-session", d)
	}
}

func TestNext35MinConfidenceBridgeFailClosed(t *testing.T) {
	reg := &FlowRegistry{Sets: []ToolFlowSet{{Tool: "labtool", Flows: []ToolFlow{{
		ID: "labtool.f1-x", Title: "x", Phase: "discover", Gate: FlowGateAuto,
		ArgvBuilder: "recon.passiveUnion", Parser: "parseHostLines",
		Consumer: "asset-store",
		Preconditions: FlowPreconditions{
			Signals: []string{"host.live"}, MinConfidence: 0.8},
	}}}}}
	// Ledger side pehle se sach tha: low-confidence blocked,
	// high-confidence selected.
	d := SelectFlows(reg, FlowSignals{"host.live": 0.5}, SelectOptions{})[0]
	if d.Selected || d.Reason != "skipped:signal-low-confidence:host.live" {
		t.Errorf("low-confidence ledger = %+v, want signal-low-confidence", d)
	}
	d = SelectFlows(reg, FlowSignals{"host.live": 0.9}, SelectOptions{})[0]
	if !d.Selected {
		t.Errorf("high-confidence ledger selected nahi: %+v", d)
	}
	// Bridge side ab presence-only nahi: confidence kind
	// RequireKinds me hai, producer 0 named gap.
	bridge, _ := BridgeVariants(reg, nil)
	if len(bridge) != 1 ||
		strings.Join(bridge[0].RequireKinds, ",") != "host.live,confidence>=0.80" {
		t.Fatalf("bridge RequireKinds=%v, want [host.live confidence>=0.80]",
			bridge[0].RequireKinds)
	}
	gaps := BridgeSignalGaps(bridge, map[string]bool{"host.live": true})
	if len(gaps["confidence>=0.80"]) != 1 {
		t.Errorf("confidence gap named nahi: %v", gaps)
	}
	// MinConfidence 0 par kind nahi judta (seed shape waisa).
	reg.Sets[0].Flows[0].Preconditions.MinConfidence = 0
	bridge, _ = BridgeVariants(reg, nil)
	if strings.Join(bridge[0].RequireKinds, ",") != "host.live" {
		t.Errorf("minconf 0 RequireKinds=%v, want [host.live]", bridge[0].RequireKinds)
	}
}
