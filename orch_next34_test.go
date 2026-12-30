package main

// NEXT34 tools applicability: generic-only 24 dobara
// re-examine (NEXT33 ke baad seed/producer/argv me koi
// badlav nahi aaya jo naya specific gate sach banaye --
// har candidate ab bhi title-guess, duplicate-fact gaming,
// ya argv-variant-absent hai). Sach result: specific move
// 0 -- 128/152 specific, 24 generic-only waisa hi, kind
// 68, producer-less 0. Manual flow gate 0, zabardasti
// run 0, approve/manual gate sacred.
//
// Do correctness fix mile, count ek bhi nahi badhaya:
//  1. Key ledger parity: bridge/multiflow layer key:*
//     presence mint karta tha (multiflow_keys_gaps), par
//     hunt-start + reselect SelectFlows ledger signals me
//     key:* tha hi nahi. Producer wale 15 key-gated flow
//     (8 distinct tool) ledger me hamesha
//     blocked:key-missing rehte the; 6 tool jinke saare
//     flow key-gated hain (chaos, github-subdomains,
//     censys, cloudlist, shodan,
//     uncover) enforce mode me key configured hone par
//     bhi all-hard-gated withheld hote the -- cloudlist
//     NEXT33 fix ke baad bhi ledger me kabhi select nahi
//     ho sakta tha. Ab flowRoutingKeySignals wahi
//     credential chain se presence-only key:* ledger me
//     mint karta hai. passive-sources/findomain-sources
//     (2 flow) ab bhi named producer-missing, blocked sach.
//  2. Inputs precondition: decideFlow aur bridge dono
//     Preconditions.Inputs ignore karte the -- declared
//     input bina flow select ho jata tha. Ab fail-closed
//     skipped:input-absent:<name> + bridge RequireKinds
//     input:<name>. Seed me Inputs 0 hai, census asar 0;
//     producer abhi koi nahi, named gap hai.

import (
	"regexp"
	"sort"
	"strings"
	"testing"

	"shikari/tools"
)

func TestNext34CensusSach(t *testing.T) {
	generic := map[string]bool{"host.live": true, "scope.root": true,
		"host.resolved": true, "host.candidate": true,
		"endpoint.selected": true, "url.corpus": true, "port.open": true}
	seedRow := regexp.MustCompile(`\.(f\d|fb\d)-`)
	rows, toolsSeen := 0, map[string]bool{}
	specific := map[string]bool{}
	for _, set := range tools.SeedFlowRegistry().Sets {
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
	if rows != 406 || len(toolsSeen) != 152 {
		t.Fatalf("seed census rows=%d tools=%d, want 406/152", rows, len(toolsSeen))
	}
	if len(specific) != 145 {
		t.Fatalf("specific=%d, want 145 distinct (NEXT119 P3/P4 teen) (NEXT34 move 0 sach)", len(specific))
	}
	var genericOnly []string
	for tool := range toolsSeen {
		if !specific[tool] {
			genericOnly = append(genericOnly, tool)
		}
	}
	sort.Strings(genericOnly)
	want := []string{"pdtm", "traceroute", "unew",
		"urlcrazy", "uro",
		"wget", "whois"}
	if strings.Join(genericOnly, ",") != strings.Join(want, ",") {
		t.Fatalf("generic-only=%v, want exact %v", genericOnly, want)
	}
	// Generic fallback signals exact waisa hi (46 flow).
	flows := next29FlowSignals(t)
	for id, sig := range next33GenericSignals {
		if got := strings.Join(flows[id], ","); got != sig {
			t.Errorf("%s signals=%q, want %q", id, got, sig)
		}
	}
	kinds := 0
	for _, row := range multiflowSignalCensus() {
		kinds++
		if len(row.Producers) == 0 {
			t.Errorf("signal kind %s producer-less", row.Kind)
		}
	}
	if kinds != 74 {
		t.Errorf("census kinds=%d, want 74 distinct (NEXT167 file.staged:json-artifact nayi kind)", kinds)
	}
}

func TestNext34KeyLedgerParity(t *testing.T) {
	reg := tools.SeedFlowRegistry()
	// Key-gated census sach: 17 flow / 10 tool; producer
	// wale 15, named producer-missing 2; 6 tool all-key.
	keyFlows, keyTools := 0, map[string]bool{}
	toolFlows, toolKeyFlows := map[string]int{}, map[string]int{}
	for _, set := range reg.Sets {
		for _, f := range set.Flows {
			toolFlows[set.Tool]++
			if len(f.Preconditions.Keys) > 0 {
				keyFlows++
				keyTools[set.Tool] = true
				toolKeyFlows[set.Tool]++
			}
		}
	}
	if keyFlows != 17 || len(keyTools) != 10 {
		t.Fatalf("key-gated flows=%d tools=%d, want 17/10", keyFlows, len(keyTools))
	}
	var allKey []string
	for tool, n := range toolKeyFlows {
		if n == toolFlows[tool] {
			allKey = append(allKey, tool)
		}
	}
	sort.Strings(allKey)
	wantAllKey := []string{"censys", "chaos", "cloudlist",
		"github-subdomains", "shodan", "uncover"}
	if strings.Join(allKey, ",") != strings.Join(wantAllKey, ",") {
		t.Fatalf("all-key-gated tools=%v, want %v", allKey, wantAllKey)
	}

	decide := func(signals tools.FlowSignals) map[string]tools.FlowDecision {
		out := map[string]tools.FlowDecision{}
		for _, d := range tools.SelectFlows(reg, signals,
			tools.SelectOptions{}) {
			out[d.Flow.ID] = d
		}
		return out
	}
	// Saari producer-backed key present: ledger form.
	present := map[string]bool{"pdcp": true, "github": true,
		"gitlab": true, "shodan": true, "wpscan": true,
		"censys": true, "cloud-provider": true, "uncover": true,
		"findomain-sources": true}
	keySigs := flowRoutingKeySignalsFor(present)
	if len(keySigs) != 9 {
		t.Fatalf("ledger key signals=%v, want 9 presence-only (NEXT116 findomain)", keySigs)
	}
	for kind := range keySigs {
		if !strings.HasPrefix(kind, "key:") {
			t.Errorf("ledger key signal %q, want key:* sirf", kind)
		}
	}
	signals := tools.MergeFlowSignals(
		tools.FlowSignals{"scope.root": 0.9}, keySigs)
	d := decide(signals)
	// Pehle ye sab ledger me hamesha blocked:key-missing
	// the, key hone par bhi.
	for _, id := range []string{
		"chaos.f1-program-dataset-lookup-root",
		"github-subdomains.f1-code-search-names",
		"gitlab-subdomains.f1-gitlab-code-search-names",
		"censys.f1-cert-host-search-for",
		"cloudlist.f1-own-account-asset-inventory",
		"shodan.f1-hostname-cert-search-org",
		"uncover.f1-multi-engine-host-discovery",
		"findomain.f3-token-gated-sources-when",
	} {
		if !d[id].Selected {
			t.Errorf("%s key present par selected nahi: %+v", id, d[id])
		}
	}
	// Named producer-missing sirf assetfinder passive-
	// sources baki hai; findomain NEXT116 env producer
	// se selected hai (upar), fake presence nahi.
	for id, key := range map[string]string{
		"assetfinder.f3-keyed-sources-when-env": "passive-sources",
	} {
		if d[id].Selected ||
			d[id].Reason != "blocked:key-missing:"+key {
			t.Errorf("%s = %+v, want blocked:key-missing:%s", id, d[id], key)
		}
	}
	// Bina key: keys gate sacred, sab blocked.
	d = decide(tools.FlowSignals{"scope.root": 0.9})
	for _, id := range []string{
		"chaos.f1-program-dataset-lookup-root",
		"cloudlist.f1-own-account-asset-inventory",
		"uncover.f1-multi-engine-host-discovery",
	} {
		if d[id].Selected ||
			!strings.HasPrefix(d[id].Reason, "blocked:key-missing:") {
			t.Errorf("%s bina key = %+v, want blocked:key-missing", id, d[id])
		}
	}
	// Session akela key ki jagah nahi leta.
	d = decide(tools.FlowSignals{"scope.root": 0.9, "session.own": 0.9})
	if d["cloudlist.f1-own-account-asset-inventory"].Selected {
		t.Errorf("cloudlist session-only par selected, keys gate tuta")
	}
}

func TestNext34InputsGateFailClosed(t *testing.T) {
	// Seed me Inputs 0 sach pin.
	for _, set := range tools.SeedFlowRegistry().Sets {
		for _, f := range set.Flows {
			if len(f.Preconditions.Inputs) > 0 {
				t.Errorf("seed flow %s Inputs=%v, census pin tuta",
					f.ID, f.Preconditions.Inputs)
			}
		}
	}
	reg := &tools.FlowRegistry{Sets: []tools.ToolFlowSet{
		{Tool: "labtool", Flows: []tools.ToolFlow{
			{ID: "labtool.f1-needs-input", Title: "needs staged input",
				// NEXT111: NEXT45 phase/budget parity ke baad phase
				// offline + Budget.Offline false phase-invalid hai;
				// fixture stale tha, budget sach karo.
				Phase: "offline", Gate: tools.FlowGateAuto,
				Budget: tools.FlowBudget{Offline: true},
				// NEXT111: manual.taskCard + auto gate ab gate-invalid
				// hai (fail-closed); builder/parser neutral sach karo.
				ArgvBuilder: "recon.passiveUnion", Parser: "parseHostLines",
				Consumer: "evidence",
				Preconditions: tools.FlowPreconditions{
					Signals: []string{"scope.root"},
					Inputs:  []string{"staged-list"},
				}},
		}},
	}}
	// Yahan sirf selection/bridge parity check hai,
	// registry load nahi.
	decide := func(signals tools.FlowSignals) tools.FlowDecision {
		return tools.SelectFlows(reg, signals, tools.SelectOptions{})[0]
	}
	d := decide(tools.FlowSignals{"scope.root": 0.9})
	if d.Selected || d.Reason != "skipped:input-absent:staged-list" {
		t.Errorf("input bina = %+v, want skipped:input-absent:staged-list", d)
	}
	d = decide(tools.FlowSignals{"scope.root": 0.9,
		"input:staged-list": 0.9})
	if !d.Selected {
		t.Errorf("input ke saath = %+v, want selected", d)
	}
	variants, _ := tools.BridgeVariants(reg, nil)
	if len(variants) != 1 ||
		!strings.Contains(strings.Join(variants[0].RequireKinds, ","),
			"input:staged-list") {
		t.Errorf("bridge RequireKinds=%v, want input:staged-list samet",
			variants)
	}
}

func TestNext34GateSacred(t *testing.T) {
	reg := tools.SeedFlowRegistry()
	base := tools.FlowSignals{"host.live": 0.9, "host.resolved": 0.9,
		"host.candidate": 0.9, "scope.root": 0.9,
		"endpoint.selected": 0.9, "url.corpus": 0.9, "port.open": 0.9,
		"session.own": 0.9, "surface.spa": 0.9, "surface.api": 0.9}
	decide := func(approvals map[string]bool) map[string]tools.FlowDecision {
		out := map[string]tools.FlowDecision{}
		for _, d := range tools.SelectFlows(reg, base,
			tools.SelectOptions{Approvals: approvals}) {
			out[d.Flow.ID] = d
		}
		return out
	}
	d := decide(map[string]bool{"payloads": true, "replay": true})
	// NEXT116: massdns approve:dns conversion, manual nahi.
	for _, id := range []string{"pdtm.f1-projectdiscovery-tool-install-update",
		"uro.f1-superseded-routing-record",
		"traceroute.f1-path-diagnostic-to-in"} {
		if d[id].Selected ||
			!strings.HasPrefix(d[id].Reason, "skipped:manual:") {
			t.Errorf("%s = %+v, want manual task card sacred", id, d[id])
		}
	}
	d = decide(nil)
	for _, id := range []string{"feroxbuster.f1-recursive-content-discovery",
		"ncat.f1-banner-grab-single-in"} {
		if d[id].Selected {
			t.Errorf("%s bina approve selected: %+v", id, d[id])
		}
	}
	// Generic fallback coverage barkarar.
	d = decide(map[string]bool{"payloads": true, "replay": true})
	for _, id := range []string{"assetfinder.f1-always-on-union-root",
		"waybackurls.f1-apex-sweep", "unew.f1-canonical-dedup",
		"getJS.f1-js-extraction-from-page", "corsy.f1-cors-audit"} {
		if !d[id].Selected {
			t.Errorf("generic fallback %s not selected: %+v", id, d[id])
		}
	}
}
