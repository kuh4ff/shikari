package main

// NEXT33 tools applicability: generic-only 24 ek-ek dobara
// audit, repo-evidence par (seed title nahi: pipelines.json
// argv, runner code, laneE2 templates, signal producers).
// Sach result: specific move 0 -- 128/152 specific,
// 24 generic-only waisa hi, kind 68, producer-less 0.
// Har candidate specific gate ya to title-guess tha
// (multi-engine/multi-source ko host.live:multi samajhna),
// ya duplicate-fact census gaming tha (cewl.f2 auth
// own-session pehle se decideFlow me session.own maangta
// hai; Signals me session.own jodna wahi fact do baar
// ginna hota), ya argv variant hi maujood nahi hai jise
// gate kiya jaye (assetfinder.f2 related-roots ka koi
// no-flag template nahi, family builder --subs-only
// default uthata hai; subEX/urlfinder/sigsubs/findomain
// f2, getJS f1/f2, feroxbuster f1/f2/f3, waybackurls
// f3/f4 sab ek hi pipeline template build karte hain --
// failure/time-box/monitoring/complete/resume/dated/
// versions naam ke argv repo me hain hi nahi, unhe
// specific signal par gate karna duplicate run ko naya
// naam dena hota). Manual flow ek bhi gate nahi kiya
// (census gaming), approve/manual gate sacred,
// zabardasti run 0.
//
// Ek correctness precondition fix mila, count nahi
// badhaya: cloudlist.f1 auth "own-account" tha, jise
// decideFlow blocked:no-session aur bridge
// session:own-account (koi grant nahi karta) padhta tha
// -- provider key hone par bhi flow apne hi case me
// kabhi select nahi ho sakta tha. Uska credential
// provider key hai (keys:"cloud-provider", key producer
// multiflow_keys_gaps me hai, cloud identity se mint
// hota hai); argv (-silent -json -ep -duc -o file) me
// na target hai na web session. Auth field saaf kiya,
// keys gate sacred raha: bina key blocked:key-missing,
// session akela key ki jagah nahi leta.
//
// Named mismatch (phase/gate is lane me nahi chhua,
// lease hisaab overlap hoga): feroxbuster.f3 resume/
// state title vs argv --no-state (feroxArgv +
// pipelines template dono); cewl.f1 phase offline/title
// "(offline text)" vs live spider argv (NEXT32 named,
// waisa hi); assetfinder.f2 title "never auto-test"
// vs gate auto + consumer asset-store, par argv
// --subs-only hi build hota hai isliye related roots
// asal me fetch hi nahi hote.

import (
	"regexp"
	"sort"
	"strings"
	"testing"

	"shikari/tools"
)

// next33GenericOnlyNA is the NEXT33 re-audit verdict for
// every tool that stays generic-only, wajah argv/runner/
// producer evidence ke saath. A future lane that gates
// one of these must move it out with producer + FP
// control + distinct argv variant named.
var next33GenericOnlyNA = map[string]string{
	"pdtm":       "manual setup lane; manual flow gate gaming hoga",
	"traceroute": "manual diagnostic argv traceroute -m 15 {target}, host.resolved sahi; manual flow gate gaming, surface.proxy/asn title-guess hoga",
	"unew":       "local dedup glue, stdin line corpus url.corpus sahi (NEXT32); param-bearing gate param-less dedup value kho deta, corpus se specific fact banta nahi",
	"urlcrazy":   "brand typosquat producer scope.root sahi; f2 homograph list variant (-r no-resolve) bhi domain input hai, IDN/punycode signal producer hai hi nahi",
	"uro":        "manual superseded routing record (unfurl); param-dedup asal kaam hai par manual flow gate census gaming hai",
	"wget":       "manual diagnostic/superseded mirror; manual flow gate gaming hoga",
	"whois":      "passive producer, gaps argv f1/f2 -I/f3 --no-recursion teeno domain input; sibling lead scope queue hand-off hai, multi-root gate ulta hoga",
}

// next33GenericSignals pins the exact seeded signals of
// every flow of the purane 24 generic-only tools (46 distinct;
// NEXT114 me P1 paanch specific hue, signal naya sach)
// flows): fallback generic coverage khoyi nahi, aur koi
// flow chupke se specific nahi hua.
var next33GenericSignals = map[string]string{
	"assetfinder.f1-always-on-union-root":                  "scope.root",
	"assetfinder.f2-related-roots-mode-only":               "scope.root,scope.multi-root",
	"assetfinder.f3-keyed-sources-when-env":                "scope.root",
	"cewl.f1-target-derived-wordlist-from":                 "host.live,yield.thin",
	"cewl.f2-depth-bounded-spider-wordlist":                "host.live",
	"cewl.f3-email-person-extraction-osint":                "host.live",
	"cloudlist.f1-own-account-asset-inventory":             "scope.root,key:cloud-provider",
	"corsy.f1-cors-audit":                                  "host.live,surface.api",
	"feroxbuster.f1-recursive-content-discovery":           "host.live,tech.known",
	"feroxbuster.f2-depth-bounded-filter-calibrated":       "host.live,yield.thin",
	"feroxbuster.f3-resume-state-file-long":                "host.live,tech.known",
	"findomain.f1-passive-multi-source-enum":               "scope.root",
	"findomain.f2-monitoring-diff-mode-on":                 "scope.root",
	"findomain.f3-token-gated-sources-when":                "scope.root,key:findomain-sources",
	"getJS.f1-js-extraction-from-page":                     "host.live,surface.spa",
	"getJS.f2-complete-mode-incl-inline":                   "host.live,surface.spa",
	"jq.f1-pipeline-glue-for-json":                         "scope.root,file.staged:json-artifact",
	"jq.f2-hunter-query-over-session":                      "scope.root,file.staged:json-artifact",
	"massdns.f1-bulk-dns-resolution-backend":               "host.candidate:permutation",
	"ncat.f1-banner-grab-single-in":                        "port.open,port.login-service",
	"ncat.f2-listener-for-own-callback":                    "host.resolved",
	"pdtm.f1-projectdiscovery-tool-install-update":         "scope.root",
	"s3enum.f1-bucket-name-enumeration-from":               "scope.root,org.terms-known",
	"sigsubs.f1-passive-breadth-union-17":                  "scope.root",
	"sigsubs.f2-exclude-slow-sources-when":                 "scope.root,yield.thin",
	"subEX.f1-search-engine-scrape-paged":                  "scope.root",
	"subEX.f2-engine-targeted-when-one":                    "scope.root,yield.thin",
	"theharvester.f1-passive-sources-emails-hosts":         "scope.root,yield.thin",
	"theharvester.f2-dns-brute-module-off":                 "scope.root",
	"traceroute.f1-path-diagnostic-to-in":                  "host.resolved",
	"uncover.f1-multi-engine-host-discovery":               "scope.root,key:uncover",
	"unew.f1-canonical-dedup":                              "url.corpus",
	"urlcrazy.f1-typosquat-domain-generation-registration": "scope.root",
	"urlcrazy.f2-homograph-variant-list":                   "scope.root",
	"urlfinder.f1-passive-url-discovery-multi":             "scope.root",
	"urlfinder.f2-source-targeted-when-one":                "scope.root,endpoint.param:any",
	"uro.f1-superseded-routing-record":                     "scope.root",
	"waybackurls.f1-apex-sweep":                            "scope.root",
	"waybackurls.f2-exact-host":                            "scope.root,host.live",
	"waybackurls.f3-dated":                                 "scope.root,yield.thin",
	"waybackurls.f4-versions":                              "scope.root,url.corpus",
	"wget.f1-single-file-fetch-diagnostic":                 "endpoint.selected",
	"wget.f2-mirror-in-scope-site":                         "scope.root",
	"whois.f1-org-registrar-lookup":                        "scope.root",
	"whois.f2-sibling-domain-lead-scope":                   "scope.root",
	"whois.f3-expiry-transfer-context":                     "scope.root",
}

func TestNext33GenericSignalsExact(t *testing.T) {
	flows := next29FlowSignals(t)
	if len(next33GenericSignals) != 46 {
		t.Fatalf("generic signal table %d, want 46 distinct flows",
			len(next33GenericSignals))
	}
	for id, sig := range next33GenericSignals {
		if got := strings.Join(flows[id], ","); got != sig {
			t.Errorf("%s signals=%q, want %q", id, got, sig)
		}
	}
	seen := map[string][]string{}
	for _, row := range multiflowSignalCensus() {
		seen[row.Kind] = row.Producers
		if len(row.Producers) == 0 {
			t.Errorf("signal kind %s (%d flows) producer-less", row.Kind, row.Flows)
		}
	}
	if len(seen) != 74 {
		t.Errorf("census kinds=%d, want 74 distinct (NEXT167 file.staged:json-artifact nayi kind)", len(seen))
	}
}

func TestNext33CensusGenericOnlyNA(t *testing.T) {
	// NEXT29 census tareeka exact: seed rows only, generic
	// set wahi saat kind. NEXT33 move 0: 128/24 waisa hi.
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
		t.Fatalf("specific=%d, want 145 distinct (NEXT119 P3/P4 teen) (NEXT33 move 0)", len(specific))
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
	if len(next33GenericOnlyNA) != 7 {
		t.Fatalf("NA map %d, want 7 distinct (NEXT167 jq specific)", len(next33GenericOnlyNA))
	}
	for _, tool := range genericOnly {
		if next33GenericOnlyNA[tool] == "" {
			t.Errorf("generic-only %s has no named NA wajah", tool)
		}
	}
	for tool := range next33GenericOnlyNA {
		if specific[tool] || !toolsSeen[tool] {
			t.Errorf("NA map stale: %s specific=%v seen=%v", tool, specific[tool], toolsSeen[tool])
		}
	}
}

func TestNext33CloudlistAuthCorrectness(t *testing.T) {
	reg := tools.SeedFlowRegistry()
	decide := func(signals tools.FlowSignals) map[string]tools.FlowDecision {
		out := map[string]tools.FlowDecision{}
		for _, d := range tools.SelectFlows(reg, signals,
			tools.SelectOptions{}) {
			out[d.Flow.ID] = d
		}
		return out
	}
	const id = "cloudlist.f1-own-account-asset-inventory"
	// Provider key hai, web session nahi: ab selected
	// (pehle blocked:no-session, kabhi select nahi hota).
	d := decide(tools.FlowSignals{"scope.root": 0.9,
		"key:cloud-provider": 0.9})
	if !d[id].Selected {
		t.Errorf("cloudlist with provider key, no session = %+v, want selected", d[id])
	}
	// Keys gate sacred: bina key blocked, session akela
	// key ki jagah nahi leta.
	for name, sig := range map[string]tools.FlowSignals{
		"no-key":      {"scope.root": 0.9},
		"sessiononly": {"scope.root": 0.9, "session.own": 0.9},
	} {
		d = decide(sig)
		if d[id].Selected || d[id].Reason != "blocked:key-missing:cloud-provider" {
			t.Errorf("cloudlist %s = %+v, want blocked:key-missing:cloud-provider",
				name, d[id])
		}
	}
	// Bridge par bhi session extra-gate nahi raha;
	// RequireKinds me scope.root + key:cloud-provider hai.
	variants, _ := tools.BridgeVariants(reg, nil)
	found := false
	for _, v := range variants {
		if v.FlowID != id {
			continue
		}
		found = true
		for _, g := range v.ExtraGates {
			if strings.HasPrefix(g, "session:") {
				t.Errorf("cloudlist bridge extra gate %q, want none", g)
			}
		}
		joined := strings.Join(v.RequireKinds, ",")
		if !strings.Contains(joined, "scope.root") ||
			!strings.Contains(joined, "key:cloud-provider") {
			t.Errorf("cloudlist RequireKinds=%v, want scope.root+key:cloud-provider",
				v.RequireKinds)
		}
	}
	if !found {
		t.Fatalf("cloudlist bridge variant missing")
	}
	// Auth sacred baki flows par: cewl.f2 own-session
	// bina session blocked, session ke saath selected.
	d = decide(tools.FlowSignals{"host.live": 0.9})
	if d["cewl.f2-depth-bounded-spider-wordlist"].Selected ||
		d["cewl.f2-depth-bounded-spider-wordlist"].Reason != "blocked:no-session" {
		t.Errorf("cewl.f2 no session = %+v, want blocked:no-session",
			d["cewl.f2-depth-bounded-spider-wordlist"])
	}
	d = decide(tools.FlowSignals{"host.live": 0.9, "session.own": 0.9})
	if !d["cewl.f2-depth-bounded-spider-wordlist"].Selected {
		t.Errorf("cewl.f2 with session = %+v, want selected",
			d["cewl.f2-depth-bounded-spider-wordlist"])
	}
}

func TestNext33GateSacredGeneric(t *testing.T) {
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
	// Manual sacred: saare generic signal ke saath bhi
	// manual task card, kabhi selected nahi.
	d := decide(map[string]bool{"payloads": true, "replay": true})
	// NEXT116: massdns manual nahi, approve:dns conversion
	// hai (bina approve+permutation signal selected nahi).
	for _, id := range []string{"pdtm.f1-projectdiscovery-tool-install-update",
		"uro.f1-superseded-routing-record",
		"traceroute.f1-path-diagnostic-to-in",
		"cewl.f3-email-person-extraction-osint"} {
		if d[id].Selected ||
			!strings.HasPrefix(d[id].Reason, "skipped:manual:") {
			t.Errorf("%s = %+v, want manual task card", id, d[id])
		}
	}
	// Approve sacred: signal akela approve flow nahi
	// chalata (ferox payloads, ncat replay).
	d = decide(nil)
	for _, id := range []string{"feroxbuster.f1-recursive-content-discovery",
		"ncat.f1-banner-grab-single-in"} {
		if d[id].Selected {
			t.Errorf("%s selected without approve: %+v", id, d[id])
		}
	}
	// Generic fallback coverage: passive/corpus/glue
	// flows generic signal par selected rahe.
	d = decide(map[string]bool{"payloads": true, "replay": true})
	for _, id := range []string{"assetfinder.f1-always-on-union-root",
		"waybackurls.f1-apex-sweep", "unew.f1-canonical-dedup",
		"getJS.f1-js-extraction-from-page", "corsy.f1-cors-audit"} {
		if !d[id].Selected {
			t.Errorf("generic fallback %s not selected: %+v", id, d[id])
		}
	}
	// NEXT167: jq generic fallback nahi raha -- bina
	// staged JSON artifact starved named, jhootha
	// selected kabhi nahi.
	if d["jq.f1-pipeline-glue-for-json"].Selected ||
		d["jq.f1-pipeline-glue-for-json"].Reason !=
			"skipped:signal-absent:file.staged:json-artifact" {
		t.Errorf("jq bina staged artifact = %+v, want starved named",
			d["jq.f1-pipeline-glue-for-json"])
	}
}
