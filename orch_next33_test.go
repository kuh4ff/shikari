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
	"assetfinder":  "passive producer, argv --subs-only {target}; f2 related-roots ka no-flag template repo me hai hi nahi (family builder default uthata hai), scope.multi-root gate ulta; f3 keys gate pehle se",
	"cewl":         "live-base spider argv cewl -d 2 <base>, host.live sahi; f2 auth own-session pehle se session.own maangta hai, Signals me jodna duplicate-fact gaming; f3 manual sacred",
	"cloudlist":    "argv me target/session hai hi nahi, credential provider key hai jo keys gate pehle se maangta hai (NEXT33 auth correctness fix); diff-vs-recon host.resolved generic hai, bucket gate chicken-egg",
	"corsy":        "runner inventory non-static roots[0] par -u chalata hai, ledger host.live bhi non-static endpoints se mint hota hai -- parity exact; surface.api/session gate non-API/unauth CORS miss karta",
	"feroxbuster":  "approve:payloads + calibration sach hai; argv me extension flag hai hi nahi (tech.known gate fake), f3 resume title vs --no-state argv mismatch named, state-file staged-manifest fact nahi hai",
	"findomain":    "passive producer argv -t {target}; f2 monitoring-diff ko prior-run baseline chahiye jo multiflow facts me hai hi nahi (HostAsset me first-seen field nahi), multi-source host.live:multi nahi hai; f3 keys gate pehle se",
	"getJS":        "JS producer, js.bundle gate chicken-egg; argv --url {base_url} --complete f1/f2 dono ka ek hi template hai, surface.spa/yield.thin gate duplicate run ko naam dena hota",
	"jq":           "argv jq -c <allowlist-query> {file} session JSON par hai; session file staged-manifest fact nahi hai, file.staged gate flow ko kabhi select hi na hone deta, scope.root trigger-glue sahi hai",
	"massdns":      "manual backend, input scope-filtered host list; manual flow gate census gaming, host.candidate sahi hai",
	"ncat":         "approve:replay banner argv ncat --recv-only {target} {port}, port open-list se aata hai control me; port.login-service gate non-login banner miss karta, f2 manual listener par oast.ready ulta hoga",
	"pdtm":         "manual setup lane; manual flow gate gaming hoga",
	"s3enum":       "keyword bucket enumeration producer argv wordlist+suffixlist+{target}, scope.root sahi (cloud-enum f1 precedent); cloud-proof gate chicken-egg, fallback nahi",
	"sigsubs":      "passive producer argv -d {target} -silent -nC ek hi template; f2 exclude-slow operator time-box hai, estate fact nahi, alag argv variant bhi nahi",
	"subEX":        "passive producer argv -d {target} -i 3; f2 engine-block failure-state hai -- run.degraded producer port-producer-only hai by design, aur engine-targeted argv variant repo me nahi, gate duplicate run hota",
	"theharvester": "passive producer, pipeline argv -b crtsh keyless; scope.root sahi, f2 manual superseded dnsx ko",
	"traceroute":   "manual diagnostic argv traceroute -m 15 {target}, host.resolved sahi; manual flow gate gaming, surface.proxy/asn title-guess hoga",
	"uncover":      "passive producer argv -q ssl.cert.subject.cn:{target} + keys gate pehle se; surface.tls gate ulta hoga (cert hai par live TLS observed nahi, wahi passive case hai), multi-engine host.live:multi nahi, asn-query flow catalog me nahi",
	"unew":         "local dedup glue, stdin line corpus url.corpus sahi (NEXT32); param-bearing gate param-less dedup value kho deta, corpus se specific fact banta nahi",
	"urlcrazy":     "brand typosquat producer scope.root sahi; f2 homograph list variant (-r no-resolve) bhi domain input hai, IDN/punycode signal producer hai hi nahi",
	"urlfinder":    "passive producer argv -d {target} keyless sources; f2 archive-down failure-state hai, source-targeted argv variant nahi, yield.thin dono disha me galat precondition hai",
	"uro":          "manual superseded routing record (unfurl); param-dedup asal kaam hai par manual flow gate census gaming hai",
	"waybackurls":  "archive producer stdin target, scope.root sahi; f2 exact-host host.live deliberate hai (naye live host ka pass, gau.f2 precedent), f3 dated/f4 versions ke argv variant repo me nahi hain",
	"wget":         "manual diagnostic/superseded mirror; manual flow gate gaming hoga",
	"whois":        "passive producer, gaps argv f1/f2 -I/f3 --no-recursion teeno domain input; sibling lead scope queue hand-off hai, multi-root gate ulta hoga",
}

// next33GenericSignals pins the exact seeded signals of
// every flow of the 24 generic-only tools (46 distinct
// flows): fallback generic coverage khoyi nahi, aur koi
// flow chupke se specific nahi hua.
var next33GenericSignals = map[string]string{
	"assetfinder.f1-always-on-union-root":                  "scope.root",
	"assetfinder.f2-related-roots-mode-only":               "scope.root",
	"assetfinder.f3-keyed-sources-when-env":                "scope.root",
	"cewl.f1-target-derived-wordlist-from":                 "host.live",
	"cewl.f2-depth-bounded-spider-wordlist":                "host.live",
	"cewl.f3-email-person-extraction-osint":                "host.live",
	"cloudlist.f1-own-account-asset-inventory":             "scope.root",
	"corsy.f1-cors-audit":                                  "host.live",
	"feroxbuster.f1-recursive-content-discovery":           "host.live",
	"feroxbuster.f2-depth-bounded-filter-calibrated":       "host.live",
	"feroxbuster.f3-resume-state-file-long":                "host.live",
	"findomain.f1-passive-multi-source-enum":               "scope.root",
	"findomain.f2-monitoring-diff-mode-on":                 "scope.root",
	"findomain.f3-token-gated-sources-when":                "scope.root",
	"getJS.f1-js-extraction-from-page":                     "endpoint.selected",
	"getJS.f2-complete-mode-incl-inline":                   "endpoint.selected",
	"jq.f1-pipeline-glue-for-json":                         "scope.root",
	"jq.f2-hunter-query-over-session":                      "scope.root",
	"massdns.f1-bulk-dns-resolution-backend":               "host.candidate",
	"ncat.f1-banner-grab-single-in":                        "port.open",
	"ncat.f2-listener-for-own-callback":                    "host.resolved",
	"pdtm.f1-projectdiscovery-tool-install-update":         "scope.root",
	"s3enum.f1-bucket-name-enumeration-from":               "scope.root",
	"sigsubs.f1-passive-breadth-union-17":                  "scope.root",
	"sigsubs.f2-exclude-slow-sources-when":                 "scope.root",
	"subEX.f1-search-engine-scrape-paged":                  "scope.root",
	"subEX.f2-engine-targeted-when-one":                    "scope.root",
	"theharvester.f1-passive-sources-emails-hosts":         "scope.root",
	"theharvester.f2-dns-brute-module-off":                 "scope.root",
	"traceroute.f1-path-diagnostic-to-in":                  "host.resolved",
	"uncover.f1-multi-engine-host-discovery":               "scope.root",
	"unew.f1-canonical-dedup":                              "url.corpus",
	"urlcrazy.f1-typosquat-domain-generation-registration": "scope.root",
	"urlcrazy.f2-homograph-variant-list":                   "scope.root",
	"urlfinder.f1-passive-url-discovery-multi":             "scope.root",
	"urlfinder.f2-source-targeted-when-one":                "scope.root",
	"uro.f1-superseded-routing-record":                     "scope.root",
	"waybackurls.f1-apex-sweep":                            "scope.root",
	"waybackurls.f2-exact-host":                            "scope.root,host.live",
	"waybackurls.f3-dated":                                 "scope.root",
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
	if len(seen) != 68 {
		t.Errorf("census kinds=%d, want 68 distinct (NEXT33 nayi kind 0)", len(seen))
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
	if len(specific) != 128 {
		t.Fatalf("specific=%d, want 128 distinct (NEXT33 move 0)", len(specific))
	}
	var genericOnly []string
	for tool := range toolsSeen {
		if !specific[tool] {
			genericOnly = append(genericOnly, tool)
		}
	}
	sort.Strings(genericOnly)
	want := []string{"assetfinder", "cewl", "cloudlist", "corsy",
		"feroxbuster", "findomain", "getJS", "jq", "massdns",
		"ncat", "pdtm", "s3enum", "sigsubs", "subEX",
		"theharvester", "traceroute", "uncover", "unew",
		"urlcrazy", "urlfinder", "uro", "waybackurls", "wget",
		"whois"}
	if strings.Join(genericOnly, ",") != strings.Join(want, ",") {
		t.Fatalf("generic-only=%v, want exact %v", genericOnly, want)
	}
	if len(next33GenericOnlyNA) != 24 {
		t.Fatalf("NA map %d, want 24 distinct", len(next33GenericOnlyNA))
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
		"session.own": 0.9}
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
	for _, id := range []string{"massdns.f1-bulk-dns-resolution-backend",
		"pdtm.f1-projectdiscovery-tool-install-update",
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
		"getJS.f1-js-extraction-from-page", "corsy.f1-cors-audit",
		"jq.f1-pipeline-glue-for-json"} {
		if !d[id].Selected {
			t.Errorf("generic fallback %s not selected: %+v", id, d[id])
		}
	}
}
