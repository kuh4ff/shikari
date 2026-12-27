package main

// NEXT32 tools applicability: generic-only 27 re-audited
// ek-ek dobara. Three distinct tools move to
// specific-signal gating (seed census 125->128 specific /
// 27->24 generic-only, 406 seed rows / 152 tools, NEXT29
// census tareeka exact), five correctness gates inside
// the generic set, one ledger parity fix, and the
// remaining 24 generic-only tools are test-pinned with
// their NA wajah below. No new signal kind: every gate
// reuses a producer that already exists, so producer-less
// stays 0 and kinds stay 68. Approve/manual gates sacred:
// signal alone never runs approve/manual flows,
// zabardasti run 0, manual-flow gating census gaming
// hota isliye manual flows gate nahi kiye.
//
// Moves, each with repo evidence, not title-guessing:
//   - gf.f1: NEXT31 NA said "pattern classes path+param
//     dono" -- SHIKARI's own bundled patterns
//     (tools/gf_patterns.go GFBundledPatterns, the five
//     f1 classes) are param-name regexes only
//     ("(q|query|...)=..."), so a param-less corpus can
//     never match f1. Reversal named. gf.f2 custom
//     pattern (operator file, path pattern possible)
//     stays generic url.corpus as the fallback.
//   - gau.f3 param-collapsed corpus: collapsing by param
//     signature needs param-bearing URLs; without them
//     f3 duplicates the f1 apex sweep, which stays
//     generic scope.root. Same shape as qsreplace.f2
//     param-name inventory collapse (NEXT30).
//   - nmap.f5 OS guess: -O fingerprints the IP stack;
//     on a CDN/shared IP it guesses the edge OS, not the
//     origin. ip.dedicated (cdncheck non-CDN verdict on
//     an observed in-scope IP, lane3-conditional) is the
//     defining fact, same as hakrevdns PTR-on-dedicated.
//     approve:portscan stays sacred on top. Ledger
//     parity named limit: the store carries no cdncheck
//     verdict, so ip.dedicated mints at the multiflow
//     layer only and stays signal-absent by name in the
//     ledger (same limit as asn.known, NEXT30).
//
// Correctness gates (count nahi badhaya):
//   - nmap.f2 top-ports fallback required port.open,
//     but its argv comment says "naabu absent: no open
//     set exists yet" -- the precondition blocked the
//     exact fallback case. host.resolved is the input.
//   - cewl f1/f2/f3 required url.corpus, but the argv
//     builder spiders a live base URL
//     (cewl -d 2 <base>); CeWL consumes no corpus file.
//     host.live is the input shape. (f1 phase/offline
//     title mismatch named in TOOLS-NEXT32.md, phase
//     untouched here.)
//   - unew.f1 dedup required scope.root; its stdin
//     input is a line corpus. url.corpus is the shape.
//
// Ledger parity: flowRoutingSignals now mints url.corpus
// from inventory endpoints, same fact the multiflow
// recon producer mints (count>=1); empty inventory
// mints nothing.

import (
	"regexp"
	"sort"
	"strings"
	"testing"

	"shikari/discovery"
	"shikari/tools"
)

func TestNext32ApplicabilityGatesSeeded(t *testing.T) {
	flows := next29FlowSignals(t)
	want := map[string]string{
		// Specific moves (existing producers).
		"gau.f3-param-collapsed-corpus":    "url.corpus,endpoint.param:any",
		"gf.f1-pattern-class-routing-over": "url.corpus,endpoint.param:any",
		"nmap.f5-os-guess":                 "port.open,ip.dedicated",
		// Correctness gates inside the generic set.
		"nmap.f2-top-ports-fallback":            "host.resolved",
		"cewl.f1-target-derived-wordlist-from":  "host.live",
		"cewl.f2-depth-bounded-spider-wordlist": "host.live",
		"cewl.f3-email-person-extraction-osint": "host.live",
		"unew.f1-canonical-dedup":               "url.corpus",
	}
	if len(want) != 8 {
		t.Fatalf("gate table %d, want 8 distinct flows", len(want))
	}
	for id, sig := range want {
		if got := strings.Join(flows[id], ","); got != sig {
			t.Errorf("%s signals=%q, want %q", id, got, sig)
		}
	}
	// Fallbacks stay generic so small/param-less estates
	// keep a pass: gau apex sweep, gf custom pattern.
	for id, sig := range map[string]string{
		"gau.f1-apex-archive-sweep":            "scope.root",
		"gf.f2-custom-pattern-target-specific": "url.corpus",
		"gau.f2-per-host-deep":                 "scope.root,host.live",
		"waybackurls.f1-apex-sweep":            "scope.root",
	} {
		if got := strings.Join(flows[id], ","); got != sig {
			t.Errorf("fallback %s signals=%q, want %q", id, got, sig)
		}
	}
	// gf reversal evidence pin: every bundled f1 class
	// pattern is a param-name regex ("(name|...)=..."),
	// so param-less corpus matching is impossible by
	// construction. An operator pattern change here
	// must revisit the gf.f1 gate.
	if len(tools.GFBundledPatterns) != 5 {
		t.Fatalf("bundled gf patterns=%d, want 5 f1 classes",
			len(tools.GFBundledPatterns))
	}
	for class, body := range tools.GFBundledPatterns {
		if !strings.Contains(body, ")=") {
			t.Errorf("gf bundled pattern %s=%q not param-name shape; gf.f1 gate wajah revisit karo",
				class, body)
		}
	}
	seen := map[string][]string{}
	for _, row := range multiflowSignalCensus() {
		seen[row.Kind] = row.Producers
		if len(row.Producers) == 0 {
			t.Errorf("signal kind %s (%d flows) producer-less", row.Kind, row.Flows)
		}
	}
	for _, kind := range []string{"endpoint.param:any", "ip.dedicated", "url.corpus"} {
		if len(seen[kind]) == 0 {
			t.Errorf("census missing producer for %s", kind)
		}
	}
	if len(seen) != 68 {
		t.Errorf("census kinds=%d, want 68 distinct (NEXT32 nayi kind 0)", len(seen))
	}
}

// next32GenericOnlyNA is the re-audit verdict for every
// tool that stays generic-only. A future lane that gates
// one of these must move it out of this map with its
// producer + FP control named.
var next32GenericOnlyNA = map[string]string{
	"assetfinder":  "passive producer, scope.root sahi; related-roots f2 scope-decision queue hand-off hai, scope.multi-root gate ulta hoga",
	"cewl":         "live-base spider, host.live correctness gate NEXT32; f2 auth own-session gate pehle se",
	"cloudlist":    "provider key gate pehle se hai (NEXT33: own-account auth web-session block tha, hataya); diff-vs-recon host.resolved generic hai",
	"corsy":        "any live endpoint can carry CORS headers, surface.api/session gate non-API/unauth CORS miss karta",
	"feroxbuster":  "approve:payloads + calibration hi sach hai; tech.known extension daava title/argv me hai hi nahi, gate fake hoga; f3 resume own-run state hai",
	"findomain":    "passive producer, scope.root sahi; f2 monitoring-diff ko prior-run baseline chahiye jo store facts me hai hi nahi (first-seen field nahi)",
	"getJS":        "JS producer, js.bundle gate chicken-egg (page-URL correctness gate NEXT31)",
	"jq":           "internal glue over session files; session-bundle signal hamesha-true hoga, invent karna census gaming hai",
	"massdns":      "manual backend for shuffledns/puredns (candidate-list correctness gate NEXT31); manual flow gate gaming hoga",
	"ncat":         "approve:replay banner / manual listener, port.open sahi; service-unknown absence-signal hai, oast.ready gate ulta hoga",
	"pdtm":         "manual setup lane; manual flow gate gaming hoga",
	"s3enum":       "keyword bucket enumeration producer, scope.root sahi (cloud-enum f1 precedent); bucket/cloud-proof gate coverage ghataata, fallback nahi",
	"sigsubs":      "passive producer, scope.root sahi; f2 time-boxed operator choice hai, estate fact nahi",
	"subEX":        "passive producer, scope.root sahi; f2 engine-block failure-state hai, producer fact nahi",
	"theharvester": "passive producer / manual superseded, scope.root sahi",
	"traceroute":   "manual diagnostic, host.resolved sahi; manual flow gate gaming hoga",
	"uncover":      "passive producer + key gate pehle se; asn-query flow catalog me hai hi nahi",
	"unew":         "local dedup glue, url.corpus correctness gate NEXT32; corpus se specific fact banta nahi",
	"urlcrazy":     "brand typosquat producer, scope.root sahi",
	"urlfinder":    "passive producer, scope.root sahi; f2 archive-down failure-state hai, producer fact nahi",
	"uro":          "manual superseded routing record; manual flow gate gaming hoga",
	"waybackurls":  "archive producer, scope.root sahi (f2 exact-host/f4 corpus correctness NEXT31/NEXT29)",
	"wget":         "manual diagnostic / superseded mirror; manual flow gate gaming hoga",
	"whois":        "passive producer, scope.root sahi; sibling lead scope queue hand-off hai, multi-root gate ulta hoga",
}

func TestNext32CensusGenericOnlyNA(t *testing.T) {
	// NEXT29 census tareeka exact: seed rows only (flow id
	// suffix f<N>/fb<N>), generic set wahi saat kind.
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
		t.Fatalf("specific=%d, want 128 distinct", len(specific))
	}
	var genericOnly []string
	for tool := range toolsSeen {
		if !specific[tool] {
			genericOnly = append(genericOnly, tool)
		}
	}
	sort.Strings(genericOnly)
	if len(genericOnly) != 24 {
		t.Fatalf("generic-only=%d %v, want 24", len(genericOnly), genericOnly)
	}
	for _, tool := range genericOnly {
		if next32GenericOnlyNA[tool] == "" {
			t.Errorf("generic-only %s has no named NA wajah", tool)
		}
	}
	for tool := range next32GenericOnlyNA {
		if specific[tool] || !toolsSeen[tool] {
			t.Errorf("NA map stale: %s specific=%v seen=%v", tool, specific[tool], toolsSeen[tool])
		}
	}
	// The three NEXT32 moves, distinct.
	for _, tool := range []string{"gau", "gf", "nmap"} {
		if !specific[tool] {
			t.Errorf("NEXT32 move %s not specific", tool)
		}
	}
}

func TestNext32SelectFlowsBothSides(t *testing.T) {
	reg := tools.SeedFlowRegistry()
	decide := func(signals tools.FlowSignals, approvals map[string]bool) map[string]tools.FlowDecision {
		out := map[string]tools.FlowDecision{}
		for _, d := range tools.SelectFlows(reg, signals,
			tools.SelectOptions{Approvals: approvals}) {
			out[d.Flow.ID] = d
		}
		return out
	}
	base := tools.FlowSignals{"host.live": 0.9, "host.resolved": 0.9,
		"host.candidate": 0.9, "scope.root": 0.9,
		"endpoint.selected": 0.9, "url.corpus": 0.9, "port.open": 0.9,
		"session.own": 0.9}
	approve := map[string]bool{"portscan": true, "payloads": true}
	d := decide(base, approve)
	for id, absent := range map[string]string{
		"gau.f3-param-collapsed-corpus":    "endpoint.param:any",
		"gf.f1-pattern-class-routing-over": "endpoint.param:any",
		"nmap.f5-os-guess":                 "ip.dedicated",
	} {
		if d[id].Selected || d[id].Reason != "skipped:signal-absent:"+absent {
			t.Errorf("%s on generic-only = %+v, want signal-absent:%s", id, d[id], absent)
		}
	}
	// Fallbacks + correctness flows selected on generic.
	for _, id := range []string{"gau.f1-apex-archive-sweep",
		"gf.f2-custom-pattern-target-specific",
		"nmap.f2-top-ports-fallback",
		"cewl.f1-target-derived-wordlist-from",
		"unew.f1-canonical-dedup"} {
		if !d[id].Selected {
			t.Errorf("fallback/correctness %s not selected: %+v", id, d[id])
		}
	}
	// nmap.f2 paradox pin: bina port.open bhi fallback
	// select hota hai (naabu-absent case hi uska kaam hai).
	noPorts := tools.FlowSignals{}
	for k, v := range base {
		if k != "port.open" {
			noPorts[k] = v
		}
	}
	d = decide(noPorts, approve)
	if !d["nmap.f2-top-ports-fallback"].Selected {
		t.Errorf("nmap.f2 bina port.open not selected: %+v",
			d["nmap.f2-top-ports-fallback"])
	}
	// Manual sacred: host.live ke saath bhi manual.
	if d["cewl.f3-email-person-extraction-osint"].Selected ||
		!strings.HasPrefix(d["cewl.f3-email-person-extraction-osint"].Reason, "skipped:manual:") {
		t.Errorf("cewl.f3 = %+v, want manual task card",
			d["cewl.f3-email-person-extraction-osint"])
	}
	full := tools.FlowSignals{}
	for k, v := range base {
		full[k] = v
	}
	full["endpoint.param:any"] = 0.9
	full["ip.dedicated"] = 0.9
	d = decide(full, approve)
	for _, id := range []string{"gau.f3-param-collapsed-corpus",
		"gf.f1-pattern-class-routing-over", "nmap.f5-os-guess"} {
		if !d[id].Selected {
			t.Errorf("%s with surface not selected: %+v", id, d[id])
		}
	}
	// Signal alone never runs approve flows (gate sacred).
	d = decide(full, nil)
	if d["nmap.f5-os-guess"].Selected {
		t.Errorf("nmap.f5 selected without approve:portscan: %+v",
			d["nmap.f5-os-guess"])
	}
}

func TestNext32LedgerURLCorpusParity(t *testing.T) {
	inv := discovery.Inventory{Target: "example.test",
		Endpoints: []discovery.Endpoint{
			{URL: "https://example.test/search?q=1", Path: "/search",
				Params: []string{"q"}},
		}}
	signals := flowRoutingSignals(inv, 0)
	if signals["url.corpus"] == 0 {
		t.Errorf("ledger url.corpus missing with endpoints: %v", signals)
	}
	if signals["endpoint.param:any"] == 0 {
		t.Errorf("ledger endpoint.param:any missing: %v", signals)
	}
	// FP: empty inventory mints neither corpus nor param.
	signals = flowRoutingSignals(discovery.Inventory{Target: "example.test"}, 0)
	if signals["url.corpus"] != 0 || signals["endpoint.param:any"] != 0 {
		t.Errorf("empty inventory minted corpus/param: %v", signals)
	}
	// Param-less corpus: url.corpus hai, param:any nahi --
	// gf.f1/gau.f3 ledger me bhi signal-absent rahenge.
	inv.Endpoints[0].Params = nil
	signals = flowRoutingSignals(inv, 0)
	if signals["url.corpus"] == 0 || signals["endpoint.param:any"] != 0 {
		t.Errorf("param-less corpus signals=%v, want corpus only", signals)
	}
}
