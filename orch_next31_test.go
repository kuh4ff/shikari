package main

// NEXT31 tools applicability: generic-only 36 re-audited
// ek-ek. Nine distinct tools move to specific-signal
// gating (seed census 116->125 specific / 36->27
// generic-only, 406 seed rows / 152 tools, NEXT29 census
// tareeka exact), five correctness gates inside the
// generic set, and the remaining 27 generic-only tools
// are test-pinned with their NA wajah below. Every new
// gate carries its producer plus false-positive control;
// approve/manual gates sacred: signal alone never runs
// approve/manual flows, zabardasti run 0.
//
// The DNS-brute gate is uniform across all six DNS-brute
// flows (amass/puredns/gobuster were already specific
// tools; their gate is correctness, count nahi badhaya):
// brute invents subdomain names, and only an attested
// wildcard scope authorises probing invented names. On
// an exact-host scope the invented names are outside the
// attested surface.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"shikari/discovery"
	"shikari/tools"
)

func TestNext31ApplicabilityGatesSeeded(t *testing.T) {
	flows := next29FlowSignals(t)
	want := map[string]string{
		// Estate-shape corpus gates (new producers).
		"alterx.f1-permutation-from-real-names":     "host.resolved,host.resolved:multi",
		"alterx.f2-enrich-mode-with-observed":       "host.resolved,host.resolved:multi",
		"gotator.f1-permutation-with-depth-numbers": "host.resolved,host.resolved:multi",
		"gospider.f3-concurrent-multi-base-estate":  "host.live,host.live:multi",
		"gowitness.f1-screenshot-live-in-scope":     "host.live,host.live:multi",
		// DNS-brute uniform wildcard gate (approve sacred).
		"dnsrecon.f3-t-brt-brute-wildcard":        "scope.root,scope.wildcard",
		"dnsx.f5-brute":                           "scope.root,scope.wildcard",
		"shuffledns.f2-brute-mode-approve-gated":  "scope.root,scope.wildcard",
		"amass.f4-brute-alts":                     "scope.root,scope.wildcard",
		"puredns.f2-brute-wordlist-approve-gated": "scope.root,scope.wildcard",
		"gobuster.f2-dns-mode-brute-approve":      "scope.root,scope.wildcard",
		// Existing-producer gates.
		"wfuzz.fb1-param-value-fuzz-flow":                "endpoint.selected,endpoint.param:any",
		"cdncheck.f2-provider-identification-naabu-nmap": "host.resolved,ip.resolved",
		// Correctness gates inside the generic set: count
		// nahi badhaya, input shape sahi kiya.
		"getJS.f1-js-extraction-from-page":       "endpoint.selected",
		"getJS.f2-complete-mode-incl-inline":     "endpoint.selected",
		"gau.f2-per-host-deep":                   "scope.root,host.live",
		"waybackurls.f2-exact-host":              "scope.root,host.live",
		"massdns.f1-bulk-dns-resolution-backend": "host.candidate",
		"dnsx.f4-record-sweep":                   "scope.root",
	}
	if len(want) != 19 {
		t.Fatalf("gate table %d, want 19 distinct flows", len(want))
	}
	for id, sig := range want {
		if got := strings.Join(flows[id], ","); got != sig {
			t.Errorf("%s signals=%q, want %q", id, got, sig)
		}
	}
	// Fallbacks stay generic so small estates keep a pass:
	// pattern-targeted alterx, prefix/suffix gotator,
	// single-host crawl/screenshot.
	for id, sig := range map[string]string{
		"alterx.f3-pattern-targeted-small":       "host.resolved",
		"gotator.f2-prefix-suffix-list-targeted": "host.resolved",
		"gospider.f1-crawl-js-form-extraction":   "host.live",
		"gowitness.f2-single-url-evidence-shot":  "endpoint.selected",
	} {
		if got := strings.Join(flows[id], ","); got != sig {
			t.Errorf("fallback %s signals=%q, want %q", id, got, sig)
		}
	}
	seen := map[string][]string{}
	for _, row := range multiflowSignalCensus() {
		seen[row.Kind] = row.Producers
		if len(row.Producers) == 0 {
			t.Errorf("signal kind %s (%d flows) producer-less", row.Kind, row.Flows)
		}
	}
	for _, kind := range []string{"host.resolved:multi", "host.live:multi"} {
		if len(seen[kind]) == 0 {
			t.Errorf("census missing %s", kind)
		}
	}
	if len(seen) != 68 {
		t.Errorf("census kinds=%d, want 68 distinct", len(seen))
	}
}

// next31GenericOnlyNA is the re-audit verdict for every
// tool that stays generic-only. A future lane that gates
// one of these must move it out of this map with its
// producer + FP control named.
var next31GenericOnlyNA = map[string]string{
	"assetfinder":  "passive producer, scope.root sahi; related-roots f2 scope-decision queue hand-off hai, gate absence-shape ban nahi sakta",
	"cewl":         "corpus transform, url.corpus sahi; f2 auth own-session gate pehle se",
	"cloudlist":    "own-account auth + provider key gate pehle se hai",
	"corsy":        "any live endpoint can carry CORS headers, surface.api gate misses non-API",
	"feroxbuster":  "approve:payloads + calibration hi sach hai; f3 resume own-run state hai, staged fact nahi",
	"findomain":    "passive producer, scope.root sahi; f2 monitoring-diff ko prior-run baseline chahiye jo hunt facts me hai hi nahi",
	"gau":          "archive producer, scope.root sahi (f2 per-host correctness gate alag)",
	"getJS":        "JS producer, js.bundle gate chicken-egg (page-URL correctness gate alag)",
	"gf":           "pattern classes path+param dono, param gate coverage ghataata; f2 custom pattern operator choice hai, stack fact nahi",
	"jq":           "internal glue over session files",
	"massdns":      "manual backend for shuffledns/puredns (candidate-list correctness gate alag)",
	"ncat":         "approve:replay banner / manual listener, port.open sahi; oast.ready gate ulta hoga",
	"nmap":         "port.open sahi; f2 naabu-absent aur f5 version-unknown dono absence-signal hain, ban nahi sakte",
	"pdtm":         "manual setup lane",
	"s3enum":       "bucket enumeration producer, bucket gate chicken-egg",
	"sigsubs":      "passive producer, scope.root sahi",
	"subEX":        "passive producer, scope.root sahi",
	"theharvester": "passive producer / manual superseded",
	"traceroute":   "manual diagnostic, host.resolved sahi",
	"uncover":      "passive producer + key gate",
	"unew":         "local dedup glue",
	"urlcrazy":     "brand typosquat producer, scope.root sahi",
	"urlfinder":    "passive producer, scope.root sahi",
	"uro":          "manual superseded routing record",
	"waybackurls":  "archive producer, scope.root sahi (f2 exact-host correctness gate alag)",
	"wget":         "manual diagnostic / superseded mirror",
	"whois":        "passive producer, scope.root sahi; sibling lead scope queue hand-off hai",
}

func TestNext31CensusGenericOnlyNA(t *testing.T) {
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
	if len(specific) != 125 {
		t.Fatalf("specific=%d, want 125 distinct", len(specific))
	}
	var genericOnly []string
	for tool := range toolsSeen {
		if !specific[tool] {
			genericOnly = append(genericOnly, tool)
		}
	}
	sort.Strings(genericOnly)
	if len(genericOnly) != 27 {
		t.Fatalf("generic-only=%d %v, want 27", len(genericOnly), genericOnly)
	}
	for _, tool := range genericOnly {
		if next31GenericOnlyNA[tool] == "" {
			t.Errorf("generic-only %s has no named NA wajah", tool)
		}
	}
	for tool := range next31GenericOnlyNA {
		if specific[tool] || !toolsSeen[tool] {
			t.Errorf("NA map stale: %s specific=%v seen=%v", tool, specific[tool], toolsSeen[tool])
		}
	}
	// The nine NEXT31 moves, distinct.
	for _, tool := range []string{"alterx", "gotator", "gospider",
		"gowitness", "dnsrecon", "dnsx", "shuffledns", "wfuzz",
		"cdncheck"} {
		if !specific[tool] {
			t.Errorf("NEXT31 move %s not specific", tool)
		}
	}
}

func TestNext31SelectFlowsBothSides(t *testing.T) {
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
	approve := map[string]bool{"payloads": true, "bruteforce": true}
	d := decide(base, approve)
	for id, absent := range map[string]string{
		"alterx.f1-permutation-from-real-names":          "host.resolved:multi",
		"alterx.f2-enrich-mode-with-observed":            "host.resolved:multi",
		"gotator.f1-permutation-with-depth-numbers":      "host.resolved:multi",
		"gospider.f3-concurrent-multi-base-estate":       "host.live:multi",
		"gowitness.f1-screenshot-live-in-scope":          "host.live:multi",
		"dnsrecon.f3-t-brt-brute-wildcard":               "scope.wildcard",
		"dnsx.f5-brute":                                  "scope.wildcard",
		"shuffledns.f2-brute-mode-approve-gated":         "scope.wildcard",
		"amass.f4-brute-alts":                            "scope.wildcard",
		"puredns.f2-brute-wordlist-approve-gated":        "scope.wildcard",
		"gobuster.f2-dns-mode-brute-approve":             "scope.wildcard",
		"wfuzz.fb1-param-value-fuzz-flow":                "endpoint.param:any",
		"cdncheck.f2-provider-identification-naabu-nmap": "ip.resolved",
	} {
		if d[id].Selected || d[id].Reason != "skipped:signal-absent:"+absent {
			t.Errorf("%s on generic-only = %+v, want signal-absent:%s", id, d[id], absent)
		}
	}
	// Fallbacks selected on the generic surface.
	for _, id := range []string{"alterx.f3-pattern-targeted-small",
		"gotator.f2-prefix-suffix-list-targeted",
		"gospider.f1-crawl-js-form-extraction",
		"gowitness.f2-single-url-evidence-shot",
		"getJS.f1-js-extraction-from-page",
		"gau.f2-per-host-deep", "waybackurls.f2-exact-host",
		"dnsx.f4-record-sweep"} {
		if !d[id].Selected {
			t.Errorf("fallback/correctness %s not selected: %+v", id, d[id])
		}
	}
	// Manual sacred: candidate signal ke saath bhi manual.
	if d["massdns.f1-bulk-dns-resolution-backend"].Selected ||
		!strings.HasPrefix(d["massdns.f1-bulk-dns-resolution-backend"].Reason, "skipped:manual:") {
		t.Errorf("massdns = %+v, want manual task card", d["massdns.f1-bulk-dns-resolution-backend"])
	}
	full := tools.FlowSignals{}
	for k, v := range base {
		full[k] = v
	}
	for _, k := range []string{"host.resolved:multi", "host.live:multi",
		"scope.wildcard", "endpoint.param:any", "ip.resolved"} {
		full[k] = 0.9
	}
	d = decide(full, approve)
	for _, id := range []string{"alterx.f1-permutation-from-real-names",
		"alterx.f2-enrich-mode-with-observed",
		"gotator.f1-permutation-with-depth-numbers",
		"gospider.f3-concurrent-multi-base-estate",
		"gowitness.f1-screenshot-live-in-scope",
		"dnsrecon.f3-t-brt-brute-wildcard", "dnsx.f5-brute",
		"shuffledns.f2-brute-mode-approve-gated", "amass.f4-brute-alts",
		"puredns.f2-brute-wordlist-approve-gated",
		"gobuster.f2-dns-mode-brute-approve",
		"wfuzz.fb1-param-value-fuzz-flow",
		"cdncheck.f2-provider-identification-naabu-nmap"} {
		if !d[id].Selected {
			t.Errorf("%s with surface not selected: %+v", id, d[id])
		}
	}
	// Signal alone never runs approve flows (gate sacred):
	// wildcard/param surface ke saath bhi approve chahiye.
	d = decide(full, nil)
	for _, id := range []string{"dnsrecon.f3-t-brt-brute-wildcard",
		"dnsx.f5-brute", "shuffledns.f2-brute-mode-approve-gated",
		"amass.f4-brute-alts", "puredns.f2-brute-wordlist-approve-gated",
		"gobuster.f2-dns-mode-brute-approve",
		"wfuzz.fb1-param-value-fuzz-flow"} {
		if d[id].Selected {
			t.Errorf("%s selected without approve: %+v", id, d[id])
		}
	}
}

func TestNext31StoreProducers(t *testing.T) {
	facts := multiflowFacts{
		Inv: discovery.Inventory{Target: "example.test"},
		Store: &discovery.AssetStore{Hosts: []discovery.HostAsset{
			{Name: "example.test", Live: true, InScope: true},
			{Name: "api.example.test", Live: true, InScope: true},
			{Name: "API.example.test.", InScope: true, IPs: []string{"203.0.113.9"}},
			{Name: "dev.example.test", InScope: true, CNAME: []string{"dev.cdn.example.net"}},
			{Name: "stage.example.test", InScope: true, IPs: []string{"203.0.113.10"}},
			{Name: "ghost.example.test", InScope: true, Sources: []string{"subfinder"}},
			{Name: "api.other.test", Live: true, InScope: true, IPs: []string{"203.0.113.11"}},
			{Name: "evil.example.test", Live: true, InScope: false, IPs: []string{"203.0.113.12"}},
		}},
	}
	k := lane3Kinds(multiflowLane3Signals(facts))
	if len(k["host.resolved:multi"]) != 1 ||
		k["host.resolved:multi"][0].Attrs["count"] != "3" {
		t.Fatalf("host.resolved:multi=%+v, want one count=3 (api/dev/stage, dup+ghost+other+evil 0)",
			k["host.resolved:multi"])
	}
	if len(k["host.live:multi"]) != 1 ||
		k["host.live:multi"][0].Attrs["count"] != "3" {
		t.Fatalf("host.live:multi=%+v, want one count=3 (root/api/other, evil 0)",
			k["host.live:multi"])
	}
	// FP: apex + one live sub + one unresolved candidate.
	facts.Store.Hosts = []discovery.HostAsset{
		{Name: "example.test", Live: true, InScope: true},
		{Name: "api.example.test", InScope: true, IPs: []string{"203.0.113.9"}},
		{Name: "dev.example.test", InScope: true, Sources: []string{"subfinder"}},
	}
	k = lane3Kinds(multiflowLane3Signals(facts))
	if len(k["host.resolved:multi"]) != 0 || len(k["host.live:multi"]) != 0 {
		t.Fatalf("store FP minted: resolved=%+v live=%+v",
			k["host.resolved:multi"], k["host.live:multi"])
	}
	// Ledger parity: reselect store signals mint the same
	// estate-shape kinds.
	dir := t.TempDir()
	st := discovery.NewAssetStore("example.test")
	st.Hosts = []discovery.HostAsset{
		{Name: "example.test", Live: true, InScope: true},
		{Name: "api.example.test", Live: true, InScope: true},
		{Name: "dev.example.test", InScope: true, IPs: []string{"203.0.113.9"}},
		{Name: "stage.example.test", InScope: true, IPs: []string{"203.0.113.10"}},
	}
	data, err := json.Marshal(st)
	if err != nil {
		t.Fatal(err)
	}
	if err := os.MkdirAll(filepath.Join(dir, "discovery"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "discovery", "assets.json"), data, 0o600); err != nil {
		t.Fatal(err)
	}
	signals := flowRoutingStoreSignals(dir)
	for _, kind := range []string{"host.resolved:multi", "host.live:multi"} {
		if signals[kind] == 0 {
			t.Errorf("reselect parity missing %s: %v", kind, signals)
		}
	}
}
