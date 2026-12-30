package main

// NEXT30 Lane B tools applicability: generic-only 47
// re-audited ek-ek. Eleven distinct tools move to
// specific-signal gating (seed census 105->116 specific /
// 47->36 generic-only, 406 seed rows / 152 tools, NEXT29
// census tareeka exact), two correctness gates inside the
// generic set (gowitness.f2, wfuzz.f2), and the remaining
// 36 generic-only tools are test-pinned with their NA
// wajah below. Every new gate carries its producer plus
// false-positive control; approve/manual gates sacred:
// signal alone never runs approve/manual flows.
//
// Upload/share: surface.upload / surface.share-link have
// producers (NEXT27) but no external consumer flow in the
// catalog. No flow is added here on purpose: no catalog
// tool is upload/share-specific, a definition-only wfuzz
// multipart flow would be catalog fiction (no argv/lease/
// parser wiring) and would move the 443-flow denominator
// across lanes; upload testing is state-changing and
// needs the own-account + cleanup design of the hunter
// lane (BC40 identify-only, share-link hunter alag lane).
// The absence is pinned below so the gap stays named.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/multiflow"
	"shikari/discovery"
	"shikari/tools"
)

func TestNext30ApplicabilityGatesSeeded(t *testing.T) {
	flows := next29FlowSignals(t)
	want := map[string]string{
		"hakrawler.f3-subs-mode-only-wildcard":          "host.live,scope.wildcard",
		"cariddi.f3-intensive-subdomain-crawl-wildcard": "host.live,scope.wildcard",
		"subfinder.f3-recursive-zones":                  "scope.root,dns.subzone",
		"subfinder.f5-multi-root-estate":                "scope.root,scope.multi-root",
		"chaos.f3-list-mode-multi-root":                 "scope.root,scope.multi-root",
		"paramspider.f2-auto-list":                      "scope.root,scope.multi-root",
		"qsreplace.f1-param-value-replacement-with":     "url.corpus,endpoint.param:any",
		"qsreplace.f2-param-name-inventory-collapse":    "url.corpus,endpoint.param:any",
		"unfurl.f2-param-key-frequency-inventory":       "url.corpus,endpoint.param:any",
		"wireshark.f1-gui-pcap-analysis":                "file.staged:pcap",
		"asnmap.f2-asn-ranges-for-scope":                "scope.root,asn.known",
		"puredns.f3-permutation-candidate-resolve":      "host.candidate:permutation",
		"httpx.f3-redirect-mapping":                     "host.live,host.redirect",
		"httpx.f4-pivot-fingerprints":                   "host.resolved,tech.known",
		// Correctness gates inside the generic set: count
		// nahi badhaya, input shape sahi kiya.
		"gowitness.f2-single-url-evidence-shot": "endpoint.selected",
		"wfuzz.f2-auth-header-fuzz-own":         "host.live,endpoint.selected",
	}
	if len(want) != 16 {
		t.Fatalf("gate table %d, want 16 distinct flows", len(want))
	}
	for id, sig := range want {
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
	for _, kind := range []string{"scope.wildcard", "scope.multi-root",
		"dns.subzone", "host.redirect", "host.candidate:permutation",
		"asn.known"} {
		if len(seen[kind]) == 0 {
			t.Errorf("census missing %s", kind)
		}
	}
	// Upload/share consumer gap, named and pinned (header).
	for id, sigs := range flows {
		for _, sig := range sigs {
			if sig == "surface.upload" || sig == "surface.share-link" {
				t.Errorf("%s consumes %s: upload/share consumer flow added without hunter-lane design", id, sig)
			}
		}
	}
}

// next30GenericOnlyNA is the re-audit verdict for every
// tool that stays generic-only: producer tools whose
// generic input IS the correct input, approve/manual/
// calibration-gated tools, and transforms whose specific
// gate would cut real coverage. A future lane that gates
// one of these must move it out of this map with its
// producer + FP control named.
var next30GenericOnlyNA = map[string]string{
	"alterx":       "permutation producer, host.resolved is its input corpus",
	"assetfinder":  "passive producer, scope.root is its input",
	"cdncheck":     "verdict producer (proxy/waf/dedicated), host.resolved sahi",
	"cewl":         "corpus transform, url.corpus sahi",
	"cloudlist":    "own-account auth + provider key gate pehle se hai",
	"corsy":        "any live endpoint can carry CORS headers, surface.api gate misses non-API",
	"dnsrecon":     "DNS producer, approve:dns/bruteforce sacred",
	"dnsx":         "DNS producer, variant Match scope=root asal gate hai",
	"feroxbuster":  "approve:payloads + calibration hi sach hai",
	"findomain":    "passive producer, scope.root sahi",
	"gau":          "archive producer, scope.root sahi",
	"getJS":        "JS producer, js.bundle gate chicken-egg",
	"gf":           "pattern classes path+param dono, param gate coverage ghataata",
	"gospider":     "crawl producer; sitemap mode sitemap discovery hi hai",
	"gotator":      "permutation producer, host.resolved sahi",
	"gowitness":    "evidence producer, host.live sahi (f2 correctness gate alag)",
	"jq":           "internal glue over session files",
	"massdns":      "manual backend for shuffledns/puredns",
	"ncat":         "approve:replay banner / manual listener, port.open sahi",
	"nmap":         "port.open sahi, naabu-absent absence-signal ban nahi sakta",
	"pdtm":         "manual setup lane",
	"s3enum":       "bucket enumeration producer, bucket gate chicken-egg",
	"shuffledns":   "DNS producer, host.candidate sahi",
	"sigsubs":      "passive producer, scope.root sahi",
	"subEX":        "passive producer, scope.root sahi",
	"theharvester": "passive producer / manual superseded",
	"traceroute":   "manual diagnostic, host.resolved sahi",
	"uncover":      "passive producer + key gate",
	"unew":         "local dedup glue",
	"urlcrazy":     "brand typosquat producer, scope.root sahi",
	"urlfinder":    "passive producer, scope.root sahi",
	"uro":          "manual superseded routing record",
	"waybackurls":  "archive producer, scope.root sahi",
	"wfuzz":        "approve:payloads + calibration (f2 correctness gate alag)",
	"wget":         "manual diagnostic / superseded mirror",
	"whois":        "passive producer, scope.root sahi",
}

func TestNext30CensusGenericOnlyNA(t *testing.T) {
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
	// NEXT31 superseded this pin (116->125, 36->27), then
	// NEXT32 moved gau/gf/nmap (125->128 specific,
	// 27->24 generic-only); the NEXT30 NA map below is
	// historical, current map is next32GenericOnlyNA in
	// orch_next32_test.go.
	if len(specific) != 145 {
		t.Fatalf("specific=%d, want 145 distinct (NEXT119 P3/P4 teen) (NEXT32)", len(specific))
	}
	var genericOnly []string
	for tool := range toolsSeen {
		if !specific[tool] {
			genericOnly = append(genericOnly, tool)
		}
	}
	sort.Strings(genericOnly)
	if len(genericOnly) != 7 {
		t.Fatalf("generic-only=%d %v, want 7 (NEXT167 jq specific flip)", len(genericOnly), genericOnly)
	}
	for _, tool := range genericOnly {
		if next30GenericOnlyNA[tool] == "" {
			t.Errorf("generic-only %s has no named NA wajah", tool)
		}
	}
	moved31 := map[string]bool{"alterx": true, "gotator": true,
		"gospider": true, "gowitness": true, "dnsrecon": true,
		"dnsx": true, "shuffledns": true, "wfuzz": true,
		"cdncheck": true,
		// NEXT32 moves (wajah orch_next32_test.go header).
		"gau": true, "gf": true, "nmap": true,
		// NEXT114 P1 moves.
		"getJS": true, "cloudlist": true, "corsy": true,
		"feroxbuster": true, "s3enum": true,
		// NEXT116 P2 moves.
		"assetfinder": true, "cewl": true, "findomain": true,
		"massdns": true, "sigsubs": true, "subEX": true,
		"urlfinder": true, "waybackurls": true,
		// NEXT119 P3/P4 moves.
		"uncover": true, "ncat": true, "theharvester": true, "jq": true /* NEXT167 */}
	for tool := range next30GenericOnlyNA {
		if moved31[tool] {
			if !specific[tool] {
				t.Errorf("NEXT31 move %s not specific", tool)
			}
			continue
		}
		if specific[tool] || !toolsSeen[tool] {
			t.Errorf("NA map stale: %s specific=%v seen=%v", tool, specific[tool], toolsSeen[tool])
		}
	}
}

func TestNext30SelectFlowsBothSides(t *testing.T) {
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
		"key:pdcp": 0.9, "session.own": 0.9}
	d := decide(base, map[string]bool{"payloads": true})
	for id, absent := range map[string]string{
		"hakrawler.f3-subs-mode-only-wildcard":          "scope.wildcard",
		"cariddi.f3-intensive-subdomain-crawl-wildcard": "scope.wildcard",
		"subfinder.f3-recursive-zones":                  "dns.subzone",
		"subfinder.f5-multi-root-estate":                "scope.multi-root",
		"chaos.f3-list-mode-multi-root":                 "scope.multi-root",
		"paramspider.f2-auto-list":                      "scope.multi-root",
		"qsreplace.f1-param-value-replacement-with":     "endpoint.param:any",
		"unfurl.f2-param-key-frequency-inventory":       "endpoint.param:any",
		"asnmap.f2-asn-ranges-for-scope":                "asn.known",
		"puredns.f3-permutation-candidate-resolve":      "host.candidate:permutation",
		"httpx.f3-redirect-mapping":                     "host.redirect",
		"httpx.f4-pivot-fingerprints":                   "tech.known",
	} {
		if d[id].Selected || d[id].Reason != "skipped:signal-absent:"+absent {
			t.Errorf("%s on generic-only = %+v, want signal-absent:%s", id, d[id], absent)
		}
	}
	// Manual sacred: pcap signal ke bina bhi manual, signal
	// ke saath bhi manual (task card, execution nahi).
	if d["wireshark.f1-gui-pcap-analysis"].Selected {
		t.Errorf("wireshark manual selected: %+v", d["wireshark.f1-gui-pcap-analysis"])
	}
	full := tools.FlowSignals{}
	for k, v := range base {
		full[k] = v
	}
	for _, k := range []string{"scope.wildcard", "scope.multi-root",
		"dns.subzone", "endpoint.param:any", "asn.known",
		"host.candidate:permutation", "host.redirect", "tech.known",
		"file.staged:pcap"} {
		full[k] = 0.9
	}
	d = decide(full, map[string]bool{"payloads": true})
	for _, id := range []string{"hakrawler.f3-subs-mode-only-wildcard",
		"cariddi.f3-intensive-subdomain-crawl-wildcard",
		"subfinder.f3-recursive-zones", "subfinder.f5-multi-root-estate",
		"chaos.f3-list-mode-multi-root", "paramspider.f2-auto-list",
		"qsreplace.f1-param-value-replacement-with",
		"qsreplace.f2-param-name-inventory-collapse",
		"unfurl.f2-param-key-frequency-inventory",
		"asnmap.f2-asn-ranges-for-scope",
		"puredns.f3-permutation-candidate-resolve",
		"httpx.f3-redirect-mapping", "httpx.f4-pivot-fingerprints",
		"gowitness.f2-single-url-evidence-shot",
		"wfuzz.f2-auth-header-fuzz-own"} {
		if !d[id].Selected {
			t.Errorf("%s with surface not selected: %+v", id, d[id])
		}
	}
	if d["wireshark.f1-gui-pcap-analysis"].Selected ||
		!strings.HasPrefix(d["wireshark.f1-gui-pcap-analysis"].Reason, "skipped:manual:") {
		t.Errorf("wireshark with pcap = %+v, want manual task card", d["wireshark.f1-gui-pcap-analysis"])
	}
	// Signal alone never runs approve flows (gate sacred).
	d = decide(full, nil)
	for _, id := range []string{"cariddi.f3-intensive-subdomain-crawl-wildcard",
		"wfuzz.f2-auth-header-fuzz-own"} {
		if d[id].Selected {
			t.Errorf("%s selected without approve: %+v", id, d[id])
		}
	}
}

func TestNext30ScopeShapeProducers(t *testing.T) {
	kinds := func(s *core.Scope) map[string][]multiflow.Signal {
		return lane3Kinds(multiflowLane3ScopeSignals(s))
	}
	// Wildcard + single root: wildcard mint, multi-root 0.
	k := kinds(&core.Scope{Target: "example.test",
		InScope: []string{"example.test", "*.example.test", "api.example.test"}})
	if len(k["scope.wildcard"]) != 1 || len(k["scope.multi-root"]) != 0 {
		t.Fatalf("wildcard single-root: %+v", k)
	}
	// Two roots, no wildcard: multi-root mint, wildcard 0.
	k = kinds(&core.Scope{Target: "example.test",
		InScope: []string{"example.test", "example.org", "api.example.org"}})
	if len(k["scope.multi-root"]) != 1 || len(k["scope.wildcard"]) != 0 {
		t.Fatalf("multi-root: %+v", k)
	}
	if got := k["scope.multi-root"][0].Attrs["roots"]; got != "example.org,example.test" {
		t.Fatalf("multi-root roots=%q", got)
	}
	// FP: bare *, TLD wildcard, CIDR, duplicates mint nothing.
	k = kinds(&core.Scope{Target: "example.test",
		InScope: []string{"*", "*.com", "203.0.113.0/24", "example.test", "example.test"}})
	if len(k["scope.wildcard"]) != 0 || len(k["scope.multi-root"]) != 0 {
		t.Fatalf("scope FP minted: %+v", k)
	}
}

func TestNext30StoreProducers(t *testing.T) {
	facts := multiflowFacts{
		Inv: discovery.Inventory{Target: "example.test"},
		Store: &discovery.AssetStore{Hosts: []discovery.HostAsset{
			{Name: "dev.corp.example.test", Live: true, InScope: true, Status: 200},
			{Name: "api.example.test", Live: true, InScope: true, Status: 302},
			{Name: "old.example.test", Live: true, InScope: true, Status: 200,
				URL: "https://api.example.test/"},
			{Name: "stage-api.example.test", InScope: true, Sources: []string{"alterx"}},
			{Name: "found.example.test", InScope: true, Sources: []string{"subfinder"}},
			{Name: "done.example.test", InScope: true, Sources: []string{"gotator"},
				IPs: []string{"203.0.113.9"}},
			{Name: "dev.corp.evil.example.net", Live: true, InScope: false, Status: 302},
		}},
	}
	k := lane3Kinds(multiflowLane3Signals(facts))
	if len(k["dns.subzone"]) != 1 || k["dns.subzone"][0].Target != "corp.example.test" {
		t.Fatalf("dns.subzone=%+v, want corp.example.test only", k["dns.subzone"])
	}
	if len(k["host.redirect"]) != 2 {
		t.Fatalf("host.redirect=%+v, want api(302)+old(off-host)", k["host.redirect"])
	}
	if len(k["host.candidate:permutation"]) != 1 ||
		k["host.candidate:permutation"][0].Target != "stage-api.example.test" {
		t.Fatalf("permutation=%+v, want stage-api only", k["host.candidate:permutation"])
	}
	// FP: flat estate, 200 same-host, passive-only candidates.
	facts.Store.Hosts = []discovery.HostAsset{
		{Name: "api.example.test", Live: true, InScope: true, Status: 200,
			URL: "https://api.example.test/", Sources: []string{"subfinder"}},
	}
	k = lane3Kinds(multiflowLane3Signals(facts))
	if len(k["dns.subzone"]) != 0 || len(k["host.redirect"]) != 0 ||
		len(k["host.candidate:permutation"]) != 0 {
		t.Fatalf("store FP minted: %+v", k)
	}
	// Ledger parity: reselect store signals mint the same
	// store-derived kinds.
	dir := t.TempDir()
	st := discovery.NewAssetStore("example.test")
	st.Hosts = []discovery.HostAsset{
		{Name: "dev.corp.example.test", Live: true, InScope: true, Status: 302},
		{Name: "stage-api.example.test", InScope: true, Sources: []string{"gotator"}},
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
	for _, kind := range []string{"dns.subzone", "host.redirect",
		"host.candidate:permutation"} {
		if signals[kind] == 0 {
			t.Errorf("reselect parity missing %s: %v", kind, signals)
		}
	}
}

func TestNext30ASNProducer(t *testing.T) {
	scope := &core.Scope{Target: "example.test",
		InScope: []string{"*.example.test", "example.test"}}
	parse := func(tool, out string) map[string][]multiflow.Signal {
		job := multiflow.Job{FlowID: tool + ".f1", Tool: tool, Target: "example.test"}
		return lane3Kinds(multiflowParseLane3Output(job, []byte(out), scope, nil))
	}
	k := parse("asnmap",
		`{"input":"app.example.test","asn":"AS15169","as_name":"EXAMPLE","as_range":["203.0.113.0/24"]}`+"\n"+
			`{"input":"app.example.test","asn":"AS15169"}`+"\n"+
			`{"input":"evil.example.net","asn":"AS64500"}`+"\n"+
			`{"input":"app.example.test","asn":"AS0"}`+"\n"+
			`{"input":"app.example.test","asn":"AS64512"}`+"\n"+
			`{"input":"app.example.test","asn":"not-an-asn"}`)
	if len(k["asn.known"]) != 1 || k["asn.known"][0].Target != "AS15169" {
		t.Fatalf("asn.known=%+v, want one AS15169 (dedup, FP 0)", k["asn.known"])
	}
	// An asn-shaped field in another tool's output is not
	// evidence.
	k = parse("httpx", `{"host":"app.example.test","url":"https://app.example.test","asn":"AS15169"}`)
	if len(k["asn.known"]) != 0 {
		t.Fatalf("httpx asn field minted: %+v", k["asn.known"])
	}
}
