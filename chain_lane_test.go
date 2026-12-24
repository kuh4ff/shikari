package main

// Chain lane lab proof (25 Dec 2026): ek tool ka output dusre
// tool ka signal banta hai ya nahi -- canned tool outputs
// (real shapes: subfinder/dnsx/httpx/naabu/katana/ffuf/arjun/
// nuclei/dalfox JSON) through the real parser + real variant
// table + real worklist, asserting the downstream job mints
// in the same run with parent linkage. No network, no binary:
// the runner returns parsed signals from canned bytes exactly
// as multiflowRunGenericJob does after execution.

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/multiflow"
	"shikari/discovery"
	"shikari/tools"
)

func chainScope() *core.Scope {
	return &core.Scope{Target: "example.test", InScope: []string{"*.example.test"}}
}

func chainParse(t *testing.T, tool, flow, out string) []multiflow.Signal {
	t.Helper()
	job := multiflow.Job{FlowID: flow, Tool: tool, Target: "example.test"}
	parsed, err := multiflowParseToolOutput(job, []byte(out), chainScope())
	if err != nil {
		t.Fatalf("%s parse: %v", tool, err)
	}
	return append(parsed.Signals,
		multiflowParseLane3Output(job, []byte(out), chainScope(), nil)...)
}

func chainFind(sigs []multiflow.Signal, kind string) *multiflow.Signal {
	for i := range sigs {
		if sigs[i].Kind == kind {
			return &sigs[i]
		}
	}
	return nil
}

func TestChainToolOutputSignals(t *testing.T) {
	// dnsx resolved + cname -> host.resolved{cname} (httpx +
	// cname-takeover consumers). NXDOMAIN mints no resolved.
	sigs := chainParse(t, "dnsx", "dnsx.resolve-gate",
		`{"host":"api.example.test","a":["93.184.216.34"],"cname":["api.cdn.example.test"],"status_code":"NOERROR"}`)
	res := chainFind(sigs, "host.resolved")
	if res == nil || res.Target != "api.example.test" || res.Attrs["cname"] == "" {
		t.Fatalf("dnsx host.resolved missing/cname-less: %+v", sigs)
	}
	sigs = chainParse(t, "dnsx", "dnsx.resolve-gate",
		`{"host":"gone.example.test","cname":["gone.cdn.example.test"],"status_code":"NXDOMAIN"}`)
	if chainFind(sigs, "host.resolved") != nil {
		t.Fatalf("NXDOMAIN minted host.resolved: %+v", sigs)
	}
	if chainFind(sigs, "dns.cname-dangling") == nil {
		t.Fatalf("NXDOMAIN+CNAME lost dns.cname-dangling: %+v", sigs)
	}

	// httpx with IP in host field -> enriched host.live on the
	// hostname, tech attrs for nuclei/ffuf Match, tech:wordpress.
	sigs = chainParse(t, "httpx", "httpx.live-fingerprint",
		`{"url":"https://api.example.test","input":"api.example.test","host":"93.184.216.34","status_code":200,"title":"Admin Login","tech":["WordPress","PHP"],"webserver":"nginx"}`)
	live := chainFind(sigs, "host.live")
	if live == nil || live.Target != "api.example.test" ||
		!strings.Contains(live.Attrs["tech"], "wordpress") ||
		live.Attrs["knownfiles"] != "true" || live.Attrs["pivot"] != "true" {
		t.Fatalf("httpx enriched host.live missing: %+v", sigs)
	}
	if chainFind(sigs, "tech:wordpress") == nil {
		t.Fatalf("httpx tech:wordpress missing: %+v", sigs)
	}
	if chainFind(sigs, "host.interesting") == nil {
		t.Fatalf("httpx admin title host.interesting missing: %+v", sigs)
	}

	// naabu host:port -> aggregate port.open + nonstandard subset.
	sigs = chainParse(t, "naabu", "naabu.top100-sweep",
		"api.example.test:8443\napi.example.test:22\napi.example.test:27017")
	var agg, nonStd *multiflow.Signal
	for i := range sigs {
		if sigs[i].Kind == "port.open" && sigs[i].Attrs["scope"] == "host" {
			if sigs[i].Attrs["web"] == "nonstandard" {
				nonStd = &sigs[i]
			} else {
				agg = &sigs[i]
			}
		}
	}
	if agg == nil || agg.Attrs["ports"] != "22,8443,27017" {
		t.Fatalf("naabu aggregate port.open wrong: %+v", sigs)
	}
	if nonStd == nil || nonStd.Attrs["ports"] != "22,27017" {
		t.Fatalf("naabu nonstandard port.open wrong: %+v", sigs)
	}

	// katana URL -> endpoint.selected target=URL + param + corpus.
	sigs = chainParse(t, "katana", "katana.standard-unauth",
		"{\"endpoint\":\"https://api.example.test/api/users?id=7\"}\n{\"endpoint\":\"https://api.example.test/app.js\"}")
	sel := chainFind(sigs, "endpoint.selected")
	if sel == nil || sel.Target != "https://api.example.test/api/users?id=7" ||
		sel.Attrs["ranked"] != "true" || sel.Attrs["method"] != "GET" {
		t.Fatalf("katana endpoint.selected wrong: %+v", sigs)
	}
	if chainFind(sigs, "endpoint.param:any") == nil ||
		chainFind(sigs, "url.corpus") == nil ||
		chainFind(sigs, "js.bundle") == nil {
		t.Fatalf("katana param/corpus/js signals missing: %+v", sigs)
	}

	// ffuf pretty JSON -> exposed-path + recursive endpoint.
	sigs = chainParse(t, "ffuf", "ffuf.content-precision",
		"{\n \"results\": [{\"url\":\"https://api.example.test/admin/\",\"status\":301,\"length\":0}]}\n")
	if chainFind(sigs, "candidate:exposed-path") == nil {
		t.Fatalf("ffuf candidate:exposed-path missing: %+v", sigs)
	}
	if sel = chainFind(sigs, "endpoint.selected"); sel == nil ||
		sel.Attrs["recursive"] != "true" {
		t.Fatalf("ffuf recursive endpoint.selected missing: %+v", sigs)
	}

	// arjun map -> endpoint.param:any with hidden param names.
	sigs = chainParse(t, "arjun", "arjun.hidden-params",
		`{"https://api.example.test/search":["debug","admin"]}`)
	par := chainFind(sigs, "endpoint.param:any")
	if par == nil || par.Target != "https://api.example.test/search" ||
		!strings.Contains(par.Attrs["params"], "debug") {
		t.Fatalf("arjun endpoint.param:any wrong: %+v", sigs)
	}

	// nuclei template -> candidate:template-match (f6 consumer).
	sigs = chainParse(t, "nuclei", "nuclei.tech-shard",
		`{"template-id":"wordpress-detect","matched-at":"https://api.example.test/","info":{"severity":"info"}}`)
	tm := chainFind(sigs, "candidate:template-match")
	if tm == nil || tm.Attrs["template"] != "wordpress-detect" ||
		tm.Attrs["url"] != "https://api.example.test/" {
		t.Fatalf("nuclei candidate:template-match wrong: %+v", sigs)
	}

	// dalfox array -> candidate:xss (dom-verify consumer).
	sigs = chainParse(t, "dalfox", "dalfox.reflected-ranked",
		`[{"data":"https://api.example.test/?q=POC","type":"reflected"}]`)
	if chainFind(sigs, "candidate:xss") == nil {
		t.Fatalf("dalfox candidate:xss missing: %+v", sigs)
	}
}

// TestChainWorklistEndToEnd runs the canonical recon chain
// through the real variant table: scope.root -> subfinder ->
// dnsx -> httpx -> {nuclei tech, katana, naabu} -> arjun ->
// nuclei DAST, nuclei -> f6, naabu -> httpx.f2/nmap exact,
// reflecting -> dalfox -> dom-verify. Every hop must mint in
// one Run, parent-linked to the job whose output caused it.
func TestChainWorklistEndToEnd(t *testing.T) {
	variants := multiflow.AllVariants()
	outputs := map[string]string{
		"subfinder.passive-union": `{"host":"api.example.test","source":"crtsh"}`,
		"dnsx.resolve-gate":       `{"host":"api.example.test","a":["93.184.216.34"],"cname":["api.cdn.example.test"],"status_code":"NOERROR"}`,
		"dnsx.cname-takeover-map": `{"host":"api.example.test","cname":["api.cdn.example.test"],"status_code":"NOERROR"}`,
		"httpx.live-fingerprint":  `{"url":"https://api.example.test","input":"api.example.test","host":"93.184.216.34","status_code":200,"title":"Home","tech":["WordPress"]}`,
		"nuclei.tech-shard":       `{"template-id":"wordpress-detect","matched-at":"https://api.example.test/","info":{"severity":"info"}}`,
		"katana.standard-unauth":  "{\"endpoint\":\"https://api.example.test/search?q=1\"}",
		"arjun.hidden-params":     `{"https://api.example.test/search":["debug"]}`,
		"dalfox.reflected-ranked": `[{"data":"https://api.example.test/?q=POC","type":"reflected"}]`,
	}
	ran := map[string]multiflow.Record{}
	wl := multiflow.New(variants, multiflow.Options{Approved: map[string]bool{
		"approve:payloads": true, "approve:portscan": true,
		"approve:exploit": true, "approve:bruteforce": true,
	}})
	wl.Seed(
		multiflow.Signal{Kind: "scope.root", Target: "example.test",
			Attrs: map[string]string{"scope": "root", "roots": "example.test"}},
		multiflow.Signal{Kind: "endpoint.reflecting", Target: "https://api.example.test/?q=1",
			Attrs: map[string]string{"url": "https://api.example.test/?q=1", "param": "q"}},
	)
	wl.Run(func(job multiflow.Job) multiflow.Result {
		if job.FlowID == "naabu.top100-sweep" {
			return multiflow.Result{Signals: multiflowResultSignals(job,
				[]discovery.PortResult{
					{Host: job.Target, Port: 443, Service: "https"},
					{Host: job.Target, Port: 27017, Service: "mongodb"},
				})}
		}
		out, ok := outputs[job.FlowID]
		if !ok {
			return multiflow.Result{}
		}
		parsed, err := multiflowParseToolOutput(job, []byte(out), chainScope())
		if err != nil {
			return multiflow.Result{Err: err}
		}
		sigs := append(parsed.Signals,
			multiflowParseLane3Output(job, []byte(out), chainScope(), nil)...)
		return multiflow.Result{Signals: sigs}
	})
	for _, r := range wl.Records() {
		if r.State == multiflow.StateRan {
			if _, dup := ran[r.Job.FlowID]; !dup {
				ran[r.Job.FlowID] = r
			}
		}
	}
	chain := []string{
		"subfinder.passive-union", "dnsx.resolve-gate",
		"httpx.live-fingerprint", "dnsx.cname-takeover-map",
		"nuclei.tech-shard", "nuclei.f6-reconfirm-single-template",
		"katana.standard-unauth", "arjun.hidden-params",
		"nuclei.dast-fuzz", "naabu.top100-sweep",
		"httpx.f2-non-standard-web-ports", "nmap.exact-port-version",
		"dalfox.reflected-ranked", "dalfox.dom-verify",
	}
	for _, flow := range chain {
		if _, ok := ran[flow]; !ok {
			t.Fatalf("chain hop %s never ran; ran=%v records=%d", flow, keysOf(ran), len(wl.Records()))
		}
	}
	// Parent linkage on the load-bearing hops.
	parentOf := func(flow string) string {
		pid := ran[flow].Job.ParentJobID
		for id, r := range ran {
			if r.Job.ID() == pid {
				return id
			}
		}
		return ""
	}
	for flow, wantParent := range map[string]string{
		"dnsx.resolve-gate":                   "subfinder.passive-union",
		"httpx.live-fingerprint":              "dnsx.resolve-gate",
		"nuclei.f6-reconfirm-single-template": "nuclei.tech-shard",
		"dalfox.dom-verify":                   "dalfox.reflected-ranked",
	} {
		if got := parentOf(flow); got != wantParent {
			t.Fatalf("%s parent=%q, want %q", flow, got, wantParent)
		}
	}
	// The arjun job on the katana-discovered /search endpoint
	// must be parented to katana (an httpx root-URL arjun job
	// also legitimately mints earlier in the same run).
	arjunFromKatana := false
	for _, r := range wl.Records() {
		if r.Job.FlowID == "arjun.fb1-ranked-get-flow" && r.State == multiflow.StateRan &&
			strings.Contains(r.Job.Target, "/search") &&
			r.Job.ParentJobID == ran["katana.standard-unauth"].Job.ID() {
			arjunFromKatana = true
		}
	}
	if !arjunFromKatana {
		t.Fatalf("arjun /search job not parented to katana; records=%d", len(wl.Records()))
	}
}

func keysOf(m map[string]multiflow.Record) []string {
	out := make([]string, 0, len(m))
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestChainBxssOastGlobalRequire: oast.ready is a hunt-global
// fact seeded on the root; bxss jobs triggered on a stored
// URL must not block signal-absent:oast.ready forever.
func TestChainBxssOastGlobalRequire(t *testing.T) {
	variants, _, err := tools.DynamicMultiflowVariants()
	if err != nil {
		t.Fatalf("dynamic table: %v", err)
	}
	wl := multiflow.New(variants, multiflow.Options{Approved: map[string]bool{
		"approve:payloads": true, "approve:exploit": true,
	}})
	wl.Seed(
		multiflow.Signal{Kind: "oast.ready", Target: "example.test",
			Attrs: map[string]string{"ready": "true"}},
		multiflow.Signal{Kind: "endpoint.stored-surface",
			Target: "https://api.example.test/comment",
			Attrs:  map[string]string{"url": "https://api.example.test/comment", "oast": "ready"}},
	)
	wl.Run(func(job multiflow.Job) multiflow.Result { return multiflow.Result{} })
	found := 0
	for _, r := range wl.Records() {
		if strings.HasPrefix(r.Job.FlowID, "bxss.") {
			found++
			if r.Reason == "signal-absent:oast.ready" {
				t.Fatalf("%s still blocked on global oast.ready: %+v", r.Job.FlowID, r)
			}
		}
	}
	if found == 0 {
		t.Fatalf("no bxss records minted at all")
	}
}

// TestChainBridgeStdinPayload: stdin-kind bridge flows get
// the one list line their trigger fact proves; bundle kind
// stays empty (named gap, never fabricated).
func TestChainBridgeStdinPayload(t *testing.T) {
	job := multiflow.Job{FlowID: "alterx.f1", Tool: "alterx", Target: "api.example.test",
		Attrs: map[string]string{"host": "api.example.test"}}
	if got := multiflowStdinPayload("hosts", job); got != "api.example.test\n" {
		t.Fatalf("hosts payload %q", got)
	}
	job = multiflow.Job{FlowID: "kxss.f1", Tool: "kxss",
		Target: "https://api.example.test/?q=1",
		Attrs:  map[string]string{"url": "https://api.example.test/?q=1"}}
	if got := multiflowStdinPayload("urls", job); got != "https://api.example.test/?q=1\n" {
		t.Fatalf("urls payload %q", got)
	}
	if got := multiflowStdinPayload("bundle", job); got != "" {
		t.Fatalf("bundle payload fabricated: %q", got)
	}
}
