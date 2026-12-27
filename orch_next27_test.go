package main

// NEXT27 Lane C: ek-ek tool applicability + SPA/API pipeline.
// Twin = authenticated SPA + JSON API + chat + upload + share
// profile (muse.ai shape, lab only). Every new gate carries
// its false-positive control: plain scripts mint no surface.spa,
// origin banners mint no surface.proxy, relative JS routes
// without a job base mint nothing.

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/multiflow"
	"shikari/discovery"
	"shikari/tools"
)

func next27Parse(t *testing.T, tool, target string, attrs map[string]string, out string) multiflowParsedOutput {
	t.Helper()
	job := multiflow.Job{FlowID: tool + ".f1", Tool: tool, Target: target, Attrs: attrs}
	scope := &core.Scope{Target: "example.test", InScope: []string{"*.example.test", "example.test"}}
	parsed, err := multiflowParseToolOutput(job, []byte(out), scope)
	if err != nil {
		t.Fatalf("%s parse: %v", tool, err)
	}
	return parsed
}

func next27Kinds(p multiflowParsedOutput) map[string][]multiflow.Signal {
	out := map[string][]multiflow.Signal{}
	for _, s := range p.Signals {
		out[s.Kind] = append(out[s.Kind], s)
	}
	return out
}

// Katana jsonl nests endpoint/method/status; the old scrape
// lost method+status and regex-scraped body URLs.
func TestNext27KatanaNestedChain(t *testing.T) {
	out := `{"request":{"method":"POST","endpoint":"https://app.example.test/api/messages","tag":"js","source":"https://app.example.test/assets/chunk-e5f6a7b8.js"},"response":{"status_code":200,"body":"see https://evil.example.net/x"}}` + "\n" +
		`{"request":{"method":"GET","endpoint":"https://app.example.test/assets/index-a1b2c3d4.js"},"response":{"status_code":200}}` + "\n" +
		`{"request":{"method":"GET","endpoint":"https://app.example.test/assets/chunk-e5f6a7b8.js"},"response":{"status_code":200}}`
	p := next27Parse(t, "katana", "app.example.test", nil, out)
	k := next27Kinds(p)
	if len(k["surface.api"]) == 0 {
		t.Fatalf("katana nested api endpoint lost: %+v", k)
	}
	if len(k["surface.spa"]) != 1 {
		t.Fatalf("2 hashed chunks must mint surface.spa once: %+v", k["surface.spa"])
	}
	foundPOST := false
	for _, ep := range p.Endpoints {
		if ep.Path == "/api/messages" && ep.Method == "POST" {
			foundPOST = true
		}
		if strings.Contains(ep.URL, "evil") {
			t.Fatalf("body URL scraped as endpoint: %+v", ep)
		}
	}
	if !foundPOST {
		t.Fatalf("POST method lost: %+v", p.Endpoints)
	}
	// FP control: plain scripts mint no SPA.
	p = next27Parse(t, "katana", "app.example.test", nil,
		"https://app.example.test/js/jquery.min.js\nhttps://app.example.test/assets/app.js\n")
	if len(next27Kinds(p)["surface.spa"]) != 0 {
		t.Fatal("plain scripts minted surface.spa")
	}
}

// jsluice relative routes + method + bodyParams feed the
// chain; without a job base they mint nothing (no guessing).
func TestNext27JsluiceRelativeChain(t *testing.T) {
	out := `{"url":"/api/messages","queryParams":[],"bodyParams":["conversation_id","content"],"method":"POST","type":"fetch"}` + "\n" +
		`{"url":"/api/chat/list?cursor=1","queryParams":["cursor"],"bodyParams":[],"method":"GET","type":"fetch"}` + "\n" +
		`{"url":"/ws/chat","queryParams":[],"bodyParams":[],"method":"","type":"stringLiteral"}` + "\n" +
		`{"url":"/api/upload","queryParams":[],"bodyParams":[],"method":"POST","type":"fetch"}` + "\n" +
		`{"url":"/share/abc123","queryParams":[],"bodyParams":[],"method":"GET","type":"locationAssignment"}`
	attrs := map[string]string{"base_url": "https://app.example.test"}
	p := next27Parse(t, "jsluice", "app.example.test", attrs, out)
	k := next27Kinds(p)
	for _, kind := range []string{"surface.api", "endpoint.param:any",
		"surface.websocket", "surface.upload", "surface.share-link"} {
		if len(k[kind]) == 0 {
			t.Fatalf("jsluice chain lost %s: %+v", kind, k)
		}
	}
	if len(p.Candidates) != 0 {
		t.Fatalf("jsluice type became candidate junk: %+v", p.Candidates)
	}
	wsProto, jsonFields := false, false
	for _, ep := range p.Endpoints {
		if ep.Path == "/ws/chat" && ep.Protocol == "websocket" {
			wsProto = true
		}
		if ep.Path == "/api/messages" && len(ep.JSONFields) == 2 {
			jsonFields = true
		}
	}
	if !wsProto || !jsonFields {
		t.Fatalf("ws protocol/json fields lost: %+v", p.Endpoints)
	}
	// No base: parsed records, zero fabricated endpoints.
	p = next27Parse(t, "jsluice", "app.example.test", nil, out)
	if len(p.Endpoints) != 0 {
		t.Fatalf("relative routes fabricated without base: %+v", p.Endpoints)
	}
}

// getJS relative line, x8 found_params, ffuf honest-empty.
func TestNext27ToolParseShapes(t *testing.T) {
	attrs := map[string]string{"base_url": "https://app.example.test"}
	p := next27Parse(t, "getJS", "app.example.test", attrs,
		"/assets/index-a1b2c3d4.js\n/assets/chunk-e5f6a7b8.js\n")
	if len(next27Kinds(p)["surface.spa"]) != 1 ||
		len(next27Kinds(p)["js.bundle"]) != 2 {
		t.Fatalf("getJS relative chunks lost: %+v", next27Kinds(p))
	}
	p = next27Parse(t, "x8", "app.example.test", nil,
		"urls: https://app.example.test/api/chat/list\n"+
			`[{"method":"GET","url":"https://app.example.test/api/chat/list","status":200,"found_params":["debug","admin"],"injection_place":"Query"}]`)
	k := next27Kinds(p)
	hidden := false
	for _, s := range k["endpoint.param:any"] {
		if strings.Contains(s.Attrs["params"], "debug") && s.Attrs["hidden"] == "true" {
			hidden = true
		}
	}
	if !hidden {
		t.Fatalf("x8 found_params lost: %+v", k["endpoint.param:any"])
	}
	// ffuf calibrated empty on SPA catch-all: honest, not degraded.
	job := multiflow.Job{FlowID: "ffuf.f1", Tool: "ffuf", Target: "app.example.test"}
	scope := &core.Scope{Target: "example.test", InScope: []string{"*.example.test"}}
	if _, err := multiflowParseToolOutput(job,
		[]byte(`{"results":[],"config":{}}`), scope); err != nil {
		t.Fatalf("ffuf honest-empty degraded: %v", err)
	}
}

// surface.proxy producer + FP control; SPA inventory producer.
func TestNext27ProxyAndSPAProducers(t *testing.T) {
	facts := multiflowFacts{
		Inv: discovery.Inventory{Target: "app.example.test", Endpoints: []discovery.Endpoint{
			{Subdomain: "app.example.test", Method: "GET", Path: "/assets/index-a1b2c3d4.js", Kind: "static"},
			{Subdomain: "app.example.test", Method: "GET", Path: "/assets/chunk-e5f6a7b8.js", Kind: "static"},
			{Subdomain: "app.example.test", Method: "GET", Path: "/api/chat/list", Kind: "api"},
			{Subdomain: "app.example.test", Method: "GET", Path: "/api/user/me", Kind: "api"},
			{Subdomain: "app.example.test", Method: "GET", Path: "/api/messages", Kind: "api"},
		}},
		Store: &discovery.AssetStore{Hosts: []discovery.HostAsset{
			{Name: "app.example.test", Live: true, InScope: true,
				Tech: []string{"Python:3.12.3"}, CNAME: []string{"d123.cloudfront.net"}},
			{Name: "origin.example.test", Live: true, InScope: true,
				Tech: []string{"nginx"}},
		}},
	}
	if len(lane3Kinds(multiflowSignals(facts))["surface.spa"]) == 0 {
		t.Fatal("hashed chunks + api routes minted no surface.spa")
	}
	proxy := lane3Kinds(multiflowLane3Signals(facts))["surface.proxy"]
	if len(proxy) != 1 || proxy[0].Target != "app.example.test" {
		t.Fatalf("surface.proxy=%+v, want only CDN host (nginx origin FP)", proxy)
	}
	// Ledger parity.
	sigs := flowRoutingSignals(facts.Inv, 0)
	if sigs["surface.spa"] == 0 || sigs["surface.api"] == 0 {
		t.Fatalf("ledger signals missing spa/api: %+v", sigs)
	}
}

// New gates select only with their surface; census classified.
func TestNext27ApplicabilityGates(t *testing.T) {
	reg := tools.SeedFlowRegistry()
	decide := func(signals tools.FlowSignals) map[string]tools.FlowDecision {
		out := map[string]tools.FlowDecision{}
		for _, d := range tools.SelectFlows(reg, signals, tools.SelectOptions{}) {
			out[d.Flow.ID] = d
		}
		return out
	}
	base := tools.FlowSignals{"host.live": 0.9, "host.resolved": 0.9,
		"endpoint.selected": 0.9, "scope.root": 0.9}
	d := decide(base)
	for _, id := range []string{"page-fetch.f2-js-on-spa-asset",
		"naabu.f2-cdn-narrowed", "smuggler.f1-desync-check",
		"arjun.fb2-post-json-flow", "x8.f2-body-json-param-mode",
		"fping.f1-own-cidr-sweep-liveness",
		"socat.f2-tls-connect-diagnostic-single"} {
		if d[id].Selected {
			t.Fatalf("%s selected without its surface: %+v", id, d[id])
		}
	}
	full := tools.FlowSignals{"host.live": 0.9, "host.resolved": 0.9,
		"endpoint.selected": 0.9, "scope.root": 0.9,
		"surface.spa": 0.9, "surface.proxy": 0.9, "surface.api": 0.9,
		"cidr.in-scope": 0.9, "surface.tls": 0.9}
	d = decide(full)
	// smuggler/fping/socat stay approve/manual-gated: signal
	// alone never runs them (gate sacred).
	for _, id := range []string{"page-fetch.f2-js-on-spa-asset",
		"naabu.f2-cdn-narrowed"} {
		if !d[id].Selected {
			t.Fatalf("%s not selected with surface: %+v", id, d[id])
		}
	}
	for _, row := range multiflowSignalCensus() {
		if len(row.Producers) == 0 {
			t.Errorf("signal kind %s producer-less", row.Kind)
		}
		if row.Kind == "surface.proxy" && row.Flows != 3 {
			t.Errorf("surface.proxy flows=%d, want 3 (NEXT29 +lbd.f3)", row.Flows)
		}
	}
}
