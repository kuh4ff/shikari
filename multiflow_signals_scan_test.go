package main

import (
	"strings"
	"testing"

	"shikari/core/multiflow"
	"shikari/discovery"
)

func scanFactsFixture() multiflowFacts {
	return multiflowFacts{
		Inv: discovery.Inventory{
			Target: "example.com",
			Endpoints: []discovery.Endpoint{
				{Method: "GET", Path: "/search.php", URL: "https://example.com/search.php?q=1",
					Params: []string{"q", "page"}, Kind: "route", Source: "wayback"},
				{Method: "POST", Path: "/api/items", URL: "https://example.com/api/items",
					JSONFields: []string{"name", "price"}, Kind: "api", Auth: true,
					AuthRoles: []string{"test-a"}},
				{Method: "GET", Path: "/admin/", URL: "https://example.com/admin/", Kind: "route"},
				{Method: "GET", Path: "/comment", URL: "https://example.com/comment", Kind: "route",
					Forms: []discovery.Form{{Action: "/comment", Method: "POST", Inputs: []string{"comment", "name"}}}},
				{Method: "GET", Path: "/static/app.js", Kind: "static"},
				{Subdomain: "api.example.com", Method: "GET", Path: "/v1/users",
					URL: "https://api.example.com/v1/users?id=1", Params: []string{"id"}, Kind: "api"},
			},
		},
		Store: &discovery.AssetStore{
			Target: "example.com",
			Hosts: []discovery.HostAsset{
				{Name: "example.com", Live: true, InScope: true,
					Tech: []string{"PHP", "WordPress", "Cloudflare"}},
				{Name: "api.example.com", Live: true, InScope: true},
				{Name: "oos.example.net", Live: true, InScope: false, Tech: []string{"PHP"}},
			},
			Candidates: []discovery.CandidateAsset{
				{Class: "xss", Value: "https://example.com/search.php?q=1",
					Host: "example.com", Sources: []string{"dalfox"}, InScope: true},
				{Class: "nuclei", Value: "https://example.com/admin/",
					Host: "example.com", Sources: []string{"nuclei"}, InScope: true},
				{Class: "xss", Value: "https://oos.example.net/?q=1",
					Host: "oos.example.net", InScope: false},
			},
		},
		OASTReady:    true,
		LiveSessions: 1,
	}
}

func TestMultiflowScanSignalsProducer(t *testing.T) {
	sigs := multiflowScanSignals(scanFactsFixture())
	byKind := map[string][]multiflow.Signal{}
	for _, s := range sigs {
		byKind[s.Kind] = append(byKind[s.Kind], s)
		if strings.Contains(s.Target, "oos.example.net") {
			t.Fatalf("out-of-scope signal minted: %+v", s)
		}
		if s.Fingerprint == "" {
			t.Fatalf("signal without fingerprint: %+v", s)
		}
	}
	for _, kind := range []string{
		"endpoint.param:any", "endpoint.selected", "surface.api",
		"endpoint.stored-surface", "candidate:xss", "candidate:template-match",
		"host.live", "endpoint.reflecting",
	} {
		if len(byKind[kind]) == 0 {
			t.Fatalf("no %s signal produced; kinds=%v", kind, byKind)
		}
	}
	// Static asset never selected.
	for _, s := range byKind["endpoint.selected"] {
		if strings.Contains(s.Target, "app.js") {
			t.Fatalf("static asset selected: %+v", s)
		}
	}
	// Enriched host.live carries the Match payload.
	var host *multiflow.Signal
	for i, s := range byKind["host.live"] {
		if s.Target == "example.com" {
			host = &byKind["host.live"][i]
		}
	}
	if host == nil {
		t.Fatal("no enriched host.live for example.com")
	}
	for k, want := range map[string]string{
		"tech": "php,wordpress,cloudflare", "extensions": ".php",
		"vhost": "candidate", "oast": "ready", "session": "own",
	} {
		if host.Attrs[k] != want {
			t.Fatalf("host.live attr %s = %q, want %q", k, host.Attrs[k], want)
		}
	}
	// Stored surface carries form field + oast AND-payload.
	stored := byKind["endpoint.stored-surface"][0]
	if stored.Attrs["data"] != "comment=shikari" || stored.Attrs["oast"] != "ready" {
		t.Fatalf("stored attrs = %v", stored.Attrs)
	}
	// API surface: JSON + write method class.
	var api *multiflow.Signal
	for i, s := range byKind["surface.api"] {
		if strings.Contains(s.Target, "/api/items") {
			api = &byKind["surface.api"][i]
		}
	}
	if api == nil || api.Attrs["json"] != "true" || api.Attrs["method_class"] != "write" {
		t.Fatalf("surface.api attrs = %v", api)
	}
	// Reflecting enriched with WAF fact (Cloudflare tech).
	refl := byKind["endpoint.reflecting"][0]
	if refl.Attrs["waf"] != "true" || refl.Attrs["param"] != "q" {
		t.Fatalf("reflecting attrs = %v", refl.Attrs)
	}
	// Producer-missing named, not faked.
	joined := strings.Join(multiflowScanProducerMissing, " ")
	for _, want := range []string{"arjun.f3-import-mode", "arjun.f5-stable", "session-header-value"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("producer-missing does not name %s: %s", want, joined)
		}
	}
	// No import/stable attrs are ever stamped by this producer.
	for _, s := range sigs {
		if s.Attrs["import_file"] != "" || s.Attrs["stable"] != "" {
			t.Fatalf("producer faked missing input: %+v", s)
		}
	}
}

// Producer signals drive the scan table in observe mode: auto
// variants observed, payloads/exploit blocked, nothing runs.
func TestMultiflowScanSignalsObserveHisaab(t *testing.T) {
	sigs := multiflowScanSignals(scanFactsFixture())
	wl := multiflow.New(multiflow.ScanVariants(),
		multiflow.Options{Observe: true, Budget: 1000})
	wl.Seed(sigs...)
	recs := wl.Run(func(multiflow.Job) multiflow.Result {
		t.Fatal("observe must not run")
		return multiflow.Result{}
	})
	if len(recs) == 0 {
		t.Fatal("no scan jobs from producer signals")
	}
	sum := wl.Summary()
	if sum[multiflow.StateRan] != 0 || sum[multiflow.StateFailed] != 0 {
		t.Fatalf("observe ran/failed jobs: %v", sum)
	}
	flows := map[string]multiflow.State{}
	for _, r := range recs {
		flows[r.Job.FlowID] = r.State
	}
	// Result-driven triggers that must fire from this fixture.
	for _, flow := range []string{
		"ffuf.content-precision", "ffuf.f2-extension-pass", "ffuf.vhost",
		"nuclei.tech-shard", "nuclei.exposure-shard", "nuclei.f4-oast-shard",
		"nuclei.f5-authenticated-shard", "nuclei.f6-reconfirm-single-template",
		"dalfox.blind-oast", "dalfox.f3-stored-flow", "dalfox.dom-verify",
		"dalfox.f6-waf-evasion-flow", "arjun.json-body-params",
		"arjun.fb2-post-json-flow", "arjun.fb3-authenticated-flow",
	} {
		if _, ok := flows[flow]; !ok {
			t.Fatalf("%s did not trigger from producer signals; flows=%v", flow, flows)
		}
	}
	if flows["dalfox.f3-stored-flow"] != multiflow.StateBlocked {
		t.Fatalf("stored flow state = %s, want blocked (approve:exploit)", flows["dalfox.f3-stored-flow"])
	}
	if flows["ffuf.content-precision"] != multiflow.StateObserved {
		t.Fatalf("precision state = %s, want observed (auto)", flows["ffuf.content-precision"])
	}
	// Producer-missing variants never trigger.
	for _, flow := range []string{"arjun.f3-import-mode", "arjun.f5-stable"} {
		if _, ok := flows[flow]; ok {
			t.Fatalf("%s triggered without producer fact", flow)
		}
	}
	t.Logf("signals=%d records=%d summary=%v", len(sigs), len(recs), sum)
}

// Empty facts produce no signals -- absence asserts nothing.
func TestMultiflowScanSignalsEmpty(t *testing.T) {
	sigs := multiflowScanSignals(multiflowFacts{
		Inv: discovery.Inventory{Target: "example.com"},
	})
	if len(sigs) != 0 {
		t.Fatalf("empty facts minted signals: %+v", sigs)
	}
}
