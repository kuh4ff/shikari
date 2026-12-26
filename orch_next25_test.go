package main

// NEXT25 orch lane: applicability signal checks. TLS tools,
// swaks and the two surface-specific zaproxy flows must not
// fire zabardasti on a target with no matching surface, and
// must select once the surface is actually observed. Every
// producer assertion carries its false-positive control:
// http-only facts mint no surface.tls, a bare open 25 with
// no service name mints no port.smtp, and a path-only
// inventory endpoint (whose constructed URL defaults to
// https) mints nothing either.

import (
	"strings"
	"testing"

	"shikari/discovery"
	"shikari/tools"
)

func next25FlowSignals(t *testing.T) map[string][]string {
	t.Helper()
	out := map[string][]string{}
	for _, set := range tools.SeedFlowRegistry().Sets {
		for _, f := range set.Flows {
			out[f.ID] = f.Preconditions.Signals
		}
	}
	return out
}

func next25Has(signals []string, want string) bool {
	for _, s := range signals {
		if s == want {
			return true
		}
	}
	return false
}

func TestNext25ApplicabilityGatesSeeded(t *testing.T) {
	flows := next25FlowSignals(t)
	gated := 0
	for id, sigs := range flows {
		tool := strings.SplitN(id, ".", 2)[0]
		switch tool {
		case "tlsx", "sslscan", "sslyze", "testssl":
			if !next25Has(sigs, "surface.tls") {
				t.Errorf("%s signals=%v, want surface.tls gate", id, sigs)
			}
			gated++
		case "openssl":
			if next25Has(sigs, "host.live") && !next25Has(sigs, "surface.tls") {
				t.Errorf("%s signals=%v, want surface.tls gate", id, sigs)
			}
			if next25Has(sigs, "surface.tls") {
				gated++
			}
		case "swaks":
			if !next25Has(sigs, "port.smtp") || next25Has(sigs, "port.open") {
				t.Errorf("%s signals=%v, want port.smtp only", id, sigs)
			}
			gated++
		}
	}
	if got := flows["zaproxy.f2-api-scan"]; len(got) != 1 || got[0] != "surface.api" {
		t.Errorf("zaproxy.f2-api-scan signals=%v, want [surface.api]", got)
	}
	if got := flows["zaproxy.f5-ajax-spider-spa-flow"]; !next25Has(got, "surface.spa") {
		t.Errorf("zaproxy.f5 signals=%v, want surface.spa gate", got)
	}
	gated += 2
	// tlsx4+sslscan3+sslyze3+testssl3+openssl2+swaks2+zaproxy2.
	if gated != 19 {
		t.Fatalf("applicability-gated flows=%d, want 19 distinct", gated)
	}
	// Census: both new kinds classified with producers, and no
	// seeded kind is producer-less.
	seen := map[string][]string{}
	for _, row := range multiflowSignalCensus() {
		seen[row.Kind] = row.Producers
		if len(row.Producers) == 0 {
			t.Errorf("signal kind %s (%d flows) has no producer classification", row.Kind, row.Flows)
		}
	}
	for _, kind := range []string{"surface.tls", "port.smtp"} {
		if len(seen[kind]) == 0 {
			t.Errorf("census missing %s", kind)
		}
	}
}

func TestNext25TLSAndSMTPProducers(t *testing.T) {
	httpOnly := multiflowFacts{
		Inv: discovery.Inventory{
			Target: "127.0.0.1",
			Endpoints: []discovery.Endpoint{
				{Subdomain: "127.0.0.1", Method: "GET", Path: "/api/items",
					URL: "http://127.0.0.1:12825/api/items"},
				// Path-only row: constructed URL defaults to
				// https, which is not TLS evidence.
				{Subdomain: "127.0.0.1", Method: "GET", Path: "/home"},
			},
		},
		Store: &discovery.AssetStore{
			Hosts: []discovery.HostAsset{
				{Name: "127.0.0.1", Live: true, InScope: true,
					URL: "http://127.0.0.1:12825"},
			},
			Services: []discovery.ServiceAsset{
				{Host: "127.0.0.1", Port: 12825, Proto: "tcp",
					Service: "http", InScope: true},
				// Bare open 25, no service identification:
				// must not mint port.smtp.
				{Host: "127.0.0.1", Port: 25, Proto: "tcp",
					Service: "", InScope: true},
			},
		},
	}
	byKind := lane3Kinds(multiflowLane3Signals(httpOnly))
	if len(byKind["surface.tls"]) != 0 {
		t.Fatalf("http-only facts minted surface.tls: %+v", byKind["surface.tls"])
	}
	if len(byKind["port.smtp"]) != 0 {
		t.Fatalf("bare port 25 minted port.smtp: %+v", byKind["port.smtp"])
	}

	observed := multiflowFacts{
		Inv: discovery.Inventory{
			Target: "app.example.com",
			Endpoints: []discovery.Endpoint{
				{Subdomain: "app.example.com", Method: "GET", Path: "/api/items",
					URL: "https://app.example.com/api/items"},
			},
		},
		Store: &discovery.AssetStore{
			Hosts: []discovery.HostAsset{
				{Name: "app.example.com", Live: true, InScope: true,
					URL: "https://app.example.com"},
				{Name: "mail.example.com", Live: true, InScope: true},
				{Name: "evil.example.net", Live: true, InScope: false,
					URL: "https://evil.example.net"},
			},
			Services: []discovery.ServiceAsset{
				{Host: "app.example.com", Port: 8443, Proto: "tcp",
					Service: "https", InScope: true},
				{Host: "mail.example.com", Port: 587, Proto: "tcp",
					Service: "submission", InScope: true},
				{Host: "evil.example.net", Port: 443, Proto: "tcp",
					Service: "https", InScope: false},
			},
		},
	}
	byKind = lane3Kinds(multiflowLane3Signals(observed))
	if len(byKind["surface.tls"]) == 0 {
		t.Fatal("https facts minted no surface.tls")
	}
	for _, s := range byKind["surface.tls"] {
		if s.Target != "app.example.com" {
			t.Fatalf("surface.tls target=%q, want app.example.com (in-scope host shape)", s.Target)
		}
	}
	if len(byKind["port.smtp"]) != 1 || byKind["port.smtp"][0].Target != "mail.example.com" {
		t.Fatalf("port.smtp=%+v, want one mail.example.com signal", byKind["port.smtp"])
	}
}

func TestNext25SelectFlowsApplicability(t *testing.T) {
	reg := tools.SeedFlowRegistry()
	decide := func(signals tools.FlowSignals) map[string]tools.FlowDecision {
		out := map[string]tools.FlowDecision{}
		for _, d := range tools.SelectFlows(reg, signals, tools.SelectOptions{}) {
			out[d.Flow.ID] = d
		}
		return out
	}
	// HTTP-only surface: TLS + WP flows named not-applicable,
	// generic live-host flow still selects.
	d := decide(tools.FlowSignals{"host.live": 0.9, "scope.root": 0.9})
	if got := d["tlsx.f1-cert-san-cn-mining"]; got.Selected ||
		got.Reason != "skipped:signal-absent:surface.tls" {
		t.Fatalf("tlsx on http-only = %+v", got)
	}
	if got := d["wpprobe.f1-stealthy-rest-flow"]; got.Selected ||
		got.Reason != "skipped:signal-absent:tech:wordpress" {
		t.Fatalf("wpprobe without WP signal = %+v", got)
	}
	if got := d["katana.standard-unauth"]; !got.Selected {
		t.Fatalf("katana on live host not selected: %+v", got)
	}
	// Observed TLS + WordPress surface: both select.
	d = decide(tools.FlowSignals{
		"host.live": 0.9, "scope.root": 0.9,
		"surface.tls": 0.95, "tech:wordpress": 0.9,
	})
	if got := d["tlsx.f1-cert-san-cn-mining"]; !got.Selected {
		t.Fatalf("tlsx with surface.tls not selected: %+v", got)
	}
	if got := d["wpprobe.f1-stealthy-rest-flow"]; !got.Selected {
		t.Fatalf("wpprobe with tech:wordpress not selected: %+v", got)
	}
	// swaks: port.open alone no longer selects; port.smtp does.
	d = decide(tools.FlowSignals{"port.open": 0.95})
	if got := d["swaks.f1-smtp-banner-starttls-diagnostic"]; got.Selected {
		t.Fatalf("swaks selected on bare port.open: %+v", got)
	}
	d = decide(tools.FlowSignals{"port.smtp": 0.95})
	if got := d["swaks.f1-smtp-banner-starttls-diagnostic"]; !got.Selected {
		t.Fatalf("swaks with port.smtp not selected: %+v", got)
	}
}
