package twin

import (
	"net"
	"net/url"
	"path/filepath"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses/spec"
	"shikari/modules/psw"
)

// expectedSeededPSW lists every PortSwigger hunter the twin seeds
// (plan/58 §4). PSW14 (username enumeration) is NOT seeded: it
// needs a login endpoint in the inventory, and adding one would
// make BC03 fire in the bug-class twin test (plan/39 §3 keeps
// brute-force module-test-proven only). PSW14 stays
// module-test-proven, like BC03/BC30/BC39.
var expectedSeededPSW = []string{
	"psw_sql-injection-blind",
	"psw_path-traversal-encoding",
	"psw_business-logic-client-price",
	"psw_information-disclosure",
	"psw_access-control-referer",
	"psw_api-testing-docs",
	"psw_csrf-samesite-cookie",
	"psw_dom-postmessage",
	"psw_dom-open-redirect",
	"psw_ssti-variants",
	"psw_web-cache-poisoning",
	"psw_jwt-header-injection",
	"psw_graphql-csrf",
	"psw_oauth-redirect-uri",
}

// identifyModulesPSW are the expected-seeded modules whose
// candidates must be Info (identification only — they can never
// become findings, by design).
var identifyModulesPSW = map[string]bool{
	"psw_business-logic-client-price": true,
	"psw_api-testing-docs":            true,
	"psw_dom-postmessage":             true,
	"psw_dom-open-redirect":           true,
	"psw_jwt-header-injection":        true,
	"psw_graphql-csrf":                true,
}

func TestTwinPSWSeeded(t *testing.T) {
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()

	srv := New(port)
	_, stop, err := srv.Start()
	if err != nil {
		t.Fatalf("twin start: %v", err)
	}
	defer stop()

	dir := t.TempDir()
	if err := Setup(dir, port); err != nil {
		t.Fatalf("twin setup: %v", err)
	}

	scope, err := core.LoadScope(filepath.Join(dir, "config", "scope.yaml"))
	if err != nil {
		t.Fatalf("load scope: %v", err)
	}
	// Test-only pace lift, same as the bug-class twin test.
	scope.RateLimitPerSec = 100
	inv, err := discovery.LoadInventory(dir)
	if err != nil {
		t.Fatalf("load inventory: %v", err)
	}
	c := core.NewClient(scope)
	got, skips := psw.RunAll(c, inv, scope)

	byModule := map[string][]string{}
	for _, cd := range got {
		byModule[cd.Module] = append(byModule[cd.Module], cd.ID+" "+cd.URL)
	}
	for _, m := range expectedSeededPSW {
		if len(byModule[m]) == 0 {
			t.Errorf("want >=1 candidate from %s, got none (skips: %v)", m, skips)
		}
	}
	for m, list := range byModule {
		found := false
		for _, want := range expectedSeededPSW {
			if m == want {
				found = true
				break
			}
		}
		if !found {
			t.Errorf("unexpected module %s fired (%d candidate(s)): %v", m, len(list), list)
		}
	}
	// Clean routes: no candidate may point at them.
	for _, cd := range got {
		u, err := url.Parse(cd.URL)
		if err != nil {
			continue
		}
		for _, clean := range cleanPaths {
			if u.Path == clean {
				t.Errorf("clean route %s flagged by %s: %s", clean, cd.Module, cd.ID)
			}
		}
	}
	// Identify-only candidates must be Info.
	for _, cd := range got {
		if identifyModulesPSW[cd.Module] && cd.Severity != "Info" {
			t.Errorf("%s %s: identify-only candidate must be Info, got %s", cd.Module, cd.ID, cd.Severity)
		}
	}
	t.Logf("twin psw: %d candidates across %d modules (expected %d seeded)",
		len(got), len(byModule), len(expectedSeededPSW))
}
