package twin

import (
	"net"
	"net/netip"
	"net/url"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/modules/bugclasses"
	"shikari/modules/bugclasses/spec"
)

// expectedSeeded lists every bug-class module the twin seeds
// (plan/39 §1–2). A module missing from the run means its seed
// or its detector is broken — fix, never loosen the test.
var expectedSeeded = []string{
	"bc_api-key-leaks",
	"bc_account-takeover",
	"bc_cors-misconfiguration",
	"bc_css-injection",
	"bc_csv-injection",
	"bc_cve-exploits",
	"bc_client-side-path-traversal",
	"bc_command-injection",
	"bc_csrf",
	"bc_dom-clobbering",
	"bc_denial-of-service",
	"bc_dependency-confusion",
	"bc_directory-traversal",
	"bc_encoding-transformations",
	"bc_external-variable-modification",
	"bc_file-inclusion",
	"bc_google-web-toolkit",
	"bc_http-parameter-pollution",
	"bc_headless-browser",
	"bc_hidden-parameters",
	"bc_insecure-deserialization",
	"bc_insecure-management-interface",
	"bc_insecure-randomness",
	"bc_insecure-source-code-management",
	"bc_java-rmi",
	"bc_ldap-injection",
	"bc_latex-injection",
	"bc_nosql-injection",
	"bc_orm-leak",
	"bc_prototype-pollution",
	"bc_regular-expression",
	"bc_reverse-proxy-misconfigurations",
	"bc_server-side-include-injection",
	"bc_tabnabbing",
	"bc_upload-insecure-files",
	"bc_virtual-hosts",
	"bc_xpath-injection",
	"bc_xs-leak",
	"bc_xslt-injection",
	"bc_xxe-injection",
	"bc_zip-slip",
}

// identifyModules are the expected-seeded modules whose candidates
// must be Info (identification only — they can never become
// findings, by design).
var identifyModules = map[string]bool{
	"bc_command-injection":        true,
	"bc_denial-of-service":        true,
	"bc_dependency-confusion":     true,
	"bc_google-web-toolkit":       true,
	"bc_insecure-deserialization": true,
	"bc_java-rmi":                 true,
	"bc_regular-expression":       true,
	"bc_upload-insecure-files":    true,
	"bc_xs-leak":                  true,
	"bc_zip-slip":                 true,
}

// cleanPaths are twin paths that must produce ZERO bug-class
// candidates: the original clean controls plus the clean JS chunk.
var cleanPaths = []string{
	"/", "/api/public", "/api/deal/123", "/api/deal/456",
	"/api/user/me", "/admin", "/api/health", "/api/search",
	"/static/clean.js",
}

func TestTwinBugclassesSeeded(t *testing.T) {
	// Lab target: explicit payload approval for gated hunters (BC45).
	spec.SetPayloadsApproved(true)
	defer spec.SetPayloadsApproved(false)
	// A free loopback port, so the test never clashes with a
	// manually running twin on 12777.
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
	// BC07/BC14 read sbom.json from the working directory.
	t.Chdir(dir)

	scope, err := core.LoadScope(filepath.Join(dir, "config", "scope.yaml"))
	if err != nil {
		t.Fatalf("load scope: %v", err)
	}
	// The twin scope paces at 5/sec; the test run does hundreds
	// of requests, so lift the pace for the test only (the file
	// still says 5 — this is a test-only override, not a twin
	// behaviour change).
	scope.RateLimitPerSec = 100
	inv, err := discovery.LoadInventory(dir)
	if err != nil {
		t.Fatalf("load inventory: %v", err)
	}
	c := core.NewClient(scope)
	got, skips := bugclasses.RunAll(c, inv, scope)

	byModule := map[string][]string{}
	for _, cd := range got {
		byModule[cd.Module] = append(byModule[cd.Module], cd.ID+" "+cd.URL)
	}
	for _, m := range expectedSeeded {
		if len(byModule[m]) == 0 {
			t.Errorf("want >=1 candidate from %s, got none (skips: %v)", m, skips)
		}
	}
	envDNS := 0
	for m, list := range byModule {
		found := false
		for _, want := range expectedSeeded {
			if m == want {
				found = true
				break
			}
		}
		if found {
			continue
		}
		// bc_dns-rebinding is NOT a twin seed: the twin scope
		// names admin.127.0.0.1 / internal.127.0.0.1 as
		// virtual-host seeds, and on a normal resolver those
		// names NXDOMAIN. Some sandboxes synthesize an answer
		// for every name in 198.18.0.0/15 (benchmarking range;
		// proven 25 Dec 2026: admin.127.0.0.1 -> 198.18.126.37
		// via the cell gateway), which BC11 correctly flags
		// as non-routable. That is an environment artifact,
		// not a seeded module and not a detector bug — but it
		// is only excused when EVERY candidate is exactly one
		// of the twin vhost names resolving to a synthesized
		// benchmarking/loopback address. Anything else still
		// fails as unexpected. Denominator stays 41 seeded;
		// the log line below names the environment extra.
		if m == "bc_dns-rebinding" {
			excused := true
			for _, cd := range got {
				if cd.Module == m && !envSynthesizedDNS(cd) {
					excused = false
				}
			}
			if excused {
				envDNS = len(list)
				continue
			}
		}
		t.Errorf("unexpected module %s fired (%d candidate(s)): %v", m, len(list), list)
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
		if identifyModules[cd.Module] && cd.Severity != "Info" {
			t.Errorf("%s %s: identify-only candidate must be Info, got %s", cd.Module, cd.ID, cd.Severity)
		}
	}
	// The proof number: how many seeded modules fired.
	t.Logf("twin bugclasses: %d candidates across %d modules (expected %d seeded, +%d environment-synthesized bc_dns-rebinding)",
		len(got), len(byModule), len(expectedSeeded), envDNS)
}

// envSynthesizedDNS reports whether a bc_dns-rebinding
// candidate is exactly the sandbox-synthesis shape: host is
// one of the twin's seeded virtual-host names and every
// private address in its proof is in 198.18.0.0/15
// (benchmarking, the synthesis range) or loopback.
func envSynthesizedDNS(cd core.Candidate) bool {
	u, err := url.Parse(cd.URL)
	if err != nil {
		return false
	}
	// NEXT129: twin.lab seeded DNS names scope me hain;
	// system resolver unke liye bhi 198.18 synthesis deta
	// hai (twin DNS sirf configured-resolver tools ko
	// milta hai) -- wahi environment artifact, seed nahi.
	switch u.Hostname() {
	case "admin.127.0.0.1", "internal.127.0.0.1",
		"twin.lab", "app.twin.lab", "www.twin.lab", "old.twin.lab":
	default:
		return false
	}
	i := strings.Index(cd.Proof, "private: ")
	if i < 0 {
		return false
	}
	rest := cd.Proof[i+len("private: "):]
	if j := strings.Index(rest, ";"); j >= 0 {
		rest = rest[:j]
	}
	bench := netip.MustParsePrefix("198.18.0.0/15")
	for _, part := range strings.Split(rest, ",") {
		addr, err := netip.ParseAddr(strings.TrimSpace(part))
		if err != nil || (!bench.Contains(addr.Unmap()) && !addr.IsLoopback()) {
			return false
		}
	}
	return true
}
