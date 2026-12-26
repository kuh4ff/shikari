package main

// Allrun successor lane1: the 17 distinct Lane M leftover
// flows (deduped by flow id). Without operator data 15 stay
// named missing-input; jsluice f4 builds on its flow-semantic
// query and gf f1 builds on SHIKARI's bundled pattern
// (hunt-next7, operator file wins); with operator data
// supplied through
// env/provision/config/scope routes, none of the 17 gaps
// missing-input. Supply grants no approval: the
// approve:bruteforce siblings stay approve-required.

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

var lane1Seventeen = []string{
	"jsleak.f1-regex-secret-link-scan",
	"jsleak.f2-diff-vs-jsluice-trufflehog",
	"jsleak.fb1-pattern-pinned-flow",
	"jsleak.fb2-inline-script-flow",
	"jsleak.fb3-dedup-flow",
	"kiterunner.f1-scan-small-routeset",
	"kiterunner.f2-scan-large-routeset",
	"kiterunner.f3-authenticated-scan",
	"kiterunner.f4-virtual-path-depth",
	"puredns.f1-resolve-union-list-with",
	"puredns.f3-permutation-candidate-resolve",
	"shuffledns.f1-resolve-mode",
	"shuffledns.f3-wildcard-filtered-output",
	"gf.f1-pattern-class-routing-over",
	"gf.f2-custom-pattern-target-specific",
	"jsluice.f3-custom-patterns",
	"jsluice.f4-query-mode",
}

func lane1Plan(t *testing.T, runDir string, scope *core.Scope,
	flowID string, args []string) discovery.FlowExecOutcome {
	t.Helper()
	req, _, _, ok := multiflowBridgeExecRequest(
		runDir, scope, laneMJob(flowID), 5, args, true)
	if !ok {
		t.Fatalf("bridge request not ok for %s", flowID)
	}
	return discovery.PlanFlowExec(req)
}

func TestSuccLane1SeventeenNoOperatorData(t *testing.T) {
	runDir, scope := laneMFixture(t)
	args := []string{"--payloads", "--approve", "payloads"}
	seen := map[string]bool{}
	missing := 0
	for _, id := range lane1Seventeen {
		if seen[id] {
			t.Fatalf("duplicate flow id in census: %s", id)
		}
		seen[id] = true
		out := lane1Plan(t, runDir, scope, id, args)
		t.Logf("%s state=%s gap=%s reason=%s", id, out.State,
			out.GapKind, out.Reason)
		if id == "jsluice.f4-query-mode" || id == "gf.f1-pattern-class-routing-over" {
			// jsluice f4: flow-semantic default query +
			// staged JS. gf f1: hunt-next7 bundled
			// SHIKARI pattern (operator file wins).
			// Neither is missing-input any more.
			if out.GapKind == "missing-input" {
				t.Errorf("%s still missing-input: %s", id, out.Reason)
			}
			continue
		}
		if out.GapKind != "missing-input" {
			t.Errorf("%s without operator data: gap=%s state=%s (%s), want named missing-input",
				id, out.GapKind, out.State, out.Reason)
			continue
		}
		missing++
	}
	if len(seen) != 17 || missing != 15 {
		t.Fatalf("distinct=%d missing=%d, want 17/15", len(seen), missing)
	}
	// The puredns gap now names the second placeholder,
	// not the host list it already has.
	out := lane1Plan(t, runDir, scope,
		"puredns.f1-resolve-union-list-with", args)
	if !strings.Contains(out.Reason, "{resolvers_file}") {
		t.Errorf("puredns gap does not name resolvers_file: %s", out.Reason)
	}
}

func TestSuccLane1OperatorDataSupply(t *testing.T) {
	runDir, scope := laneMFixture(t)
	args := []string{"--payloads", "--approve", "payloads"}
	home := os.Getenv("HOME")
	prov := filepath.Join(runDir, "no-provision")
	write := func(p, body string) {
		t.Helper()
		if err := os.MkdirAll(filepath.Dir(p), 0o755); err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	// Operator data through each supply route:
	// scope dns_resolvers (resolvers), env files (jsleak
	// patterns, kiterunner routes via the runner's real
	// env name), provision drop (jsluice patterns),
	// gf pattern dir (xss class + one custom pattern).
	scope.DNSResolvers = []string{"192.0.2.53", "192.0.2.53:53", "bogus"}
	jsleakPatterns := filepath.Join(runDir, "jsleak-patterns.txt")
	write(jsleakPatterns, "api[_-]?key\n")
	t.Setenv("SHIKARI_JSLEAK_PATTERNS", jsleakPatterns)
	routes := filepath.Join(runDir, "routes.txt")
	write(routes, "api/v1/users\n")
	t.Setenv("SHIKARI_KITERUNNER_WORDLIST", routes)
	write(filepath.Join(prov, "jsluice", "patterns.json"),
		`[{"name":"acme","value":"ACME-"}]`)
	write(filepath.Join(home, ".config", "gf", "xss.json"),
		`{"flags":"-iE","patterns":["q="]}`)
	write(filepath.Join(home, ".config", "gf", "acme-secrets.json"),
		`{"flags":"-iE","patterns":["acme"]}`)

	states := map[string]int{}
	for _, id := range lane1Seventeen {
		out := lane1Plan(t, runDir, scope, id, args)
		states[out.State+"/"+out.GapKind]++
		t.Logf("%s state=%s gap=%s argv=%v", id, out.State,
			out.GapKind, out.Argv)
		if out.GapKind == "missing-input" {
			t.Errorf("%s still missing-input with operator data: %s",
				id, out.Reason)
		}
	}
	t.Logf("17 distinct flows, states=%v", states)

	// puredns argv: host list and resolvers are two
	// different files, contents prove which is which.
	job := multiflowBridgeSupplyInputs(runDir, scope,
		laneMJob("puredns.f1-resolve-union-list-with"), true)
	hosts, resolvers := job.Attrs["input_file"], job.Attrs["resolvers_file"]
	if hosts == "" || resolvers == "" || hosts == resolvers {
		t.Fatalf("puredns input=%q resolvers=%q", hosts, resolvers)
	}
	hostData, err := os.ReadFile(hosts)
	if err != nil || !strings.Contains(string(hostData), "example.com") ||
		strings.Contains(string(hostData), "192.0.2.53") {
		t.Errorf("host list wrong: %q err=%v", hostData, err)
	}
	resData, err := os.ReadFile(resolvers)
	if err != nil || string(resData) != "192.0.2.53\n" {
		t.Errorf("resolvers staged wrong: %q err=%v", resData, err)
	}
	out := lane1Plan(t, runDir, scope,
		"puredns.f1-resolve-union-list-with", args)
	argv := strings.Join(out.Argv, " ")
	if !strings.Contains(argv, "resolve "+hosts) ||
		!strings.Contains(argv, "-r "+resolvers) {
		t.Errorf("puredns argv does not split placeholders: %v", out.Argv)
	}

	// gf derivation: corpus q= param (search-text -> xss)
	// + installed xss pattern; f2 = the one custom pattern.
	gf1 := multiflowBridgeSupplyInputs(runDir, scope,
		laneMJob("gf.f1-pattern-class-routing-over"), false)
	if gf1.Attrs["query"] != "xss" {
		t.Errorf("gf f1 derived query=%q, want xss", gf1.Attrs["query"])
	}
	gf2 := multiflowBridgeSupplyInputs(runDir, scope,
		laneMJob("gf.f2-custom-pattern-target-specific"), false)
	if gf2.Attrs["query"] != "acme-secrets" {
		t.Errorf("gf f2 custom query=%q", gf2.Attrs["query"])
	}

	// Supply grants nothing: approve:bruteforce siblings
	// stay approve-required with full operator data, and
	// kiterunner f2 without payloads approval too.
	for _, id := range []string{
		"puredns.f2-brute-wordlist-approve-gated",
		"shuffledns.f2-brute-mode-approve-gated",
	} {
		if out := lane1Plan(t, runDir, scope, id, args); out.GapKind != "approve-required" {
			t.Errorf("%s gap=%s, want approve-required (supply is not approval)",
				id, out.GapKind)
		}
	}
	if out := lane1Plan(t, runDir, scope,
		"kiterunner.f2-scan-large-routeset", nil); out.GapKind != "approve-required" {
		t.Errorf("kiterunner f2 no-approval gap=%s", out.GapKind)
	}
}

func TestSuccLane1ResolversRoutes(t *testing.T) {
	runDir, scope := laneMFixture(t)
	// Env list replaces scope list (DNSConfigFromScope
	// precedence); invalid entries dropped, dup deduped.
	scope.DNSResolvers = []string{"192.0.2.1"}
	t.Setenv("SHIKARI_DNS_RESOLVERS", "198.51.100.53, 198.51.100.53:53, nope")
	job := multiflowBridgeSupplyInputs(runDir, scope,
		laneMJob("shuffledns.f1-resolve-mode"), true)
	data, err := os.ReadFile(job.Attrs["resolvers_file"])
	if err != nil || string(data) != "198.51.100.53\n" {
		t.Errorf("env resolvers staged=%q err=%v", data, err)
	}
	// An env file with no IP line is not supply; the
	// scope list then serves.
	t.Setenv("SHIKARI_DNS_RESOLVERS", "")
	bad := filepath.Join(runDir, "bad-resolvers.txt")
	if err := os.WriteFile(bad, []byte("not-an-ip\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("SHIKARI_RESOLVERS_FILE", bad)
	job = multiflowBridgeSupplyInputs(runDir, scope,
		laneMJob("shuffledns.f1-resolve-mode"), true)
	data, err = os.ReadFile(job.Attrs["resolvers_file"])
	if err != nil || string(data) != "192.0.2.1\n" {
		t.Errorf("scope resolvers staged=%q err=%v", data, err)
	}
	// Provision-cache drop serves when nothing else does.
	t.Setenv("SHIKARI_RESOLVERS_FILE", "")
	scope.DNSResolvers = nil
	drop := filepath.Join(runDir, "no-provision", "resolvers.txt")
	if err := os.MkdirAll(filepath.Dir(drop), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(drop, []byte("203.0.113.53\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	job = multiflowBridgeSupplyInputs(runDir, scope,
		laneMJob("puredns.f1-resolve-union-list-with"), false)
	if job.Attrs["resolvers_file"] != drop {
		t.Errorf("provision resolvers=%q want %q",
			job.Attrs["resolvers_file"], drop)
	}
	// jsluice f4 operator query wins over the default.
	t.Setenv("SHIKARI_JSLUICE_QUERY", "(object) @m")
	job = multiflowBridgeSupplyInputs(runDir, scope,
		laneMJob("jsluice.f4-query-mode"), false)
	if job.Attrs["query"] != "(object) @m" {
		t.Errorf("jsluice query=%q", job.Attrs["query"])
	}
}
