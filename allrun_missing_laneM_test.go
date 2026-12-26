package main

// Lane M coverage: distinct missing-input flows before vs
// after producer-input supply, over every seeded flow with
// one lab-shaped job (payloads approval only, like the
// allrun lab hunt). Before = the old bridge request built
// without supply; after = multiflowBridgeExecRequest with
// the Lane M hook. Counts are distinct flow ids (dedup).

import (
	"os"
	"path/filepath"
	"sort"
	"strings"
	"testing"

	"shikari/core"
	"shikari/core/multiflow"
	"shikari/discovery"
	"shikari/tools"
)

func laneMFixture(t *testing.T) (string, *core.Scope) {
	t.Helper()
	runDir := t.TempDir()
	home := t.TempDir()
	t.Setenv("HOME", home)
	// Provisioned webanalyze definitions (home candidate).
	if err := os.WriteFile(filepath.Join(home, "technologies.json"),
		[]byte(`{"apps":[]}`), 0o644); err != nil {
		t.Fatal(err)
	}
	// No provision/env wordlist may leak in from the VM:
	// the hunt-derived fallback is what this test proves.
	for _, env := range []string{
		"SHIKARI_WEB_WORDLIST", "SHIKARI_DNS_WORDLIST",
		"SHIKARI_PARAM_WORDLIST", "SHIKARI_PROVISION_DIR",
		"SHIKARI_JSLEAK_PATTERNS", "SHIKARI_KITERUNNER_ROUTES",
		"SHIKARI_KITERUNNER_WORDLIST", "SHIKARI_RESOLVERS_FILE",
		"SHIKARI_DNS_RESOLVERS", "SHIKARI_GF_CLASS",
		"SHIKARI_GF_PATTERN", "SHIKARI_JSLUICE_PATTERNS",
		"SHIKARI_JSLUICE_QUERY", "SHIKARI_JSLUICE_QUERY_FILE",
		"SHIKARI_WORDLISTS",
	} {
		t.Setenv(env, "")
	}
	t.Setenv("SHIKARI_PROVISION_DIR", filepath.Join(runDir, "no-provision"))
	if err := os.MkdirAll(filepath.Join(runDir, "discovery"), 0o755); err != nil {
		t.Fatal(err)
	}
	assets := `{"target":"example.com","hosts":[
		{"name":"example.com","live":true,"in_scope":true},
		{"name":"api.example.com","live":true,"in_scope":true},
		{"name":"admin.example.com","live":true,"in_scope":true}],
		"endpoints":[
		{"subdomain":"example.com","method":"GET","path":"/api/search","url":"http://example.com:8080/api/search?q=lab&page=1","params":["q","page"],"in_scope":true},
		{"subdomain":"api.example.com","method":"GET","path":"/api/user/profile","url":"http://api.example.com:8080/api/user/profile?id=7","params":["id"],"in_scope":true},
		{"subdomain":"example.com","method":"GET","path":"/static/app.js","url":"http://example.com:8080/static/app.js","in_scope":true},
		{"subdomain":"example.com","method":"GET","path":"/admin/login","url":"http://example.com:8080/admin/login?next=/home","params":["next"],"in_scope":true}]}`
	if err := os.WriteFile(filepath.Join(runDir, "discovery", "assets.json"),
		[]byte(assets), 0o644); err != nil {
		t.Fatal(err)
	}
	jsDir := filepath.Join(runDir, "js-staged")
	if err := os.MkdirAll(jsDir, 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(jsDir, "abc.js"),
		[]byte("fetch('/api/search?q='+x);"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(jsDir, "manifest.tsv"),
		[]byte("abc.js\thttp://example.com:8080/static/app.js\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	scope := &core.Scope{Target: "example.com",
		InScope: []string{"example.com", "*.example.com"}}
	return runDir, scope
}

func laneMJob(flowID string) multiflow.Job {
	return multiflow.Job{
		FlowID: flowID, Tool: strings.SplitN(flowID, ".", 2)[0],
		Target: "example.com", TriggerKind: "host.live",
		Attrs: map[string]string{
			"url":  "http://example.com:8080/api/search?q=lab",
			"host": "example.com",
		},
	}
}

// laneMPlanBefore replicates the pre-Lane-M bridge request:
// no supply stamp, stdin payload only.
func laneMPlanBefore(runDir string, s *core.Scope, job multiflow.Job) discovery.FlowExecOutcome {
	approvals := map[string]bool{"payloads": true}
	_, _, flow, _ := tools.LookupSeededFlow(tools.SeedFlowRegistry(), job.FlowID)
	confirmed := strings.HasPrefix(flow.Gate, "approve:") &&
		approvals[strings.TrimPrefix(flow.Gate, "approve:")]
	req := discovery.FlowExecRequest{
		Scope: s, OutDir: runDir, FlowID: job.FlowID,
		Input: tools.FlowArgvInputFromJob(job,
			multiflowScopeHosts(s, job), approvals, 5),
		Stdin: job.Attrs["stdin"], Approvals: approvals,
		ApproveConfirmed: confirmed, DryRun: true,
	}
	if strings.TrimSpace(req.Stdin) == "" {
		planReq := req
		if plan := discovery.PlanFlowExec(planReq); plan.StdinKind != "" {
			req.Stdin = multiflowStdinPayload(plan.StdinKind, job)
		}
	}
	return discovery.PlanFlowExec(req)
}

func TestLaneMMissingInputCoverage(t *testing.T) {
	runDir, scope := laneMFixture(t)
	args := []string{"--payloads", "--approve", "payloads"}
	before := map[string]discovery.FlowExecOutcome{}
	after := map[string]discovery.FlowExecOutcome{}
	for _, set := range tools.SeedFlowRegistry().Sets {
		for _, f := range set.Flows {
			if _, dup := before[f.ID]; dup {
				continue // distinct count
			}
			before[f.ID] = laneMPlanBefore(runDir, scope, laneMJob(f.ID))
			req, _, _, ok := multiflowBridgeExecRequest(
				runDir, scope, laneMJob(f.ID), 5, args, true)
			if !ok {
				t.Fatalf("bridge request not ok for %s", f.ID)
			}
			after[f.ID] = discovery.PlanFlowExec(req)
		}
	}
	count := func(m map[string]discovery.FlowExecOutcome, kind string) []string {
		var ids []string
		for id, out := range m {
			if out.GapKind == kind {
				ids = append(ids, id)
			}
		}
		sort.Strings(ids)
		return ids
	}
	missBefore := count(before, "missing-input")
	missAfter := count(after, "missing-input")
	byKind := map[string]int{}
	built := 0
	for _, out := range after {
		if out.State == "dry-run-built" {
			built++
		} else {
			byKind[out.GapKind]++
		}
	}
	t.Logf("distinct flows=%d missing-input before=%d after=%d built-after=%d gap-kinds-after=%v",
		len(before), len(missBefore), len(missAfter), built, byKind)
	t.Logf("still missing-input: %v", missAfter)
	if len(missAfter) >= len(missBefore) {
		t.Fatalf("missing-input did not shrink: before=%d after=%d",
			len(missBefore), len(missAfter))
	}
	// The big producer families must no longer gap missing.
	for _, id := range []string{
		"afrog.f1-fingerprint-first",                   // output_file
		"cewl.f1-target-derived-wordlist-from",         // output_file
		"theharvester.f1-passive-sources-emails-hosts", // output_base
		"feroxbuster.f1-recursive-content-discovery",   // hunt wordlist
		"gobuster.f1-dir-mode-wordlist-extensions",
		"gobuster.f3-vhost-mode-host-header", // dns labels
		"x8.f1-hidden-param-discovery-learn", // param names
		"dirsearch.f1-recursive-dir-scan-depth",
		"tlsx.f1-cert-san-cn-mining",       // hosts list
		"getJS.f1-js-extraction-from-page", // urls list
		"gowitness.f1-screenshot-live-in-scope",
		"jsluice.f1-urls-mode", // staged JS
		"jsubfinder.f1-js-file-subdomain-extraction",
		"unew.f1-canonical-dedup",
		"webanalyze.f1-definitions-pinned-flow",  // apps_file
		"cloud-enum.f1-keyword-based-bucket-app", // keyword
		"s3enum.f1-bucket-name-enumeration-from",
		"jq.f1-pipeline-glue-for-json",
		"gitleaks.stdin-bundle",            // staged bundle stdin
		"crlfuzz.f1-approve-list-get",      // approve:payloads granted in lab
		"gf.f1-pattern-class-routing-over", // hunt-next7 bundled pattern + derived class
	} {
		if out, ok := after[id]; ok && out.GapKind == "missing-input" {
			t.Errorf("%s still missing-input: %s", id, out.Reason)
		}
	}
	// Honest stays: operator data absent in this fixture
	// (successor lane1: supply routes exist, data does not).
	for _, id := range []string{
		"kiterunner.f1-scan-small-routeset",  // routes dataset absent
		"puredns.f1-resolve-union-list-with", // resolvers absent
		// gf.f1 hunt-next7: bundled class pattern installs
		// on execute, so f1 builds; f2 custom pattern is
		// still operator data and stays missing-input.
		"gf.f2-custom-pattern-target-specific",
		"interactsh-client.token-watch",    // own OAST server absent; target is never the OAST server
		"jsleak.f1-regex-secret-link-scan", // patterns file absent
		"shuffledns.f1-resolve-mode",       // resolvers absent
		"jsluice.f3-custom-patterns",       // patterns JSON absent
	} {
		if out, ok := after[id]; ok && out.GapKind != "missing-input" {
			t.Errorf("%s should stay missing-input, got %s (%s)",
				id, out.GapKind, out.Reason)
		}
	}
	// Supply grants nothing: manual stays manual, and no
	// approve-required flow becomes built by supply alone.
	manualBefore, manualAfter := count(before, "manual"), count(after, "manual")
	if len(manualBefore) != len(manualAfter) {
		t.Errorf("manual count moved: before=%d after=%d",
			len(manualBefore), len(manualAfter))
	}
	for id, out := range before {
		if out.GapKind == "approve-required" &&
			after[id].State == "dry-run-built" {
			t.Errorf("%s approve-required became built by supply", id)
		}
	}
}

func TestLaneMSupplyFacts(t *testing.T) {
	runDir, scope := laneMFixture(t)
	// base_url keeps proven scheme+port from the job URL.
	job := multiflow.Job{FlowID: "kiterunner.f1-scan-small-routeset",
		Target: "http://127.0.0.1:12783/api/user/me",
		Attrs:  map[string]string{}}
	got := multiflowBridgeSupplyInputs(runDir, scope, job, false)
	if got.Attrs["base_url"] != "http://127.0.0.1:12783" {
		t.Errorf("base_url=%q", got.Attrs["base_url"])
	}
	if got.Attrs["keyword"] != "" {
		t.Errorf("IP keyword invented: %q", got.Attrs["keyword"])
	}
	if got.Attrs["ports"] != "12783" {
		t.Errorf("ports=%q", got.Attrs["ports"])
	}
	// Keyword derivation.
	for host, want := range map[string]string{
		"example.com": "example", "api.example.com": "example",
		"www.example.co.in": "co", "127.0.0.1": "", "localhost": "",
	} {
		if kw := laneMKeyword(host); kw != want {
			t.Errorf("keyword(%s)=%q want %q", host, kw, want)
		}
	}
	// Signal-supplied values always win over supply.
	job2 := laneMJob("afrog.f1-fingerprint-first")
	job2.Attrs["output_file"] = "/tmp/operator-chosen.out"
	got2 := multiflowBridgeSupplyInputs(runDir, scope, job2, false)
	if got2.Attrs["output_file"] != "/tmp/operator-chosen.out" {
		t.Errorf("operator output_file overwritten: %q",
			got2.Attrs["output_file"])
	}
	// Execute path stages real files with hunt-derived terms.
	job3 := laneMJob("x8.f1-hidden-param-discovery-learn")
	got3 := multiflowBridgeSupplyInputs(runDir, scope, job3, true)
	data, err := os.ReadFile(got3.Attrs["wordlist"])
	if err != nil {
		t.Fatalf("staged param wordlist unreadable: %v", err)
	}
	for _, term := range []string{"q", "page", "id", "next"} {
		if !strings.Contains(string(data), term+"\n") &&
			term != "q" { // q is len<2, filtered by design
			t.Errorf("param wordlist missing %q: %s", term, data)
		}
	}
	// Observe path writes nothing.
	obsDir := t.TempDir()
	_ = multiflowBridgeSupplyInputs(obsDir, scope,
		laneMJob("feroxbuster.f1-recursive-content-discovery"), false)
	if _, err := os.Stat(filepath.Join(obsDir, "multiflow-inputs")); !os.IsNotExist(err) {
		t.Errorf("observe supply wrote staged inputs")
	}
}
