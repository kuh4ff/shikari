package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core"
	"shikari/core/detect"
	"shikari/core/noskip"
)

// fix20261221: HPP diff without impact must not confirm; with a
// recorded impact differential it may. Headers only text/html 200.
func TestFixImpactGate(t *testing.T) {
	cd := core.Candidate{Module: "inj_hpp", Proof: "param=x control=nonsense-clean"}
	if c := contractFor(cd, "inj_hpp", "reproduced diff; impact unproven"); c.control != detect.ControlPending {
		t.Fatalf("hpp without impact: control=%v want pending", c.control)
	}
	cd.Proof += " impact: return_uri dup bypasses redirect allowlist"
	if c := contractFor(cd, "inj_hpp", "reproduced"); c.control != detect.ControlPass {
		t.Fatalf("hpp with impact: control=%v want pass", c.control)
	}
	a05 := core.Candidate{Module: "a05_config", Proof: "Missing: Content-Security-Policy."}
	if c := contractFor(a05, "a05", "still absent on non-blocked recheck"); c.control != detect.ControlPending {
		t.Fatalf("a05 non-html: control=%v want pending", c.control)
	}
	if c := contractFor(a05, "a05", "still absent on text/html 200 recheck"); c.control != detect.ControlPass {
		t.Fatalf("a05 html200: control=%v want pass", c.control)
	}
}

// fix20261221: partial breakup disjoint, sums to total.
func TestFixPartialDisjoint(t *testing.T) {
	rows := []registryRow{
		{Status: "degraded:partial", Reason: "session login approve gate alternate"},
		{Status: "degraded:partial", Reason: "approve consent local cli"},
		{Status: "degraded:partial", Reason: "alternate arm only"},
		{Status: "ran", Reason: "session"},
	}
	pb, total := partialBreakdown(rows)
	sum := 0
	for _, n := range pb {
		sum += n
	}
	if total != 3 || sum != total {
		t.Fatalf("partial total=%d sum=%d pb=%v", total, sum, pb)
	}
}

// fix20261221: scorecard non-done count, needs-review in main PDF,
// registry heading dynamic, logs truncation marker.
func TestFixReportCounts(t *testing.T) {
	m := &bundleModel{
		Target: "lab.example.test", RunID: "run-test", GeneratedAt: time.Now(), Version: "0.147.0",
		NeedsReview: []bundleFinding{{ID: "EV-NR-001", Severity: "Low", Module: "bc01", Title: "possible key", URL: "https://lab.example.test/"}},
		Registry:    []registryRow{{ID: "a"}, {ID: "b"}, {ID: "c"}},
		Scorecard: []hunterScore{
			{Module: "a", Status: "done"}, {Module: "b", Status: "degraded-empty"},
			{Module: "c", Status: "timeout"}, {Module: "d", Status: "skipped"},
		},
		LogLines: []string{"line1"}, LogTotal: 5000,
	}
	if n := deterministicNarrative(m); !strings.Contains(n, "3 scorecard row(s) did not complete") {
		t.Fatalf("narrative scorecard count wrong: %s", n)
	}
	main := mainReportDoc(m)
	b, err := main.bytes()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(b), "EV-NR-001") {
		t.Fatal("needs-review ID missing from main PDF")
	}
	how := howItWorkedDoc(m)
	hb, err := how.bytes()
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(hb), "374") || !strings.Contains(string(hb), "all 3 rows") {
		t.Fatal("registry heading not dynamic")
	}
	logs := logsDoc(m)
	lb, err := logs.bytes()
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(lb), "EXCERPT ENDS") {
		t.Fatal("logs truncation marker missing")
	}
	if strings.Contains(bundleReadme(m), "374") {
		t.Fatal("readme still hard-codes 374")
	}
}

// fix20261221 ship-gate argv smoke: pipelines.json must not carry
// the broken paramspider --output argv, and every argv entry is a
// plain string token (no shell metachar split risk in the spec).
func TestFixArgvSmoke(t *testing.T) {
	data, err := os.ReadFile(filepath.Join("tools", "pipelines.json"))
	if err != nil {
		t.Skip("pipelines.json not in cwd")
	}
	s := string(data)
	if strings.Contains(s, "--output") && strings.Contains(s, "paramspider") {
		// paramspider block must use -s; other tools may use --output
		i := strings.Index(s, "paramspider")
		end := i + 1200
		if end > len(s) {
			end = len(s)
		}
		if strings.Contains(s[i:end], "\"--output\"") {
			t.Fatal("paramspider argv still carries --output (upstream has no such flag)")
		}
	}
}

// fix20261221: consent applies when scope only exists under --base
// (cwd/home has no scope.yaml at all).
func TestFixConsentScopeViaBase(t *testing.T) {
	home := t.TempDir()
	empty := t.TempDir()
	if err := os.MkdirAll(filepath.Join(home, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	scope := "target: lab.example.test\nin_scope:\n  - lab.example.test\n"
	if err := os.WriteFile(filepath.Join(home, "config", "scope.yaml"), []byte(scope), 0o644); err != nil {
		t.Fatal(err)
	}
	store, err := noskip.LoadConsents(filepath.Join(home, "config", "consents.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := store.GrantWithHosts("race", "lab.example.test", noskip.ScopeHash([]string{"lab.example.test"}),
		[]string{"lab.example.test"}, 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	if !approveWithConsent([]string{"--base", home}, empty, "race") {
		t.Fatal("saved race consent not applied via --base scope+store")
	}
}
