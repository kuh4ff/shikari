package main

// Fix wave 19 Dec 2026, Lane B tests: bundle freshness (interim
// labelled, final covers validate/report, stale final refused,
// interim cleaned + LATEST pointer), discover phase table/pairs/
// resume, confirmed pattern dedup (25+1 -> 2 patterns, 26 copies),
// gate audit. Checkpoint archive + inventory generation tests live
// in their packages (checkpoint_laneB_test.go,
// discovery/inventory_laneB_test.go).

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core"
	"shikari/core/checkpoint"
)

// writeLaneBBundleFixture builds a run dir whose validate+report
// done checkpoints sit at T, with 25 same-pattern inj_hpp findings
// + 1 a05_config finding (the 19 Dec live shape: 26 rows, 2
// distinct patterns).
func writeLaneBBundleFixture(t *testing.T, doneAt time.Time) string {
	t.Helper()
	dir := t.TempDir()
	var findings []map[string]string
	for i := 1; i <= 25; i++ {
		findings = append(findings, map[string]string{
			"id": fmt.Sprintf("EV-HPP-%03d", i), "module": "inj_hpp",
			"title": "HTTP parameter pollution", "severity": "Low",
			"confidence": "Medium", "owasp": "A03", "cwe": "CWE-235",
			"url":   fmt.Sprintf("https://lab.example.test/p%d?x=1", i),
			"proof": fmt.Sprintf("param=x%d duplicated [registry: two-signal ok]", i),
		})
	}
	findings = append(findings, map[string]string{
		"id": "EV-A02-001", "module": "a05_config",
		"title": "Missing security headers", "severity": "Low",
		"confidence": "High", "owasp": "A05", "cwe": "CWE-693",
		"url":   "https://lab.example.test/",
		"proof": "named header absent [registry: two-signal ok]",
	})
	fj, _ := json.Marshal(findings)
	ts := doneAt.UTC().Format(time.RFC3339)
	files := map[string]string{
		"inventory.json":    `{"target":"lab.example.test","endpoints":[{},{},{}]}`,
		"findings.json":     string(fj),
		"candidates.json":   `[{"id":"C-001","module":"h16_payload","title":"Reflected input (candidate)","url":"https://lab.example.test/search?q=x","severity":"Medium","confidence":"Low","owasp":"A03","cwe":"CWE-79","proof":"reflection only"}]`,
		"needs-review.json": `[{"id":"NR-001","module":"h02_bundle","title":"Bundle note","url":"https://lab.example.test/app.js","severity":"Info","confidence":"Low","reason":"control pending"}]`,
		"checkpoints.jsonl": fmt.Sprintf(
			"{\"seq\":1,\"ts\":%q,\"step\":\"validate\",\"item\":\"candidates\",\"status\":\"done\",\"detail\":\"x\"}\n"+
				"{\"seq\":2,\"ts\":%q,\"step\":\"report\",\"item\":\"formats\",\"status\":\"done\",\"detail\":\"x\"}\n", ts, ts),
		"events.jsonl": "{\"step\":\"validate\",\"item\":\"\",\"status\":\"done\"}\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func readManifest(t *testing.T, bundleDir string) map[string]any {
	t.Helper()
	data, err := os.ReadFile(filepath.Join(bundleDir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	var man map[string]any
	if err := json.Unmarshal(data, &man); err != nil {
		t.Fatal(err)
	}
	return man
}

func TestLaneBBundleFreshnessInterimFinalStale(t *testing.T) {
	doneAt := time.Date(2026, 12, 19, 19, 18, 29, 0, time.UTC)
	run := writeLaneBBundleFixture(t, doneAt)
	out := t.TempDir()

	// Interim (hunt phase) at T-1h: labelled everywhere.
	interim, err := generateReportBundle(bundleOptions{
		RunDir: run, OutRoot: out, Phase: "hunt",
		Now: doneAt.Add(-time.Hour),
	})
	if err != nil {
		t.Fatalf("interim bundle: %v", err)
	}
	if !strings.HasSuffix(interim, "-interim") {
		t.Fatalf("interim dir not labelled: %s", interim)
	}
	man := readManifest(t, interim)
	fresh, _ := man["freshness"].(map[string]any)
	if fresh["final"] != false || fresh["stale_reason"] == "" || fresh["stale_reason"] == nil {
		t.Fatalf("interim manifest freshness wrong: %v", fresh)
	}
	readme, _ := os.ReadFile(filepath.Join(interim, "README.txt"))
	if !strings.Contains(string(readme), "INTERIM") {
		t.Fatalf("interim README not labelled:\n%s", readme)
	}

	// Stale final at T-1h: refused with a named stale error.
	if _, err := generateReportBundle(bundleOptions{
		RunDir: run, OutRoot: out, Phase: "report",
		Now: doneAt.Add(-time.Hour),
	}); err == nil || !strings.Contains(err.Error(), "stale final bundle refused") {
		t.Fatalf("stale final must error stale, got: %v", err)
	}

	// Final at T+1h: covers validate+report, interim removed,
	// LATEST pointer names the final dir.
	final, err := generateReportBundle(bundleOptions{
		RunDir: run, OutRoot: out, Phase: "report",
		Now: doneAt.Add(time.Hour),
	})
	if err != nil {
		t.Fatalf("final bundle: %v", err)
	}
	if strings.HasSuffix(final, "-interim") {
		t.Fatalf("final dir labelled interim: %s", final)
	}
	man = readManifest(t, final)
	fresh, _ = man["freshness"].(map[string]any)
	if fresh["final"] != true || fresh["covers_validate"] != true || fresh["covers_report"] != true {
		t.Fatalf("final freshness wrong: %v", fresh)
	}
	genAt, _ := fresh["generated_at"].(string)
	valAt, _ := fresh["validate_done_at"].(string)
	if !(genAt > valAt) {
		t.Fatalf("generated_at %s must be after validate_done_at %s", genAt, valAt)
	}
	if _, err := os.Stat(interim); !os.IsNotExist(err) {
		t.Fatalf("interim bundle not cleaned after final: %v", err)
	}
	latest, err := os.ReadFile(filepath.Join(out, "LATEST-lab-example-test.txt"))
	if err != nil {
		t.Fatalf("LATEST pointer missing: %v", err)
	}
	if strings.TrimSpace(string(latest)) != filepath.Base(final) {
		t.Fatalf("LATEST pointer %q != final %q", latest, filepath.Base(final))
	}
	// Pattern counts in manifest: 2 patterns, 26 copies.
	counts, _ := man["counts"].(map[string]any)
	if counts["confirmed_patterns"] != float64(2) || counts["confirmed_copies"] != float64(26) {
		t.Fatalf("manifest pattern counts wrong: %v", counts)
	}
	if head, _ := man["confirmed_headline"].(string); !strings.Contains(head, "2 distinct confirmed pattern(s), 26 confirmed row(s)") {
		t.Fatalf("manifest headline wrong: %q", head)
	}
}

func TestLaneBDiscoverPhaseTableAndResume(t *testing.T) {
	want := []string{"ports", "subdomains", "inventory-seed", "recon-osint",
		"crawl", "js-extract", "endpoint-probe", "fingerprint", "schema",
		"content-discovery", "inventory-final"}
	if len(discoverPhases) != len(want) {
		t.Fatalf("phase table %d phases, want %d", len(discoverPhases), len(want))
	}
	seen := map[string]bool{}
	for i, p := range discoverPhases {
		if p.Name != want[i] {
			t.Fatalf("phase %d = %q, want %q (table order is the contract)", i, p.Name, want[i])
		}
		key := p.Step + "\x00" + p.Item
		if seen[key] {
			t.Fatalf("duplicate checkpoint pair %s/%s", p.Step, p.Item)
		}
		seen[key] = true
		// Legacy steps only, so discoverDoneEvents/TUI keep working.
		switch p.Step {
		case "discover", "live", "endpoints", "fingerprint":
		default:
			t.Fatalf("phase %s step %q breaks legacy step set", p.Name, p.Step)
		}
	}
	// Pair completeness over a simulated full emit sequence: every
	// phase running+done (deep) -- nextDiscoverPhase = "".
	var evs []checkpoint.Event
	for _, p := range discoverPhases {
		evs = append(evs,
			checkpoint.Event{Step: p.Step, Item: p.Item, Status: "running"},
			checkpoint.Event{Step: p.Step, Item: p.Item, Status: "done"})
	}
	if got := nextDiscoverPhase(evs); got != "" {
		t.Fatalf("full emit sequence resume = %q, want \"\"", got)
	}
	// Non-deep: deep phases skipped with reason still settle.
	evs = nil
	for _, p := range discoverPhases {
		status := "done"
		if p.DeepOnly {
			status = "skipped"
		}
		evs = append(evs, checkpoint.Event{Step: p.Step, Item: p.Item, Status: status})
	}
	if got := nextDiscoverPhase(evs); got != "" {
		t.Fatalf("non-deep settled resume = %q, want \"\"", got)
	}
	// Resume cases: nothing done -> ports; first three done ->
	// recon-osint; running-only does not settle.
	if got := nextDiscoverPhase(nil); got != "ports" {
		t.Fatalf("empty resume = %q, want ports", got)
	}
	partial := []checkpoint.Event{
		{Step: "discover", Item: "ports", Status: "done"},
		{Step: "live", Item: "subdomains", Status: "done"},
		{Step: "endpoints", Item: "inventory-seed", Status: "done"},
		{Step: "discover", Item: "recon-osint", Status: "running"},
	}
	if got := nextDiscoverPhase(partial); got != "recon-osint" {
		t.Fatalf("partial resume = %q, want recon-osint", got)
	}
}

func TestLaneBConfirmedPatternDedup25Plus1(t *testing.T) {
	var rows []core.Candidate
	for i := 1; i <= 25; i++ {
		rows = append(rows, core.Candidate{
			ID: fmt.Sprintf("EV-HPP-%03d", i), Module: "inj_hpp",
			Title: "HTTP parameter pollution", CWE: "CWE-235",
			URL:   fmt.Sprintf("https://muse.ai/p%d?x=1", i),
			Proof: fmt.Sprintf("param=x%d [registry: ok]", i),
		})
	}
	rows = append(rows, core.Candidate{
		ID: "EV-A02-001", Module: "a05_config",
		Title: "Missing security headers", CWE: "CWE-693",
		URL: "https://muse.ai/", Proof: "header absent [registry: ok]",
	})
	patterns := confirmedPatternsFromCandidates(rows)
	if len(patterns) != 2 {
		t.Fatalf("patterns = %d, want 2: %+v", len(patterns), patterns)
	}
	if patternCopies(patterns) != 26 {
		t.Fatalf("copies = %d, want 26", patternCopies(patterns))
	}
	if patterns[0].Copies != 25 || patterns[0].Module != "inj_hpp" {
		t.Fatalf("largest group wrong: %+v", patterns[0])
	}
	head := confirmedPatternHeadline(patterns)
	if !strings.Contains(head, "2 distinct confirmed pattern(s), 26 confirmed row(s)") ||
		!strings.Contains(head, "25 copies of inj_hpp") {
		t.Fatalf("headline wrong: %q", head)
	}
	// Different host or class = different pattern (no over-collapse).
	rows = append(rows, core.Candidate{
		ID: "EV-HPP-OTHER", Module: "inj_hpp",
		Title: "HTTP parameter pollution", CWE: "CWE-235",
		URL: "https://other.example.test/p1", Proof: "[registry: ok]",
	})
	if got := len(confirmedPatternsFromCandidates(rows)); got != 3 {
		t.Fatalf("other-host patterns = %d, want 3", got)
	}
}

func TestLaneBGateAuditFlagsMarkerless(t *testing.T) {
	rows := []bundleFinding{
		{ID: "EV-HPP-001", Module: "inj_hpp", Proof: "param duplicated, no marker"},
		{ID: "EV-HPP-002", Module: "inj_hpp", Proof: "param duplicated [registry: two-signal ok]"},
		{ID: "EV-A02-001", Module: "a05_config", Proof: "header absent"},
		{ID: "EV-X-001", Module: "h02_bundle", Proof: "note only"},
	}
	audit := gateAuditFindings(rows)
	if len(audit) != 2 {
		t.Fatalf("gate audit = %v, want 2 flagged rows", audit)
	}
	joined := strings.Join(audit, "\n")
	if !strings.Contains(joined, "EV-HPP-001") || !strings.Contains(joined, "EV-A02-001") ||
		strings.Contains(joined, "EV-HPP-002") || strings.Contains(joined, "EV-X-001") {
		t.Fatalf("gate audit rows wrong: %v", audit)
	}
}
