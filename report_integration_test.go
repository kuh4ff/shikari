package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Integration pass fixture: lane B journal records (degraded-
// empty, missing-binary skip, blocked gate) + lane C surface /
// chains files must fold into one truthful bundle. Before the
// integration, degraded-empty and skips folded to failed /
// no-signal and surface+chains never rendered.
func TestIntegrationSurfaceChainsJournal(t *testing.T) {
	dir := t.TempDir()
	files := map[string]string{
		"inventory.json":  `{"target":"lab.example.test","endpoints":[{},{}]}`,
		"candidates.json": `[{"id":"EV-1","module":"inj_ssti","title":"SSTI","url":"https://lab.example.test/?a=1","severity":"High","confidence":"Low"},{"id":"EV-2","module":"inj_ssti","title":"SSTI","url":"https://lab.example.test/?b=2","severity":"High","confidence":"Low"}]`,
		"findings.json":   `[]`,
		"toolruns.jsonl": strings.Join([]string{
			`{"id":"tool-000001","ts":"2026-12-18T01:00:00Z","tool":"httpx","module":"tools_httpx","status":"degraded-empty","reason":"degraded-empty: exit 0 with 0 stdout bytes","argv":["httpx","-silent"],"exit_code":0,"duration_ms":100,"stdout_bytes":0,"error":"degraded-empty: exit 0 with 0 stdout bytes"}`,
			`{"id":"tool-000002","ts":"2026-12-18T01:01:00Z","tool":"katana","module":"tools_katana","status":"blocked","reason":"katana not installed - run shikari tools install katana","argv":["katana"],"exit_code":-1}`,
			`{"id":"tool-000003","ts":"2026-12-18T01:02:00Z","tool":"jsluice","module":"tools_jsluice","status":"done","reason":"output suppressed: secret-bearing tool, byte counts only","argv":["jsluice","secrets","a.js"],"exit_code":0,"duration_ms":50,"stdout_bytes":1234,"output_suppressed":true,"stdout_excerpt":"[suppressed: jsluice output may carry secret values; 1234 stdout bytes not journalled]"}`,
			`{"id":"tool-000004","ts":"2026-12-18T01:03:00Z","tool":"nmap","module":"tools_nmap","status":"done","argv":["D:\\tools\\nmap\\nmap.exe","-Pn","-sV","lab.example.test"],"exit_code":0,"duration_ms":900,"stdout_bytes":4484,"parsed_count":3}`,
		}, "\n") + "\n",
		// Same nmap invocation as an event (bare argv0): dedup to one.
		"events.jsonl":          `{"ts":"2026-12-18T01:03:00Z","type":"tool_done","step":"discover","item":"nmap","argv":["nmap","-Pn","-sV","lab.example.test"],"exit":0,"ms":900,"detail":"ran OK"}` + "\n",
		"surface-coverage.json": `{"generated":"2026-12-18T01:10:00Z","target":"lab.example.test","note":"distinct","cells":[{"kind":"api","auth_state":"auth-required","endpoints_distinct":4,"endpoints_with_params":3,"params_distinct":9},{"kind":"route","auth_state":"guest","endpoints_distinct":10,"endpoints_with_params":2,"params_distinct":17}],"param_class_endpoints_distinct":{"object-id":3,"search":2},"runner_selections":[{"runner":"ssti_deep","endpoints_offered":14,"endpoints_selected":12,"static_skipped":1,"duplicate_rows":1,"params_offered":26,"params_selected":20,"secret_params_skipped":2,"params_deferred":4}],"candidates_distinct_rows":2,"candidate_root_cause_groups_distinct":1,"root_cause_groups_top":["inj_ssti|lab.example.test|/ x2"]}`,
		"chains.json":           `{"generated":"2026-12-18T01:11:00Z","phase":"hunt","target":"lab.example.test","hosts":[{"host":"lab.example.test","predicates":{"ssrf":1},"results":[],"next_hops_queued":[{"chain_id":"CH1","step_id":"S2","hunter":"H07","state":"hypothesised"},{"chain_id":"CH2","step_id":"S3","hunter":"H01","state":"blocked","blocked":["two sessions"]}]}],"distinct_candidates":2,"mapped_candidates":1,"unmapped_candidates":1,"distinct_chains_touched":2,"distinct_hops_evidenced":1,"distinct_hops_confirmed":0,"distinct_next_hops_queued":2,"note":"x"}`,
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	m, err := loadBundleModel(bundleOptions{RunDir: dir, Now: time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	// Dedup: 4 toolruns + 1 matching event = 4 journal records.
	if len(m.Journal.Records) != 4 {
		t.Fatalf("journal records = %d, want 4 (nmap event deduped): %+v", len(m.Journal.Records), m.Journal.Records)
	}
	// Registry: httpx degraded-empty (not failed/no-record),
	// katana blocked, nmap ran, jsluice ran.
	reg := map[string]registryRow{}
	for _, r := range m.Registry {
		reg[r.ID] = r
	}
	if reg["httpx"].Status != "degraded-empty" {
		t.Errorf("httpx registry = %q, want degraded-empty", reg["httpx"].Status)
	}
	if reg["katana"].Status != "blocked" {
		t.Errorf("katana registry = %q, want blocked", reg["katana"].Status)
	}
	if reg["nmap"].Status != "ran" || reg["nmap"].Runs != 1 {
		t.Errorf("nmap registry = %+v, want ran x1", reg["nmap"])
	}
	// Scorecard: degraded-empty row, not no-signal.
	sc := map[string]hunterScore{}
	for _, s := range m.Scorecard {
		sc[s.Module] = s
	}
	if sc["tools_httpx"].Status != "degraded-empty" {
		t.Errorf("httpx scorecard = %q, want degraded-empty", sc["tools_httpx"].Status)
	}
	// Coverage line carries surface + chains truth.
	for _, want := range []string{"2 candidate rows in 1 root-cause groups", "api+auth 4", "1 ready next hops", "1 blocked hops", "degraded-empty 1"} {
		if !strings.Contains(m.Coverage, want) {
			t.Errorf("coverage missing %q:\n%s", want, m.Coverage)
		}
	}
	// Bundle files + findings.json carry surface/chains.
	out := t.TempDir()
	bdir, err := generateReportBundle(bundleOptions{RunDir: dir, OutRoot: out, Now: time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"journal/surface-coverage.json", "journal/chains.json", "chapters/coverage.html"} {
		if _, err := os.Stat(filepath.Join(bdir, filepath.FromSlash(name))); err != nil {
			t.Errorf("bundle missing %s: %v", name, err)
		}
	}
	cov, _ := os.ReadFile(filepath.Join(bdir, "chapters", "coverage.html"))
	for _, want := range []string{"root-cause", "ready next hop", "blocked hop", "ssti_deep", "secret params 2"} {
		if !strings.Contains(string(cov), want) {
			t.Errorf("coverage chapter missing %q", want)
		}
	}
	fj, _ := os.ReadFile(filepath.Join(bdir, "findings.json"))
	var parsed map[string]any
	if err := json.Unmarshal(fj, &parsed); err != nil {
		t.Fatal(err)
	}
	if parsed["surface_coverage"] == nil || parsed["chains"] == nil {
		t.Error("findings.json missing surface_coverage/chains")
	}
	counts, _ := parsed["surface_chains_counts"].(map[string]any)
	if counts["surface_root_cause_groups"] != float64(1) || counts["chains_ready_hops"] != float64(1) {
		t.Errorf("surface_chains_counts = %v", counts)
	}
	// Manifest hashes cover the new journal artifacts.
	man, _ := os.ReadFile(filepath.Join(bdir, "manifest.json"))
	if !strings.Contains(string(man), "journal/surface-coverage.json") || !strings.Contains(string(man), "journal/chains.json") {
		t.Error("manifest does not cover surface/chains artifacts")
	}
}
