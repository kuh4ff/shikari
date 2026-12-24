package main

// Nextwave truth regressions (24 Dec 2026, 0.160 bundle audit).
// Har test ek asal jhooth ko pin karta hai: DNS-dead headline,
// scorecard/registry mismatch, inconclusive/probe/favirecon
// ran-jhooth, getJS corpus jhooth, H01/H16 auth ran-clean,
// candidate attribution, endpoint dedup, keys/Luna named,
// manual reconcile, sections parity md+PDF, coverage holes.

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core/preflight"
)

func writeFile(t *testing.T, path, body string) {
	t.Helper()
	if err := os.MkdirAll(filepath.Dir(path), 0o755); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
}

func TestNextwaveTargetHealthDNSDead(t *testing.T) {
	dir := t.TempDir()
	var b strings.Builder
	b.WriteString(`{"ts":"2026-12-24T10:29:06+05:30","status":200,"verdict":"no-signal"}` + "\n")
	for i := 0; i < 131; i++ {
		b.WriteString(`{"ts":"2026-12-24T10:36:03+05:30","status":0,"verdict":"error","error":"Get https://muse.ai/: dns resolve muse.ai: lookup muse.ai: no such host"}` + "\n")
	}
	writeFile(t, filepath.Join(dir, "exchanges.jsonl"), b.String())
	h := loadTargetHealth(dir)
	if !h.unreachable() || h.Total != 132 || h.OK != 1 || h.DNSErrors != 131 {
		t.Fatalf("health = %+v, want unreachable 132/1/131dns", h)
	}
	if !strings.Contains(h.banner(), "TARGET UNREACHABLE") ||
		!strings.Contains(h.banner(), "NOT PROBED, not clean") {
		t.Fatalf("banner missing verdict: %s", h.banner())
	}
	// Healthy run: no banner.
	writeFile(t, filepath.Join(dir, "exchanges.jsonl"),
		`{"ts":"t1","status":200,"verdict":"no-signal"}`+"\n"+`{"ts":"t2","status":404,"verdict":"no-signal"}`+"\n")
	if loadTargetHealth(dir).unreachable() {
		t.Fatal("healthy exchanges marked unreachable")
	}
}

func TestNextwaveScorecardRegistryOneTruth(t *testing.T) {
	m := &bundleModel{
		Registry: []registryRow{
			{ID: "BC01", Kind: "hunter", Name: "API Key Leaks", Module: "api-key-leaks", Status: "starved:no-surface", Reason: "no JS chunk (no-surface)", Runs: 1},
			{ID: "H12", Kind: "hunter", Name: "h12", Module: "h12", Status: "ran", Reason: "probed", Runs: 1},
			{ID: "H08", Kind: "hunter", Name: "Race", Module: "h08", Status: "blocked:config", Reason: "config/race-targets.json missing", Runs: 3},
		},
		Scorecard: []hunterScore{
			{Module: "BC01", Status: "done", Evaluation: "Ran clean", Reason: "0 new candidate(s)"},
			{Module: "H12", Status: "skipped", Evaluation: "Did not complete"},
			{Module: "H08", Status: "failed", Evaluation: "Did not complete"},
		},
	}
	if scorecardRegistryMismatches(m) != 3 {
		t.Fatalf("pre-reconcile mismatches = %d, want 3", scorecardRegistryMismatches(m))
	}
	reconcileScorecardFromRegistry(m)
	if n := scorecardRegistryMismatches(m); n != 0 {
		t.Fatalf("post-reconcile mismatches = %d, want 0", n)
	}
	for _, s := range m.Scorecard {
		if s.Module == "BC01" && (s.Status != "starved:no-surface" || strings.Contains(s.Evaluation, "Ran clean")) {
			t.Fatalf("starved hunter still ran-clean: %+v", s)
		}
	}
}

func TestNextwaveInconclusiveNotRan(t *testing.T) {
	for _, reason := range []string{
		"0 new candidate(s) - bc24: inconclusive - all 3 probes failed to fetch, exposure unmeasured (not clean)",
		"0 new candidate(s) - baseline fetch failed: https://muse.ai/; no signal on probed endpoints",
		"0 new candidate(s) - no 2xx endpoint responses fetched - identification skipped, not a clean verdict",
	} {
		if got := normalizeHunterRowState("ran", reason); got != "degraded-empty" {
			t.Fatalf("normalize(%q) = %s, want degraded-empty", reason, got)
		}
	}
	if got := normalizeHunterRowState("ran", "0 new candidate(s) - probed 12 endpoints, no signal"); got != "ran" {
		t.Fatalf("clean ran downgraded: %s", got)
	}
}

func TestNextwaveProbeAndOutcomeNotRan(t *testing.T) {
	dir := t.TempDir()
	events := strings.Join([]string{
		`{"ts":"2026-12-24T10:42:51+05:30","type":"tool_done","item":"D:\\tools\\dalfox.exe","detail":"8523 byte(s) output","argv":["dalfox.exe","--help"],"exit":0}`,
		`{"ts":"2026-12-24T10:42:52+05:30","type":"strategy_outcome","item":"dalfox","verdict":"skipped","reason":"blocked:no-param-urls-in-inventory-for-dalfox"}`,
		`{"ts":"2026-12-24T10:41:54+05:30","type":"tool_done","item":"D:\\tools\\favirecon.exe","detail":"0 byte(s) output","argv":["favirecon.exe","-u","https://muse.ai"],"exit":0}`,
		`{"ts":"2026-12-24T10:41:55+05:30","type":"strategy_outcome","item":"favirecon","verdict":"error","reason":"favirecon: every base failed"}`,
		`{"ts":"2026-12-24T10:44:04+05:30","type":"strategy_outcome","item":"nikto","verdict":"confirmed","detail":"confirmed"}`,
	}, "\n") + "\n"
	writeFile(t, filepath.Join(dir, "events.jsonl"), events)
	m := &bundleModel{RunDir: dir}
	j := loadRunJournal(dir)
	m.Scorecard = buildScorecard(m, j)
	m.Registry = buildRegistryAccounting(m, j)
	registryTruthPass(m)
	reconcileScorecardFromRegistry(m)
	byID := map[string]registryRow{}
	for _, r := range m.Registry {
		byID[r.ID] = r
	}
	if byID["dalfox"].Status == "ran" {
		t.Fatalf("dalfox version/help probe counted ran: %+v", byID["dalfox"])
	}
	if byID["favirecon"].Status != "failed" {
		t.Fatalf("favirecon error outcome = %s, want failed", byID["favirecon"].Status)
	}
	if n := scorecardRegistryMismatches(m); n != 0 {
		t.Fatalf("scorecard mismatches %d", n)
	}
}

func TestNextwaveAuthAndGetJSTruth(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "auth-surface.json"), `{"live_sessions":0}`)
	writeFile(t, filepath.Join(dir, "js-corpus.json"), `{"total":0}`)
	m := &bundleModel{RunDir: dir, Registry: []registryRow{
		{ID: "H01", Kind: "hunter", Name: "BOLA", Module: "a01", Status: "ran", Reason: "0 new candidate(s)"},
		{ID: "H16", Kind: "hunter", Name: "Client-Side", Module: "h16_clientside", Status: "ran", Reason: "0 new candidate(s)"},
		{ID: "getJS", Kind: "tool", Name: "getJS", Module: "tools_getJS", Status: "blocked", Reason: "skipped — subjs already supplied the JS corpus (getJS is the fallback when subjs is missing)"},
		{ID: "subjs", Kind: "tool", Name: "subjs", Module: "tools_subjs", Status: "degraded-empty", Reason: "0 output bytes"},
		{ID: "H09", Kind: "hunter", Name: "JWT", Module: "pack-live", Status: "skipped", Reason: `h09: base GET failed: dns resolve muse.ai: lookup muse.ai: no such host`},
	}}
	registryTruthPass(m)
	byID := map[string]registryRow{}
	for _, r := range m.Registry {
		byID[r.ID] = r
	}
	for _, id := range []string{"H01", "H16"} {
		if byID[id].Status != "blocked:session" || byID[id].NamedState != "cannot-run:session" {
			t.Fatalf("%s auth-blocked labelled %+v", id, byID[id])
		}
	}
	if strings.Contains(byID["getJS"].Reason, "already supplied the JS corpus (") &&
		!strings.Contains(byID["getJS"].Reason, "NO JS corpus") {
		t.Fatalf("getJS corpus jhooth survives: %s", byID["getJS"].Reason)
	}
	if byID["H09"].NamedState != "cannot-run:target-unreachable" {
		t.Fatalf("H09 DNS mislabelled %s", byID["H09"].NamedState)
	}
}

func TestNextwaveCandidateAttributionSum(t *testing.T) {
	m := &bundleModel{
		Rejected: []bundleFinding{
			{ID: "EV-H42-001", Module: "h42_specdrift"}, {ID: "EV-H42-002", Module: "h42_specdrift"},
			{ID: "EV-H42-003", Module: "h42_specdrift"}, {ID: "EV-H56-004", Module: "h56_liveuser"},
			{ID: "EV-H51-001", Module: "h51_nhi"},
		},
		NeedsReview: []bundleFinding{{ID: "EV-NIKTO-001", Module: "tools_nikto"}},
		Registry: []registryRow{
			{ID: "H42", Kind: "hunter", Status: "ran", Reason: "3 new candidate(s)"},
			{ID: "H51", Kind: "hunter", Status: "ran", Reason: "1 new candidate(s)"},
			{ID: "H56", Kind: "hunter", Status: "ran", Reason: "1 new candidate(s)"},
			{ID: "nikto", Kind: "tool", Status: "skipped", Reason: "version/help probe only -- not a scan, does not count as ran"},
		},
	}
	registryTruthPass(m)
	sum := 0
	for _, r := range m.Registry {
		sum += r.Candidates
	}
	if sum != 6 {
		t.Fatalf("registry candidates sum = %d, want 6 (rows %+v)", sum, m.Registry)
	}
	for _, r := range m.Registry {
		if r.ID == "nikto" && r.Status != "ran" {
			t.Fatalf("nikto produced candidate but status %s", r.Status)
		}
	}
}

func TestNextwaveEndpointDistinctPaths(t *testing.T) {
	raw := []json.RawMessage{
		json.RawMessage(`{"url":"https://muse.ai/","path":"/","subdomain":"muse.ai"}`),
		json.RawMessage(`{"url":"https://muse.ai","path":"","subdomain":"muse.ai"}`),
		json.RawMessage(`{"url":"https://muse.ai/robots.txt","path":"/robots.txt","subdomain":"muse.ai"}`),
		json.RawMessage(`{"url":"https://muse.ai/sitemap.xml","path":"/sitemap.xml","subdomain":"muse.ai"}`),
	}
	n, paths := distinctEndpointPaths(raw)
	if n != 3 || len(paths) != 3 {
		t.Fatalf("distinct = %d paths %v, want 3", n, paths)
	}
}

func TestNextwaveKeysMergeAndLunaNamed(t *testing.T) {
	dir := t.TempDir()
	manifest := filepath.Join(dir, "preflight-credentials.json")
	discover := &preflight.Report{Command: "discover", Rows: []preflight.Row{
		{Tool: "asnmap", Credential: "PDCP", Status: "missing", Mode: "skipped"},
		{Tool: "subfinder", Credential: "PDCP", Status: "missing", Mode: "degraded"},
	}}
	if err := writePreflightManifestMerged(manifest, discover); err != nil {
		t.Fatal(err)
	}
	// Validate phase with 0 rows must not erase discover record.
	if err := writePreflightManifestMerged(manifest, &preflight.Report{Command: "validate", Rows: []preflight.Row{}}); err != nil {
		t.Fatal(err)
	}
	ks := loadKeysSummary(dir)
	if !ks.Recorded || len(ks.Lines) != 1 || !strings.Contains(ks.Lines[0], "keys 0/2 ok (discover") {
		t.Fatalf("keys summary = %+v", ks)
	}
	if !strings.Contains(ks.sectionMD(), "cannot-run:api-key") {
		t.Fatalf("keys section missing named state:\n%s", ks.sectionMD())
	}
	m := &bundleModel{RunDir: dir}
	if line := lunaReasonLine(m); !strings.Contains(line, "Luna/AI:") ||
		!(strings.Contains(line, "OFF") || strings.Contains(line, "ON")) {
		t.Fatalf("luna reason unnamed: %s", line)
	}
}

func TestNextwaveSubdomainWarnAndManualReconcile(t *testing.T) {
	dir := t.TempDir()
	writeFile(t, filepath.Join(dir, "discovery", "assets.json"),
		`{"funnels":{"subfinder":{"parsed":193,"in_scope":0,"routed":0},"alterx":{"parsed":111,"in_scope":0,"routed":0}}}`)
	writeFile(t, filepath.Join(dir, "config", "scope.yaml"), "target: muse.ai\nin_scope:\n  - muse.ai\n")
	s := loadSubdomainSummary(dir)
	if warn := s.warnLine(); !strings.Contains(warn, "discovered-not-routed") ||
		!strings.Contains(warn, "subfinder 193") || !strings.Contains(warn, "exact-host") {
		t.Fatalf("subdomain warn = %q", warn)
	}
	// Manual accounting: one census flow manual, rest absent.
	entries := manualCensusEntries()
	if len(entries) == 0 {
		t.Fatal("manual census empty")
	}
	writeFile(t, filepath.Join(dir, "multiflow-accounting.jsonl"),
		`{"flow_id":"`+entries[0]+`","state":"manual"}`+"\n"+
			`{"flow_id":"`+entries[1]+`","state":"blocked"}`+"\n")
	m := &bundleModel{RunDir: dir, Manual: manualCensus()}
	line := manualReconcileLine(m)
	if !strings.Contains(line, "Manual reconcile:") || !strings.Contains(line, "state=manual 1") {
		t.Fatalf("manual reconcile = %q", line)
	}
}

func TestNextwaveSectionsParityMDAndPDF(t *testing.T) {
	m := &bundleModel{
		Target: "muse.ai", RunID: "r1", Version: "0.161.0",
		GeneratedAt: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC),
		Endpoints:   3, EndpointsRaw: 4, EndpointPaths: []string{"/", "/robots.txt", "/sitemap.xml"},
		Health:    targetHealth{Recorded: true, Total: 133, OK: 2, Errors: 131, DNSErrors: 131, SampleErr: "no such host"},
		Keys:      keysSummary{Recorded: true, Lines: []string{"keys 0/19 ok (discover preflight), 19 missing/not-ok"}},
		Manual:    manualCensus(),
		Freshness: bundleFreshness{Final: true},
	}
	md := professionalReportMD(m)
	for _, want := range []string{"## Multiflow", "## Auto-approve", "## AI pipeline",
		"## Manual tasks", "## Payable", "Payable: 0 claimed", "## API keys",
		"keys 0/19", "Luna/AI:", "TARGET UNREACHABLE", "3 distinct host+path"} {
		if !strings.Contains(md, want) {
			t.Fatalf("report.md missing %q", want)
		}
	}
	if strings.Index(md, "TARGET UNREACHABLE") > strings.Index(md, "## Counts") {
		t.Fatal("health banner not in headline position")
	}
	doc := mainReportDoc(m).text()
	for _, want := range []string{"Multiflow", "Auto-approve", "AI pipeline",
		"Manual tasks", "Payable: 0 claimed", "API keys", "Luna/AI:", "TARGET UNREACHABLE"} {
		if !strings.Contains(doc, want) {
			t.Fatalf("main-report.pdf doc missing %q", want)
		}
	}
}

func TestNextwaveCoverageHolesIncludeStarved(t *testing.T) {
	for _, st := range []string{"starved:no-surface", "blocked:config", "blocked:session", "skipped", "degraded-empty", "failed"} {
		if !isCoverageHoleStatus(st) {
			t.Fatalf("%s not a coverage hole", st)
		}
	}
	for _, st := range []string{"ran", "not-applicable"} {
		if isCoverageHoleStatus(st) {
			t.Fatalf("%s wrongly a coverage hole", st)
		}
	}
}

func TestNextwaveToolOutputExcerptAndLinks(t *testing.T) {
	exit := 0
	m := &bundleModel{
		Target: "muse.ai", RunID: "r1", Version: "0.161.0",
		GeneratedAt: time.Date(2026, 12, 24, 12, 0, 0, 0, time.UTC),
		Manual:      manualCensus(),
		Freshness:   bundleFreshness{Final: true},
		Registry: []registryRow{
			{ID: "nuclei", Kind: "tool", Name: "nuclei", Module: "tools_nuclei", Status: "ran", Reason: "nuclei: 1 finding(s)", Runs: 1},
			{ID: "gf", Kind: "tool", Name: "gf", Module: "tools_gf", Status: "ran", Reason: "gf: 4 input, 2 matches", Runs: 4},
			{ID: "shodan", Kind: "tool", Name: "shodan", Module: "tools_shodan", Status: "blocked", Reason: "no Shodan key", Runs: 0},
			{ID: "H12", Kind: "hunter", Name: "TriagerLens", Module: "validate", Status: "ran", Reason: "validate inline", Runs: 1},
		},
		Journal: &journalData{Records: []journalRecord{
			{ID: "t1", Kind: "tool", Name: "nuclei", Module: "tools_nuclei", Status: "done", ExitCode: &exit, StdoutBytes: 42, StdoutExcerpt: `{"template-id":"x","matched-at":"https://muse.ai/"}`, Source: "toolruns.jsonl"},
			{ID: "t2", Kind: "tool", Name: "gf", Module: "tools_gf", Status: "done", ExitCode: &exit, StdoutBytes: 30, StdoutExcerpt: "[gf output on parsed channel: 2 record(s); process stdout 0 bytes]", Source: "toolruns.jsonl"},
			{ID: "t3", Kind: "tool", Name: "H12", Module: "validate", Status: "done", ExitCode: &exit, StdoutBytes: 20, StdoutExcerpt: "validate command ran inline in pipeline", Source: "toolruns.jsonl"},
		}},
	}
	md := professionalReportMD(m)
	for _, want := range []string{
		"output excerpt:", "template-id", "parsed channel: 2 record",
		"[raw stdout](raw/nuclei/stdout.txt)", "[chapter](chapters/tool-nuclei.html)",
		"[raw stdout](raw/gf/stdout.txt)", "no run record: output nahi hai",
		"[status](raw/shodan/status.txt)", "[chapter](chapters/hunter-h12.html)",
	} {
		if !strings.Contains(md, want) {
			t.Fatalf("report.md tool-output missing %q", want)
		}
	}
	if n := strings.Count(md, "output excerpt:"); n < len(m.Registry) {
		t.Fatalf("excerpt rows %d < registry %d", n, len(m.Registry))
	}
	doc := howItWorkedDoc(m).text()
	for _, want := range []string{"Tool output", "raw/nuclei/stdout.txt", "chapters/tool-gf.html", "output excerpt:"} {
		if !strings.Contains(doc, want) {
			t.Fatalf("how-it-worked.pdf doc missing %q", want)
		}
	}
	// Bina-toolrun status/chapter generation.
	files, _, _, err := buildSessionBookFiles(m, t.TempDir())
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"raw/shodan/status.txt", "raw/shodan/stdout.txt", "chapters/tool-shodan.html",
		"raw/nuclei/status.txt", "chapters/hunter-h12.html", "raw/h12/status.txt",
	} {
		if len(files[name]) == 0 {
			t.Fatalf("book file %s missing", name)
		}
	}
	if !strings.Contains(string(files["raw/shodan/status.txt"]), "no run record") {
		t.Fatalf("shodan status file unnamed:\n%s", files["raw/shodan/status.txt"])
	}
}
