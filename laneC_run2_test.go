package main

// Lane C run-2 (20 Dec 2026): skip-reason threading,
// h05/h06/h08 wiring, manifest/journal one source, bundle
// ledger, plus Lane A zip-audit bundle bugs (JSON-safe
// redaction, duplicate toolrun IDs, scorecard identity,
// tool chapter pill, auth count drift, distinct tools).

import (
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core"
	"shikari/core/noskip"
)

func TestLaneCSkipReasonThreading(t *testing.T) {
	if got := joinSkipReasons([]string{"budget-exhausted:discover deferred", "budget-exhausted:discover deferred", " "}); got != "budget-exhausted:discover deferred" {
		t.Fatalf("joinSkipReasons=%q", got)
	}
	if r := normalizeOutcomeReason("skipped", joinSkipReasons([]string{"dirsearch skipped: budget-exhausted:discover (soft cap 12m0s exceeded)"})); strings.Contains(r, "unspecified") || !strings.Contains(r, "budget-exhausted") {
		t.Fatalf("budget reason not threaded: %q", r)
	}
	if r := normalizeOutcomeReason("skipped", statsSkipReason(nil)); strings.Contains(r, "unspecified") {
		t.Fatalf("stats skip still unspecified: %q", r)
	}
	// Every recordRunnerOutcome call site in main.go must
	// pass a reason argument (acceptance: bina-wajah 0).
	data, err := os.ReadFile("main.go")
	if err != nil {
		t.Fatal(err)
	}
	for i, line := range strings.Split(string(data), "\n") {
		if !strings.Contains(line, "recordRunnerOutcome(") || strings.Contains(line, "func recordRunnerOutcome") {
			continue
		}
		ok := false
		for _, marker := range []string{"joinSkipReasons", "candsSkipReason", "statsSkipReason", "statusReason", "statusOutcomeReason", ".Note)", "dirsearchSkip", "arjunSkip", "sqlmapSkip", "tool produced no status entry"} {
			if strings.Contains(line, marker) {
				ok = true
			}
		}
		if !ok {
			t.Errorf("main.go:%d recordRunnerOutcome without reason: %s", i+1, strings.TrimSpace(line))
		}
	}
}

func TestLaneCH05ConfigGenerateAndTrace(t *testing.T) {
	home := t.TempDir()
	runDir := t.TempDir()
	huntStartNoSkip(home, runDir, []string{"/login", "/account"}, []string{"https://lab.example.test/transfer"})
	if _, err := os.Stat(filepath.Join(home, "config", "flows.json")); err != nil {
		t.Fatalf("config/flows.json not generated in home: %v", err)
	}
	if _, err := os.Stat(filepath.Join(runDir, "coverage-holes.json")); err != nil {
		t.Fatalf("coverage-holes.json not written: %v", err)
	}
	ex := `{"method":"GET","url":"https://lab.example.test/","status":200}` + "\n" +
		`{"method":"GET","url":"https://lab.example.test/login","status":200}` + "\n"
	if err := os.WriteFile(filepath.Join(runDir, "exchanges.jsonl"), []byte(ex), 0o600); err != nil {
		t.Fatal(err)
	}
	path, n, err := synthesizeHARFromExchanges(runDir)
	if err != nil || n != 2 {
		t.Fatalf("synthesizeHAR n=%d err=%v", n, err)
	}
	data, _ := os.ReadFile(path)
	var har struct {
		Log struct {
			Entries []json.RawMessage `json:"entries"`
		} `json:"log"`
	}
	if json.Unmarshal(data, &har) != nil || len(har.Log.Entries) != 2 {
		t.Fatalf("HAR unparseable: %s", data)
	}
}

func TestLaneCConsentAncestorSubsetAndExploitationGate(t *testing.T) {
	home := t.TempDir()
	session := filepath.Join(home, "sessions", "20261220-lab")
	if err := os.MkdirAll(filepath.Join(session, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	scope := "target: lab.example.test\nin_scope:\n  - lab.example.test\n"
	if err := os.WriteFile(filepath.Join(session, "config", "scope.yaml"), []byte(scope), 0o644); err != nil {
		t.Fatal(err)
	}
	store, err := noskip.LoadConsents(filepath.Join(home, "config", "consents.json"))
	if err != nil {
		t.Fatal(err)
	}
	// Granted at setup with the wider home scope.
	if err := store.GrantWithHosts("graphql", "lab.example.test", noskip.ScopeHash([]string{"lab.example.test", "*.lab.example.test"}),
		[]string{"lab.example.test", "*.lab.example.test"}, 0, time.Now()); err != nil {
		t.Fatal(err)
	}
	if !approveWithConsent(nil, session, "graphql") {
		t.Fatal("saved consent not found from session dir (ancestor + subset)")
	}
	if approveWithConsent(nil, session, "race") {
		t.Fatal("race consent invented")
	}
	// Exploitation is never saveable, even if asked.
	if err := store.GrantWithHosts("sqlmap-exploit", "lab.example.test", "x", []string{"lab.example.test"}, 0, time.Now()); err == nil {
		t.Fatal("exploitation gate saved as consent")
	}
	if approveWithConsent(nil, session, "sqlmap-exploit") {
		t.Fatal("exploitation approved by consent")
	}
	if !approveWithConsent([]string{"--approve", "sqlmap-exploit"}, session, "sqlmap-exploit") {
		t.Fatal("per-run --approve must still work")
	}
}

func TestLaneCManifestJournalOneSource(t *testing.T) {
	m := &bundleModel{RawCands: 21}
	for i := 1; i <= 9; i++ {
		m.Findings = append(m.Findings, bundleFinding{ID: fmt.Sprintf("EV-%03d", i), Module: "bc_virtual-hosts"})
	}
	// candidates partition as run-2: 3 confirmed BC41 copies
	// + 7 info-advisory rejected rows.
	for i := 1; i <= 3; i++ {
		m.Candidates = append(m.Candidates, bundleFinding{ID: fmt.Sprintf("EV-%03d", i), Module: "bc_virtual-hosts", Title: "x (candidate)"})
	}
	for i := 10; i <= 16; i++ {
		m.Candidates = append(m.Candidates, bundleFinding{ID: fmt.Sprintf("EV-%03d", i), Module: "bc_tabnabbing", Severity: "Info"})
	}
	for i := 17; i <= 19; i++ {
		m.Rejected = append(m.Rejected, bundleFinding{ID: fmt.Sprintf("EV-%03d", i), Module: "h16_clientside"})
	}
	for i := 20; i <= 21; i++ {
		m.NeedsReview = append(m.NeedsReview, bundleFinding{ID: fmt.Sprintf("EV-%03d", i)})
	}
	m.Journal = &journalData{}
	for i := 1; i <= 21; i++ {
		st := "confirmed"
		switch {
		case i >= 10 && i <= 19:
			st = "rejected"
		case i >= 20:
			st = "needs-review"
		}
		m.Journal.Records = append(m.Journal.Records, journalRecord{Kind: "verdict", Name: fmt.Sprintf("EV-%03d", i), Status: st, Reason: "info-advisory: never a finding"})
	}
	reconcileVerdictPartitions(m)
	c := bundleCounts(m)
	if c["candidates"] != 21 || c["confirmed"] != 9 || c["rejected"] != 10 || c["needs_review"] != 2 || c["unconfirmed_candidates"] != 0 {
		t.Fatalf("counts=%v want 21/9/10/2/0", c)
	}
}

func TestLaneCBundleLedgerPresent(t *testing.T) {
	runDir := t.TempDir()
	var b strings.Builder
	for i := 1; i <= 594; i++ {
		fmt.Fprintf(&b, "{\"flow_id\":\"f%d\",\"tool\":\"t\",\"selected\":%v,\"decision_reason\":\"x\"}\n", i, i <= 161)
	}
	if err := os.WriteFile(filepath.Join(runDir, "flow-decisions.jsonl"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	m := &bundleModel{Registry: []registryRow{
		{ID: "h05", Kind: "hunter", Status: "blocked", Reason: "config missing"},
		{ID: "naabu", Kind: "tool", Status: "ran", Reason: "ok"},
	}}
	files, counts, holes := bundleLedgerFiles(m, runDir)
	if counts["distinct_flow_ids"] != 594 || counts["selected"] != 161 {
		t.Fatalf("routing counts=%v want 594/161", counts)
	}
	if holes != 1 || len(files["coverage-holes.json"]) == 0 || len(files["journal/routing-ledger.jsonl"]) == 0 {
		t.Fatalf("holes=%d files=%v", holes, files)
	}
	// Missing ledger: named not-recorded, still present.
	files2, counts2, _ := bundleLedgerFiles(m, t.TempDir())
	if counts2["not_recorded"] != 1 || !strings.Contains(string(files2["journal/routing-ledger.jsonl"]), "not-recorded") {
		t.Fatalf("missing ledger not named: %v", counts2)
	}
}

func TestLaneARedactionJSONSafe(t *testing.T) {
	// Secret-shaped value inside a JSON string (run-2 broke
	// 34 exchanges lines + events line 770 this way).
	line := `{"url":"https://lab.example.test/?api_key=supersecret123456","req_headers":{"Cookie":"session=CANARY_COOKIE_9f3a"},"detail":"cookie: session=abcdef123456; CONNECT_API_KEY:\"xyzsecret123\"","status":200}` + "\n" +
		`{"detail":"csrf-samesite-cookie: [COOKIE-REDACTED] tail","status":401}` + "\n"
	out := redactArtifactText("journal/exchanges.jsonl", []byte(line))
	for i, l := range strings.Split(strings.TrimSpace(out), "\n") {
		var v any
		if err := json.Unmarshal([]byte(l), &v); err != nil {
			t.Fatalf("line %d unparseable after redaction: %v\n%s", i+1, err, l)
		}
	}
	if strings.Contains(out, "supersecret123456") || strings.Contains(out, "xyzsecret123") || strings.Contains(out, "CANARY_COOKIE_9f3a") {
		t.Fatalf("secret survived redaction: %s", out)
	}
}

func TestLaneAScorecardIdentityAndPill(t *testing.T) {
	if got := canonicalModuleIdentity("bc_http-parameter-pollution"); got != "BC20" {
		t.Fatalf("bc slug identity=%q want BC20", got)
	}
	if got := canonicalModuleIdentity(`D:\tools\shikari-src\bin\gf.exe`); got != "tools_gf" {
		t.Fatalf("path identity=%q want tools_gf", got)
	}
	if canonicalToolName(`D:\tools\gf.exe`) != canonicalToolName("gf") {
		t.Fatal("distinct tool name double-counts path form")
	}
	if pill := toolChapterPill([]core.ToolRun{{Status: "failed"}, {Status: "failed"}}); strings.HasPrefix(pill, "ran") {
		t.Fatalf("failed tool pill says ran: %q", pill)
	}
	if pill := toolChapterPill([]core.ToolRun{{Status: "done"}}); pill != "ran x1" {
		t.Fatalf("done pill=%q", pill)
	}
	m := &bundleModel{
		Findings: []bundleFinding{{ID: "EV-1", Module: "bc_http-parameter-pollution"}},
		Journal: &journalData{Records: []journalRecord{
			{Kind: "hunter", Name: "BC20", Module: "BC20", Status: "done", Reason: "5 new candidate(s)"},
		}},
	}
	sc := buildScorecard(m, m.Journal)
	if len(sc) != 1 || sc[0].Module != "BC20" || sc[0].Confirmed != 1 {
		t.Fatalf("scorecard identity split: %+v", sc)
	}
}
