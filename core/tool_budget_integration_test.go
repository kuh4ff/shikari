package core

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Integration: lane B journal records carry lane A journal
// status/reason explicitly; skips dedup to one record however
// many layers report them; suppressed output mints no hash.
func TestJournalIntegrationStatuses(t *testing.T) {
	dir := t.TempDir()
	if err := StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	JournalToolRun("httpx", []string{"httpx", "-silent"}, 0, 10, nil, nil, "")
	JournalToolRun("katana", []string{"katana"}, -1, 0, nil, nil, "skipped: katana not installed")
	RecordToolSkipClassified("katana", "skipped: katana not installed") // same decision, second layer
	RecordToolSkipClassified("wpscan", "wpscan is a linux-only tool (not installed) - install WSL")
	RecordToolSkipClassified("gospider", "no crawl bases - gospider skipped")
	JournalToolRun("jsluice", []string{"jsluice", "secrets", "a.js"}, 0, 10, []byte("raw-secret"), nil, "")
	parsed := 3
	JournalToolRunParsed("nmap", []string{"nmap", "-Pn", "lab.example.test"}, 0, 900, []byte("443/tcp open"), nil, "", &parsed, "lab.example.test rate<=5/s")
	StopCapture()
	data, err := os.ReadFile(filepath.Join(dir, "toolruns.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	var rows []ToolRun
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var tr ToolRun
		if err := json.Unmarshal([]byte(line), &tr); err != nil {
			t.Fatal(err)
		}
		rows = append(rows, tr)
	}
	// 6 decisions, katana reported twice = 6 records.
	if len(rows) != 6 {
		t.Fatalf("records = %d, want 6 (skip dedup): %s", len(rows), data)
	}
	byTool := map[string]ToolRun{}
	for _, r := range rows {
		byTool[r.Tool] = r
	}
	if byTool["httpx"].Status != ToolStatusDegradedEmpty || byTool["httpx"].Reason == "" {
		t.Errorf("httpx = %+v, want degraded-empty with reason", byTool["httpx"])
	}
	if byTool["katana"].Status != ToolStatusSkipped {
		t.Errorf("katana = %q, want skipped (explicit journal)", byTool["katana"].Status)
	}
	if byTool["wpscan"].Status != ToolStatusNotApplicable {
		t.Errorf("wpscan = %q, want not-applicable", byTool["wpscan"].Status)
	}
	if byTool["gospider"].Status != ToolStatusNotApplicable {
		t.Errorf("gospider = %q, want not-applicable", byTool["gospider"].Status)
	}
	js := byTool["jsluice"]
	if !js.OutputSuppressed || js.StdoutSHA256 != "" || js.StdoutArtifact != "" || js.StdoutBytes != len("raw-secret") {
		t.Errorf("jsluice suppressed record wrong: %+v", js)
	}
	if strings.Contains(string(data), "raw-secret") {
		t.Fatal("secret reached journal")
	}
	nm := byTool["nmap"]
	if nm.Status != ToolStatusDone || nm.ParsedCount == nil || *nm.ParsedCount != 3 || nm.ScopeContext == "" {
		t.Errorf("nmap parsed/scope record wrong: %+v", nm)
	}
	if ClassifyToolSkip("dalfox needs --payloads --approve payloads") != ToolStatusBlocked {
		t.Error("approve gate must classify blocked")
	}
	if ClassifyToolSkip("arjun not installed") != ToolStatusBlocked {
		t.Error("missing binary must classify blocked")
	}
}

// Proven-clean: a runner that parsed its output channel
// (nuclei -silent -o file, stdout empty by design) with
// parsed=0 records done, not degraded-empty. No parse proof
// (parsed=nil via JournalToolRun, or parsed<0) stays degraded.
func TestJournalProvenCleanParsedZero(t *testing.T) {
	dir := t.TempDir()
	if err := StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	zero := 0
	JournalToolRunParsed("nuclei", []string{"nuclei", "-silent", "-o", "nuclei.jsonl"}, 0, 123178, nil, nil, "", &zero, "nuclei: 0 finding(s) | ledger shard 8 of 8 runnable templates, outcome=cycle-complete")
	JournalToolRun("httpx", []string{"httpx", "-silent"}, 0, 10, nil, nil, "")
	neg := -1
	JournalToolRunParsed("dalfox", []string{"dalfox"}, 0, 10, nil, nil, "", &neg, "")
	StopCapture()
	data, err := os.ReadFile(filepath.Join(dir, "toolruns.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	byTool := map[string]ToolRun{}
	for _, line := range strings.Split(strings.TrimSpace(string(data)), "\n") {
		var tr ToolRun
		if err := json.Unmarshal([]byte(line), &tr); err != nil {
			t.Fatal(err)
		}
		byTool[tr.Tool] = tr
	}
	nc := byTool["nuclei"]
	if nc.Status != ToolStatusDone || nc.ParsedCount == nil || *nc.ParsedCount != 0 || !strings.Contains(nc.ScopeContext, "cycle-complete") || nc.Reason != "" {
		t.Errorf("nuclei proven-clean = %+v, want done parsed=0 with ledger evidence", nc)
	}
	if byTool["httpx"].Status != ToolStatusDegradedEmpty {
		t.Errorf("httpx unproven empty = %q, want degraded-empty", byTool["httpx"].Status)
	}
	if byTool["dalfox"].Status != ToolStatusDegradedEmpty {
		t.Errorf("dalfox parsed<0 empty = %q, want degraded-empty", byTool["dalfox"].Status)
	}
}
