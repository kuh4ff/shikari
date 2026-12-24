package main

import (
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Lane A journal-truth fixture: a tool that ran clean with zero
// findings (nuclei via capture, nmap via event-only bypass), a
// skipped tool, a timeout tool, an interrupted tool, id-only
// rejected/needs-review rows, and >2000 log lines.
func writeJournalFixture(t *testing.T) string {
	t.Helper()
	dir := t.TempDir()
	var ev strings.Builder
	ev.WriteString("{\"ts\":\"2026-12-18T01:00:00Z\",\"type\":\"tool_done\",\"step\":\"discover\",\"item\":\"nmap\",\"argv\":[\"nmap\",\"-sV\",\"lab.example.test\"],\"exit\":0,\"ms\":4200,\"detail\":\"ran OK\"}\n")
	ev.WriteString("{\"ts\":\"2026-12-18T01:01:00Z\",\"type\":\"tool_done\",\"step\":\"hunt\",\"item\":\"nuclei\",\"argv\":[\"nuclei\",\"-u\",\"https://lab.example.test\"],\"exit\":0,\"ms\":9000}\n")
	ev.WriteString("{\"ts\":\"2026-12-18T01:02:00Z\",\"type\":\"tool_start\",\"step\":\"discover\",\"item\":\"katana\",\"argv\":[\"katana\",\"-u\",\"https://lab.example.test\"]}\n")
	ev.WriteString("{\"ts\":\"2026-12-18T01:03:00Z\",\"type\":\"hunter_done\",\"step\":\"hunt\",\"item\":\"H01\",\"verdict\":\"done\",\"detail\":\"1 new candidate(s)\",\"ms\":100}\n")
	ev.WriteString("{\"ts\":\"2026-12-18T01:03:30Z\",\"type\":\"hunter_done\",\"step\":\"hunt\",\"item\":\"H07\",\"verdict\":\"skipped\",\"detail\":\"no OAST collaborator\"}\n")
	ev.WriteString("{\"ts\":\"2026-12-18T01:04:00Z\",\"type\":\"validate_verdict\",\"step\":\"validate\",\"item\":\"EV-001\",\"verdict\":\"rejected\",\"detail\":\"no callback\"}\n")
	for i := 0; i < 2500; i++ {
		ev.WriteString("{\"type\":\"request_sent\",\"step\":\"hunt\",\"method\":\"GET\",\"url\":\"https://lab.example.test/\",\"status\":200}\n")
	}
	files := map[string]string{
		"inventory.json": `{"target":"lab.example.test","endpoints":[{},{},{}]}`,
		"candidates.json": `[
			{"id":"C-001","module":"a01_idor","title":"IDOR","url":"https://lab.example.test/api/2","severity":"High","confidence":"High"},
			{"id":"C-002","module":"h16_payload","title":"Reflection","url":"https://lab.example.test/s","severity":"Medium","confidence":"Low"},
			{"id":"EV-001","module":"inj_ssti","title":"SSTI guess","url":"https://lab.example.test/?q=x","severity":"High","confidence":"Low"},
			{"id":"EV-002","module":"inj_hpp","title":"HPP guess","url":"https://lab.example.test/?a=1","severity":"Low","confidence":"Low"}]`,
		"findings.json":     `[{"id":"C-001","module":"a01_idor","title":"IDOR","url":"https://lab.example.test/api/2","severity":"High","confidence":"High"}]`,
		"rejected.json":     `[{"id":"EV-001","reason":"no OAST callback observed"}]`,
		"needs-review.json": `[{"id":"EV-002","reason":"needs-review: target unreachable"}]`,
		"toolruns.jsonl": "{\"id\":\"tool-000001\",\"ts\":\"2026-12-18T01:01:00Z\",\"tool\":\"nuclei\",\"module\":\"tools_nuclei\",\"status\":\"done\",\"argv\":[\"nuclei\",\"-u\",\"https://lab.example.test\"],\"exit_code\":0,\"duration_ms\":9000,\"stdout_excerpt\":\"0 results token=CANARY_JOURNAL_123456\",\"stdout_bytes\":36}\n" +
			"{\"id\":\"tool-000002\",\"ts\":\"2026-12-18T01:05:00Z\",\"tool\":\"dalfox\",\"module\":\"tools_dalfox\",\"argv\":[\"dalfox\",\"url\",\"https://lab.example.test\"],\"exit_code\":-1,\"duration_ms\":240000,\"error\":\"context deadline exceeded: timeout\"}\n" +
			"{\"id\":\"tool-000003\",\"ts\":\"2026-12-18T01:06:00Z\",\"tool\":\"gitleaks\",\"module\":\"tools_gitleaks\",\"status\":\"skipped\",\"reason\":\"no git repository in scope\",\"argv\":[\"gitleaks\"],\"exit_code\":-1}\n",
		"events.jsonl":      ev.String(),
		"checkpoints.jsonl": "{\"step\":\"hunt\",\"item\":\"a01_idor\",\"status\":\"done\",\"detail\":\"1 candidate\"}\n",
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	if err := os.MkdirAll(filepath.Join(dir, "raw"), 0o700); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(filepath.Join(dir, "raw", "nmap.out"),
		[]byte("Nmap scan report for lab.example.test\n443/tcp open https\n"), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestRunJournalReportTruth(t *testing.T) {
	run := writeJournalFixture(t)
	out := t.TempDir()
	dir, err := generateReportBundle(bundleOptions{RunDir: run, OutRoot: out,
		Now: time.Date(2026, 12, 18, 2, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	// Canary clean across the whole bundle.
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		if strings.Contains(string(data), "CANARY_JOURNAL_123456") {
			t.Fatalf("canary leaked into %s", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	var fj struct {
		Coverage string         `json:"coverage"`
		Counts   map[string]int `json:"counts"`
		Rejected []struct {
			ID     string `json:"id"`
			Module string `json:"module"`
			Reason string `json:"reason"`
		} `json:"rejected"`
		NeedsReview []struct {
			ID string `json:"id"`
		} `json:"needs_review"`
		Scorecard []hunterScore  `json:"scorecard"`
		Registry  []registryRow  `json:"registry"`
		Journal   map[string]int `json:"journal_counts"`
	}
	data, err := os.ReadFile(filepath.Join(dir, "findings.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(data, &fj); err != nil {
		t.Fatal(err)
	}
	// Rejected/needs-review id-only rows joined, never dropped.
	if fj.Counts["rejected"] != 1 || len(fj.Rejected) != 1 || fj.Rejected[0].Module != "inj_ssti" {
		t.Fatalf("rejected join failed: counts=%v rows=%+v", fj.Counts, fj.Rejected)
	}
	if fj.Counts["needs_review"] != 1 || len(fj.NeedsReview) != 1 {
		t.Fatalf("needs-review missing: %v", fj.Counts)
	}
	if fj.Counts["confirmed"] != 1 || fj.Counts["candidates"] != 4 { // Lane C run-2: candidates = distinct total: 1 confirmed + 1 unconfirmed + 1 rejected + 1 needs-review = 4, no double-count
		t.Fatalf("distinct counts wrong: %v", fj.Counts)
	}
	if !strings.Contains(fj.Coverage, "candidate universe: 4 distinct") {
		t.Fatalf("coverage distinct universe wrong: %s", fj.Coverage)
	}
	// Scorecard: zero-finding tools present, verdict IDs absent.
	score := map[string]hunterScore{}
	for _, s := range fj.Scorecard {
		score[s.Module] = s
		if strings.HasPrefix(s.Module, "EV-") {
			t.Fatalf("candidate ID became a scorecard module: %s", s.Module)
		}
	}
	if score["nmap"].Status != "done" {
		t.Fatalf("nmap (event-only, zero findings) must be a done row: %+v", score["nmap"])
	}
	if score["tools_nuclei"].Status != "done" {
		t.Fatalf("nuclei zero-finding run must be done: %+v", score["tools_nuclei"])
	}
	if score["tools_dalfox"].Status != "timeout" {
		t.Fatalf("dalfox must be timeout: %+v", score["tools_dalfox"])
	}
	if score["tools_gitleaks"].Status != "skipped" || !strings.Contains(score["tools_gitleaks"].Reason, "no git") {
		t.Fatalf("gitleaks skipped+reason missing: %+v", score["tools_gitleaks"])
	}
	if score["katana"].Status != "failed" {
		t.Fatalf("interrupted katana must be failed, not silent: %+v", score["katana"])
	}
	// Registry: all 374 accounted with reasons.
	if len(fj.Registry) != 273 {
		t.Fatalf("registry rows = %d, want 273 (152 tools + 121 hunters)", len(fj.Registry))
	}
	reg := map[string]registryRow{}
	for _, r := range fj.Registry {
		reg[r.Kind+"/"+r.ID] = r
		if r.Status == "" || r.Reason == "" {
			t.Fatalf("registry row without status/reason: %+v", r)
		}
	}
	if reg["tool/nmap"].Status != "ran" || reg["tool/nuclei"].Status != "ran" {
		t.Fatalf("nmap/nuclei registry must be ran: %+v %+v", reg["tool/nmap"], reg["tool/nuclei"])
	}
	if reg["tool/dalfox"].Status != "timeout" || reg["tool/gitleaks"].Status != "skipped" {
		t.Fatalf("dalfox/gitleaks registry wrong: %+v %+v", reg["tool/dalfox"], reg["tool/gitleaks"])
	}
	if reg["hunter/H01"].Status != "ran" || reg["hunter/H07"].Status != "skipped" {
		t.Fatalf("H01/H07 registry wrong: %+v %+v", reg["hunter/H01"], reg["hunter/H07"])
	}
	// Journal dedup: nuclei capture+event = one invocation.
	if fj.Journal["journal_distinct_tools"] != 5 {
		t.Fatalf("distinct tools = %d, want 5 (nmap,nuclei,dalfox,gitleaks,katana): %v",
			fj.Journal["journal_distinct_tools"], fj.Journal)
	}
	// Full log artifact untruncated (>2000 lines).
	evData, err := os.ReadFile(filepath.Join(dir, "journal", "events.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if n := strings.Count(string(evData), "\n"); n < 2500 {
		t.Fatalf("journal/events.jsonl truncated: %d lines", n)
	}
	// Raw tool output artifact present.
	raw, err := os.ReadFile(filepath.Join(dir, "journal", "artifacts", "nmap.out"))
	if err != nil || !strings.Contains(string(raw), "443/tcp open") {
		t.Fatalf("nmap raw artifact missing: %v", err)
	}
	// Manifest covers journal + artifacts, hashes verify.
	var manifest struct {
		Files []struct {
			Name   string `json:"name"`
			SHA256 string `json:"sha256"`
		} `json:"files"`
		JournalCounts  map[string]int `json:"journal_counts"`
		RegistryCounts map[string]int `json:"registry_counts"`
	}
	mdata, err := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err != nil {
		t.Fatal(err)
	}
	if err := json.Unmarshal(mdata, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.RegistryCounts["registry_rows"] != 273 {
		t.Fatalf("manifest registry rows wrong: %v", manifest.RegistryCounts)
	}
	covered := map[string]string{}
	for _, f := range manifest.Files {
		covered[f.Name] = f.SHA256
	}
	for _, name := range []string{"journal/run-journal.jsonl", "journal/registry-accounting.json",
		"journal/events.jsonl", "journal/toolruns.jsonl", "journal/artifacts/nmap.out"} {
		h, ok := covered[name]
		if !ok {
			t.Fatalf("manifest does not cover %s", name)
		}
		b, rerr := os.ReadFile(filepath.Join(dir, filepath.FromSlash(name)))
		if rerr != nil {
			t.Fatal(rerr)
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != h {
			t.Fatalf("manifest hash mismatch for %s", name)
		}
	}
	// Session-book journal chapter exists and names nmap.
	chapter, err := os.ReadFile(filepath.Join(dir, "chapters", "run-journal.html"))
	if err != nil || !strings.Contains(string(chapter), "nmap") {
		t.Fatalf("run-journal chapter missing/nmap absent: %v", err)
	}
}
