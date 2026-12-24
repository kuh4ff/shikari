package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
)

// Wave2-R: dalfox minted 11 IDs for one /search?q= XSS and the
// open-redirect deep runner 3 IDs for one endpoint. Distinct
// counting is module+URL+param; different objects (IDOR 1001 vs
// 1002) and different params stay distinct.
func TestWave2RDedupCandidatesDistinct(t *testing.T) {
	mk := func(id, mod, url, proof string) core.Candidate {
		return core.Candidate{ID: id, Module: mod, URL: url, Proof: proof, Title: "t", Severity: "Medium"}
	}
	in := []core.Candidate{
		mk("EV-DALFOX-001", "tools_dalfox", "http://127.0.0.1:18923/search?q=hello", "payload-ref=dalfox:aaa param=q | x"),
		mk("EV-DALFOX-002", "tools_dalfox", "http://127.0.0.1:18923/search?q=hello", "payload-ref=dalfox:bbb param=q | x"),
		mk("EV-DALFOX-003", "tools_dalfox", "http://127.0.0.1:18923/search?q=hello", "payload-ref=dalfox:ccc param=q | x"),
		mk("EV-H15D-001", "h15_payload", "http://127.0.0.1:18923/redirect?next=[PAYLOAD]", "magic:open-redirect sha256:aaa param=next | x"),
		mk("EV-H15D-002", "h15_payload", "http://127.0.0.1:18923/redirect?next=[PAYLOAD]", "magic:open-redirect sha256:bbb param=next | x"),
		mk("EV-A01-R003", "a01_access", "http://127.0.0.1:18923/api/orders/1001", "GET x session test-a"),
		mk("EV-A01-R004", "a01_access", "http://127.0.0.1:18923/api/orders/1002", "GET x session test-a"),
		mk("EV-X-001", "h16_payload", "http://127.0.0.1:18923/search?q=[PAYLOAD]", "deep:xss sha256:aaa param=q | x"),
		mk("EV-X-002", "h16_payload", "http://127.0.0.1:18923/search?q=[PAYLOAD]", "deep:xss sha256:bbb param=other | x"),
	}
	out, collapsed := dedupCandidates(in)
	if len(out) != 6 || collapsed != 3 {
		t.Fatalf("dedup = %d distinct, %d collapsed; want 6 distinct, 3 collapsed: %+v", len(out), collapsed, out)
	}
	ids := map[string]bool{}
	for _, c := range out {
		ids[c.ID] = true
	}
	for _, want := range []string{"EV-DALFOX-001", "EV-H15D-001", "EV-A01-R003", "EV-A01-R004", "EV-X-001", "EV-X-002"} {
		if !ids[want] {
			t.Errorf("kept set missing %s", want)
		}
	}
}

// Wave2-R: payload-stats must count the deep runners, not only
// the generic probe (75 counted vs ~1900 sent in the lab).
func TestWave2RPayloadStatsCountsDeep(t *testing.T) {
	dir := t.TempDir()
	writePayloadStatsDeep(dir, true, 75, 0, 0, 12, 1838)
	data, err := os.ReadFile(filepath.Join(dir, "payload-stats.json"))
	if err != nil {
		t.Fatal(err)
	}
	var m map[string]any
	if err := json.Unmarshal(data, &m); err != nil {
		t.Fatal(err)
	}
	if m["probes_sent_get"] != float64(75+1838) {
		t.Errorf("probes_sent_get = %v, want %d (generic+deep)", m["probes_sent_get"], 75+1838)
	}
	if m["probes_sent_deep"] != float64(1838) {
		t.Errorf("probes_sent_deep = %v, want 1838", m["probes_sent_deep"])
	}
	if m["candidates"] != float64(12) {
		t.Errorf("candidates = %v, want 12", m["candidates"])
	}
}

// Wave2-R report: distinct counts stated with the dedup rule,
// one section per distinct finding, evidence path present, and
// finding text HTML-escaped in report.html (a reflected payload
// in a title must not execute in the report).
func TestWave2RReportDistinctEscapedEvidence(t *testing.T) {
	dir := t.TempDir()
	findings := []core.Candidate{
		{ID: "EV-H15D-001", Module: "h15_payload", Title: "Open redirect <script>alert(1)</script>", URL: "http://127.0.0.1:18923/redirect?next=[PAYLOAD]", Severity: "Medium", Confidence: "High", OWASP: "OWASP:2025 A01", CWE: "CWE-601", Proof: "magic:open-redirect sha256:aaa param=next | payload //example.com/x"},
		{ID: "EV-H15D-002", Module: "h15_payload", Title: "Open redirect <script>alert(1)</script>", URL: "http://127.0.0.1:18923/redirect?next=[PAYLOAD]", Severity: "Medium", Confidence: "High", OWASP: "OWASP:2025 A01", CWE: "CWE-601", Proof: "magic:open-redirect sha256:bbb param=next | payload //EXAMPLE.COM/x"},
		{ID: "EV-A01-R003", Module: "a01_access", Title: "Cross-account replay", URL: "http://127.0.0.1:18923/api/orders/1001", Severity: "High", Confidence: "High", OWASP: "OWASP:2025 A01", CWE: "CWE-639", Proof: "GET with session test-a -> 200; session test-b identical [H12 TriagerLens: possible duplicate -- check before filing.]"},
	}
	cands := append(append([]core.Candidate{}, findings...),
		core.Candidate{ID: "EV-DALFOX-001", Module: "tools_dalfox", URL: "http://127.0.0.1:18923/search?q=hello", Proof: "param=q"},
		core.Candidate{ID: "EV-DALFOX-002", Module: "tools_dalfox", URL: "http://127.0.0.1:18923/search?q=hello", Proof: "param=q"})
	for name, v := range map[string]any{"findings.json": findings, "candidates.json": cands} {
		data, _ := json.Marshal(v)
		if err := os.WriteFile(filepath.Join(dir, name), data, 0o644); err != nil {
			t.Fatal(err)
		}
	}
	inv := `{"target":"127.0.0.1","endpoints":[]}`
	if err := os.WriteFile(filepath.Join(dir, "inventory.json"), []byte(inv), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := cmdReport([]string{"--run", dir, "--format", "md,html,sarif"}); err != nil {
		t.Fatalf("cmdReport: %v", err)
	}
	md, err := os.ReadFile(filepath.Join(dir, "reports", "report.md"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(md)
	if strings.Count(s, "## EV-H15D-") != 1 {
		t.Errorf("report.md has %d open-redirect sections, want 1 distinct:\n%s", strings.Count(s, "## EV-H15D-"), s)
	}
	if !strings.Contains(s, "distinct") {
		t.Errorf("report.md does not state distinct counts:\n%s", s)
	}
	if !strings.Contains(s, "evidence/EV-H15D-001/notes.md") {
		t.Errorf("report.md missing evidence path:\n%s", s)
	}
	if strings.Contains(s, "H12") || strings.Contains(s, "TriagerLens") {
		t.Errorf("report.md leaks internal hunter tags:\n%s", s)
	}
	if strings.Contains(s, "Wave 1") {
		t.Errorf("report.md carries internal Wave 1 label:\n%s", s)
	}
	htmlData, err := os.ReadFile(filepath.Join(dir, "reports", "report.html"))
	if err != nil {
		t.Fatal(err)
	}
	h := string(htmlData)
	if strings.Contains(h, "<script>alert(1)</script>") {
		t.Errorf("report.html contains unescaped payload title:\n%s", h)
	}
	if !strings.Contains(h, "&lt;script&gt;") {
		t.Errorf("report.html missing escaped title:\n%s", h)
	}
	sarif, err := os.ReadFile(filepath.Join(dir, "reports", "report.sarif"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Count(string(sarif), "EV-H15D-") > 1 && strings.Contains(string(sarif), "EV-H15D-002") {
		t.Errorf("sarif still carries duplicate finding EV-H15D-002")
	}
}

// Wave2-R: a candidate whose URL host is outside scope must
// never confirm (BC11 localhost finding in a 127.0.0.1 lab).
// Relative/empty URLs and in-scope hosts pass the filter.
func TestWave2RCandidateOutOfScope(t *testing.T) {
	s := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 5}
	if !candidateOutOfScope(core.Candidate{URL: "https://localhost"}, s) {
		t.Error("localhost candidate must be out of scope for 127.0.0.1 scope")
	}
	if candidateOutOfScope(core.Candidate{URL: "http://127.0.0.1:18923/search?q=x"}, s) {
		t.Error("in-scope lab candidate flagged out of scope")
	}
	if !candidateOutOfScope(core.Candidate{URL: ""}, s) {
		t.Error("empty URL must be scope-rejected (fail closed, P0 2026-12-22)")
	}
}
