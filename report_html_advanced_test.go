package main

import (
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// Lane A advanced HTML: index carries full data for every
// registry row + partitions, markdown renders safely, raw
// stdout is never a placeholder shell, counts reconcile.
func TestAdvancedHTMLFullData(t *testing.T) {
	run := writeBookFixture(t, 30, 250)
	// Needs-review + signal-bearing candidate + bad JSONL lines.
	os.WriteFile(filepath.Join(run, "needs-review.json"),
		[]byte(`[{"id":"NR-001","module":"h16_payload","title":"Hidden endpoint guess","url":"https://lab.example.test/admin","severity":"Medium","confidence":"Low","reason":"needs-review: control failed"}]`), 0o600)
	os.WriteFile(filepath.Join(run, "candidates.json"),
		[]byte(`[{"id":"C-001","module":"h16_payload","title":"Reflected input (candidate)","url":"https://lab.example.test/search?q=x","severity":"Medium","confidence":"Low","owasp":"A03","cwe":"CWE-79","proof":"## Signal\n\n- reflection in **html-text**\n- control `+"`benign`"+` clean\n\n<script>alert(1)</script>","param":"q","context":"html-text","signals":["reflect:q","control-diff"],"control":"benign value not reflected","rung":"control-diff"}]`), 0o600)
	// Degraded-empty tool with no excerpt: raw must name reason.
	f, _ := os.OpenFile(filepath.Join(run, "toolruns.jsonl"), os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString(`{"id":"tool-000003","ts":"2026-12-16T10:02:00+05:30","tool":"afrog","status":"degraded-empty","reason":"exit 0 with 0 stdout bytes","argv":["afrog","-t","https://lab.example.test"],"exit_code":0,"duration_ms":100,"stdout_bytes":0}` + "\n")
	f.WriteString("{not json\n")
	f.Close()
	ef, _ := os.OpenFile(filepath.Join(run, "exchanges.jsonl"), os.O_APPEND|os.O_WRONLY, 0o600)
	ef.WriteString("{bad line\n")
	ef.Close()

	out := t.TempDir()
	dir, err := generateReportBundle(bundleOptions{RunDir: run, OutRoot: out, Now: time.Date(2026, 12, 19, 13, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	idxB, _ := os.ReadFile(filepath.Join(dir, "index.html"))
	idx := string(idxB)
	for _, want := range []string{
		`data-tab="tools"`, `data-tab="hunters"`, `data-tab="candidates"`,
		`data-tab="confirmed"`, `data-tab="endpoints"`, `data-tab="exchanges"`,
		`data-tab="needs-review"`, `data-tab="phases"`, `data-tab="chapters"`,
		"data-f-search", "data-f-status", "data-f-sort", "data-expand",
		"Count reconciliation", "scorecard row(s) did not complete",
		"katana -u https://lab.example.test", // argv full data
		"443/tcp open https",                 // nmap output excerpt
		"reflect:q", "control-diff",          // signals drill-down
		"<strong>html-text</strong>", // markdown rendered
		"NR-001", "needs-review: control failed",
		"unparseable line", // bad JSONL named
		"root-cause group",
	} {
		if !strings.Contains(idx, want) {
			t.Fatalf("index missing %q", want)
		}
	}
	if strings.Contains(idx, "<script>alert(1)</script>") {
		t.Fatal("hostile proof script unescaped in index")
	}
	// Every registry row rendered in tools+hunters tabs.
	m, err := loadBundleModel(bundleOptions{RunDir: run})
	if err != nil {
		t.Fatal(err)
	}
	tools, hunters := 0, 0
	for _, r := range m.Registry {
		if r.Kind == "tool" {
			tools++
		} else {
			hunters++
		}
		if !strings.Contains(idx, "<strong>"+r.ID+"</strong>") {
			t.Fatalf("registry row %s (%s) missing from index", r.ID, r.Kind)
		}
	}
	if tools == 0 || hunters == 0 {
		t.Fatalf("registry empty tools=%d hunters=%d", tools, hunters)
	}
	// Confirmed anchor count == findings (assertBundleCounts).
	if n := strings.Count(idx, `data-status="confirmed"`); n != len(m.Findings) {
		t.Fatalf("confirmed anchors %d != findings %d", n, len(m.Findings))
	}
	// Raw stdout never placeholder shell.
	raw, _ := os.ReadFile(filepath.Join(dir, "raw", "afrog", "stdout.txt"))
	if len(raw) < 80 || !strings.Contains(string(raw), "no stdout") {
		t.Fatalf("afrog raw stdout placeholder: %q", raw)
	}
	// Hunter/tool chapters carry data, not shells.
	for _, ch := range []string{"chapters/tool-katana.html", "chapters/findings.html", "chapters/urls.html", "chapters/run-journal.html", "chapters/appendix-inventory.html"} {
		data, err := os.ReadFile(filepath.Join(dir, filepath.FromSlash(ch)))
		if err != nil {
			t.Fatalf("missing %s", ch)
		}
		if len(data) < 1600 {
			t.Fatalf("chapter %s is shell-sized: %d bytes", ch, len(data))
		}
	}
	findings, _ := os.ReadFile(filepath.Join(dir, "chapters", "findings.html"))
	if !strings.Contains(string(findings), "Needs review (1)") {
		t.Fatal("findings chapter missing needs-review partition")
	}
}

func TestMarkdownRendererSafe(t *testing.T) {
	out := mdHTML("# Title\n\n- **bold** and `code <x>`\n- [link](https://evil.example/x)\n\n| A | B |\n|---|---|\n| 1 | 2 |\n\n<script>alert(1)</script>")
	for _, want := range []string{"<h3>Title</h3>", "<strong>bold</strong>", "<code>code &lt;x&gt;</code>", "<table>", "&lt;script&gt;"} {
		if !strings.Contains(out, want) {
			t.Fatalf("md missing %q in %s", want, out)
		}
	}
	if strings.Contains(out, `href="https://evil.example`) || strings.Contains(out, "<script>alert") {
		t.Fatalf("md emitted unsafe markup: %s", out)
	}
}

// Lane C: verbose-logs tab (full lines sharded), global nav,
// cross-tab jump buttons, inspector drill-down, markdown on
// narrative surfaces. No ship claim -- bundle generation only.
func TestAdvancedHTMLLogsNavInspector(t *testing.T) {
	run := writeBookFixture(t, 30, 20)
	// Extra verbose log lines beyond the fixture: a phase line,
	// a markdown-bearing detail, a hostile line, a long line.
	f, _ := os.OpenFile(filepath.Join(run, "events.jsonl"), os.O_APPEND|os.O_WRONLY, 0o600)
	f.WriteString(`{"step":"validate","item":"h16_payload","status":"done","detail":"**control** clean for q"}` + "\n")
	f.WriteString(`{"step":"hunt","item":"katana","status":"done","detail":"<script>alert(2)</script>"}` + "\n")
	// A confirmed verdict journal record: its phase-inspector
	// row must not inflate the confirmed-card count assertion.
	f.WriteString(`{"type":"validate_verdict","item":"a01_idor","verdict":"confirmed","detail":"peer read owner order"}` + "\n")
	f.Close()
	out := t.TempDir()
	dir, err := generateReportBundle(bundleOptions{RunDir: run, OutRoot: out, Now: time.Date(2026, 12, 19, 14, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	idxB, _ := os.ReadFile(filepath.Join(dir, "index.html"))
	idx := string(idxB)
	for _, want := range []string{
		`data-tab="logs"`, "Verbose logs (", `id="logq"`, `id="logsource"`,
		`id="logkind"`, `id="logstatus"`, `id="logview"`, "markdown fields",
		`id="globalq"`, `id="globalsearch"`, "Search all tabs",
		"data-goto-q=", "Deep drill:", "data-copy-link=",
		"Tool inspector --", "Hunter inspector --", "Phase inspector --",
		"Endpoint inspector", "data-filter-q=", "data-clear",
		"data-md-toggle", "Markdown view",
		"By source", "checkpoints.jsonl",
	} {
		if !strings.Contains(idx, want) {
			t.Fatalf("index missing %q", want)
		}
	}
	if n := strings.Count(idx, `data-status="confirmed"`); n != 1 {
		t.Fatalf("confirmed anchors %d != 1 finding (verdict/duplicate rows must use confirmed-ref)", n)
	}
	if strings.Contains(idx, "<script>alert(2)</script>") {
		t.Fatal("hostile log line unescaped in index")
	}
	// Full log lines in shards: fixture checkpoints(3) +
	// events(1+2) + toolruns(2) = 8 distinct lines.
	shard, err := os.ReadFile(filepath.Join(dir, "data", "logs-0001.js"))
	if err != nil {
		t.Fatal(err)
	}
	sh := string(shard)
	for _, want := range []string{"validate", "h16_payload", "katana", "toolruns.jsonl", "checkpoints.jsonl"} {
		if !strings.Contains(sh, want) {
			t.Fatalf("log shard missing %q", want)
		}
	}
	if strings.Contains(sh, "</script>") {
		t.Fatal("log shard </script> breakout")
	}
	// Nav on chapters too, with logs/phases deep links.
	ch, _ := os.ReadFile(filepath.Join(dir, "chapters", "findings.html"))
	for _, want := range []string{"index.html#tab=logs", "index.html#tab=tools", "index.html#tab=phases", "Verbose logs"} {
		if !strings.Contains(string(ch), want) {
			t.Fatalf("chapter nav missing %q", want)
		}
	}
	// Timeline names the full-logs route, not only the excerpt.
	tl, _ := os.ReadFile(filepath.Join(dir, "chapters", "01-timeline.html"))
	if !strings.Contains(string(tl), "tab=logs") {
		t.Fatal("timeline missing logs tab route")
	}
	// book.js carries the lane-C viewers, still no fetch.
	js, _ := os.ReadFile(filepath.Join(dir, "assets", "book.js"))
	for _, want := range []string{"advLoadLogs", "advGlobalSearch", "advGoto", "data-md-toggle"} {
		if !strings.Contains(string(js), want) {
			t.Fatalf("book.js missing %q", want)
		}
	}
	if strings.Contains(string(js), "fetch(") {
		t.Fatal("book.js must not use fetch (file:// trap)")
	}
}
