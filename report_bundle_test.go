package main

import (
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeBundleFixture(t *testing.T, aiDraft string) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]string{
		"inventory.json":    `{"target":"lab.example.test","endpoints":[{},{},{}]}`,
		"findings.json":     `[{"id":"F-001","module":"a01_idor","title":"IDOR on orders","url":"https://lab.example.test/api/orders/2","severity":"High","confidence":"High","owasp":"A01","cwe":"CWE-862","proof":"peer read owner order; api_key=CANARYSECRET123456 must not leak; callback https://abc123.oast.pro/x?token=zzz"}]`,
		"candidates.json":   `[{"id":"C-001","module":"h16_payload","title":"Reflected input (candidate)","url":"https://lab.example.test/search?q=x","severity":"Medium","confidence":"Low","owasp":"A03","cwe":"CWE-79","proof":"reflection only"}]`,
		"rejected.json":     `[{"id":"R-001","module":"h07_ssrf","title":"SSRF guess","url":"https://lab.example.test/fetch","severity":"High","confidence":"Low","reason":"no OAST callback observed"}]`,
		"checkpoints.jsonl": "{\"step\":\"hunt\",\"item\":\"a01_idor\",\"status\":\"done\",\"detail\":\"2 candidates\"}\n{\"step\":\"hunt\",\"item\":\"h07_ssrf\",\"status\":\"skipped\",\"detail\":\"no OAST callback client\"}\n{\"step\":\"hunt\",\"item\":\"idor_r2\",\"status\":\"blocked\",\"detail\":\"no session for test-b\"}\n",
		"events.jsonl":      "{\"step\":\"hunt\",\"item\":\"hunt\",\"status\":\"done\",\"detail\":\"1 candidate\"}\n",
	}
	if aiDraft != "" {
		files["ai-draft.md"] = aiDraft
	}
	for name, content := range files {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	return dir
}

func TestWave5ReportBundle(t *testing.T) {
	run := writeBundleFixture(t, "")
	out := t.TempDir()
	dir, err := generateReportBundle(bundleOptions{RunDir: run, OutRoot: out, Now: time.Date(2026, 12, 15, 16, 30, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{"main-report.pdf", "logs.pdf", "how-it-worked.pdf", "index.html", "findings.json", "findings.sarif", "manifest.json", "SHA256SUMS", "README.txt"} {
		data, err := os.ReadFile(filepath.Join(dir, name))
		if err != nil {
			t.Fatalf("missing %s: %v", name, err)
		}
		if strings.Contains(string(data), "CANARYSECRET123456") {
			t.Fatalf("canary secret leaked into %s", name)
		}
		if strings.Contains(string(data), "abc123.oast.pro/x") {
			t.Fatalf("full OAST URL leaked into %s", name)
		}
	}
	html, _ := os.ReadFile(filepath.Join(dir, "index.html"))
	for _, bad := range []string{`src="http`, `href="http`, "@import", "url(", "//cdn"} {
		if strings.Contains(string(html), bad) {
			t.Fatalf("external ref %q in index.html", bad)
		}
	}
	if !strings.Contains(string(html), "AI OFF") {
		t.Fatal("AI OFF deterministic label missing")
	}
	pdf, _ := os.ReadFile(filepath.Join(dir, "main-report.pdf"))
	if !strings.HasPrefix(string(pdf), "%PDF-") || !strings.Contains(string(pdf), "Page 1 of") {
		t.Fatal("main-report.pdf malformed or missing page numbers")
	}
	how, _ := os.ReadFile(filepath.Join(dir, "how-it-worked.pdf"))
	if !strings.Contains(string(how), "h07_ssrf") || !strings.Contains(string(how), "Fix:") {
		t.Fatal("how-it-worked scorecard/skipped-fix missing")
	}
	// Manifest hashes verify.
	var manifest struct {
		Files []struct {
			Name   string `json:"name"`
			SHA256 string `json:"sha256"`
		} `json:"files"`
		Counts map[string]int `json:"counts"`
	}
	data, _ := os.ReadFile(filepath.Join(dir, "manifest.json"))
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	// Lane C run-2: candidates = distinct total (1 confirmed +
	// 1 unconfirmed + 1 rejected = 3), one journal source.
	if manifest.Counts["confirmed"] != 1 || manifest.Counts["candidates"] != 3 {
		t.Fatalf("manifest counts wrong: %v", manifest.Counts)
	}
	if len(manifest.Files) < 7 {
		t.Fatalf("manifest files incomplete: %d", len(manifest.Files))
	}
	// Second run = distinct bundle, never overwrite.
	dir2, err := generateReportBundle(bundleOptions{RunDir: run, OutRoot: out, Now: time.Date(2026, 12, 15, 16, 31, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if dir2 == dir {
		t.Fatal("second bundle overwrote first")
	}
}

func TestWave5ReportBundleAIVariants(t *testing.T) {
	// Grounded draft: numbers 1/3 exist in model.
	run := writeBundleFixture(t, "One confirmed finding across 3 endpoints needs fixing first.")
	out := t.TempDir()
	dir, err := generateReportBundle(bundleOptions{RunDir: run, OutRoot: out, AIEnabled: true, AIModel: "mock-model", Now: time.Date(2026, 12, 15, 16, 32, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	html, _ := os.ReadFile(filepath.Join(dir, "index.html"))
	// Draft uses words, no digits: gate passes, block labelled.
	if !strings.Contains(string(html), "AI-assisted summary") {
		t.Fatal("AI-assisted labelled block missing")
	}
	// Ungrounded draft: 99 is not in the model -> discarded.
	run2 := writeBundleFixture(t, "There are 99 critical findings everywhere.")
	dir2, err := generateReportBundle(bundleOptions{RunDir: run2, OutRoot: out, AIEnabled: true, AIModel: "mock-model", Now: time.Date(2026, 12, 15, 16, 33, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	html2, _ := os.ReadFile(filepath.Join(dir2, "index.html"))
	if strings.Contains(string(html2), "99 critical") {
		t.Fatal("ungrounded AI draft was included")
	}
	if !strings.Contains(string(html2), "verification gate") {
		t.Fatal("AI discard reason not stated")
	}
}

func TestWave5DownloadsResolution(t *testing.T) {
	t.Setenv("SHIKARI_DOWNLOADS_DIR", filepath.Join(t.TempDir(), "dl"))
	dir, src := resolveDownloadsDir(t.TempDir())
	if !strings.HasSuffix(dir, "dl") || !strings.Contains(src, "env") {
		t.Fatalf("env override failed: %s %s", dir, src)
	}
}
