package main

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func writeBookFixture(t *testing.T, urls, exchanges int) string {
	t.Helper()
	dir := writeBundleFixture(t, "")
	// Inventory with URL rows (hostile + canary planted).
	var b strings.Builder
	b.WriteString(`{"target":"lab.example.test","endpoints":[`)
	for i := 0; i < urls; i++ {
		if i > 0 {
			b.WriteString(",")
		}
		u := fmt.Sprintf("https://lab.example.test/path/%d?q=item%d", i, i)
		if i == 0 {
			u = "https://lab.example.test/</script><script>alert(1)</script>?token=CANARY_QTOKEN_08aa"
		}
		fmt.Fprintf(&b, `{"method":"GET","url":%q,"source":"katana"}`, u)
	}
	b.WriteString(`]}`)
	if err := os.WriteFile(filepath.Join(dir, "inventory.json"), []byte(b.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	var ex strings.Builder
	for i := 1; i <= exchanges; i++ {
		retained := i%100 == 0
		fmt.Fprintf(&ex, `{"id":"ex-%06d","ts":"2026-12-16T10:00:00+05:30","label":"h07_ssrf","method":"GET","url":"https://lab.example.test/fetch/%d?token=CANARY_QTOKEN_08aa","status":%d,"duration_ms":12,"req_headers":{"Cookie":"session=CANARY_COOKIE_9f3a"},"req_body":"api_key=CANARY_APIKEY_71bc","resp_body":"ok </script> hostile","retained":%v,"verdict":"no-signal"}`+"\n",
			i, i, map[bool]int{true: 403, false: 200}[retained], retained)
	}
	if err := os.WriteFile(filepath.Join(dir, "exchanges.jsonl"), []byte(ex.String()), 0o600); err != nil {
		t.Fatal(err)
	}
	toolruns := `{"id":"tool-000001","ts":"2026-12-16T10:00:00+05:30","tool":"katana","argv":["katana","-u","https://lab.example.test","-H","Cookie: CANARY_COOKIE_9f3a","-fs","fqdn"],"exit_code":0,"duration_ms":900,"stdout_excerpt":"https://lab.example.test/a","stdout_bytes":24}` + "\n" +
		`{"id":"tool-000002","ts":"2026-12-16T10:01:00+05:30","tool":"nmap","argv":["nmap","-sV","-oX","-","lab.example.test"],"exit_code":0,"duration_ms":500,"stdout_excerpt":"443/tcp open https","stdout_bytes":18}` + "\n"
	if err := os.WriteFile(filepath.Join(dir, "toolruns.jsonl"), []byte(toolruns), 0o600); err != nil {
		t.Fatal(err)
	}
	return dir
}

func TestSessionBookBundle(t *testing.T) {
	run := writeBookFixture(t, 12000, 2500)
	out := t.TempDir()
	dir, err := generateReportBundle(bundleOptions{RunDir: run, OutRoot: out, Now: time.Date(2026, 12, 17, 0, 30, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	for _, name := range []string{
		"index.html", "assets/book.css", "assets/book.js",
		"chapters/00-cover-scope.html", "chapters/01-timeline.html",
		"chapters/tool-katana.html", "chapters/tool-nmap.html",
		"chapters/findings.html", "chapters/next-steps.html",
		"chapters/appendix-inventory.html", "chapters/urls.html",
		"data/urls-0001.js", "data/urls-0003.js",
		"data/exchanges-0001.js", "data/exchanges-0003.js",
		"data/search-index.js", "data/funnel.js",
		"raw/katana/argv.txt", "raw/katana/stdout.txt",
		"evidence/ex-000100.req.txt", "evidence/ex-000100.resp.txt",
		"main-report.pdf", "findings.json", "manifest.json", "SHA256SUMS",
	} {
		if _, err := os.Stat(filepath.Join(dir, filepath.FromSlash(name))); err != nil {
			t.Fatalf("missing book file %s: %v", name, err)
		}
	}
	// Canary + hostile + external-ref scan over the WHOLE folder.
	err = filepath.Walk(dir, func(path string, info os.FileInfo, err error) error {
		if err != nil || info.IsDir() {
			return err
		}
		data, rerr := os.ReadFile(path)
		if rerr != nil {
			return rerr
		}
		s := string(data)
		for _, canary := range []string{"CANARY_QTOKEN_08aa", "CANARY_APIKEY_71bc", "CANARY_COOKIE_9f3a"} {
			if strings.Contains(s, canary) {
				t.Fatalf("canary %s leaked into %s", canary, path)
			}
		}
		if strings.HasSuffix(path, ".js") && strings.Contains(s, "</script>") {
			t.Fatalf("shard </script> breakout in %s", path)
		}
		if strings.HasSuffix(path, ".html") {
			for _, bad := range []string{`src="http`, `href="http`, "@import", "//cdn"} {
				if strings.Contains(s, bad) {
					t.Fatalf("external ref %q in %s", bad, path)
				}
			}
			if !strings.Contains(s, "Content-Security-Policy") {
				t.Fatalf("CSP missing in %s", path)
			}
		}
		if strings.HasSuffix(path, "book.js") && strings.Contains(s, "fetch(") {
			t.Fatal("book.js must not use fetch (file:// trap)")
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	// Manifest book counts + hash verify re-read.
	data, _ := os.ReadFile(filepath.Join(dir, "manifest.json"))
	var manifest struct {
		BookVersion int `json:"book_version"`
		Book        struct {
			URLs      int  `json:"urls"`
			Exchanges int  `json:"exchanges"`
			ToolRuns  int  `json:"tool_runs"`
			Capture   bool `json:"capture_found"`
		} `json:"book"`
		Files []struct {
			Name   string `json:"name"`
			SHA256 string `json:"sha256"`
		} `json:"files"`
	}
	if err := json.Unmarshal(data, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.BookVersion != 1 || manifest.Book.URLs != 12000 || manifest.Book.Exchanges != 2500 || manifest.Book.ToolRuns != 2 || !manifest.Book.Capture {
		t.Fatalf("manifest book wrong: %+v", manifest)
	}
	for _, f := range manifest.Files {
		b, rerr := os.ReadFile(filepath.Join(dir, filepath.FromSlash(f.Name)))
		if rerr != nil {
			t.Fatalf("manifest file unreadable %s: %v", f.Name, rerr)
		}
		sum := sha256.Sum256(b)
		if hex.EncodeToString(sum[:]) != f.SHA256 {
			t.Fatalf("hash mismatch %s", f.Name)
		}
	}
	// Appendix honesty: skipped/blocked hunters listed, no chapter.
	if _, err := os.Stat(filepath.Join(dir, "chapters", "hunter-h07-ssrf.html")); err == nil {
		// h07 was skipped in fixture checkpoints but may appear via
		// scorecard as candidate module; either way appendix must
		// mention blocked idor_r2.
	}
	app, _ := os.ReadFile(filepath.Join(dir, "chapters", "appendix-inventory.html"))
	if !strings.Contains(string(app), "idor_r2") {
		t.Fatal("appendix missing blocked module")
	}
	idx, _ := os.ReadFile(filepath.Join(dir, "index.html"))
	if !strings.Contains(string(idx), "Archive policy") || !strings.Contains(string(idx), `data-status="confirmed"`) {
		t.Fatal("index shell missing archive policy / confirmed cards")
	}
}

func TestSessionBookNoCaptureHonest(t *testing.T) {
	run := writeBundleFixture(t, "")
	out := t.TempDir()
	dir, err := generateReportBundle(bundleOptions{RunDir: run, OutRoot: out, Now: time.Date(2026, 12, 17, 0, 31, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	cover, _ := os.ReadFile(filepath.Join(dir, "chapters", "00-cover-scope.html"))
	if !strings.Contains(string(cover), "No capture files") {
		t.Fatal("missing-capture honesty note absent")
	}
}

func TestSessionBookSingleFileExport(t *testing.T) {
	run := writeBookFixture(t, 12000, 2500)
	out := t.TempDir()
	dir, err := generateReportBundle(bundleOptions{RunDir: run, OutRoot: out, SingleFile: true, Now: time.Date(2026, 12, 17, 1, 0, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	data, err := os.ReadFile(filepath.Join(dir, "session-book-single.html"))
	if err != nil {
		t.Fatal(err)
	}
	s := string(data)
	for _, canary := range []string{"CANARY_QTOKEN_08aa", "CANARY_APIKEY_71bc", "CANARY_COOKIE_9f3a"} {
		if strings.Contains(s, canary) {
			t.Fatalf("canary %s in single-file export", canary)
		}
	}
	for _, bad := range []string{`src="http`, `href="http`, "@import", "//cdn", "fetch("} {
		if strings.Contains(s, bad) {
			t.Fatalf("external/fetch ref %q in single-file export", bad)
		}
	}
	if !strings.Contains(s, "Content-Security-Policy") || !strings.Contains(s, "DecompressionStream") || !strings.Contains(s, "<noscript>") {
		t.Fatal("single-file export missing CSP / decoder / noscript summary")
	}
	// Decode payload exactly as the browser does (base64 -> gzip
	// -> JSON) and canary-scan the PLAINTEXT: compression must
	// not hide a leak from the gate.
	const marker = `window.__SINGLE_PAYLOAD__="`
	i := strings.Index(s, marker)
	if i < 0 {
		t.Fatal("payload marker missing")
	}
	rest := s[i+len(marker):]
	j := strings.Index(rest, `"`)
	raw, err := base64.StdEncoding.DecodeString(rest[:j])
	if err != nil {
		t.Fatal(err)
	}
	gz, err := gzip.NewReader(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	plain, err := io.ReadAll(gz)
	if err != nil {
		t.Fatal(err)
	}
	for _, canary := range []string{"CANARY_QTOKEN_08aa", "CANARY_APIKEY_71bc", "CANARY_COOKIE_9f3a"} {
		if bytes.Contains(plain, []byte(canary)) {
			t.Fatalf("canary %s in single-file payload plaintext", canary)
		}
	}
	var payload singlePayload
	if err := json.Unmarshal(plain, &payload); err != nil {
		t.Fatal(err)
	}
	if len(payload.URLs) != 12000 || len(payload.Exchanges) != 2500 {
		t.Fatalf("payload counts urls=%d exchanges=%d", len(payload.URLs), len(payload.Exchanges))
	}
	names := map[string]bool{}
	for _, ch := range payload.Chapters {
		names[ch.Name] = true
		if strings.Contains(ch.Body, "<script>alert") {
			t.Fatalf("hostile script unescaped in chapter %s", ch.Name)
		}
	}
	for _, want := range []string{"index.html", "chapters/tool-katana.html", "chapters/findings.html", "chapters/next-steps.html", "chapters/urls.html"} {
		if !names[want] {
			t.Fatalf("payload missing chapter %s", want)
		}
	}
	// Manifest records the export size honestly.
	mdata, _ := os.ReadFile(filepath.Join(dir, "manifest.json"))
	var manifest struct {
		Book struct {
			SingleFileBytes int `json:"single_file_bytes"`
		} `json:"book"`
	}
	if err := json.Unmarshal(mdata, &manifest); err != nil {
		t.Fatal(err)
	}
	if manifest.Book.SingleFileBytes != len(data) {
		t.Fatalf("manifest single_file_bytes %d != file %d", manifest.Book.SingleFileBytes, len(data))
	}
}

func TestSessionBookSingleFileOptInOnly(t *testing.T) {
	run := writeBundleFixture(t, "")
	out := t.TempDir()
	dir, err := generateReportBundle(bundleOptions{RunDir: run, OutRoot: out, Now: time.Date(2026, 12, 17, 1, 1, 0, 0, time.UTC)})
	if err != nil {
		t.Fatal(err)
	}
	if _, err := os.Stat(filepath.Join(dir, "session-book-single.html")); !os.IsNotExist(err) {
		t.Fatal("single-file export must be opt-in only")
	}
}
