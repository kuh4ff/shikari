package discovery

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/tools"
)

// ParseCariddiLines: plain URLs, banner lines dropped, trailing
// annotations stripped, "[...] " prefixes tolerated, duplicates
// dropped, first-seen order kept.
func TestParseCariddiLines(t *testing.T) {
	in := strings.Join([]string{
		"cariddi v1.0.0",
		"https://kuashal.tech/",
		"https://kuashal.tech/a [200]",
		"[INF] https://kuashal.tech/b",
		"https://kuashal.tech/a",
		"",
		"subdomain: api.kuashal.tech",
		"  https://kuashal.tech/c?q=1  ",
		"not a url",
		"ftp://kuashal.tech/x",
	}, "\n")
	got, err := ParseCariddiLines([]byte(in))
	if err != nil {
		t.Fatalf("ParseCariddiLines: %v", err)
	}
	want := []string{
		"https://kuashal.tech/",
		"https://kuashal.tech/a",
		"https://kuashal.tech/b",
		"https://kuashal.tech/c?q=1",
	}
	if len(got) != len(want) {
		t.Fatalf("want %v, got %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("want %v, got %v", want, got)
		}
	}
}

func TestParseCariddiLinesStripsTrailingPunctuation(t *testing.T) {
	in := "found https://kuashal.tech/app.js\",\nhttps://kuashal.tech/x);\n"
	got, err := ParseCariddiLines([]byte(in))
	if err != nil {
		t.Fatalf("ParseCariddiLines: %v", err)
	}
	want := []string{"https://kuashal.tech/app.js", "https://kuashal.tech/x"}
	if len(got) != len(want) {
		t.Fatalf("want %v, got %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("want %v, got %v", want, got)
		}
	}
}

// ParseJSURLs: subjs/getJS one-URL-per-line output; only .js/.mjs
// kept (query strings ignored for the suffix check), non-JS URLs
// and relative paths dropped, duplicates dropped.
func TestParseJSURLs(t *testing.T) {
	in := strings.Join([]string{
		"https://kuashal.tech/static/app.js",
		"https://kuashal.tech/static/vendor.min.js?v=2",
		"https://cdn.example.com/lib.MJS",
		"https://kuashal.tech/index.html",
		"https://kuashal.tech/api/data",
		"/static/relative.js",
		"https://kuashal.tech/static/app.js",
		"",
	}, "\n")
	got, err := ParseJSURLs([]byte(in))
	if err != nil {
		t.Fatalf("ParseJSURLs: %v", err)
	}
	want := []string{
		"https://kuashal.tech/static/app.js",
		"https://kuashal.tech/static/vendor.min.js?v=2",
		"https://cdn.example.com/lib.MJS",
	}
	if len(got) != len(want) {
		t.Fatalf("want %v, got %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("want %v, got %v", want, got)
		}
	}
}

// ParseJSURLs keeps a CDN-hosted JS URL at parse time: the scope
// gate is merge-time (addURL), not parse-time, so the summary
// records what the tool actually found.
func TestParseJSURLsKeepsCDNURL(t *testing.T) {
	got, err := ParseJSURLs([]byte("https://d25w45cltkdr4r.cloudfront.net/config.min.js\n"))
	if err != nil {
		t.Fatalf("ParseJSURLs: %v", err)
	}
	if len(got) != 1 || got[0] != "https://d25w45cltkdr4r.cloudfront.net/config.min.js" {
		t.Fatalf("CDN JS URL dropped at parse time: %v", got)
	}
}

// writeHostsFile: one base per line, in order, file removed by
// the caller.
func TestWriteHostsFile(t *testing.T) {
	p, err := writeHostsFile([]string{"https://kuashal.tech", "http://127.0.0.1:3000"})
	if err != nil {
		t.Fatalf("writeHostsFile: %v", err)
	}
	defer os.Remove(p)
	data, err := os.ReadFile(p)
	if err != nil {
		t.Fatalf("hosts file not readable: %v", err)
	}
	if string(data) != "https://kuashal.tech\nhttp://127.0.0.1:3000\n" {
		t.Fatalf("want two base lines, got %q", string(data))
	}
}

// The missing-binary contract (same as katana): a summary is
// written, Ran stays false, nothing is faked.
// neutraliseCrawlTools lives in crawl_extra_test.go (same
// package) and empties PATH + the tool dirs.
func TestRunCariddiWritesSummaryWhenMissing(t *testing.T) {
	neutraliseCrawlTools(t)
	outDir := t.TempDir()
	inv := &Inventory{Target: "kuashal.tech"}
	st := RunCariddi(&core.Scope{Target: "kuashal.tech"}, core.NewBus(), inv, outDir,
		[]string{"https://kuashal.tech"}, nil)
	if st.Found || st.Ran {
		t.Fatalf("want missing-tool status, got %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "cariddi.json"))
	if err != nil {
		t.Fatalf("cariddi.json not written: %v", err)
	}
	var sum KatanaSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("cariddi.json is not valid JSON: %v", err)
	}
	if sum.Tool != "cariddi" || sum.Found || sum.Ran || sum.Generated == "" {
		t.Fatalf("want missing-tool summary, got %+v", sum)
	}
	if len(inv.Endpoints) != 0 {
		t.Fatalf("want no endpoints merged, got %d", len(inv.Endpoints))
	}
}

func TestRunSubjsWritesSummaryWhenMissing(t *testing.T) {
	neutraliseCrawlTools(t)
	outDir := t.TempDir()
	inv := &Inventory{Target: "kuashal.tech"}
	st := RunSubjs(&core.Scope{Target: "kuashal.tech"}, core.NewBus(), inv, outDir,
		[]string{"https://kuashal.tech"}, nil)
	if st.Found || st.Ran {
		t.Fatalf("want missing-tool status, got %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "subjs.json"))
	if err != nil {
		t.Fatalf("subjs.json not written: %v", err)
	}
	var sum KatanaSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("subjs.json is not valid JSON: %v", err)
	}
	if sum.Tool != "subjs" || sum.Found || sum.Ran || sum.Generated == "" {
		t.Fatalf("want missing-tool summary, got %+v", sum)
	}
	if len(inv.Endpoints) != 0 {
		t.Fatalf("want no endpoints merged, got %d", len(inv.Endpoints))
	}
}

func TestRunGetJSWritesSummaryWhenMissing(t *testing.T) {
	neutraliseCrawlTools(t)
	outDir := t.TempDir()
	inv := &Inventory{Target: "kuashal.tech"}
	st := RunGetJS(&core.Scope{Target: "kuashal.tech"}, core.NewBus(), inv, outDir,
		[]string{"https://kuashal.tech"}, false, nil)
	if st.Found || st.Ran {
		t.Fatalf("want missing-tool status, got %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "getjs.json"))
	if err != nil {
		t.Fatalf("getjs.json not written: %v", err)
	}
	var sum KatanaSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("getjs.json is not valid JSON: %v", err)
	}
	if sum.Tool != "getJS" || sum.Found || sum.Ran || sum.Generated == "" {
		t.Fatalf("want missing-tool summary, got %+v", sum)
	}
	if len(inv.Endpoints) != 0 {
		t.Fatalf("want no endpoints merged, got %d", len(inv.Endpoints))
	}
}

// The getJS skip path: subjs already ran, so getJS runs nothing
// — a skipped summary is written, Ran stays false, nothing merges.
// The binary is not even consulted for a run here.
func TestRunGetJSSkippedWhenSubjsRan(t *testing.T) {
	neutraliseCrawlTools(t)
	outDir := t.TempDir()
	inv := &Inventory{Target: "kuashal.tech"}
	st := RunGetJS(&core.Scope{Target: "kuashal.tech"}, core.NewBus(), inv, outDir,
		[]string{"https://kuashal.tech"}, true, nil)
	if st.Ran {
		t.Fatalf("want skipped status (Ran=false), got %+v", st)
	}
	if !strings.Contains(st.Note, "skipped") {
		t.Fatalf("want a skipped note, got %q", st.Note)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "getjs.json"))
	if err != nil {
		t.Fatalf("getjs.json not written: %v", err)
	}
	var sum KatanaSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("getjs.json is not valid JSON: %v", err)
	}
	if sum.Tool != "getJS" || sum.Ran || sum.Generated == "" {
		t.Fatalf("want skipped summary, got %+v", sum)
	}
	if len(inv.Endpoints) != 0 {
		t.Fatalf("want no endpoints merged, got %d", len(inv.Endpoints))
	}
}

// jsTestServer is the shared local fixture for the live JS tests:
// "/" references /app.js (same host, must merge) and
// http://localhost/evil.js (a DIFFERENT hostname than the
// 127.0.0.1 test server, so out of scope — must NOT merge). The
// parser keeps the CDN/out-of-scope URL; the merge gate drops it.
func jsTestServer() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `<html><head>`+
			`<script src="/app.js"></script>`+
			`<script src="http://localhost/evil.js"></script>`+
			`</head><body>page</body></html>`)
	})
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `console.log("app");`)
	})
	return httptest.NewServer(mux)
}

func TestRunCariddiLiveLocalhost(t *testing.T) {
	if _, _, ok := tools.Resolve("cariddi"); !ok {
		t.Skip("cariddi not installed")
	}
	srv := crawlTestServer()
	defer srv.Close()
	outDir := t.TempDir()
	inv := &Inventory{Target: "127.0.0.1"}
	st := RunCariddi(&core.Scope{Target: "127.0.0.1"}, core.NewBus(), inv, outDir, []string{srv.URL}, nil)
	if !st.Found || !st.Ran {
		t.Fatalf("want a real run, got %+v", st)
	}
	var paths []string
	for _, ep := range inv.Endpoints {
		paths = append(paths, ep.Path)
		if strings.Contains(ep.URL, "localhost") {
			t.Fatalf("out-of-scope URL merged into the inventory: %s", ep.URL)
		}
	}
	found := false
	for _, p := range paths {
		if p == "/a" {
			found = true
		}
	}
	if !found {
		t.Fatalf("want /a merged from the crawl, got paths %v", paths)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "cariddi.json"))
	if err != nil {
		t.Fatalf("cariddi.json not written: %v", err)
	}
	var sum KatanaSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("cariddi.json is not valid JSON: %v", err)
	}
	if !sum.Ran || sum.URLsCrawled == 0 {
		t.Fatalf("want a ran summary with crawled URLs, got %+v", sum)
	}
}

func TestRunSubjsLiveLocalhost(t *testing.T) {
	if _, _, ok := tools.Resolve("subjs"); !ok {
		t.Skip("subjs not installed")
	}
	srv := jsTestServer()
	defer srv.Close()
	outDir := t.TempDir()
	inv := &Inventory{Target: "127.0.0.1"}
	st := RunSubjs(&core.Scope{Target: "127.0.0.1"}, core.NewBus(), inv, outDir, []string{srv.URL}, nil)
	if !st.Found || !st.Ran {
		t.Fatalf("want a real run, got %+v", st)
	}
	var paths []string
	for _, ep := range inv.Endpoints {
		paths = append(paths, ep.Path)
		if strings.Contains(ep.URL, "localhost") {
			t.Fatalf("out-of-scope JS URL merged into the inventory: %s", ep.URL)
		}
	}
	found := false
	for _, p := range paths {
		if p == "/app.js" {
			found = true
		}
	}
	if !found {
		t.Fatalf("want /app.js merged from the JS crawl, got paths %v", paths)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "subjs.json"))
	if err != nil {
		t.Fatalf("subjs.json not written: %v", err)
	}
	var sum KatanaSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("subjs.json is not valid JSON: %v", err)
	}
	if !sum.Ran || sum.URLsCrawled == 0 {
		t.Fatalf("want a ran summary with JS URLs, got %+v", sum)
	}
	// The summary records the JS list itself (the trufflehog file
	// list source) — /app.js must be in it.
	jsFound := false
	for _, u := range sum.URLs {
		if strings.HasSuffix(u, "/app.js") {
			jsFound = true
		}
	}
	if !jsFound {
		t.Fatalf("want /app.js in subjs.json URLs, got %v", sum.URLs)
	}
}

func TestRunGetJSLiveLocalhost(t *testing.T) {
	if _, _, ok := tools.Resolve("getJS"); !ok {
		t.Skip("getJS not installed")
	}
	srv := jsTestServer()
	defer srv.Close()
	outDir := t.TempDir()
	inv := &Inventory{Target: "127.0.0.1"}
	st := RunGetJS(&core.Scope{Target: "127.0.0.1"}, core.NewBus(), inv, outDir, []string{srv.URL}, false, nil)
	if !st.Found || !st.Ran {
		t.Fatalf("want a real run, got %+v", st)
	}
	var paths []string
	for _, ep := range inv.Endpoints {
		paths = append(paths, ep.Path)
		if strings.Contains(ep.URL, "localhost") {
			t.Fatalf("out-of-scope JS URL merged into the inventory: %s", ep.URL)
		}
	}
	found := false
	for _, p := range paths {
		if p == "/app.js" {
			found = true
		}
	}
	if !found {
		t.Fatalf("want /app.js merged from the JS crawl, got paths %v", paths)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "getjs.json"))
	if err != nil {
		t.Fatalf("getjs.json not written: %v", err)
	}
	var sum KatanaSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("getjs.json is not valid JSON: %v", err)
	}
	if !sum.Ran || sum.URLsCrawled == 0 {
		t.Fatalf("want a ran summary with JS URLs, got %+v", sum)
	}
}
