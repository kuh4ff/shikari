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

// ParseAbsoluteJSURLs: only absolute .js/.mjs URLs survive,
// relative paths and non-JS URLs are dropped, duplicates dropped.
func TestParseAbsoluteJSURLs(t *testing.T) {
	in := "<script src=\"https://kuashal.tech/static/app.js\"></script>\n" +
		"<script src=\"/static/relative.js\"></script>\n" +
		"var u = \"https://cdn.example.com/lib.MJS?v=2\";\n" +
		"<link href=\"https://kuashal.tech/style.css\">\n" +
		"https://kuashal.tech/static/app.js\n"
	got := ParseAbsoluteJSURLs([]byte(in))
	want := []string{
		"https://kuashal.tech/static/app.js",
		"https://cdn.example.com/lib.MJS?v=2",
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

// extractAbsoluteURLs: first-seen order, trailing punctuation
// stripped, duplicates dropped.
func TestExtractAbsoluteURLs(t *testing.T) {
	in := "see https://kuashal.tech/api/data and https://kuashal.tech/api/data.\n" +
		"also (https://kuashal.tech/x?y=1),\n"
	got := extractAbsoluteURLs([]byte(in))
	want := []string{"https://kuashal.tech/api/data", "https://kuashal.tech/x?y=1"}
	if len(got) != len(want) {
		t.Fatalf("want %v, got %v", want, got)
	}
	for i := range want {
		if got[i] != want[i] {
			t.Fatalf("want %v, got %v", want, got)
		}
	}
}

// collectInventoryJS: .js only, in-scope hosts only.
func TestCollectInventoryJS(t *testing.T) {
	inv := &Inventory{Target: "kuashal.tech", Endpoints: []Endpoint{
		{Method: "GET", Path: "/app.js", URL: "https://kuashal.tech/app.js"},
		{Method: "GET", Path: "/style.css", URL: "https://kuashal.tech/style.css"},
		{Method: "GET", Path: "/evil.js", URL: "http://localhost/evil.js"},
		{Method: "GET", Path: "/app.js", URL: "https://kuashal.tech/app.js"},
	}}
	got := collectInventoryJS(inv, &core.Scope{Target: "kuashal.tech"}, 10)
	if len(got) != 1 || got[0] != "https://kuashal.tech/app.js" {
		t.Fatalf("want [https://kuashal.tech/app.js], got %v", got)
	}
}

// collectInventoryPages: GET non-static rows only, in-scope only.
func TestCollectInventoryPages(t *testing.T) {
	inv := &Inventory{Target: "kuashal.tech", Endpoints: []Endpoint{
		{Method: "GET", Path: "/", URL: "https://kuashal.tech/", Kind: "route"},
		{Method: "GET", Path: "/app.js", URL: "https://kuashal.tech/app.js", Kind: "static"},
		{Method: "POST", Path: "/api/login", URL: "https://kuashal.tech/api/login", Kind: "api"},
		{Method: "GET", Path: "/evil", URL: "http://localhost/evil", Kind: "route"},
	}}
	got := collectInventoryPages(inv, &core.Scope{Target: "kuashal.tech"}, 10)
	if len(got) != 1 || got[0] != "https://kuashal.tech/" {
		t.Fatalf("want [https://kuashal.tech/], got %v", got)
	}
}

// collectURLFinderDomains: distinct in-scope base hosts, capped.
func TestCollectURLFinderDomains(t *testing.T) {
	got := collectURLFinderDomains(&core.Scope{Target: "kuashal.tech"},
		[]string{"https://kuashal.tech", "https://kuashal.tech/", "http://localhost:3000"}, 10)
	if len(got) != 1 || got[0] != "kuashal.tech" {
		t.Fatalf("want [kuashal.tech], got %v", got)
	}
}

// The missing-binary contract (same as katana): a summary is
// written, Ran stays false, nothing is faked.
func TestRunPageFetchWritesSummaryWhenMissing(t *testing.T) {
	neutraliseCrawlTools(t)
	outDir := t.TempDir()
	inv := &Inventory{Target: "kuashal.tech"}
	st := RunPageFetch(&core.Scope{Target: "kuashal.tech"}, core.NewBus(), inv, outDir, nil)
	if st.Found || st.Ran {
		t.Fatalf("want missing-tool status, got %+v", st)
	}
	// No HTML pages in the empty inventory: the no-input skip
	// fires before the binary is even resolved.
	if !strings.Contains(st.Note, "no HTML pages") {
		t.Fatalf("want a no-input note, got %q", st.Note)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "page-fetch.json"))
	if err != nil {
		t.Fatalf("page-fetch.json not written: %v", err)
	}
	var sum KatanaSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("page-fetch.json is not valid JSON: %v", err)
	}
	if sum.Tool != "page-fetch" || sum.Ran || sum.Generated == "" {
		t.Fatalf("want skipped summary, got %+v", sum)
	}
}

func TestRunSourceMapperWritesSummaryWhenMissing(t *testing.T) {
	neutraliseCrawlTools(t)
	outDir := t.TempDir()
	inv := &Inventory{Target: "kuashal.tech", Endpoints: []Endpoint{
		{Method: "GET", Path: "/app.js", URL: "https://kuashal.tech/app.js", Kind: "static"},
	}}
	st := RunSourceMapper(&core.Scope{Target: "kuashal.tech"}, core.NewBus(), inv, outDir, nil)
	if st.Found || st.Ran {
		t.Fatalf("want missing-tool status, got %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "sourcemapper.json"))
	if err != nil {
		t.Fatalf("sourcemapper.json not written: %v", err)
	}
	var sum KatanaSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("sourcemapper.json is not valid JSON: %v", err)
	}
	if sum.Tool != "sourcemapper" || sum.Ran || sum.Generated == "" {
		t.Fatalf("want missing-tool summary, got %+v", sum)
	}
}

func TestRunURLFinderWritesSummaryWhenMissing(t *testing.T) {
	neutraliseCrawlTools(t)
	outDir := t.TempDir()
	inv := &Inventory{Target: "kuashal.tech"}
	st := RunURLFinder(&core.Scope{Target: "kuashal.tech"}, core.NewBus(), inv, outDir,
		[]string{"https://kuashal.tech"}, nil)
	if st.Found || st.Ran {
		t.Fatalf("want missing-tool status, got %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "urlfinder.json"))
	if err != nil {
		t.Fatalf("urlfinder.json not written: %v", err)
	}
	var sum KatanaSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("urlfinder.json is not valid JSON: %v", err)
	}
	if sum.Tool != "urlfinder" || sum.Ran || sum.Generated == "" {
		t.Fatalf("want missing-tool summary, got %+v", sum)
	}
}

func TestRunUroWritesSummaryWhenMissing(t *testing.T) {
	neutraliseCrawlTools(t)
	outDir := t.TempDir()
	inv := &Inventory{Target: "kuashal.tech", Endpoints: []Endpoint{
		{Method: "GET", Path: "/", URL: "https://kuashal.tech/", Kind: "route"},
	}}
	st := RunUro(&core.Scope{Target: "kuashal.tech"}, core.NewBus(), inv, outDir, nil)
	if st.Found || st.Ran {
		t.Fatalf("want missing-tool status, got %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "uro.json"))
	if err != nil {
		t.Fatalf("uro.json not written: %v", err)
	}
	var sum KatanaSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("uro.json is not valid JSON: %v", err)
	}
	if sum.Tool != "uro" || sum.Ran || sum.Generated == "" {
		t.Fatalf("want missing-tool summary, got %+v", sum)
	}
}

// writeFakeToolB3 writes a fake binary into dir that runs on both
// platforms: a shell script (VM/Linux) and a .bat (laptop/
// Windows). tools.Resolve finds the shell script via PATH on
// Linux and the .bat via LookPath/PATHEXT on Windows.
func writeFakeToolB3(t *testing.T, dir, name, shBody, batBody string) {
	t.Helper()
	if err := os.WriteFile(filepath.Join(dir, name), []byte(shBody), 0o755); err != nil {
		t.Fatalf("cannot write fake %s: %v", name, err)
	}
	if err := os.WriteFile(filepath.Join(dir, name+".bat"), []byte(batBody), 0o644); err != nil {
		t.Fatalf("cannot write fake %s.bat: %v", name, err)
	}
}

// fakeToolsEnv neutralises the tool dirs (like
// neutraliseCrawlTools) but PREPENDS the fake-bin dir to PATH
// (not replaces it): the fakes themselves call system tools
// (cat/more), so a bare PATH would break them. The fake dir is
// first, so the fake binary shadows any real one.
func fakeToolsEnv(t *testing.T, fakeDir string) {
	t.Helper()
	t.Setenv("PATH", fakeDir+string(os.PathListSeparator)+os.Getenv("PATH"))
	t.Setenv("HOME", t.TempDir())
	t.Setenv("SHIKARI_TOOLS_DIR", t.TempDir())
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", t.TempDir())
}

// Fake-binary end-to-end test for uro: the fake echoes stdin and
// appends one normalised URL. Runs on the VM (fake) and on the
// laptop (same fakes) — it proves the runner invokes, parses,
// merges and writes its summary without needing real uro.
func TestRunUroFakeBinary(t *testing.T) {
	fakeDir := t.TempDir()
	writeFakeToolB3(t, fakeDir, "uro",
		"#!/bin/sh\ncat\necho https://example.com/normalised\n",
		"@echo off\r\nmore\r\necho https://example.com/normalised\r\n")
	fakeToolsEnv(t, fakeDir)
	outDir := t.TempDir()
	inv := &Inventory{Target: "example.com", Endpoints: []Endpoint{
		{Method: "GET", Path: "/a", URL: "https://example.com/a", Kind: "route"},
		{Method: "GET", Path: "/b", URL: "https://example.com/b", Kind: "route"},
	}}
	st := RunUro(&core.Scope{Target: "example.com"}, core.NewBus(), inv, outDir, nil)
	if !st.Found || !st.Ran {
		t.Fatalf("want a real run, got %+v", st)
	}
	found := false
	for _, ep := range inv.Endpoints {
		if ep.Path == "/normalised" {
			found = true
		}
	}
	if !found {
		t.Fatalf("want /normalised merged, got %+v", inv.Endpoints)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "uro.json"))
	if err != nil {
		t.Fatalf("uro.json not written: %v", err)
	}
	var sum KatanaSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("uro.json is not valid JSON: %v", err)
	}
	if !sum.Ran || sum.URLsCrawled != 3 || sum.EndpointsAdded != 1 {
		t.Fatalf("want a ran summary with 3 crawled / 1 added, got %+v", sum)
	}
}

// Fake-binary end-to-end test for urlfinder: the fake prints two
// in-scope archive URLs and one out-of-scope URL. The scope
// gate must keep the out-of-scope URL out of the inventory while
// the summary still records what the tool found.
func TestRunURLFinderFakeBinary(t *testing.T) {
	fakeDir := t.TempDir()
	writeFakeToolB3(t, fakeDir, "urlfinder",
		"#!/bin/sh\necho https://example.com/a\necho https://example.com/b\necho http://localhost/evil\n",
		"@echo off\r\necho https://example.com/a\r\necho https://example.com/b\r\necho http://localhost/evil\r\n")
	fakeToolsEnv(t, fakeDir)
	outDir := t.TempDir()
	inv := &Inventory{Target: "example.com"}
	st := RunURLFinder(&core.Scope{Target: "example.com"}, core.NewBus(), inv, outDir,
		[]string{"https://example.com"}, nil)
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
	if len(paths) != 2 {
		t.Fatalf("want 2 merged endpoints, got %v", paths)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "urlfinder.json"))
	if err != nil {
		t.Fatalf("urlfinder.json not written: %v", err)
	}
	var sum KatanaSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("urlfinder.json is not valid JSON: %v", err)
	}
	if !sum.Ran || sum.URLsCrawled != 3 || sum.EndpointsAdded != 2 {
		t.Fatalf("want a ran summary with 3 crawled / 2 added, got %+v", sum)
	}
}

// Live tests: skip on the VM (binaries not installed), RUN on
// the laptop. The local server serves a page linking /app.js
// (same host, must merge) and http://localhost/evil.js (a
// DIFFERENT hostname, out of scope — must NOT merge).
func TestRunPageFetchLiveLocalhost(t *testing.T) {
	if _, _, ok := tools.Resolve("page-fetch"); !ok {
		t.Skip("page-fetch not installed")
	}
	srv := jsTestServer()
	defer srv.Close()
	outDir := t.TempDir()
	inv := &Inventory{Target: "127.0.0.1", Endpoints: []Endpoint{
		{Method: "GET", Path: "/", URL: srv.URL + "/", Kind: "route"},
		{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js", Kind: "static"},
	}}
	st := RunPageFetch(&core.Scope{Target: "127.0.0.1"}, core.NewBus(), inv, outDir, nil)
	if !st.Found || !st.Ran {
		t.Fatalf("want a real run, got %+v", st)
	}
	for _, ep := range inv.Endpoints {
		if strings.Contains(ep.URL, "localhost") {
			t.Fatalf("out-of-scope JS URL merged into the inventory: %s", ep.URL)
		}
	}
	data, err := os.ReadFile(filepath.Join(outDir, "page-fetch.json"))
	if err != nil {
		t.Fatalf("page-fetch.json not written: %v", err)
	}
	var sum KatanaSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("page-fetch.json is not valid JSON: %v", err)
	}
	if !sum.Ran || sum.URLsCrawled == 0 {
		t.Fatalf("want a ran summary with fetched pages, got %+v", sum)
	}
}

// sourcemapper live test: the server's /app.js must carry a
// sourceMappingURL comment pointing at /app.js.map, and the map
// must exist — otherwise the tool has nothing to unpack and the
// run is a 0, not a failure. The map's sources carry an
// /api/hidden path the runner must merge.
func sourcemapperTestServer() *httptest.Server {
	mux := http.NewServeMux()
	mux.HandleFunc("/app.js", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "console.log(\"app\");\n//# sourceMappingURL=/app.js.map\n")
	})
	mux.HandleFunc("/app.js.map", func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, `{"version":3,"sources":["webpack://app/src/api.js"],"names":[],"mappings":"AAAA","sourcesContent":["fetch(\"/api/hidden\");"],"file":"app.js"}`)
	})
	return httptest.NewServer(mux)
}

func TestRunSourceMapperLiveLocalhost(t *testing.T) {
	if _, _, ok := tools.Resolve("sourcemapper"); !ok {
		t.Skip("sourcemapper not installed")
	}
	srv := sourcemapperTestServer()
	defer srv.Close()
	outDir := t.TempDir()
	inv := &Inventory{Target: "127.0.0.1", Endpoints: []Endpoint{
		{Method: "GET", Path: "/app.js", URL: srv.URL + "/app.js", Kind: "static"},
	}}
	st := RunSourceMapper(&core.Scope{Target: "127.0.0.1"}, core.NewBus(), inv, outDir, nil)
	if !st.Found || !st.Ran {
		t.Fatalf("want a real run, got %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "sourcemapper.json"))
	if err != nil {
		t.Fatalf("sourcemapper.json not written: %v", err)
	}
	var sum KatanaSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("sourcemapper.json is not valid JSON: %v", err)
	}
	if !sum.Ran {
		t.Fatalf("want a ran summary, got %+v", sum)
	}
}
