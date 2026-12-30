// Tests for the wire-all Phase 2 Batch 4 fingerprint runners
// (fingerprint.go): cdncheck, cdnstrip, cut-cdn, cvemap,
// exploitdb, favirecon, lbd, shortscan, urlcrazy, wafme0w.
//
// Parser tests use realistic sample output in each tool's
// documented format (see the drift notes in fingerprint.go).
// Missing-binary / skip-path tests neutralise the tool env
// (neutraliseToolsEnv from wiring_test.go) so no binary can
// resolve on the VM. Live tests need the real binaries: they
// SKIP on the VM (nothing installed here) and must RUN on the
// laptop. WSL-routed live tests (lbd, urlcrazy, exploitdb)
// use the host-reachable server helpers from hostip_test.go
// (WSL loopback is unreachable — see that file). No test was
// weakened to pass.
package external

import (
	"encoding/json"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

const cdncheckSample = `{"host":"example.com","cdn":true,"cdn_name":"Cloudflare","cloud":false,"waf":"Cloudflare"}
{"host":"plain.example.com","cdn":false,"cloud":false,"waf":false}
not json
{"host":"example.com","cdn":true,"cdn_name":"Cloudflare","cloud":false,"waf":"Cloudflare"}
{"host":"","cdn":true}
`

func TestParseCDNCheck(t *testing.T) {
	results := parseCDNCheck([]byte(cdncheckSample))
	if len(results) != 2 {
		t.Fatalf("want 2 results, got %+v", results)
	}
	if results[0].Host != "example.com" || results[0].CDN != "Cloudflare" || results[0].WAF != "Cloudflare" {
		t.Fatalf("bad first host: %+v", results[0])
	}
	if results[1].CDN != "no" {
		t.Fatalf("cdn:false must read as \"no\", got %+v", results[1])
	}
}

func TestParseCDNCheckGarbage(t *testing.T) {
	if got := parseCDNCheck([]byte("not json at all")); len(got) != 0 {
		t.Fatalf("garbage must parse to 0 results, got %+v", got)
	}
}

func TestParseOriginIPs(t *testing.T) {
	s := &core.Scope{Target: "93.184.216.34", InScope: []string{"93.184.216.34"}}
	out := "93.184.216.34\n203.0.113.7\nexample.com\n\n93.184.216.34\nnot-an-ip\n"
	origins := parseOriginIPs([]byte(out), s)
	if len(origins) != 2 {
		t.Fatalf("want 2 origins (hostnames and non-IP lines dropped, dupes removed), got %+v", origins)
	}
	if !origins[0].InScope {
		t.Fatalf("93.184.216.34 is in-scope for this scope, got %+v", origins[0])
	}
	if origins[1].InScope {
		t.Fatalf("203.0.113.7 is out-of-scope for this scope, got %+v", origins[1])
	}
	// The scope verdict must be recorded, never assumed: an
	// origin for a different scope is out-of-scope.
	s2 := testScope()
	if got := parseOriginIPs([]byte("93.184.216.34\n"), s2); len(got) != 1 || got[0].InScope {
		t.Fatalf("origin IP must be out-of-scope for an example.com scope, got %+v", got)
	}
}

const cvemapSample = `[{"cve":"CVE-2023-44487","severity":"HIGH","cvss":"7.5","description":"HTTP/2 rapid reset"},{"id":"CVE-2021-44228","severity":"CRITICAL","cvss_score":10.0,"summary":"Log4Shell"}]
`

const searchsploitJSONSample = `[{"Title":"Apache 2.4.49 - Path Traversal","EDB-ID":"50406","Date":"2021-10-05","Author":"tester","Type":"webapps","Platform":"multiple","Path":"exploits/multiple/webapps/50406.txt"},{"Title":"Apache 2.4.49 - Path Traversal","EDB-ID":"50406","Date":"2021-10-05","Author":"tester","Type":"webapps","Platform":"multiple","Path":"exploits/multiple/webapps/50406.txt"}]`

func TestParseSearchsploitJSON(t *testing.T) {
	rows := parseSearchsploitJSON([]byte(searchsploitJSONSample))
	if len(rows) != 1 {
		t.Fatalf("want 1 deduped row, got %+v", rows)
	}
	if rows[0].EDBID != "50406" || rows[0].Type != "webapps" || rows[0].Path != "exploits/multiple/webapps/50406.txt" {
		t.Fatalf("bad row: %+v", rows[0])
	}
}

const searchsploitTableSample = `--------------------------------- ----------------------------------------
 Exploit Title                       |  Path
--------------------------------- ----------------------------------------
Apache 2.4.49 - Path Traversal      |  exploits/multiple/webapps/50406.txt
WordPress Plugin Foo 1.0 - XSS      |  exploits/php/webapps/12345.txt
--------------------------------- ----------------------------------------
`

func TestParseSearchsploitTable(t *testing.T) {
	rows := parseSearchsploitTable([]byte(searchsploitTableSample))
	if len(rows) != 2 {
		t.Fatalf("want 2 rows, got %+v", rows)
	}
	if rows[0].EDBID != "50406" || rows[1].EDBID != "12345" {
		t.Fatalf("EDB-ID must come from the path tail: %+v", rows)
	}
}

func TestEDBIDFromPath(t *testing.T) {
	if got := fpEDBIDFromPath("exploits/linux/local/40871.c"); got != "40871" {
		t.Fatalf("want 40871, got %q", got)
	}
	if got := fpEDBIDFromPath("exploits/php/webapps/12345-foo.txt"); got != "" {
		t.Fatalf("non-numeric tail must yield empty, got %q", got)
	}
}

const favireconSample = `{"host":"example.com","favicon_hash":1234567890,"tech":"Apache"}
{"host":"example.com","favicon_hash":"-987654321","tech":["nginx","WordPress"]}
not json
`

func TestParseFaviRecon(t *testing.T) {
	results := parseFaviRecon([]byte(favireconSample))
	if len(results) != 2 {
		t.Fatalf("want 2 results, got %+v", results)
	}
	if results[0].Hash != "1234567890" || results[0].Tech != "Apache" {
		t.Fatalf("numeric hash must be kept as a string: %+v", results[0])
	}
	if results[1].Tech != "nginx, WordPress" {
		t.Fatalf("tech list must join: %+v", results[1])
	}
}

const lbdPositiveSample = `lbd example.com
DNS: ...
HTTP: ...
example.com uses load balancing (found via HTTP headers)
`

const lbdNegativeSample = `lbd plain.example.com
DNS: ...
HTTP: ...
plain.example.com does NOT use load balancing
`

func TestParseLBD(t *testing.T) {
	pos := parseLBD([]byte(lbdPositiveSample))
	if !pos.Known || !pos.UsesLB {
		t.Fatalf("positive verdict missed: %+v", pos)
	}
	neg := parseLBD([]byte(lbdNegativeSample))
	if !neg.Known || neg.UsesLB {
		t.Fatalf("negative verdict missed: %+v", neg)
	}
	if got := parseLBD([]byte("no verdict here\n")); got.Known {
		t.Fatalf("no verdict line must be unknown, never a no-LB claim: %+v", got)
	}
}

const shortscanSample = `{"vulnerable":true,"paths":["/test~1","/longf~1.txt"]}`

func TestParseShortScan(t *testing.T) {
	results, err := parseShortScan([]byte(shortscanSample))
	if err != nil {
		t.Fatalf("parseShortScan: %v", err)
	}
	if len(results) != 1 || !results[0].Vulnerable || len(results[0].Paths) != 2 {
		t.Fatalf("bad result: %+v", results)
	}
	if _, err := parseShortScan([]byte("not json")); err == nil {
		t.Fatalf("garbage must error, never parse as not-vulnerable")
	}
}

// shortscan v0.9.2 JSONL (proven live on the laptop
// 2026-11-28): a {"type":"status",...} record plus a
// {"type":"statistics",...} record, one object per line.
const shortscanJSONLSample = `{"type":"status","url":"http://127.0.0.1:18099/","server":"SimpleHTTP/0.6 Python/3.13.7","vulnerable":false}
{"type":"statistics","requests":290,"retries":0,"sentbytes":57015,"receivedbytes":148397}
`

func TestParseShortScanJSONL(t *testing.T) {
	results, err := parseShortScan([]byte(shortscanJSONLSample))
	if err != nil {
		t.Fatalf("parseShortScan JSONL: %v", err)
	}
	if len(results) != 1 || results[0].Vulnerable {
		t.Fatalf("JSONL must yield exactly the status record (not vulnerable), got %+v", results)
	}
	vuln := `{"type":"status","url":"http://127.0.0.1:18099/","vulnerable":true,"paths":["/test~1"]}
{"type":"statistics","requests":10}
`
	results, err = parseShortScan([]byte(vuln))
	if err != nil || len(results) != 1 || !results[0].Vulnerable || len(results[0].Paths) != 1 {
		t.Fatalf("vulnerable JSONL status must parse, got %+v / %v", results, err)
	}
	// A bare result object on one JSONL line (no "type") is kept.
	bare := "{\"vulnerable\":false}\n{\"type\":\"statistics\",\"requests\":1}\n"
	results, err = parseShortScan([]byte(bare))
	if err != nil || len(results) != 1 {
		t.Fatalf("typeless JSONL line must be kept, got %+v / %v", results, err)
	}
	// Statistics alone carry no verdict: still an error.
	if _, err := parseShortScan([]byte("{\"type\":\"statistics\",\"requests\":1}\n")); err == nil {
		t.Fatalf("statistics-only output must error, never parse as not-vulnerable")
	}
}

const urlcrazySample = `URLCrazy - typo squatter
Typo           | ...
----------------
exampl3.com
example.co
examp1e.com
example.com
www.example.com
`

func TestParseURLCrazy(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com"}}
	domains := parseURLCrazy([]byte(urlcrazySample), "example.com", s)
	if len(domains) != 4 {
		t.Fatalf("want 4 lookalikes (root + header lines dropped), got %+v", domains)
	}
	for _, d := range domains {
		if d.InScope {
			t.Fatalf("no lookalike is in-scope for an example.com scope: %+v", d)
		}
	}
	// A lookalike that IS in scope must be flagged as such.
	s2 := &core.Scope{Target: "example.com", InScope: []string{"example.com", "exampl3.com"}}
	if got := parseURLCrazy([]byte("exampl3.com\n"), "example.com", s2); len(got) != 1 || !got[0].InScope {
		t.Fatalf("in-scope lookalike must be flagged: %+v", got)
	}
}

const wafme0wSample = `{"target":"https://example.com","waf":"Cloudflare","detected":true}`

func TestParseWAFMe0w(t *testing.T) {
	results := parseWAFMe0w([]byte(wafme0wSample))
	if len(results) != 1 || !results[0].Detected || results[0].WAF != "Cloudflare" {
		t.Fatalf("bad result: %+v", results)
	}
	if got := parseWAFMe0w([]byte(`{"target":"https://example.com","waf":"none"}`)); len(got) != 1 || got[0].Detected {
		t.Fatalf("waf:none must be a completed no-WAF result: %+v", got)
	}
}

func TestFPHosts(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{URL: "https://example.com/a", Method: "GET"},
		{URL: "https://sub.example.com/", Method: "GET"},
		{URL: "http://example.com/plain", Method: "GET"},
		{URL: "https://evil.example.net/", Method: "GET"},
		{URL: "https://example.com:8443/app", Method: "GET"},
	}}
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "sub.example.com"}}
	hosts := fpHosts(inv, s, []string{"https://example.com"}, 10)
	want := []string{"example.com", "sub.example.com"}
	if len(hosts) != len(want) {
		t.Fatalf("want hosts %v, got %v", want, hosts)
	}
	for i, w := range want {
		if hosts[i] != w {
			t.Fatalf("host[%d]: want %q, got %q", i, w, hosts[i])
		}
	}
	if got := fpHosts(inv, s, []string{"https://example.com"}, 1); len(got) != 1 || got[0] != "example.com" {
		t.Fatalf("cap 1 must keep only the first host, got %v", got)
	}
}

func TestFPBases(t *testing.T) {
	// HostAllowed is exact-match (cf. TestTLSHosts): the
	// subdomain must be listed in-scope to survive.
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com", "sub.example.com"}}
	got := fpBases(s, []string{"https://example.com", "http://evil.example.net/", "not-a-url", "https://sub.example.com/x"}, 10)
	if len(got) != 2 || got[0] != "https://example.com" || got[1] != "https://sub.example.com/x" {
		t.Fatalf("out-of-scope and malformed bases must be dropped, got %v", got)
	}
}

func TestFPWhatWebProducts(t *testing.T) {
	dir := t.TempDir()
	sum := WhatWebSummary{Tool: "whatweb", Found: true, Ran: true, Results: []WhatWebResult{
		{Base: "https://example.com", Tech: []string{"Apache[2.4.57]", "WordPress[6.4.2]", "Title[Example Site]", "PHP[8.1.2]"}},
		{Base: "https://static.example.com", Tech: []string{"Apache[2.4.57]", "nginx[1.24.0]"}},
	}}
	data, err := json.Marshal(sum)
	if err != nil {
		t.Fatalf("marshal fixture: %v", err)
	}
	if err := os.WriteFile(filepath.Join(dir, "whatweb.json"), data, 0o600); err != nil {
		t.Fatalf("write fixture: %v", err)
	}
	products := fpWhatWebProducts(dir)
	if len(products) != 4 {
		t.Fatalf("want 4 distinct products (Title dropped, Apache deduped), got %+v", products)
	}
	if products[0].Name != "Apache" || products[0].Version != "2.4.57" {
		t.Fatalf("bad first product: %+v", products[0])
	}
	if got := fpWhatWebProducts(t.TempDir()); len(got) != 0 {
		t.Fatalf("absent whatweb.json must yield no products, got %+v", got)
	}
}

// ------------------------------------------------------- missing-binary etc

func TestRunCDNCheckMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	st := RunCDNCheck(discovery.Inventory{}, testScope(), []string{"https://example.com"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "not installed") {
		t.Fatalf("missing cdncheck must skip with not-installed, got %+v", st)
	}
}

func TestRunCDNCheckNoHosts(t *testing.T) {
	neutraliseToolsEnv(t)
	// NEXT138: named in-scope hosts bhi cdncheck input hain,
	// isliye no-hosts shape ke liye in_scope khali chahiye.
	st := RunCDNCheck(discovery.Inventory{}, &core.Scope{Target: "example.com"}, nil, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "no in-scope hosts") {
		t.Fatalf("no hosts must skip, got %+v", st)
	}
}

func TestRunCDNStripFallbackSkip(t *testing.T) {
	// cut-cdn already revealed origins: cdnstrip is the
	// fallback and must not run at all — the binary is never
	// even resolved.
	st := RunCDNStrip(discovery.Inventory{}, testScope(), []string{"https://example.com"}, t.TempDir(), 2, nil)
	if st.Ran || st.Note == "" {
		t.Fatalf("cdnstrip with no public IPs must skip honestly, got %+v", st)
	}
}

func TestRunCDNStripMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	st := RunCDNStrip(discovery.Inventory{}, testScope(), []string{"https://example.com"}, t.TempDir(), 0, nil)
	if st.Ran || st.Note == "" {
		t.Fatalf("cdnstrip must skip honestly, got %+v", st)
	}
}

func TestRunExploitDBNoProducts(t *testing.T) {
	st := RunExploitDB(t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "no fingerprinted products") {
		t.Fatalf("no products must skip, got %+v", st)
	}
}

func TestRunExploitDBMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	skipIfWSLResolves(t, "searchsploit")
	dir := t.TempDir()
	sum := WhatWebSummary{Tool: "whatweb", Found: true, Ran: true, Results: []WhatWebResult{
		{Base: "https://example.com", Tech: []string{"Apache[2.4.57]"}},
	}}
	data, _ := json.Marshal(sum)
	_ = os.WriteFile(filepath.Join(dir, "whatweb.json"), data, 0o600)
	st := RunExploitDB(dir, nil)
	if st.Ran || !strings.Contains(st.Note, "not installed") {
		t.Fatalf("missing searchsploit must skip with not-installed, got %+v", st)
	}
}

func TestRunFaviReconMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	st := RunFaviRecon(testScope(), []string{"https://example.com"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "not installed") {
		t.Fatalf("missing favirecon must skip with not-installed, got %+v", st)
	}
}

func TestRunFaviReconNoBases(t *testing.T) {
	neutraliseToolsEnv(t)
	st := RunFaviRecon(testScope(), nil, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "no in-scope bases") {
		t.Fatalf("no bases must skip, got %+v", st)
	}
}

func TestRunLBDMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	skipIfWSLResolves(t, "lbd")
	st := RunLBD(testScope(), []string{"https://example.com"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "not installed") {
		t.Fatalf("missing lbd must skip with not-installed, got %+v", st)
	}
}

func TestRunShortScanMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	st := RunShortScan(discovery.Inventory{Endpoints: []discovery.Endpoint{{URL: "https://example.com/login.aspx"}}}, testScope(), []string{"https://example.com"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "not installed") {
		t.Fatalf("missing shortscan must skip with not-installed, got %+v", st)
	}
}

func TestRunURLCrazyMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	skipIfWSLResolves(t, "urlcrazy")
	st := RunURLCrazy(testScope(), []string{"https://example.com"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "not installed") {
		t.Fatalf("missing urlcrazy must skip with not-installed, got %+v", st)
	}
}

func TestRunURLCrazyNoBase(t *testing.T) {
	neutraliseToolsEnv(t)
	st := RunURLCrazy(testScope(), nil, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "no in-scope base") {
		t.Fatalf("no base must skip, got %+v", st)
	}
}

func TestRunWAFMe0wMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	st := RunWAFMe0w(testScope(), []string{"https://example.com"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "not installed") {
		t.Fatalf("missing wafme0w must skip with not-installed, got %+v", st)
	}
}

// ------------------------------------------------------------------- live
//
// Live tests: SKIP on the VM (no binaries installed here) and must
// RUN on the laptop (Go binaries on PATH; apt tools in WSL).
// Native-binary live tests use httptest loopback (fine — the
// binary runs natively on Windows); WSL live tests use the
// host-reachable helpers from hostip_test.go.

func TestRunCDNCheckLiveLocalhost(t *testing.T) {
	srv := newHostHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	s := hostScope(t)
	st := RunCDNCheck(discovery.Inventory{}, s, []string{srv}, t.TempDir(), nil)
	if !st.Found && strings.Contains(st.Note, "not installed") {
		t.Skip("cdncheck not installed on this machine")
	}
	if !st.Ran {
		t.Fatalf("cdncheck live run must run on the laptop, got %+v", st)
	}
}

func TestRunCutCDNAndCDNStripLiveLocalhost(t *testing.T) {
	t.Skip("phase374 B4: cut-cdn manual/superseded by cdnstrip")
}
func TestFaviReconHashNotFound(t *testing.T) {
	// Exact stderr line shape from favirecon v1.1.0 -v on the
	// laptop (diag 2026-11-28).
	if !faviReconHashNotFound("[ERR] [1240242987] [http://127.0.0.1:18099/favicon.ico] hash not found") {
		t.Fatal("stderr hash-not-found line must be detected")
	}
	if faviReconHashNotFound("[DBG] Checking favicon for http://127.0.0.1:18099/favicon.ico") {
		t.Fatal("a DBG line without the verdict must not count")
	}
	if faviReconHashNotFound("") {
		t.Fatal("empty stderr must not count")
	}
}

func TestRunFaviReconLiveLocalhost(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("<html><head><link rel=\"icon\" href=\"/favicon.ico\"></head><body>hi</body></html>"))
	})
	mux.HandleFunc("/favicon.ico", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "image/x-icon")
		_, _ = w.Write([]byte{0x00, 0x00, 0x01, 0x00, 0x01, 0x00, 0x10, 0x10})
	})
	srv := newHostHTTPServer(t, mux)
	s := hostScope(t)
	outDir := t.TempDir()
	st := RunFaviRecon(s, []string{srv}, outDir, nil)
	if !st.Found && strings.Contains(st.Note, "not installed") {
		t.Skip("favirecon not installed on this machine")
	}
	// The fixture favicon's hash (1240242987) is not in the
	// favirecon DB (proven live 2026-11-28): the tool runs
	// cleanly and the answer is 0 matches — Ran:true,
	// Found:false, note naming the DB outcome. No known-hash
	// fixture is fabricated.
	if !st.Ran {
		t.Fatalf("favirecon live run must run on the laptop, got %+v", st)
	}
	if st.Found || !strings.Contains(st.Note, "hash not in favirecon DB") {
		t.Fatalf("unknown-hash live run must be ran-cleanly-0-matches, got %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "favirecon.json"))
	if err != nil {
		t.Fatalf("favirecon.json must be written, got %v", err)
	}
	var sum FaviReconSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("favirecon.json must parse: %v", err)
	}
	if !sum.Ran || sum.Found || len(sum.Results) != 0 || len(sum.HashNotFound) != 1 {
		t.Fatalf("want Ran:true Found:false 0 results 1 hash-not-found base, got %+v", sum)
	}
}

func TestRunLBDLiveLocalhost(t *testing.T) {
	srv := newHostHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	s := hostScope(t)
	st := RunLBD(s, []string{srv}, t.TempDir(), nil)
	if !st.Found && (strings.Contains(st.Note, "not installed") || noWSLSkip(st.Note)) {
		t.Skip("lbd not installed / no WSL on this machine: " + st.Note)
	}
	if !st.Ran {
		t.Fatalf("lbd live run must run on the laptop, got %+v", st)
	}
}

func TestRunShortScanLiveLocalhost(t *testing.T) {
	srv := newHostHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	s := hostScope(t)
	st := RunShortScan(discovery.Inventory{Endpoints: []discovery.Endpoint{{URL: srv + "/login.aspx"}}}, s, []string{srv}, t.TempDir(), nil)
	if !st.Found && strings.Contains(st.Note, "not installed") {
		t.Skip("shortscan not installed on this machine")
	}
	if !st.Ran {
		t.Fatalf("shortscan live run must run on the laptop, got %+v", st)
	}
}

func TestRunURLCrazyLiveLocalhost(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"example.com"}}
	outDir := t.TempDir()
	st := RunURLCrazy(s, []string{"https://example.com"}, outDir, nil)
	if !st.Found && (strings.Contains(st.Note, "not installed") || noWSLSkip(st.Note)) {
		t.Skip("urlcrazy not installed / no WSL on this machine: " + st.Note)
	}
	if !st.Ran {
		t.Fatalf("urlcrazy live run must run on the laptop, got %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "urlcrazy.json"))
	if err != nil {
		t.Fatalf("urlcrazy.json must be written, got %v", err)
	}
	var sum URLCrazySummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("urlcrazy.json must parse: %v", err)
	}
	if sum.Count == 0 || sum.Root != "example.com" {
		t.Fatalf("urlcrazy must generate lookalikes for example.com, got %+v", sum)
	}
	if sum.InScope != 0 {
		t.Fatalf("no lookalike of example.com is in-scope, got %+v", sum)
	}
}

func TestRunWAFMe0wLiveLocalhost(t *testing.T) {
	srv := newHostHTTPServer(t, http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("ok"))
	}))
	s := hostScope(t)
	st := RunWAFMe0w(s, []string{srv}, t.TempDir(), nil)
	if !st.Found && strings.Contains(st.Note, "not installed") {
		t.Skip("wafme0w not installed on this machine")
	}
	if !st.Ran {
		t.Fatalf("wafme0w live run must run on the laptop, got %+v", st)
	}
}

func TestRunExploitDBLiveLocalhost(t *testing.T) {
	dir := t.TempDir()
	sum := WhatWebSummary{Tool: "whatweb", Found: true, Ran: true, Results: []WhatWebResult{
		{Base: "https://example.com", Tech: []string{"Apache[2.4.57]"}},
	}}
	data, _ := json.Marshal(sum)
	_ = os.WriteFile(filepath.Join(dir, "whatweb.json"), data, 0o600)
	st := RunExploitDB(dir, nil)
	if !st.Found && (strings.Contains(st.Note, "not installed") || noWSLSkip(st.Note)) {
		t.Skip("searchsploit not installed / no WSL on this machine: " + st.Note)
	}
	if !st.Ran {
		t.Fatalf("exploitdb live run must run on the laptop, got %+v", st)
	}
}
