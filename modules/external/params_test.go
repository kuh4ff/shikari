package external

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
	"shikari/tools"
)

// paramsTestScope is the explicit scope the params runners now
// require (P0 2026-12-22: nil scope fails closed, it is
// never allow-all).
func paramsTestScope() *core.Scope {
	return &core.Scope{Target: "example.com", InScope: []string{"example.com", "*.example.com", "127.0.0.1", "x.example"}}
}

const arjunSample = `{
    "https://example.com/api/userinfo": {
        "headers": {
            "Accept": "*/*"
        },
        "method": "GET",
        "params": {
            "admin": "1234",
            "debug": "5678"
        }
    },
    "https://example.com/search": {
        "headers": {},
        "method": "GET",
        "params": {}
    }
}`

func TestParseArjun(t *testing.T) {
	findings := parseArjun([]byte(arjunSample))
	if len(findings) != 2 {
		t.Fatalf("got %d findings, want 2", len(findings))
	}
	// Sorted by URL: /api/userinfo first.
	f := findings[0]
	if f.URL != "https://example.com/api/userinfo" {
		t.Fatalf("URL = %q", f.URL)
	}
	if f.Method != "GET" {
		t.Fatalf("Method = %q", f.Method)
	}
	if len(f.Params) != 2 || f.Params[0] != "admin" || f.Params[1] != "debug" {
		t.Fatalf("Params = %v, want [admin debug]", f.Params)
	}
	if len(findings[1].Params) != 0 {
		t.Fatalf("empty-params URL parsed %v", findings[1].Params)
	}
}

func TestParseArjunListParams(t *testing.T) {
	data := `{"https://example.com/x": {"method": "GET", "params": ["debug", "admin"]}}`
	findings := parseArjun([]byte(data))
	if len(findings) != 1 || len(findings[0].Params) != 2 || findings[0].Params[0] != "debug" {
		t.Fatalf("list-form params = %v", findings)
	}
}

func TestParseArjunEmpty(t *testing.T) {
	if got := parseArjun([]byte("{}")); len(got) != 0 {
		t.Fatalf("empty object parsed %v", got)
	}
	if got := parseArjun([]byte("")); len(got) != 0 {
		t.Fatalf("empty input parsed %v", got)
	}
	if got := parseArjun([]byte("not json")); len(got) != 0 {
		t.Fatalf("garbage parsed %v", got)
	}
}

func TestArjunParamNames(t *testing.T) {
	if got := arjunParamNames([]byte(`{"b": "1", "a": "2"}`)); len(got) != 2 || got[0] != "a" || got[1] != "b" {
		t.Fatalf("dict keys not sorted: %v", got)
	}
	if got := arjunParamNames([]byte(`null`)); got != nil {
		t.Fatalf("null params = %v", got)
	}
}

func TestCollectArjunTargets(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", URL: "https://example.com/search?q=1", Params: []string{"q"}},
		{Method: "GET", URL: "https://example.com/api/user", Kind: "api"},
		{Method: "POST", URL: "https://example.com/login"},
		{Method: "GET", URL: "https://example.com/app.js", Kind: "static"},
		{Method: "GET", URL: "https://evil.example.com/x"},
		{Method: "GET", URL: "https://example.com/search?lang=en", Params: []string{"lang"}},
	}}
	// Explicit scope (P0: nil scope fails closed).
	//
	targets, eligible := collectArjunTargets(inv, paramsTestScope())
	if eligible != 4 {
		t.Fatalf("eligible = %d, want 4 (2 GET rows + evil host + dup search)", eligible)
	}
	if len(targets) != 3 {
		t.Fatalf("targets = %v, want 3 (search deduped by stripped URL)", targets)
	}
	if targets[0] != "https://example.com/search" {
		t.Fatalf("targets[0] = %q, want stripped search URL", targets[0])
	}
}

func TestCollectArjunTargetsCap(t *testing.T) {
	var eps []discovery.Endpoint
	for i := 0; i < 12; i++ {
		eps = append(eps, discovery.Endpoint{Method: "GET", URL: fmt.Sprintf("https://example.com/p%d", i)})
	}
	targets, eligible := collectArjunTargets(discovery.Inventory{Endpoints: eps}, paramsTestScope())
	if len(targets) != maxArjunEndpoints {
		t.Fatalf("targets = %d, want cap %d", len(targets), maxArjunEndpoints)
	}
	if eligible != 12 {
		t.Fatalf("eligible = %d, want 12", eligible)
	}
}

func TestMergeArjunFindings(t *testing.T) {
	inv := &discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", URL: "https://example.com/search?q=1", Params: []string{"q"}},
		{Method: "GET", URL: "https://example.com/other", Params: []string{}},
	}}
	findings := []ArjunFinding{
		{URL: "https://example.com/search", Params: []string{"admin", "q", "debug"}},
		{URL: "https://example.com/nowhere", Params: []string{"x"}},
	}
	n := mergeArjunFindings(inv, findings)
	if n != 2 {
		t.Fatalf("merged %d new params, want 2 (admin, debug)", n)
	}
	if len(inv.Endpoints[0].Params) != 3 || inv.Endpoints[0].Params[1] != "admin" {
		t.Fatalf("endpoint params = %v, want [q admin debug]", inv.Endpoints[0].Params)
	}
	if !findings[0].Merged || len(findings[0].NewParams) != 2 {
		t.Fatalf("finding[0] = %+v, want Merged with 2 new params", findings[0])
	}
	if findings[1].Merged {
		t.Fatalf("unmatched finding must stay unmerged: %+v", findings[1])
	}
}

func TestRunArjunNeedsPayloads(t *testing.T) {
	inv := &discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", URL: "https://example.com/search?q=1", Params: []string{"q"}},
	}}
	_, skip := RunArjun(inv, paramsTestScope(), false, t.TempDir(), nil)
	if !strings.Contains(skip, "--payloads") {
		t.Fatalf("skip = %q, want a payload-gate reason", skip)
	}
}

func TestRunArjunMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	inv := &discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", URL: "https://example.com/search?q=1", Params: []string{"q"}},
	}}
	_, skip := RunArjun(inv, paramsTestScope(), true, t.TempDir(), nil)
	if !strings.Contains(skip, "not installed") {
		t.Fatalf("skip = %q, want missing-binary", skip)
	}
}

func TestRunArjunNoTargets(t *testing.T) {
	neutraliseToolsEnv(t)
	_, skip := RunArjun(&discovery.Inventory{}, paramsTestScope(), true, t.TempDir(), nil)
	if !strings.Contains(skip, "no GET endpoints") {
		t.Fatalf("skip = %q", skip)
	}
}

func TestRunArjunLiveLocal(t *testing.T) {
	if _, _, ok := tools.Resolve("arjun"); !ok {
		t.Skip("arjun not installed")
	}
	// A static server: arjun must complete and write a (possibly
	// empty) -oJ file. The server ignores params, so no param
	// may be reported — a false positive here would be an arjun
	// bug, not a test artifact.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "<html><body>static</body></html>")
	}))
	defer srv.Close()
	inv := &discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", URL: srv.URL + "/page", Params: []string{}},
	}}
	outDir := t.TempDir()
	sum, skip := RunArjun(inv, paramsTestScope(), true, outDir, nil)
	if skip != "" {
		t.Fatalf("skip = %q", skip)
	}
	if !sum.Ran || sum.EndpointsScanned != 1 {
		t.Fatalf("summary = %+v", sum)
	}
	if sum.NewParamsTotal != 0 {
		t.Fatalf("static server yielded %d new params: %+v", sum.NewParamsTotal, sum.Findings)
	}
	if _, err := os.Stat(filepath.Join(outDir, "arjun.json")); err != nil {
		t.Fatalf("arjun.json not written: %v", err)
	}
}

const dirsearchSample = `{
    "info": {"args": "dirsearch -u https://example.com -O json", "time": "Fri Nov 27 00:00:00 2026"},
    "results": [
        {"url": "https://example.com/admin", "status": 200, "content-length": 1234, "content-type": "text/html", "redirect": ""},
        {"url": "https://example.com/login", "status": 302, "content-length": 0, "content-type": "text/html", "redirect": "https://example.com/"},
        {"url": "https://example.com/admin", "status": 200, "content-length": 1234, "content-type": "text/html", "redirect": ""}
    ]
}`

func TestParseDirsearch(t *testing.T) {
	results, ok := parseDirsearch([]byte(dirsearchSample))
	if !ok {
		t.Fatal("valid JSON report did not parse")
	}
	if len(results) != 2 {
		t.Fatalf("got %d results, want 2 (admin deduped)", len(results))
	}
	if results[0].URL != "https://example.com/admin" || results[0].Status != 200 || results[0].Length != 1234 {
		t.Fatalf("results[0] = %+v", results[0])
	}
	if results[1].Status != 302 || results[1].Redirect != "https://example.com/" {
		t.Fatalf("results[1] = %+v", results[1])
	}
}

func TestParseDirsearchBareArray(t *testing.T) {
	data := `[{"url": "https://example.com/a", "status": 200, "content-length": 1, "content-type": "text/html", "redirect": ""}]`
	results, ok := parseDirsearch([]byte(data))
	if !ok || len(results) != 1 {
		t.Fatalf("bare array: ok=%v results=%v", ok, results)
	}
}

func TestParseDirsearchNotJSON(t *testing.T) {
	if _, ok := parseDirsearch([]byte("200  123B  https://example.com/admin\n")); ok {
		t.Fatal("a quiet-mode progress dump must not parse as a report")
	}
}

func TestRunDirsearchNeedsPayloads(t *testing.T) {
	_, skip := RunDirsearch(paramsTestScope(), []string{"https://example.com"}, false, t.TempDir(), nil)
	if !strings.Contains(skip, "--payloads") {
		t.Fatalf("skip = %q, want a payload-gate reason", skip)
	}
}

func TestRunDirsearchMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	_, skip := RunDirsearch(paramsTestScope(), []string{"https://example.com"}, true, t.TempDir(), nil)
	if !strings.Contains(skip, "not installed") {
		t.Fatalf("skip = %q, want missing-binary", skip)
	}
}

func TestRunDirsearchNoBases(t *testing.T) {
	neutraliseToolsEnv(t)
	_, skip := RunDirsearch(paramsTestScope(), nil, true, t.TempDir(), nil)
	if !strings.Contains(skip, "no in-scope bases") {
		t.Fatalf("skip = %q", skip)
	}
}

func TestRunDirsearchLiveLocal(t *testing.T) {
	if _, _, ok := tools.Resolve("dirsearch"); !ok {
		t.Skip("dirsearch not installed")
	}
	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/admin" {
			fmt.Fprint(w, "admin")
			return
		}
		http.NotFound(w, r)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	outDir := t.TempDir()
	sum, skip := RunDirsearch(paramsTestScope(), []string{srv.URL}, true, outDir, nil)
	if skip != "" {
		t.Fatalf("skip = %q", skip)
	}
	if !sum.Ran {
		t.Fatalf("summary = %+v", sum)
	}
	if _, err := os.Stat(filepath.Join(outDir, "dirsearch.json")); err != nil {
		t.Fatalf("dirsearch.json not written: %v", err)
	}
}

func TestParseQSReplace(t *testing.T) {
	out := []byte("https://example.com/search?q=[PAYLOAD]\nhttps://example.com/search?q=[PAYLOAD]\n\nhttps://example.com/x?a=[PAYLOAD]&b=[PAYLOAD]\n")
	got := splitLines(out)
	if len(got) != 2 {
		t.Fatalf("got %v, want 2 deduped lines", got)
	}
	if !strings.Contains(got[0], "[PAYLOAD]") {
		t.Fatalf("marker missing from %q", got[0])
	}
}

func TestCollectQSReplaceURLs(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", URL: "https://example.com/search?q=1", Params: []string{"q"}},
		{Method: "GET", URL: "https://example.com/api/user", Params: []string{"id"}},
		{Method: "GET", URL: "https://example.com/app.js", Kind: "static", Params: []string{"v"}},
		{Method: "GET", URL: "https://example.com/plain"},
	}}
	urls, capped := collectQSReplaceURLs(inv, paramsTestScope())
	if capped {
		t.Fatal("small inventory must not cap")
	}
	if len(urls) != 2 {
		t.Fatalf("urls = %v, want 2 (param-bearing, non-static)", urls)
	}
	if urls[1] != "https://example.com/api/user?id=shikari" {
		t.Fatalf("param-less row not given a query: %q", urls[1])
	}
}

func TestBuildFuzzableURLsNeedsPayloads(t *testing.T) {
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", URL: "https://example.com/search?q=1", Params: []string{"q"}},
	}}
	_, skip := BuildFuzzableURLs(inv, paramsTestScope(), false, t.TempDir())
	if !strings.Contains(skip, "--payloads") {
		t.Fatalf("skip = %q, want a payload-gate reason", skip)
	}
}

func TestBuildFuzzableURLsMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", URL: "https://example.com/search?q=1", Params: []string{"q"}},
	}}
	_, skip := BuildFuzzableURLs(inv, paramsTestScope(), true, t.TempDir())
	if !strings.Contains(skip, "not installed") {
		t.Fatalf("skip = %q, want missing-binary", skip)
	}
}

func TestBuildFuzzableURLsNoParams(t *testing.T) {
	neutraliseToolsEnv(t)
	_, skip := BuildFuzzableURLs(discovery.Inventory{}, paramsTestScope(), true, t.TempDir())
	if !strings.Contains(skip, "no param-bearing URLs") {
		t.Fatalf("skip = %q", skip)
	}
}

func TestRunQSReplaceLiveLocal(t *testing.T) {
	if _, _, ok := tools.Resolve("qsreplace"); !ok {
		t.Skip("qsreplace not installed")
	}
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{
		{Method: "GET", URL: "https://example.com/search?q=1&lang=en", Params: []string{"q", "lang"}},
		{Method: "GET", URL: "https://example.com/search?q=2&lang=fr", Params: []string{"q", "lang"}},
	}}
	outDir := t.TempDir()
	sum, skip := BuildFuzzableURLs(inv, paramsTestScope(), true, outDir)
	if skip != "" {
		t.Fatalf("skip = %q", skip)
	}
	if !sum.Ran || sum.InputURLs != 2 || sum.OutputURLs != 1 {
		t.Fatalf("summary = %+v (want 2 inputs deduped to 1 fuzzable URL)", sum)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "endpoints-fuzzable.txt"))
	if err != nil {
		t.Fatalf("endpoints-fuzzable.txt not written: %v", err)
	}
	line := strings.TrimSpace(string(data))
	if !strings.Contains(line, "q=1[PAYLOAD]") || !strings.Contains(line, "lang=en[PAYLOAD]") {
		t.Fatalf("fuzzable URL = %q (want original values kept with [PAYLOAD] appended)", line)
	}
}

const kxssSample = "param q is reflected and allows \" on https://example.com/search?q=1\n" +
	"param q is reflected and allows ' on https://example.com/search?q=1\n" +
	"param q is reflected and allows < on https://example.com/search?q=1\n" +
	"param page is reflected and allows > on https://example.com/list?page=2\n" +
	"some progress line that is not a hit\n" +
	"param q is reflected and allows \" on https://example.com/search?q=1\n"

func TestParseKXSS(t *testing.T) {
	hits := parseKXSS([]byte(kxssSample))
	if len(hits) != 4 {
		t.Fatalf("got %d hits, want 4 (dup dropped, junk dropped)", len(hits))
	}
	if hits[0].Param != "q" || hits[0].Char != `"` || hits[0].URL != "https://example.com/search?q=1" {
		t.Fatalf("hits[0] = %+v", hits[0])
	}
	if hits[3].Param != "page" || hits[3].Char != ">" {
		t.Fatalf("hits[3] = %+v", hits[3])
	}
}

func TestParseKXSSEmpty(t *testing.T) {
	if got := parseKXSS([]byte("")); len(got) != 0 {
		t.Fatalf("empty input parsed %v", got)
	}
}

func TestKXSSTargetFromCandidateQuery(t *testing.T) {
	cd := core.Candidate{Module: "h16_payload", URL: "https://example.com/search?q=[PAYLOAD]",
		Proof: "magic:xss sha256:abc param=q kind=query scenario=reflect"}
	u, param, why := kxssTargetFromCandidate(cd)
	if why != "" {
		t.Fatalf("why = %q", why)
	}
	if u != "https://example.com/search?q=1" || param != "q" {
		t.Fatalf("target = %q param = %q", u, param)
	}
}

func TestKXSSTargetFromCandidateSkips(t *testing.T) {
	cases := []struct {
		name string
		cd   core.Candidate
		want string
	}{
		{"post point", core.Candidate{Module: "h16_payload", URL: "https://example.com/login",
			Proof: "magic:xss sha256:abc param=user kind=post-form scenario=stored"}, "post-form"},
		{"dom point", core.Candidate{Module: "h16_payload", URL: "https://example.com/app",
			Proof: "magic:xss sha256:abc param=x kind=dom scenario=dom"}, "dom"},
		{"no placeholder", core.Candidate{Module: "h16_payload", URL: "https://example.com/search?q=1",
			Proof: "magic:xss sha256:abc param=q kind=query scenario=reflect"}, "no [PAYLOAD]"},
		{"no tokens", core.Candidate{Module: "h16_payload", URL: "https://example.com/search?q=[PAYLOAD]",
			Proof: "no tokens here"}, "no param/kind"},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			_, _, why := kxssTargetFromCandidate(tc.cd)
			if why == "" || !strings.Contains(why, tc.want) {
				t.Fatalf("why = %q, want it to contain %q", why, tc.want)
			}
		})
	}
}

func TestConfirmXSSWithKXSSNeedsPayloads(t *testing.T) {
	cands := []core.Candidate{{ID: "EV-XSS-001", Module: "h16_payload",
		URL: "https://example.com/search?q=[PAYLOAD]", Proof: "param=q kind=query", Confidence: "Medium"}}
	got, skip := ConfirmXSSWithKXSS(cands, false)
	if !strings.Contains(skip, "--payloads") {
		t.Fatalf("skip = %q, want a payload-gate reason", skip)
	}
	if strings.Contains(got[0].Proof, "kxss:") {
		t.Fatalf("payload-gated run annotated the proof: %q", got[0].Proof)
	}
}

func TestConfirmXSSWithKXSSNoCandidates(t *testing.T) {
	_, skip := ConfirmXSSWithKXSS(nil, true)
	if !strings.Contains(skip, "no h16_payload candidates") {
		t.Fatalf("skip = %q", skip)
	}
}

func TestConfirmXSSWithKXSSSkips(t *testing.T) {
	neutraliseToolsEnv(t)
	cands := []core.Candidate{{ID: "EV-XSS-001", Module: "h16_payload",
		URL: "https://example.com/login", Proof: "param=user kind=post-form", Confidence: "Medium"}}
	_, skip := ConfirmXSSWithKXSS(cands, true)
	if !strings.Contains(skip, "post-form") {
		t.Fatalf("skip = %q, want the post-form skip reason", skip)
	}
}

func TestConfirmXSSWithKXSSMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	cands := []core.Candidate{{ID: "EV-XSS-001", Module: "h16_payload",
		URL: "https://example.com/search?q=[PAYLOAD]", Proof: "param=q kind=query", Confidence: "Medium"}}
	got, skip := ConfirmXSSWithKXSS(cands, true)
	if !strings.Contains(skip, "not installed") {
		t.Fatalf("skip = %q, want missing-binary", skip)
	}
	if strings.Contains(got[0].Proof, "kxss:") {
		t.Fatalf("missing-binary run annotated the proof: %q", got[0].Proof)
	}
}

func TestConfirmXSSWithKXSSLiveLocal(t *testing.T) {
	if _, _, ok := tools.Resolve("kxss"); !ok {
		t.Skip("kxss not installed")
	}
	// An echo server: every query value is reflected raw into
	// an HTML body, so kxss must report all four characters.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/html")
		fmt.Fprintf(w, "<html><body>q=%s</body></html>", r.URL.Query().Get("q"))
	}))
	defer srv.Close()
	cands := []core.Candidate{{ID: "EV-XSS-001", Module: "h16_payload",
		URL:        srv.URL + "/search?q=[PAYLOAD]",
		Proof:      "magic:xss sha256:abc param=q kind=query scenario=reflect",
		Confidence: "Medium"}}
	got, skip := ConfirmXSSWithKXSS(cands, true)
	if skip != "" {
		t.Fatalf("skip = %q", skip)
	}
	if !strings.Contains(got[0].Proof, "kxss: reflected") {
		t.Fatalf("proof = %q, want a kxss reflection annotation", got[0].Proof)
	}
	// Xss lane: kxss is reflection-only, confidence must not rise.
	if got[0].Confidence != "Medium" {
		t.Fatalf("confidence = %q, want Medium unchanged after kxss reflection", got[0].Confidence)
	}
	for _, ch := range []string{`"`, `'`, "<", ">"} {
		if !strings.Contains(got[0].Proof, ch) {
			t.Fatalf("proof = %q, want char %q listed", got[0].Proof, ch)
		}
	}
}
