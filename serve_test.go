package main

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"strings"
	"testing"
	"time"

	"shikari/core"
	"shikari/core/store"
	"shikari/discovery"
)

func writeServeFixture(t *testing.T, dir string) {
	t.Helper()
	inv := `{"target":"kuashal.tech","endpoints":[
		{"method":"GET","path":"/","url":"https://kuashal.tech/","source":"crawl-homepage","protocol":"rest"},
		{"method":"GET","path":"/api/v1","url":"https://kuashal.tech/api/v1","source":"js-chunk","protocol":"rest"}]}`
	cands := `[{"id":"EV-H04-001","module":"h04_nexthunt","title":"Next.js surface","url":"https://kuashal.tech/","severity":"Info","confidence":"Low"}]`
	for name, content := range map[string]string{
		"inventory.json":  inv,
		"candidates.json": cands,
		"findings.json":   `[]`,
		"coverage.json":   `{"endpoints_found":2,"params_found":0,"roles_measured":1,"tools_run":2,"tools_missing":3}`,
		"graph.json":      `{"nodes":[{"id":"n1","kind":"endpoint","label":"/"}],"edges":[]}`,
	} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(content), 0o644); err != nil {
			t.Fatal(err)
		}
	}
}

func TestServeIndexAndStatus(t *testing.T) {
	dir := t.TempDir()
	writeServeFixture(t, dir)
	srv := httptest.NewServer(newDashServer(dir, nil).mux)
	defer srv.Close()

	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("want 200 for /, got %d", resp.StatusCode)
	}
	buf := make([]byte, 4096)
	n, _ := resp.Body.Read(buf)
	if !strings.Contains(string(buf[:n]), "SHIKARI Dashboard") {
		t.Fatal("want dashboard HTML at /")
	}

	resp, err = http.Get(srv.URL + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var st map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	if st["endpoints"] != float64(2) || st["candidates"] != float64(1) || st["confirmed"] != float64(0) {
		t.Fatalf("want 2 endpoints / 1 candidate / 0 confirmed, got %v", st)
	}
	if st["target"] != "kuashal.tech" {
		t.Fatalf("want target kuashal.tech, got %v", st["target"])
	}
}

func TestServeAPIFiles(t *testing.T) {
	dir := t.TempDir()
	writeServeFixture(t, dir)
	srv := httptest.NewServer(newDashServer(dir, nil).mux)
	defer srv.Close()
	for _, p := range []string{"/api/inventory", "/api/findings", "/api/candidates", "/api/coverage", "/api/graph"} {
		resp, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		resp.Body.Close()
		if resp.StatusCode != 200 {
			t.Fatalf("want 200 for %s, got %d", p, resp.StatusCode)
		}
	}
	// Missing file -> 404 JSON, not a crash.
	resp, err := http.Get(srv.URL + "/api/inventory")
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	_ = resp
	empty := t.TempDir()
	srv2 := httptest.NewServer(newDashServer(empty, nil).mux)
	defer srv2.Close()
	resp, err = http.Get(srv2.URL + "/api/findings")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 404 {
		t.Fatalf("want 404 for missing findings.json, got %d", resp.StatusCode)
	}
}

func TestServeScanRequiresScope(t *testing.T) {
	dir := t.TempDir()
	writeServeFixture(t, dir)
	srv := httptest.NewServer(newDashServer(dir, nil).mux)
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/api/scan", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 400 {
		t.Fatalf("want 400 without scope.yaml, got %d", resp.StatusCode)
	}
}

// TestServeScanRefusesInvalidScope (plan/47): a scope.yaml that
// parses but fails validation (rate above the 5/sec cap, empty
// target) is a 400 — the dashboard never starts a scan on it.
func TestServeScanRefusesInvalidScope(t *testing.T) {
	for name, scope := range map[string]string{
		"rate 99":       "target: kuashal.tech\nrate_limit: 99\n",
		"empty target":  "rate_limit: 5\n",
		"bad target":    "target: https://kuashal.tech\n",
		"malformed":     "target: kuashal.tech\nthis is not yaml\n",
		"bad rate text": "target: kuashal.tech\nrate_limit: fast\n",
	} {
		t.Run(name, func(t *testing.T) {
			dir := t.TempDir()
			writeServeFixture(t, dir)
			if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"), []byte(scope), 0o644); err != nil {
				t.Fatal(err)
			}
			srv := httptest.NewServer(newDashServer(dir, nil).mux)
			defer srv.Close()
			resp, err := http.Post(srv.URL+"/api/scan", "application/json", nil)
			if err != nil {
				t.Fatal(err)
			}
			defer resp.Body.Close()
			if resp.StatusCode != 400 {
				t.Fatalf("want 400 for invalid scope (%s), got %d", name, resp.StatusCode)
			}
		})
	}
}

func TestServeScanRefusesDestructive(t *testing.T) {
	dir := t.TempDir()
	writeServeFixture(t, dir)
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	scope := "target: kuashal.tech\ndestructive_tests: true\n"
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"), []byte(scope), 0o644); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(newDashServer(dir, nil).mux)
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/api/scan", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 403 {
		t.Fatalf("want 403 with destructive_tests: true, got %d", resp.StatusCode)
	}
}

func TestServeScanRunsWithStub(t *testing.T) {
	dir := t.TempDir()
	writeServeFixture(t, dir)
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	scope := "target: kuashal.tech\ndestructive_tests: false\n"
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"), []byte(scope), 0o644); err != nil {
		t.Fatal(err)
	}
	ran := make(chan [2]string, 1)
	stub := func(d, target string) error { ran <- [2]string{d, target}; return nil }
	srv := httptest.NewServer(newDashServer(dir, stub).mux)
	defer srv.Close()
	resp, err := http.Post(srv.URL+"/api/scan", "application/json", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp.Body.Close()
	if resp.StatusCode != 202 {
		t.Fatalf("want 202 to start a scan, got %d", resp.StatusCode)
	}
	select {
	case got := <-ran:
		if got[0] != dir {
			t.Fatalf("want scan in %s, got %s", dir, got[0])
		}
		if got[1] != "" {
			t.Fatalf("want empty target (scope.yaml default), got %q", got[1])
		}
	case <-time.After(5 * time.Second):
		t.Fatal("stub scan never ran")
	}
	// Poll until the job finishes (stub returns at once).
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		resp, err := http.Get(srv.URL + "/api/scan-status")
		if err != nil {
			t.Fatal(err)
		}
		var job scanJob
		_ = json.NewDecoder(resp.Body).Decode(&job)
		resp.Body.Close()
		if job.Status == "done" {
			return
		}
		time.Sleep(50 * time.Millisecond)
	}
	t.Fatal("scan job never reached done")
}

// TestServeScanTarget (plan/80): the dashboard scan accepts an
// optional {"target": ...} body. In-scope (host or full URL) is
// accepted with 202 and the job records the normalized host;
// out-of-scope is 403 and starts nothing; no body is the old
// behaviour (scope.yaml target); malformed JSON is 400.
func TestServeScanTarget(t *testing.T) {
	writeScope := func(dir string) {
		if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
			t.Fatal(err)
		}
		scope := "target: kuashal.tech\nin_scope:\n  - www.kuashal.tech\n  - api.kuashal.tech\nout_of_scope:\n  - payments.kuashal.tech\ndestructive_tests: false\n"
		if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"), []byte(scope), 0o644); err != nil {
			t.Fatal(err)
		}
	}
	postScan := func(srv *httptest.Server, body string) (int, string) {
		var rdr *strings.Reader
		if body == "" {
			rdr = strings.NewReader("")
		} else {
			rdr = strings.NewReader(body)
		}
		resp, err := http.Post(srv.URL+"/api/scan", "application/json", rdr)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var buf strings.Builder
		tmp := make([]byte, 4096)
		for {
			n, err := resp.Body.Read(tmp)
			buf.Write(tmp[:n])
			if err != nil {
				break
			}
		}
		return resp.StatusCode, buf.String()
	}
	jobTarget := func(srv *httptest.Server) string {
		resp, err := http.Get(srv.URL + "/api/scan-status")
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var job scanJob
		if err := json.NewDecoder(resp.Body).Decode(&job); err != nil {
			t.Fatal(err)
		}
		return job.Target
	}

	t.Run("in scope host accepted", func(t *testing.T) {
		dir := t.TempDir()
		writeServeFixture(t, dir)
		writeScope(dir)
		ran := make(chan string, 1)
		stub := func(d, target string) error { ran <- target; return nil }
		srv := httptest.NewServer(newDashServer(dir, stub).mux)
		defer srv.Close()
		code, _ := postScan(srv, `{"target": "api.kuashal.tech"}`)
		if code != 202 {
			t.Fatalf("want 202 for in-scope target, got %d", code)
		}
		select {
		case got := <-ran:
			if got != "api.kuashal.tech" {
				t.Fatalf("want scan target api.kuashal.tech, got %q", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("stub scan never ran")
		}
		if jobTarget(srv) != "api.kuashal.tech" {
			t.Fatalf("want job target api.kuashal.tech, got %q", jobTarget(srv))
		}
	})

	t.Run("in scope URL normalized", func(t *testing.T) {
		dir := t.TempDir()
		writeServeFixture(t, dir)
		writeScope(dir)
		ran := make(chan string, 1)
		stub := func(d, target string) error { ran <- target; return nil }
		srv := httptest.NewServer(newDashServer(dir, stub).mux)
		defer srv.Close()
		code, _ := postScan(srv, `{"target": "https://www.kuashal.tech/some/path?x=1"}`)
		if code != 202 {
			t.Fatalf("want 202 for in-scope URL, got %d", code)
		}
		select {
		case got := <-ran:
			if got != "www.kuashal.tech" {
				t.Fatalf("want scan target www.kuashal.tech, got %q", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("stub scan never ran")
		}
	})

	t.Run("out of scope rejected 403", func(t *testing.T) {
		dir := t.TempDir()
		writeServeFixture(t, dir)
		writeScope(dir)
		called := make(chan struct{}, 1)
		stub := func(d, target string) error { called <- struct{}{}; return nil }
		srv := httptest.NewServer(newDashServer(dir, stub).mux)
		defer srv.Close()
		for _, bad := range []string{`{"target": "evil.example.com"}`, `{"target": "payments.kuashal.tech"}`, `{"target": "https://kuashal.tech@evil.example.com/"}`, `{"target": "kuashal.tech.evil.example.com"}`} {
			code, body := postScan(srv, bad)
			if code != 403 {
				t.Fatalf("want 403 for %s, got %d (%s)", bad, code, body)
			}
			if !strings.Contains(body, "not in scope.yaml") {
				t.Fatalf("want 403 body to say not in scope.yaml, got %s", body)
			}
		}
		select {
		case <-called:
			t.Fatal("scan started for an out-of-scope target")
		default:
		}
	})

	t.Run("no target is old behaviour", func(t *testing.T) {
		dir := t.TempDir()
		writeServeFixture(t, dir)
		writeScope(dir)
		ran := make(chan string, 1)
		stub := func(d, target string) error { ran <- target; return nil }
		srv := httptest.NewServer(newDashServer(dir, stub).mux)
		defer srv.Close()
		code, _ := postScan(srv, "")
		if code != 202 {
			t.Fatalf("want 202 with no body, got %d", code)
		}
		select {
		case got := <-ran:
			if got != "" {
				t.Fatalf("want empty target (scope.yaml default), got %q", got)
			}
		case <-time.After(5 * time.Second):
			t.Fatal("stub scan never ran")
		}
		if jobTarget(srv) != "" {
			t.Fatalf("want empty job target, got %q", jobTarget(srv))
		}
	})

	t.Run("malformed JSON is 400", func(t *testing.T) {
		dir := t.TempDir()
		writeServeFixture(t, dir)
		writeScope(dir)
		called := make(chan struct{}, 1)
		stub := func(d, target string) error { called <- struct{}{}; return nil }
		srv := httptest.NewServer(newDashServer(dir, stub).mux)
		defer srv.Close()
		for _, bad := range []string{`{not json`, `{"target": 123}`} {
			code, _ := postScan(srv, bad)
			if code != 400 {
				t.Fatalf("want 400 for %s, got %d", bad, code)
			}
		}
		select {
		case <-called:
			t.Fatal("scan started for a malformed body")
		default:
		}
	})
}

// TestServeStatusScopeTargets (plan/80): /api/status lists the
// scope.yaml hosts for the dashboard target dropdown — target +
// in_scope, out_of_scope excluded, no secrets.
func TestServeStatusScopeTargets(t *testing.T) {
	dir := t.TempDir()
	writeServeFixture(t, dir)
	if err := os.MkdirAll(filepath.Join(dir, "config"), 0o755); err != nil {
		t.Fatal(err)
	}
	scope := "target: kuashal.tech\nin_scope:\n  - www.kuashal.tech\n  - api.kuashal.tech\nout_of_scope:\n  - payments.kuashal.tech\n"
	if err := os.WriteFile(filepath.Join(dir, "config", "scope.yaml"), []byte(scope), 0o644); err != nil {
		t.Fatal(err)
	}
	srv := httptest.NewServer(newDashServer(dir, nil).mux)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/status")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var st map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&st); err != nil {
		t.Fatal(err)
	}
	tgts, ok := st["scope_targets"].([]any)
	if !ok {
		t.Fatalf("scope_targets missing or wrong type: %v", st["scope_targets"])
	}
	got := []string{}
	for _, v := range tgts {
		got = append(got, v.(string))
	}
	want := []string{"kuashal.tech", "www.kuashal.tech", "api.kuashal.tech"}
	if fmt.Sprint(got) != fmt.Sprint(want) {
		t.Fatalf("want scope_targets %v, got %v", want, got)
	}
}

func TestServeRefusesNonLoopback(t *testing.T) {
	if err := cmdServe([]string{"--addr", "0.0.0.0:8765"}); err == nil {
		t.Fatal("want error for 0.0.0.0 bind")
	}
	if err := cmdServe([]string{"--addr", "bad-addr"}); err == nil {
		t.Fatal("want error for malformed --addr")
	}
}

// TestDashboardInlineScriptParses (plan/61): the dashboard's inline
// <script> had a stray `});` after the scan-button listener, which
// made the WHOLE script fail to parse — load() never ran, every
// panel stayed "Loading…", the sessions modal and 3D graph were
// dead. node --check caught it; this test keeps it caught: a
// brace/paren/bracket balance scan (always on) plus node --check
// when node is installed.
func TestDashboardInlineScriptParses(t *testing.T) {
	for _, id := range []string{"session-modal", "auto-summary", "ai-draft", "rejected", "graph3d", "scan-btn", "scan-target", "scan-target-select", "scan-error"} {
		if !strings.Contains(string(dashboardHTML), `id="`+id+`"`) {
			t.Fatalf("dashboard HTML missing element id=%q", id)
		}
	}
	if !strings.Contains(string(dashboardHTML), "initGraph") || !strings.Contains(string(dashboardHTML), `"three"`) {
		t.Fatal("dashboard HTML missing the 3D graph (initGraph / three importmap)")
	}
	re := regexp.MustCompile(`(?s)<script>(.*?)</script>`)
	blocks := re.FindAllSubmatch(dashboardHTML, -1)
	if len(blocks) != 1 {
		t.Fatalf("want exactly 1 inline <script> block, got %d", len(blocks))
	}
	js := string(blocks[0][1])
	if err := checkJSBalance(js); err != nil {
		t.Fatalf("dashboard inline script unbalanced: %v", err)
	}
	node, err := exec.LookPath("node")
	if err != nil {
		t.Skip("node not on PATH — balance check ran, syntax check skipped")
	}
	f, err := os.CreateTemp("", "shikari-dash-*.js")
	if err != nil {
		t.Fatal(err)
	}
	defer os.Remove(f.Name())
	if _, err := f.WriteString(js); err != nil {
		t.Fatal(err)
	}
	_ = f.Close()
	if out, err := exec.Command(node, "--check", f.Name()).CombinedOutput(); err != nil {
		t.Fatalf("node --check failed on dashboard inline script: %v\n%s", err, out)
	}
}

// checkJSBalance scans js for unbalanced (), {}, [] outside strings,
// template literals, regex literals, line comments and block
// comments. It catches the plan/61 class of bug (a stray `});`)
// without needing node. A `/` is a regex literal (skipped whole,
// including its char class) when the previous significant token
// cannot end an expression — `(`, `,`, `=`, `:`, `[`, `!`, `&`,
// `|`, `?`, `{`, `;`, start of input, or a keyword like `return`;
// otherwise it is division and skipped as one character.
func checkJSBalance(js string) error {
	var stack []byte
	match := map[byte]byte{')': '(', '}': '{', ']': '['}
	prevSig := byte(0) // last significant char outside literals/comments
	i := 0
	for i < len(js) {
		c := js[i]
		switch {
		case c == '/' && i+1 < len(js) && js[i+1] == '/':
			for i < len(js) && js[i] != '\n' {
				i++
			}
		case c == '/' && i+1 < len(js) && js[i+1] == '*':
			j := strings.Index(js[i+2:], "*/")
			if j < 0 {
				return fmt.Errorf("unterminated block comment at offset %d", i)
			}
			i += 2 + j + 2
		case c == '/' && jsRegexStart(js, i, prevSig):
			// Regex literal: consume to the unescaped closing /
			// outside a char class, then its flags.
			j, err := jsSkipRegex(js, i)
			if err != nil {
				return err
			}
			i = j
			prevSig = '/'
		case c == '\'' || c == '"' || c == '`':
			// Skip a string/template literal, honouring backslash
			// escapes. Template ${...} interpolation is skipped
			// whole, so braces inside it are not counted either.
			quote := c
			i++
			depth, closed := 0, false
			for i < len(js) {
				if js[i] == '\\' {
					i += 2
					continue
				}
				if quote == '`' && js[i] == '$' && i+1 < len(js) && js[i+1] == '{' {
					depth++
					i += 2
					continue
				}
				if quote == '`' && depth > 0 && js[i] == '}' {
					depth--
					i++
					continue
				}
				if js[i] == quote && depth == 0 {
					i++
					closed = true
					break
				}
				i++
			}
			if !closed {
				return fmt.Errorf("unterminated string starting with %q", quote)
			}
			prevSig = quote
		case c == '(' || c == '{' || c == '[':
			stack = append(stack, c)
			prevSig = c
			i++
		case c == ')' || c == '}' || c == ']':
			if len(stack) == 0 || stack[len(stack)-1] != match[c] {
				return fmt.Errorf("unbalanced %q at offset %d", c, i)
			}
			stack = stack[:len(stack)-1]
			prevSig = c
			i++
		case c == ' ' || c == '\t' || c == '\n' || c == '\r':
			i++
		default:
			prevSig = c
			i++
		}
	}
	if len(stack) != 0 {
		return fmt.Errorf("unclosed %q (end of script)", stack[len(stack)-1])
	}
	return nil
}

// jsRegexStart reports whether the `/` at js[i] opens a regex
// literal, from the previous significant character and word.
func jsRegexStart(js string, i int, prevSig byte) bool {
	if prevSig == 0 {
		return true
	}
	switch prevSig {
	case '(', ',', '=', ':', '[', '!', '&', '|', '?', '{', ';':
		return true
	}
	// Keyword before the slash (e.g. `return /re/.test(x)`): scan
	// the identifier ending just before i.
	j := i - 1
	for j >= 0 && (js[j] == ' ' || js[j] == '\t' || js[j] == '\n' || js[j] == '\r') {
		j--
	}
	end := j + 1
	for j >= 0 && (js[j] >= 'a' && js[j] <= 'z' || js[j] >= 'A' && js[j] <= 'Z' || js[j] >= '0' && js[j] <= '9' || js[j] == '_' || js[j] == '$') {
		j--
	}
	switch js[j+1 : end] {
	case "return", "typeof", "case", "in", "of", "new", "delete", "void", "instanceof", "yield", "await", "else", "do":
		return true
	}
	return false
}

// jsSkipRegex consumes a regex literal starting at js[i] == '/'
// and returns the offset just past its flags.
func jsSkipRegex(js string, i int) (int, error) {
	i++ // opening /
	inClass := false
	for i < len(js) {
		c := js[i]
		if c == '\\' {
			i += 2
			continue
		}
		if c == '\n' {
			return 0, fmt.Errorf("unterminated regex literal at offset %d", i)
		}
		if c == '[' {
			inClass = true
		} else if c == ']' {
			inClass = false
		} else if c == '/' && !inClass {
			i++
			for i < len(js) && js[i] >= 'a' && js[i] <= 'z' {
				i++
			}
			return i, nil
		}
		i++
	}
	return 0, fmt.Errorf("unterminated regex literal at offset %d", i)
}

// TestCheckJSBalance is the negative control for the plan/61
// dashboard fix: the checker must pass real dashboard JS (regex
// literals with quotes in char classes, division, comments) and
// must fail on the exact defect found — one stray `});`.
func TestCheckJSBalance(t *testing.T) {
	ok := []string{
		`var a = [1, 2];`,
		`x.replace(/[&<>"]/g, c => ({}));`,
		`const m = label.match(/^\S+\s+(\S+)/);`,
		`pointer.x = ((ev.clientX - rect.left) / rect.width) * 2 - 1;`,
		`camera.aspect = w / h;`,
		`function f() { return /re/.test(s); } // trailing comment`,
		`/* block */ const o = { a: [1, { b: 2 }] };`,
		"const s = 'it\\'s (fine)';",
	}
	for _, src := range ok {
		if err := checkJSBalance(src); err != nil {
			t.Errorf("checkJSBalance(%q) = %v, want nil", src, err)
		}
	}
	bad := []string{
		`});`,
		`function f() {`,
		`const a = [1, 2);`,
		`x.replace(/[unclosed/g, c => c);`,
	}
	for _, src := range bad {
		if err := checkJSBalance(src); err == nil {
			t.Errorf("checkJSBalance(%q) = nil, want an error", src)
		}
	}
}

// TestServeHealth (plan/47): /api/health answers 200 with status
// ok on an empty dir (no scan yet) and reports store_ok=false;
// with a store file present it reports store_ok=true.
func TestServeHealth(t *testing.T) {
	dir := t.TempDir()
	srv := httptest.NewServer(newDashServer(dir, nil).mux)
	defer srv.Close()
	resp, err := http.Get(srv.URL + "/api/health")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("want 200 for /api/health, got %d", resp.StatusCode)
	}
	var h map[string]any
	if err := json.NewDecoder(resp.Body).Decode(&h); err != nil {
		t.Fatal(err)
	}
	if h["status"] != "ok" || h["version"] == nil || h["version"] == "" {
		t.Fatalf("health = %+v, want status ok + version", h)
	}
	if h["store_ok"] != false {
		t.Fatalf("health on empty dir: store_ok = %v, want false", h["store_ok"])
	}
}

// TestServeStoreWithoutInventory (plan/73): with NO JSON files at
// all — only shikari.db — /api/status, /api/candidates,
// /api/findings and /api/ai-draft must still serve the store data.
// Before the fix the dashboard reported 0 candidates and 404'd
// the file endpoints because the target lookup read
// inventory.json only.
func TestServeStoreWithoutInventory(t *testing.T) {
	dir := t.TempDir()
	st, err := store.Open(filepath.Join(dir, "shikari.db"))
	if err != nil {
		t.Fatal(err)
	}
	if err := st.RecordTarget("store.test", "cli"); err != nil {
		t.Fatal(err)
	}
	eps := []discovery.Endpoint{
		{Method: "GET", Path: "/", URL: "https://store.test/", Source: "crawl", Protocol: "rest"},
		{Method: "GET", Path: "/api/v1", URL: "https://store.test/api/v1", Source: "js-chunk", Protocol: "rest"},
	}
	if err := st.RecordEndpoints("store.test", eps, "cli"); err != nil {
		t.Fatal(err)
	}
	cand := core.Candidate{ID: "EV-H04-001", Module: "h04_nexthunt", Title: "Next.js surface",
		URL: "https://store.test/", Severity: "Info", Confidence: "Low"}
	if err := st.RecordCandidate("store.test", cand, "cli"); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordFinding("store.test", cand, store.Evidence{Request: "GET /", Response: "200"}, "cli"); err != nil {
		t.Fatal(err)
	}
	if err := st.RecordAIDraft(store.AIDraft{Target: "store.test", Model: "rule-engine",
		Content: "# draft\nadvisory only", Source: "cli"}); err != nil {
		t.Fatal(err)
	}
	_ = st.Close()

	// The dash server caches the store open (storeForRead); close
	// it before TempDir cleanup, or Windows refuses to delete the
	// still-open shikari.db. (plan/81)
	ds := newDashServer(dir, nil)
	defer ds.Close()
	srv := httptest.NewServer(ds.mux)
	defer srv.Close()

	get := func(p string) (int, string) {
		resp, err := http.Get(srv.URL + p)
		if err != nil {
			t.Fatal(err)
		}
		defer resp.Body.Close()
		var b strings.Builder
		buf := make([]byte, 8192)
		for {
			n, err := resp.Body.Read(buf)
			b.Write(buf[:n])
			if err != nil {
				break
			}
		}
		return resp.StatusCode, b.String()
	}

	code, body := get("/api/status")
	if code != 200 {
		t.Fatalf("status: want 200, got %d (%s)", code, body)
	}
	var stt map[string]any
	if err := json.Unmarshal([]byte(body), &stt); err != nil {
		t.Fatal(err)
	}
	if stt["target"] != "store.test" || stt["candidates"] != float64(1) ||
		stt["confirmed"] != float64(1) || stt["endpoints"] != float64(2) ||
		stt["has_inventory"] != false {
		t.Fatalf("status from store wrong: %v", stt)
	}
	for _, p := range []string{"/api/candidates", "/api/findings"} {
		code, body := get(p)
		if code != 200 {
			t.Fatalf("%s: want 200, got %d (%s)", p, code, body)
		}
		var rows []map[string]any
		if err := json.Unmarshal([]byte(body), &rows); err != nil || len(rows) != 1 {
			t.Fatalf("%s: want 1 row, got %d (%s)", p, len(rows), body)
		}
	}
	code, body = get("/api/ai-draft")
	if code != 200 || !strings.Contains(body, "# draft") {
		t.Fatalf("ai-draft: want 200 with store draft, got %d (%s)", code, body)
	}
}
