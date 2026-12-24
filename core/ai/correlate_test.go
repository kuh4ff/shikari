package ai

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func testState() *TargetState {
	return &TargetState{
		Target:  "example.test",
		BaseURL: "https://example.test",
		Subdomains: []string{"www.example.test", "api.example.test",
			"old.example.test", "s3-backup.example.test"},
		LiveHosts: []string{"https://www.example.test", "https://api.example.test"},
		Endpoints: []string{"https://www.example.test/", "https://www.example.test/login",
			"https://api.example.test/api/v1/users", "https://api.example.test/graphql",
			"https://www.example.test/.git/HEAD"},
		Fingerprint: map[string]string{"tech": "WordPress 5.8"},
		Headers:     map[string]string{"https://www.example.test": "Server: Apache/2.4.41"},
		JSChunks:    []string{"https://www.example.test/app.js"},
		Ports: []PortRef{
			{Host: "www.example.test", Port: 443, Service: "https", Source: "naabu"},
			{Host: "www.example.test", Port: 3306, Service: "mysql", Source: "nmap"},
		},
	}
}

// TestCorrelateWorkedExample (plan/65): the worked example from the
// plan — old WordPress + exposed .git + login page + S3-looking host
// + JS chunk + API surface — must fire R1, R2, R3, R4, R5, R9 in
// priority order, each with artifact evidence.
func TestCorrelateWorkedExample(t *testing.T) {
	decisions := Correlate(testState())
	byID := map[string]Decision{}
	for _, d := range decisions {
		byID[d.RuleID] = d
		if d.Source != "rule-engine" {
			t.Errorf("%s: source = %q, want rule-engine", d.RuleID, d.Source)
		}
		if !d.Advisory {
			t.Errorf("%s: Advisory must be true — AI proposes, never executes", d.RuleID)
		}
		if len(d.Evidence) == 0 {
			t.Errorf("%s: no evidence", d.RuleID)
		}
	}
	for _, want := range []string{"R1-wordpress", "R2-exposed-git", "R3-s3-looking-host",
		"R4-js-secrets", "R5-login-page", "R9-api-surface", "R10-graphql", "R8-nonweb-ports"} {
		if _, ok := byID[want]; !ok {
			t.Errorf("missing decision %s (got %v)", want, keysOf(byID))
		}
	}
	if len(decisions) == 0 || decisions[0].Priority != 1 {
		t.Errorf("first decision should be priority 1, got %+v", decisions)
	}
	// R3 must name the S3-looking host in its evidence.
	if d, ok := byID["R3-s3-looking-host"]; ok {
		joined := strings.Join(d.Evidence, " ")
		if !strings.Contains(joined, "s3-backup") {
			t.Errorf("R3 evidence should name the S3 host, got %v", d.Evidence)
		}
	}
	// R8 must NOT fire on assumed ports (empty Source) — only
	// scanned rows count as evidence.
	st := testState()
	st.Ports = []PortRef{{Host: "x", Port: 3306, Service: "mysql", Source: ""}}
	for _, d := range Correlate(st) {
		if d.RuleID == "R8-nonweb-ports" {
			t.Errorf("R8 fired on an assumed (unscanned) port row")
		}
	}
}

func keysOf(m map[string]Decision) []string {
	var out []string
	for k := range m {
		out = append(out, k)
	}
	return out
}

// TestCorrelateEmptyState: no signal is an answer, not an error.
func TestCorrelateEmptyState(t *testing.T) {
	st := &TargetState{Target: "empty.test", LiveHosts: []string{"https://empty.test"},
		Endpoints: []string{"https://empty.test/"}}
	if got := Correlate(st); len(got) != 0 {
		t.Errorf("empty state: got %d decisions, want 0", len(got))
	}
	// No live hosts + no endpoints: R11 must not fire either (there
	// is nothing to widen from — the pipeline itself failed first).
	st2 := &TargetState{Target: "dead.test"}
	if got := Correlate(st2); len(got) != 0 {
		t.Errorf("dead state: got %d decisions, want 0", len(got))
	}
}

// TestCorrelateNoEndpoints: live hosts but zero endpoints fires R11
// (widen discovery) and nothing else that needs endpoints.
func TestCorrelateNoEndpoints(t *testing.T) {
	st := &TargetState{Target: "thin.test", LiveHosts: []string{"https://thin.test"}}
	decisions := Correlate(st)
	if len(decisions) != 1 || decisions[0].RuleID != "R11-no-endpoints" {
		t.Errorf("want exactly R11, got %+v", decisions)
	}
}

// TestLoadTargetStateFallback: a dir with only the individual
// artifacts (no state.json) still correlates.
func TestLoadTargetStateFallback(t *testing.T) {
	dir := t.TempDir()
	os.WriteFile(filepath.Join(dir, "subdomains.txt"), []byte("a.example.test\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "live-hosts.txt"), []byte("https://a.example.test\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "endpoints.txt"), []byte("https://a.example.test/.git/HEAD\n"), 0o644)
	os.WriteFile(filepath.Join(dir, "js-inventory.json"), []byte(`{"js_chunks":["https://a.example.test/app.js"],"count":1}`), 0o644)
	st, err := LoadTargetState(dir)
	if err != nil {
		t.Fatalf("LoadTargetState: %v", err)
	}
	found := false
	for _, d := range Correlate(st) {
		if d.RuleID == "R2-exposed-git" {
			found = true
		}
	}
	if !found {
		t.Errorf("fallback load should still fire R2, got %+v", Correlate(st))
	}
}

// TestCorrelateWithProviderFake: a fake provider that answers
// returns rule decisions + labelled model suggestions; the model
// never overrides the rules and never executes anything.
func TestCorrelateWithProviderFake(t *testing.T) {
	p := &fakeProvider{reply: "HUNTER: nuclei — broad template sweep\nHUNTER: dalfox — reflected XSS on params\n"}
	rule, model, err := CorrelateWithProvider(testState(), p)
	if err != nil {
		t.Fatalf("CorrelateWithProvider: %v", err)
	}
	if len(rule) == 0 {
		t.Errorf("rule decisions must still be returned with a provider")
	}
	if len(model) != 2 {
		t.Fatalf("want 2 model suggestions, got %d: %+v", len(model), model)
	}
	for _, d := range model {
		if d.Source != p.Name() {
			t.Errorf("model suggestion source = %q, want %q", d.Source, p.Name())
		}
		if !d.Advisory {
			t.Errorf("model suggestion must be advisory-only")
		}
	}
}

// TestCorrelateWithProviderGatewayFailure: the known gateway
// failure (Xingchi 403 / AgentRouter 401) returns the rule
// decisions AND the error — the caller reports "rule engine only"
// and never claims the model answered.
func TestCorrelateWithProviderGatewayFailure(t *testing.T) {
	p := &fakeProvider{err: fmt.Errorf("xingchi: HTTP 403")}
	rule, model, err := CorrelateWithProvider(testState(), p)
	if err == nil {
		t.Fatalf("want the gateway error back")
	}
	if !strings.Contains(err.Error(), "403") {
		t.Errorf("error should carry the gateway status, got %v", err)
	}
	if len(rule) == 0 {
		t.Errorf("rule decisions must survive a gateway failure")
	}
	if len(model) != 0 {
		t.Errorf("no model suggestions on gateway failure, got %+v", model)
	}
}

// fakeProvider is a test-only Provider.
type fakeProvider struct {
	reply string
	err   error
}

func (f *fakeProvider) Name() string { return "fake/test-model" }
func (f *fakeProvider) Complete(prompt string) (string, error) {
	if f.err != nil {
		return "", f.err
	}
	return f.reply, nil
}

// TestCorrelateFakeServer (plan/65/66): a fake HTTP server stands
// in for a target — its real headers and pages are collected into
// a state dir, and correlation fires on what the server actually
// served (Server header leak + login link + JS chunk), not on
// invented state.
func TestCorrelateFakeServer(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Server", "Apache/2.4.41")
		switch r.URL.Path {
		case "/":
			fmt.Fprint(w, `<html><a href="/login">login</a><script src="/app.js"></script></html>`)
		case "/app.js":
			fmt.Fprint(w, `fetch("/api/v1/users")`)
		case "/login":
			fmt.Fprint(w, `<form>login</form>`)
		default:
			http.NotFound(w, r)
		}
	}))
	defer srv.Close()

	// Collect state the way the pipeline would: fetch /, record
	// headers, extract the JS chunk and the login link.
	st := &TargetState{Target: "fake-server", BaseURL: srv.URL,
		LiveHosts: []string{srv.URL}}
	resp, err := http.Get(srv.URL + "/")
	if err != nil {
		t.Fatalf("GET /: %v", err)
	}
	defer resp.Body.Close()
	st.Headers = map[string]string{srv.URL: "Server: " + resp.Header.Get("Server")}
	st.JSChunks = []string{srv.URL + "/app.js"}
	st.Endpoints = []string{srv.URL + "/", srv.URL + "/login", srv.URL + "/api/v1/users"}
	st.Fingerprint = map[string]string{"Server": resp.Header.Get("Server")}

	decisions := Correlate(st)
	byID := map[string]Decision{}
	for _, d := range decisions {
		byID[d.RuleID] = d
	}
	for _, want := range []string{"R4-js-secrets", "R5-login-page", "R7-server-version-leak", "R9-api-surface"} {
		if _, ok := byID[want]; !ok {
			t.Errorf("fake-server state should fire %s, got %+v", want, decisions)
		}
	}
	if _, ok := byID["R1-wordpress"]; ok {
		t.Errorf("fake server is not WordPress — R1 must not fire")
	}
}
