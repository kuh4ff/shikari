package orchestrate

import (
	"context"
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"shikari/tools"
)

// TestWriteArtifacts (plan/64): every artifact lands on disk with
// the right shape, including the empty ones — a step that yielded 0
// writes an empty file, never a missing file.
func TestWriteArtifacts(t *testing.T) {
	st := NewState("example.test", "https://example.test")
	st.merge(&StepOutput{Subdomains: []string{"a.example.test", "b.example.test"}, Count: 2})
	st.merge(&StepOutput{LiveHosts: []string{"https://a.example.test"}, Count: 1})
	st.merge(&StepOutput{URLs: []string{"https://a.example.test/", "https://a.example.test/api"}, Count: 2})
	st.merge(&StepOutput{Endpoints: []string{"https://a.example.test/"}, Count: 1})
	st.merge(&StepOutput{Fingerprint: map[string]string{"Server": "nginx"}, Count: 1})
	st.merge(&StepOutput{JSChunks: []string{"https://a.example.test/app.js"}, Count: 1})
	st.merge(&StepOutput{Headers: map[string]string{"https://a.example.test": "Server: nginx"}, Count: 1})
	res := &RunResult{Target: "example.test", OK: true, Steps: []StepResult{
		{ID: StepSubdomains, Status: StatusOK, Count: 2},
		{ID: StepLiveHosts, Status: StatusOK, Count: 1},
		{ID: StepPorts, Status: StatusEmpty, Count: 0, Reason: "no ports"},
	}}
	dir := t.TempDir()
	if err := WriteArtifacts(dir, st, res); err != nil {
		t.Fatalf("WriteArtifacts: %v", err)
	}
	for _, name := range []string{ArtSubdomains, ArtLiveHosts, ArtPorts, ArtURLs,
		ArtEndpoints, ArtFingerprint, ArtHeaders, ArtJSInventory, ArtInventory,
		ArtFindings, ArtFlow, ArtStateSummary} {
		if _, err := os.Stat(filepath.Join(dir, name)); err != nil {
			t.Errorf("artifact %s missing: %v", name, err)
		}
	}
	sub, _ := os.ReadFile(filepath.Join(dir, ArtSubdomains))
	if string(sub) != "a.example.test\nb.example.test\n" {
		t.Errorf("subdomains.txt = %q", sub)
	}
	ports, _ := os.ReadFile(filepath.Join(dir, ArtPorts))
	var pd struct {
		Ports []PortRow `json:"ports"`
	}
	if err := json.Unmarshal(ports, &pd); err != nil || pd.Ports == nil {
		t.Errorf("ports.json must be an empty array, got %q / %v", ports, err)
	}
	var sum stateSummary
	raw, _ := os.ReadFile(filepath.Join(dir, ArtStateSummary))
	if err := json.Unmarshal(raw, &sum); err != nil {
		t.Fatalf("state.json unparsable: %v", err)
	}
	if len(sum.JSChunks) != 1 || sum.JSChunks[0] != "https://a.example.test/app.js" {
		t.Errorf("state.json js_chunks = %v", sum.JSChunks)
	}
	if sum.Headers["https://a.example.test"] != "Server: nginx" {
		t.Errorf("state.json headers = %v", sum.Headers)
	}
}

// TestRunTargetsFanOut (plan/64): two targets fan out into two
// per-target dirs with the same layout; one target failing does
// not abort the other, and the failure is named in its flow.json.
func TestRunTargetsFanOut(t *testing.T) {
	fakeDAG := func(ok bool) func(Config) (*DAG, error) {
		return func(cfg Config) (*DAG, error) {
			runner := func(_ context.Context, _ *State) (*StepOutput, error) {
				if !ok {
					return &StepOutput{Count: 0, Note: "nothing found"}, nil
				}
				return &StepOutput{Count: 1, Subdomains: []string{cfg.Target}, Note: "one"}, nil
			}
			return &DAG{Steps: []*Step{
				{ID: StepSubdomains, Outputs: []string{KeySubdomains}, Required: true, Primary: runner},
			}}, nil
		}
	}
	root := t.TempDir()
	results := RunTargets(context.Background(), []TargetConfig{
		{Config: Config{Target: "good.test", BaseURL: "https://good.test", Safe: true}, Build: fakeDAG(true)},
		{Config: Config{Target: "bad.test", BaseURL: "https://bad.test", Safe: true}, Build: fakeDAG(false)},
	}, root)
	if len(results) != 2 {
		t.Fatalf("got %d results, want 2", len(results))
	}
	if results[0].Result == nil || !results[0].Result.OK {
		t.Errorf("good.test should be OK: %+v", results[0].Result)
	}
	if results[1].Result == nil || results[1].Result.OK {
		t.Errorf("bad.test should NOT be OK: %+v", results[1].Result)
	}
	if !strings.Contains(results[1].Result.Err, "subdomains") {
		t.Errorf("bad.test error should name the blocking step, got %q", results[1].Result.Err)
	}
	for i, want := range []string{"good.test", "bad.test"} {
		dir := filepath.Join(root, want)
		if _, err := os.Stat(filepath.Join(dir, ArtFlow)); err != nil {
			t.Errorf("target %s: flow.json missing: %v", want, err)
		}
		if _, err := os.Stat(filepath.Join(dir, ArtSubdomains)); err != nil {
			t.Errorf("target %s: subdomains.txt missing: %v", want, err)
		}
		_ = i
	}
	if got := results[0].Dir; got != filepath.Join(root, "good.test") {
		t.Errorf("dir = %q", got)
	}
}

// TestTargetDirSlug: host, host:port, scheme+path all slug the same
// way targets.Entry.Slug does.
func TestTargetDirSlug(t *testing.T) {
	cases := map[string]string{
		"kuashal.tech":           "kuashal.tech",
		"127.0.0.1":              "127.0.0.1-18123",
		"https://kuashal.tech/x": "kuashal.tech",
		"example.test:8080":      "example.test-8080",
	}
	for in, wantSlug := range cases {
		port := 0
		if in == "127.0.0.1" {
			port = 18123
		}
		got := TargetDir("/tmp/out", in, port)
		if got != filepath.Join("/tmp/out", wantSlug) {
			t.Errorf("TargetDir(%q) = %q, want suffix %q", in, got, wantSlug)
		}
	}
}

// TestFFUFallbackFindsCommonPaths (plan/64): with a real HTTP
// server serving robots.txt, the REAL ffuf binary (stdin wordlist)
// finds it as an endpoint — the fallback the endpoints step uses
// when the crawl produced 0 URLs. Live-binary test: when ffuf is
// not installed it SKIPs, never fails (same rule as the
// live-Chrome tests and discovery.liveLocal; suite 25 Dec 2026
// failed here on a machine with no ffuf anywhere Resolve looks).
// The fake-binary twin TestFFUFallbackWithEngineFakeBinary covers
// the fallback logic on every machine.
func TestFFUFallbackFindsCommonPaths(t *testing.T) {
	if _, _, ok := tools.Resolve("ffuf"); !ok {
		t.Skip("ffuf not installed — live test needs the real binary")
	}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path == "/robots.txt" {
			fmt.Fprint(w, "User-agent: *\n")
			return
		}
		http.NotFound(w, r)
	}))
	defer srv.Close()
	r := &runnerEnv{cfg: Config{Target: "127.0.0.1", BaseURL: srv.URL, Safe: true}, base: srv.URL, toolTimeout: 0}
	st := NewState("127.0.0.1", srv.URL)
	out, err := r.ffufFallback(context.Background(), st)
	if err != nil {
		t.Fatalf("ffufFallback: %v", err)
	}
	found := false
	for _, e := range out.Endpoints {
		if strings.HasSuffix(e, "/robots.txt") {
			found = true
		}
	}
	if !found {
		t.Errorf("ffuf should find /robots.txt, got endpoints %v (note: %s)", out.Endpoints, out.Note)
	}
}

// TestEndpointsPrimaryYieldsZeroOnEmptyCrawl (plan/64): the merge
// primary must NOT invent the base URL as an endpoint when the
// crawl produced nothing — otherwise the ffuf/gobuster fallbacks
// could never fire.
func TestEndpointsPrimaryYieldsZeroOnEmptyCrawl(t *testing.T) {
	r := &runnerEnv{cfg: Config{Target: "example.test", BaseURL: "https://example.test", Safe: true}}
	st := NewState("example.test", "https://example.test")
	out, err := r.endpoints(context.Background(), st)
	if err != nil {
		t.Fatalf("endpoints: %v", err)
	}
	if out.Count != 0 {
		t.Errorf("endpoints with 0 crawled URLs: Count = %d, want 0 (fallbacks must fire)", out.Count)
	}
}
