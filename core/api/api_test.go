// api_test.go - engine + fixture tests for core/api.
//
// All tests run against httptest fixtures only, never a live
// host or network.
package api

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
	"time"

	"shikari/core"
	"shikari/core/intercept"
)

// fixtureLog records what the fixture server saw.
type fixtureLog struct {
	mu       sync.Mutex
	methods  map[string]int
	maxDepth int
	depths   []int
	batches  int
}

func (l *fixtureLog) noteMethod(m string) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.methods[m]++
}

func (l *fixtureLog) noteDepth(d int) {
	l.mu.Lock()
	defer l.mu.Unlock()
	l.depths = append(l.depths, d)
	if d > l.maxDepth {
		l.maxDepth = d
	}
}

func braceDepth(q string) int {
	depth, max := 0, 0
	for _, c := range q {
		if c == '{' {
			depth++
			if depth > max {
				max = depth
			}
		} else if c == '}' {
			depth--
		}
	}
	return max
}

// newFixture builds the combined GraphQL + REST fixture
// server. When introspectionOff is true, __schema queries get
// an introspection-disabled error instead of a schema.
func newFixture(t *testing.T, introspectionOff bool) (*httptest.Server, *fixtureLog) {
	t.Helper()
	log := &fixtureLog{methods: map[string]int{}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		log.noteMethod(r.Method)
		switch r.URL.Path {
		case "/graphql":
			var payload struct {
				Query string `json:"query"`
			}
			_ = json.NewDecoder(r.Body).Decode(&payload)
			q := payload.Query
			w.Header().Set("Content-Type", "application/json")
			if strings.Contains(q, "__schema") {
				if introspectionOff {
					fmt.Fprint(w, `{"errors":[{"message":"introspection disabled"}]}`)
					return
				}
				fmt.Fprint(w, `{"data":{"__schema":{"types":[{"name":"Query","kind":"OBJECT","fields":[{"name":"profile"},{"name":"adminNote"}]},{"name":"Mutation","kind":"OBJECT","fields":[{"name":"updateProfile"}]}],"queryType":{"name":"Query","fields":[{"name":"profile"},{"name":"adminNote"}]},"mutationType":{"name":"Mutation","fields":[{"name":"updateProfile"}]}}}}`)
				return
			}
			if strings.Contains(q, "a1:") {
				log.mu.Lock()
				log.batches++
				log.mu.Unlock()
				fmt.Fprint(w, `{"data":{"a1":{"id":1},"a2":{"id":1}},"errors":[{"message":"rate limited: alias a3"}]}`)
				return
			}
			d := braceDepth(q)
			if d > 1 {
				log.noteDepth(d)
			}
			if d > 4 {
				w.WriteHeader(http.StatusBadRequest)
				fmt.Fprint(w, `{"errors":[{"message":"max depth exceeded"}]}`)
				return
			}
			cookie := r.Header.Get("Cookie")
			switch {
			case strings.Contains(q, "adminNote"):
				if strings.Contains(cookie, "sess=B") {
					w.WriteHeader(http.StatusForbidden)
					fmt.Fprint(w, `{"errors":[{"message":"forbidden"}]}`)
					return
				}
				if !strings.Contains(cookie, "sess=") {
					w.WriteHeader(http.StatusUnauthorized)
					fmt.Fprint(w, `{"errors":[{"message":"unauthorized"}]}`)
					return
				}
				fmt.Fprint(w, `{"data":{"adminNote":"secret"}}`)
			case strings.Contains(q, "updateProfile"):
				if strings.Contains(cookie, "sess=B") {
					w.WriteHeader(http.StatusForbidden)
					fmt.Fprint(w, `{"errors":[{"message":"forbidden"}]}`)
					return
				}
				if !strings.Contains(cookie, "sess=") {
					w.WriteHeader(http.StatusUnauthorized)
					fmt.Fprint(w, `{"errors":[{"message":"unauthorized"}]}`)
					return
				}
				fmt.Fprint(w, `{"data":{"updateProfile":true}}`)
			default: // profile: deliberately unchecked for B.
				if !strings.Contains(cookie, "sess=") {
					w.WriteHeader(http.StatusUnauthorized)
					fmt.Fprint(w, `{"errors":[{"message":"unauthorized"}]}`)
					return
				}
				fmt.Fprint(w, `{"data":{"profile":{"id":1,"name":"alice"}}}`)
			}
		case "/api/user":
			switch r.Method {
			case http.MethodGet:
				w.Header().Set("Content-Type", "application/json")
				xff := r.Header.Get("X-Forwarded-For")
				orig := r.Header.Get("X-Original-URL")
				if xff == "127.0.0.1" || orig == "/api/user" {
					fmt.Fprint(w, `{"id":1,"name":"alice"}`)
					return
				}
				w.WriteHeader(http.StatusUnauthorized)
				fmt.Fprint(w, `{"error":"unauthorized"}`)
			default:
				w.WriteHeader(http.StatusMethodNotAllowed)
				fmt.Fprint(w, `{"error":"method not allowed"}`)
			}
		default:
			w.WriteHeader(http.StatusNotFound)
			fmt.Fprint(w, `{"error":"not found"}`)
		}
	}))
	t.Cleanup(srv.Close)
	return srv, log
}

func testScope() *core.Scope {
	return &core.Scope{
		Target:          "127.0.0.1",
		RateLimitPerSec: 100,
		AllowedMethods:  []string{"GET", "POST", "PUT", "DELETE"},
	}
}

// writeRunDir writes requests.jsonl into dir and returns the
// run dir. Sessions are written separately by writeSessions.
func writeRunDir(t *testing.T, dir string, recs []intercept.RecordedRequest) string {
	t.Helper()
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	f, err := os.Create(filepath.Join(dir, "requests.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	defer f.Close()
	for _, r := range recs {
		raw, err := json.Marshal(r)
		if err != nil {
			t.Fatal(err)
		}
		fmt.Fprintln(f, string(raw))
	}
	return dir
}

// writeSessions writes 0600 session files for accounts A and B
// (cookie sess=A / sess=B) for the fixture host.
func writeSessions(t *testing.T, runDir string) {
	t.Helper()
	dir := filepath.Join(runDir, "sessions")
	if err := os.MkdirAll(dir, 0o755); err != nil {
		t.Fatal(err)
	}
	for _, acct := range []string{"a", "b"} {
		sess := strings.ToUpper(acct)
		sf := map[string]any{
			"account":     acct,
			"session_id":  "sess-" + acct,
			"captured_at": time.Now().UTC().Format(time.RFC3339),
			"source":      "shikari-proxy-r1",
			"hosts": map[string]any{
				"127.0.0.1": map[string]any{
					"cookies": map[string]string{"sess": sess},
				},
			},
		}
		raw, err := json.Marshal(sf)
		if err != nil {
			t.Fatal(err)
		}
		if err := os.WriteFile(filepath.Join(dir, acct+".json"), raw, 0o600); err != nil {
			t.Fatal(err)
		}
	}
}

func graphqlRec(srv *httptest.Server) intercept.RecordedRequest {
	host := strings.TrimPrefix(srv.URL, "http://")
	return intercept.RecordedRequest{
		ID:      "req-1",
		Ts:      time.Now(),
		Method:  "POST",
		URL:     srv.URL + "/graphql",
		Host:    host,
		Path:    "/graphql",
		Headers: map[string]string{"Content-Type": "application/json"},
		BodyRaw: `{"query":"{ profile }"}`,
		Body:    intercept.ParsedBody{Kind: "json", JSON: map[string]any{"query": "{ profile }"}},
	}
}

func restRec(srv *httptest.Server) intercept.RecordedRequest {
	host := strings.TrimPrefix(srv.URL, "http://")
	return intercept.RecordedRequest{
		ID:      "req-2",
		Ts:      time.Now(),
		Method:  "GET",
		URL:     srv.URL + "/api/user",
		Host:    host,
		Path:    "/api/user",
		Headers: map[string]string{"Content-Type": "application/json"},
	}
}

func readJSONL(t *testing.T, path string) []map[string]any {
	t.Helper()
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read %s: %v", path, err)
	}
	var out []map[string]any
	for _, line := range strings.Split(strings.TrimSpace(string(raw)), "\n") {
		if strings.TrimSpace(line) == "" {
			continue
		}
		var row map[string]any
		if err := json.Unmarshal([]byte(line), &row); err != nil {
			t.Fatalf("parse %s line: %v", path, err)
		}
		out = append(out, row)
	}
	return out
}

func TestIsAPIRequest(t *testing.T) {
	cases := []struct {
		name string
		rec  *intercept.RecordedRequest
		want bool
	}{
		{"json content type", &intercept.RecordedRequest{Path: "/x", Headers: map[string]string{"Content-Type": "application/json"}}, true},
		{"graphql content type", &intercept.RecordedRequest{Path: "/x", Headers: map[string]string{"Content-Type": "application/graphql"}}, true},
		{"plus json", &intercept.RecordedRequest{Path: "/x", Headers: map[string]string{"Content-Type": "application/hal+json"}}, true},
		{"api path", &intercept.RecordedRequest{Path: "/api/users", Headers: map[string]string{}}, true},
		{"graphql path", &intercept.RecordedRequest{Path: "/graphql", Headers: map[string]string{}}, true},
		{"v1 path", &intercept.RecordedRequest{Path: "/v1/orders", Headers: map[string]string{}}, true},
		{"v2 path", &intercept.RecordedRequest{Path: "/v2/orders", Headers: map[string]string{}}, true},
		{"json body kind", &intercept.RecordedRequest{Path: "/submit", Headers: map[string]string{}, Body: intercept.ParsedBody{Kind: "json"}}, true},
		{"plain page", &intercept.RecordedRequest{Path: "/about", Headers: map[string]string{"Content-Type": "text/html"}}, false},
		{"nil request", nil, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if got := IsAPIRequest(tc.rec); got != tc.want {
				t.Fatalf("IsAPIRequest = %v, want %v", got, tc.want)
			}
		})
	}
}

func TestEngineDryRun(t *testing.T) {
	srv, _ := newFixture(t, false)
	runDir := writeRunDir(t, filepath.Join(t.TempDir(), "run"), []intercept.RecordedRequest{graphqlRec(srv), restRec(srv), {ID: "req-3", Method: "GET", URL: srv.URL + "/about", Host: strings.TrimPrefix(srv.URL, "http://"), Path: "/about", Headers: map[string]string{"Content-Type": "text/html"}}})
	outDir := t.TempDir()
	e := New(Options{RunDir: runDir, OutDir: outDir, Scope: testScope(), Client: core.NewClient(testScope()), DryRun: true, GraphQL: true, REST: true})
	sum, err := e.Run()
	if err != nil {
		t.Fatalf("Run dry: %v", err)
	}
	if sum.Endpoints != 2 {
		t.Fatalf("dry-run endpoints = %d, want 2 (API requests only)", sum.Endpoints)
	}
	if _, err := os.Stat(filepath.Join(outDir, "summary.json")); !os.IsNotExist(err) {
		t.Fatalf("dry run wrote summary.json - nothing should be written")
	}
}

func TestEngineUnregisteredArm(t *testing.T) {
	srv, _ := newFixture(t, false)
	runDir := writeRunDir(t, filepath.Join(t.TempDir(), "run"), []intercept.RecordedRequest{graphqlRec(srv)})
	// No arm is unregistered on the merged tree (all four are
	// registered), so the dispatch guard is proven by
	// temporarily unregistering one arm: Run must refuse with
	// "not registered" instead of silently skipping it. The
	// package tests never run in parallel, so mutating the
	// registry here is safe; the entry is restored by defer.
	fn, ok := armRegistry["massassign"]
	if !ok {
		t.Fatal("massassign arm is not registered")
	}
	delete(armRegistry, "massassign")
	defer func() { armRegistry["massassign"] = fn }()
	e := New(Options{RunDir: runDir, OutDir: t.TempDir(), Scope: testScope(), Client: core.NewClient(testScope()), MassAssign: true})
	_, err := e.Run()
	if err == nil || !strings.Contains(err.Error(), "not registered") {
		t.Fatalf("Run with unregistered arm: err = %v, want a not-registered error", err)
	}
}

func TestEngineGraphQLFixture(t *testing.T) {
	srv, log := newFixture(t, false)
	runDir := writeRunDir(t, filepath.Join(t.TempDir(), "run"), []intercept.RecordedRequest{graphqlRec(srv)})
	writeSessions(t, runDir)
	outDir := t.TempDir()
	e := New(Options{RunDir: runDir, OutDir: outDir, Scope: testScope(), Client: core.NewClient(testScope()), Approved: true, GraphQL: true})
	sum, err := e.Run()
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	// Introspection dump contains the fixture schema.
	schema, err := os.ReadFile(filepath.Join(outDir, "api", "graphql-schema.json"))
	if err != nil {
		t.Fatalf("graphql-schema.json missing: %v", err)
	}
	for _, want := range []string{"profile", "adminNote", "updateProfile"} {
		if !strings.Contains(string(schema), want) {
			t.Fatalf("schema dump lacks %q", want)
		}
	}
	rows := readJSONL(t, filepath.Join(outDir, "api", "graphql.jsonl"))
	byField := map[string]string{}
	var depthRows []map[string]any
	batched := false
	for _, r := range rows {
		switch r["kind"] {
		case "field-authz":
			byField[r["field"].(string)] = r["verdict"].(string)
		case "depth":
			depthRows = append(depthRows, r)
		case "batching":
			batched = true
		}
	}
	if byField["profile"] != "candidate" {
		t.Fatalf("profile field verdict = %q, want candidate (unchecked for B)", byField["profile"])
	}
	if byField["adminNote"] != "enforced" {
		t.Fatalf("adminNote field verdict = %q, want enforced", byField["adminNote"])
	}
	if !batched {
		t.Fatalf("no batching row recorded")
	}
	if len(depthRows) != 3 {
		t.Fatalf("depth rows = %d, want 3 (depths 2, 4, 8 then stop)", len(depthRows))
	}
	if depthRows[2]["depth"].(float64) != 8 || depthRows[2]["verdict"] != "enforced" {
		t.Fatalf("last depth row = %+v, want depth 8 enforced (cap)", depthRows[2])
	}
	if log.maxDepth > 8 {
		t.Fatalf("fixture saw GraphQL depth %d - depth 16 (or >8) must never be sent", log.maxDepth)
	}
	for _, d := range log.depths {
		if d == 16 {
			t.Fatalf("depth 16 was sent")
		}
	}
	if sum.Candidates < 1 {
		t.Fatalf("summary candidates = %d, want >= 1", sum.Candidates)
	}
	if sum.Fields < 2 {
		t.Fatalf("summary fields = %d, want >= 2", sum.Fields)
	}
}

func TestEngineGraphQLIntrospectionDisabled(t *testing.T) {
	srv, _ := newFixture(t, true)
	runDir := writeRunDir(t, filepath.Join(t.TempDir(), "run"), []intercept.RecordedRequest{graphqlRec(srv)})
	writeSessions(t, runDir)
	outDir := t.TempDir()
	e := New(Options{RunDir: runDir, OutDir: outDir, Scope: testScope(), Client: core.NewClient(testScope()), GraphQL: true})
	if _, err := e.Run(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if _, err := os.Stat(filepath.Join(outDir, "api", "graphql-schema.json")); !os.IsNotExist(err) {
		t.Fatalf("schema dump written despite disabled introspection")
	}
	rows := readJSONL(t, filepath.Join(outDir, "api", "graphql.jsonl"))
	found := false
	for _, r := range rows {
		if r["kind"] == "introspection" && r["introspection"] == "disabled" {
			found = true
		}
	}
	if !found {
		t.Fatalf("no introspection: disabled row recorded")
	}
}

func TestEngineNoSessionsUnmeasured(t *testing.T) {
	srv, _ := newFixture(t, false)
	runDir := writeRunDir(t, filepath.Join(t.TempDir(), "run"), []intercept.RecordedRequest{graphqlRec(srv)})
	outDir := t.TempDir()
	e := New(Options{RunDir: runDir, OutDir: outDir, Scope: testScope(), Client: core.NewClient(testScope()), GraphQL: true})
	sum, err := e.Run()
	if err != nil {
		t.Fatalf("Run without sessions: %v (arms must record unmeasured, never fail)", err)
	}
	if sum.Candidates != 0 {
		t.Fatalf("candidates = %d without sessions, want 0", sum.Candidates)
	}
	rows := readJSONL(t, filepath.Join(outDir, "api", "graphql.jsonl"))
	for _, r := range rows {
		if r["kind"] == "field-authz" && r["verdict"] != "unmeasured" {
			t.Fatalf("field-authz verdict = %q without sessions, want unmeasured", r["verdict"])
		}
	}
}

func TestSendRefusesOutOfScope(t *testing.T) {
	e := New(Options{RunDir: t.TempDir(), OutDir: t.TempDir(), Scope: testScope(), Client: core.NewClient(testScope())})
	if _, err := e.send("GET", "https://example.com/api/user", nil, nil, false); err == nil {
		t.Fatalf("send to out-of-scope host succeeded - scope guard must refuse")
	}
}

func TestSpecFieldNamesOrder(t *testing.T) {
	e := New(Options{})
	e.specFields = []string{"email", "role"}
	got := e.specFieldNames()
	if len(got) < 3 || got[0] != "email" || got[1] != "role" {
		t.Fatalf("specFieldNames = %v, want spec fields first", got)
	}
	for _, b := range []string{"role", "is_admin", "isAdmin", "price", "accountBalance", "verified"} {
		found := false
		for _, g := range got {
			if g == b {
				found = true
			}
		}
		if !found {
			t.Fatalf("specFieldNames lacks built-in %q: %v", b, got)
		}
	}
	if got[1] != "role" {
		t.Fatalf("built-in duplicate role must not repeat after spec role: %v", got)
	}
}

func TestAppendJSONLRedacts(t *testing.T) {
	e := New(Options{OutDir: t.TempDir()})
	if err := e.appendJSONL("probe.jsonl", map[string]string{"note": "contact test@example.com"}); err != nil {
		t.Fatalf("appendJSONL: %v", err)
	}
	raw, err := os.ReadFile(filepath.Join(e.opts.OutDir, "api", "probe.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(raw), "test@example.com") {
		t.Fatalf("appendJSONL wrote an unredacted email: %s", raw)
	}
}
