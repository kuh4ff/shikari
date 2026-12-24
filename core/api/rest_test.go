// rest_test.go - REST arm tests (fixture-server behaviour
// via the shared fixture in api_test.go).
package api

import (
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"shikari/core"
	"shikari/core/intercept"
)

func TestHeaderProbesFor(t *testing.T) {
	rec := &intercept.RecordedRequest{Path: "/api/user"}
	probes := headerProbesFor(rec)
	if len(probes) != 4 {
		t.Fatalf("probes = %d, want 4", len(probes))
	}
	seen := map[string]bool{}
	for _, p := range probes {
		seen[p.name] = true
		if p.name == "X-Forwarded-For" && p.value != "127.0.0.1" && p.value != "10.0.0.1" {
			t.Fatalf("X-Forwarded-For value %q is not a loopback/RFC1918 value", p.value)
		}
		if (p.name == "X-Original-URL" || p.name == "X-Rewrite-URL") && p.value != "/api/user" {
			t.Fatalf("%s value %q, want the recorded path", p.name, p.value)
		}
	}
	for _, want := range []string{"X-Forwarded-For", "X-Original-URL", "X-Rewrite-URL"} {
		if !seen[want] {
			t.Fatalf("probe set lacks %s", want)
		}
	}
}

func TestRestGETEndpoints(t *testing.T) {
	recs := []*intercept.RecordedRequest{
		{Method: "GET", Path: "/api/a"},
		{Method: "GET", Path: "/api/a"},
		{Method: "POST", Path: "/api/a"},
		{Method: "GET", Path: "/api/b"},
	}
	got := restGETEndpoints(recs)
	if len(got) != 2 || got[0].Path != "/api/a" || got[1].Path != "/api/b" {
		t.Fatalf("restGETEndpoints = %v, want distinct GETs /api/a, /api/b", got)
	}
}

func TestEngineRESTFixture(t *testing.T) {
	srv, log := newFixture(t, false)
	runDir := writeRunDir(t, filepath.Join(t.TempDir(), "run"), []intercept.RecordedRequest{restRec(srv)})
	outDir := t.TempDir()
	e := New(Options{RunDir: runDir, OutDir: outDir, Scope: testScope(), Client: core.NewClient(testScope()), Approved: true, REST: true})
	sum, err := e.Run()
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	rows := readJSONL(t, filepath.Join(outDir, "api", "rest.jsonl"))
	strOf := func(r map[string]any, k string) string {
		s, _ := r[k].(string)
		return s
	}
	candidates := map[string]bool{}
	enforced := map[string]bool{}
	for _, r := range rows {
		key := strOf(r, "kind") + "|" + strOf(r, "header") + strOf(r, "method")
		switch r["verdict"] {
		case "candidate":
			candidates[key] = true
		case "enforced":
			enforced[key] = true
		}
	}
	// Baseline GET is 401; XFF 127.0.0.1 and X-Original-URL
	// turn it into 200, so both are candidates.
	if !candidates["header-identity|X-Forwarded-For"] {
		t.Fatalf("X-Forwarded-For 127.0.0.1 not a candidate: %v", rows)
	}
	if !candidates["header-identity|X-Original-URL"] {
		t.Fatalf("X-Original-URL not a candidate: %v", rows)
	}
	if !enforced["header-identity|X-Rewrite-URL"] {
		t.Fatalf("X-Rewrite-URL not enforced: %v", rows)
	}
	// Verb tampering: every non-GET method gets 405.
	for _, m := range []string{"POST", "PUT", "DELETE"} {
		if !enforced["verb-tamper|"+m] {
			t.Fatalf("verb %s not enforced (405): %v", m, rows)
		}
	}
	if sum.Candidates < 2 {
		t.Fatalf("summary candidates = %d, want >= 2", sum.Candidates)
	}
	if log.methods["POST"] == 0 || log.methods["PUT"] == 0 || log.methods["DELETE"] == 0 {
		t.Fatalf("verb probes not sent: %v", log.methods)
	}
}

func TestVerbTamperNeedsApprove(t *testing.T) {
	srv, log := newFixture(t, false)
	runDir := writeRunDir(t, filepath.Join(t.TempDir(), "run"), []intercept.RecordedRequest{restRec(srv)})
	outDir := t.TempDir()
	e := New(Options{RunDir: runDir, OutDir: outDir, Scope: testScope(), Client: core.NewClient(testScope()), REST: true})
	if _, err := e.Run(); err != nil {
		t.Fatalf("Run: %v", err)
	}
	if log.methods["POST"] != 0 || log.methods["PUT"] != 0 || log.methods["DELETE"] != 0 {
		t.Fatalf("verb probes sent without --approve: %v", log.methods)
	}
	rows := readJSONL(t, filepath.Join(outDir, "api", "rest.jsonl"))
	for _, r := range rows {
		if r["kind"] == "verb-tamper" && r["verdict"] != "unmeasured" {
			t.Fatalf("verb-tamper verdict = %q without --approve, want unmeasured", r["verdict"])
		}
	}
}

func TestRestHeaderIdentityNoEffect(t *testing.T) {
	// Fixture where every header leaves the 401 baseline
	// untouched: all probes enforced, zero candidates.
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		w.WriteHeader(http.StatusUnauthorized)
		w.Write([]byte(`{"error":"unauthorized"}`))
	}))
	defer srv.Close()
	runDir := writeRunDir(t, filepath.Join(t.TempDir(), "run"), []intercept.RecordedRequest{restRec(srv)})
	outDir := t.TempDir()
	e := New(Options{RunDir: runDir, OutDir: outDir, Scope: testScope(), Client: core.NewClient(testScope()), REST: true})
	sum, err := e.Run()
	if err != nil {
		t.Fatalf("Run: %v", err)
	}
	if sum.Candidates != 0 {
		t.Fatalf("candidates = %d on a header-immune fixture, want 0", sum.Candidates)
	}
	rows := readJSONL(t, filepath.Join(outDir, "api", "rest.jsonl"))
	for _, r := range rows {
		if r["kind"] == "header-identity" && r["verdict"] != "enforced" {
			t.Fatalf("header probe verdict = %q, want enforced: %v", r["verdict"], r)
		}
	}
}
