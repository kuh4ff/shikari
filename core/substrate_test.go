package core

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Hash chain: records chain, resume extends, tamper breaks, legacy
// prefix anchors.
func TestSubstrateHashChain(t *testing.T) {
	dir := t.TempDir()
	if err := StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	SetCaptureIdentity("run-lab", "lab.example.test")
	SetCaptureLabel("idor")
	RecordExchange(Exchange{Method: "GET", URL: "https://lab.example.test/a", Status: 200})
	RecordExchange(Exchange{Method: "GET", URL: "https://lab.example.test/b", Status: 403})
	RecordToolRun(ToolRun{Tool: "nuclei", Argv: []string{"nuclei", "-H", "Authorization: Bearer CANARY_BEARER_123"}, ExitCode: 0})
	if !RecordCoverage(CoverageRecord{Host: "lab.example.test", Family: "idor", Hunter: "idor", Outcome: "ran", HuntersTotal: 1}) {
		t.Fatal("coverage record rejected")
	}
	StopCapture()
	for _, name := range []string{"exchanges.jsonl", "toolruns.jsonl", "coverage.jsonl"} {
		v, err := VerifyJSONLChain(filepath.Join(dir, name))
		if err != nil || !v.OK || v.Chained == 0 {
			t.Fatalf("%s verify: %+v err=%v", name, v, err)
		}
	}
	data, _ := os.ReadFile(filepath.Join(dir, "exchanges.jsonl"))
	for _, want := range []string{`"seq":1`, `"run_id":"run-lab"`, `"target_id":"lab.example.test"`, `"module":"idor"`, `"prev_hash"`, `"record_hash"`} {
		if !strings.Contains(string(data), want) {
			t.Fatalf("exchange missing %s: %s", want, data)
		}
	}
	tool, _ := os.ReadFile(filepath.Join(dir, "toolruns.jsonl"))
	if strings.Contains(string(tool), "CANARY_BEARER_123") {
		t.Fatalf("bearer canary leaked via argv: %s", tool)
	}
	// Resume extends the same chain (seq + prev continue).
	if err := StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	RecordExchange(Exchange{Method: "GET", URL: "https://lab.example.test/c", Status: 200})
	StopCapture()
	v, _ := VerifyJSONLChain(filepath.Join(dir, "exchanges.jsonl"))
	if !v.OK || v.Chained != 3 {
		t.Fatalf("resume chain: %+v", v)
	}
	// Tamper: edit a status digit, chain must break at that line.
	raw, _ := os.ReadFile(filepath.Join(dir, "exchanges.jsonl"))
	tampered := strings.Replace(string(raw), `"status":200`, `"status":201`, 1)
	if err := os.WriteFile(filepath.Join(dir, "exchanges.jsonl"), []byte(tampered), 0o600); err != nil {
		t.Fatal(err)
	}
	v, _ = VerifyJSONLChain(filepath.Join(dir, "exchanges.jsonl"))
	if v.OK || v.BrokenSeq != 1 {
		t.Fatalf("tamper not detected: %+v", v)
	}
	// Legacy prefix: pre-chain lines anchor the first chained record.
	dir2 := t.TempDir()
	legacy := `{"id":"ex-000001","ts":"2026-12-16T00:00:00+05:30","method":"GET","url":"https://x.test/","status":200}` + "\n"
	if err := os.WriteFile(filepath.Join(dir2, "exchanges.jsonl"), []byte(legacy), 0o600); err != nil {
		t.Fatal(err)
	}
	if err := StartCapture(dir2); err != nil {
		t.Fatal(err)
	}
	RecordExchange(Exchange{Method: "GET", URL: "https://x.test/2", Status: 200})
	StopCapture()
	v, _ = VerifyJSONLChain(filepath.Join(dir2, "exchanges.jsonl"))
	if !v.OK || v.Legacy != 1 || v.Chained != 1 {
		t.Fatalf("legacy anchor: %+v", v)
	}
	// Unattributed is honest, never guessed.
	dir3 := t.TempDir()
	if err := StartCapture(dir3); err != nil {
		t.Fatal(err)
	}
	RecordExchange(Exchange{Method: "GET", URL: "https://x.test/", Status: 200, ObjectRef: "raw-object-42"})
	StopCapture()
	d3, _ := os.ReadFile(filepath.Join(dir3, "exchanges.jsonl"))
	if !strings.Contains(string(d3), `"module":"unattributed"`) || strings.Contains(string(d3), "raw-object-42") ||
		!strings.Contains(string(d3), `"object_ref":"sha256:`) {
		t.Fatalf("unattributed/object-ref hashing wrong: %s", d3)
	}
}

func pairExchange(role, principal string, status int, body string) *Exchange {
	return &Exchange{
		PairID: "pair-1", PairRole: role, PrincipalID: principal,
		ObjectRef: "sha256:abc", Method: "GET",
		URL: "https://lab.example.test/api/orders/42", Status: status, RespBody: body,
		RespHeaders: map[string]string{"Date": "x", "Content-Type": "application/json"},
	}
}

// Pair diff: two-signal, public-data FP, volatile-only, same-account.
func TestSubstratePairDiff(t *testing.T) {
	bodyA := `{"id":42,"email":"owner@lab.test","balance":500,"csrf_token":"aaa"}`
	bodyB := `{"id":42,"email":"owner@lab.test","balance":500,"csrf_token":"bbb"}`
	a := pairExchange("baseline-a", "test-a", 200, bodyA)
	b := pairExchange("swapped-b", "test-b", 200, bodyB)
	ctl := pairExchange("control-anon", "anon", 403, `{"error":"denied"}`)
	got := DiffSwapPair(a, b, ctl, "health-ref-1")
	if !got.Valid || got.Assessment != "two-signal" || !got.SignalPrivateRead || !got.SignalControlDenied {
		t.Fatalf("two-signal expected: %+v", got)
	}
	if got.Verdict != "" {
		t.Fatalf("diff engine must never write a verdict: %q", got.Verdict)
	}
	// Control reads the same private data: public, not a finding.
	ctlPub := pairExchange("control-anon", "anon", 200, bodyA)
	if got := DiffSwapPair(a, b, ctlPub, "health-ref-1"); got.Assessment != "public-data" {
		t.Fatalf("public-data expected: %+v", got)
	}
	// No control: candidate 1/2 only.
	if got := DiffSwapPair(a, b, nil, "health-ref-1"); got.Assessment != "candidate-1of2" {
		t.Fatalf("candidate-1of2 expected: %+v", got)
	}
	// Volatile-only diff (csrf + date): no meaningful diff.
	bVol := pairExchange("swapped-b", "test-b", 200, `{"id":42,"email":"owner@lab.test","balance":500,"csrf_token":"zzz"}`)
	// b reads nothing private beyond a's own? email shared => private
	// read; use a body without private fields for volatile-only.
	a2 := pairExchange("baseline-a", "test-a", 200, `{"id":42,"status":"open","csrf_token":"aaa"}`)
	b2 := pairExchange("swapped-b", "test-b", 200, `{"id":42,"status":"open","csrf_token":"zzz"}`)
	_ = bVol
	if got := DiffSwapPair(a2, b2, nil, "health-ref-1"); got.Assessment != "no-meaningful-diff" {
		t.Fatalf("volatile-only expected no-meaningful-diff: %+v", got)
	}
	// Same principal / missing proof / mismatched object: invalid.
	same := pairExchange("swapped-b", "test-a", 200, bodyB)
	if got := DiffSwapPair(a, same, ctl, "health-ref-1"); got.Valid {
		t.Fatalf("same-account pair must be invalid: %+v", got)
	}
	if got := DiffSwapPair(a, b, ctl, ""); got.Valid {
		t.Fatalf("pair without distinct-principal proof must be invalid: %+v", got)
	}
	other := pairExchange("swapped-b", "test-b", 200, bodyB)
	other.ObjectRef = "sha256:def"
	if got := DiffSwapPair(a, other, ctl, "health-ref-1"); got.Valid {
		t.Fatalf("mismatched object pair must be invalid: %+v", got)
	}
	// Unknown fields are never private.
	a3 := pairExchange("baseline-a", "test-a", 200, `{"widget":"w1"}`)
	b3 := pairExchange("swapped-b", "test-b", 200, `{"widget":"w1"}`)
	if got := DiffSwapPair(a3, b3, ctl, "health-ref-1"); got.SignalPrivateRead {
		t.Fatalf("unknown field counted private: %+v", got)
	}
}

// Coverage fold: tested only when all ran, partial/blocked honest,
// denominator frozen, empty run all not-tested, reason mandatory.
func TestSubstrateCoverage(t *testing.T) {
	recs := []CoverageRecord{
		{Seq: 1, Host: "h1", Family: "idor", Hunter: "a", Outcome: "ran", HuntersTotal: 2, CandidateCount: 1},
		{Seq: 2, Host: "h1", Family: "idor", Hunter: "b", Outcome: "ran", HuntersTotal: 99}, // drift ignored
		{Seq: 3, Host: "h1", Family: "sqli", Hunter: "a", Outcome: "ran", HuntersTotal: 2},
		{Seq: 4, Host: "h1", Family: "sqli", Hunter: "b", Outcome: "blocked", Reason: "tool-missing", HuntersTotal: 2},
		{Seq: 5, Host: "h2", Family: "idor", Hunter: "a", Outcome: "blocked", Reason: "session-missing", HuntersTotal: 2},
		{Seq: 6, Host: "h3", Family: "idor", Hunter: "a", Outcome: "oos", Reason: "scope", HuntersTotal: 2},
		{Seq: 7, Host: "h1", Family: "rate-limit", Hunter: "a", Outcome: "policy-excluded", Reason: "policy-excluded", HuntersTotal: 1},
	}
	cells := FoldCoverage(recs)
	byKey := map[string]CoverageCell{}
	for _, c := range cells {
		byKey[c.Host+"/"+c.Family] = c
	}
	if c := byKey["h1/idor"]; c.State != "tested" || c.HuntersTotal != 2 || len(c.HuntersRun) != 2 {
		t.Fatalf("h1/idor want tested frozen-denominator: %+v", c)
	}
	if c := byKey["h1/sqli"]; c.State != "partial" || len(c.Reasons) != 1 {
		t.Fatalf("h1/sqli want partial+reason: %+v", c)
	}
	if c := byKey["h2/idor"]; c.State != "blocked" {
		t.Fatalf("h2/idor want blocked: %+v", c)
	}
	if c := byKey["h3/idor"]; c.State != "oos" {
		t.Fatalf("h3/idor want oos: %+v", c)
	}
	if c := byKey["h1/rate-limit"]; c.State != "not-tested" {
		t.Fatalf("policy-excluded must never be tested: %+v", c)
	}
	seed := SeedCoverageCells([]string{"h1"}, map[string]int{"idor": 3, "sqli": 2})
	if len(seed) != 2 {
		t.Fatalf("seed cells: %+v", seed)
	}
	for _, c := range seed {
		if c.State != "not-tested" {
			t.Fatalf("empty run must be all not-tested: %+v", c)
		}
	}
	// Reason mandatory for non-ran; capture off is a clean false.
	StopCapture()
	if RecordCoverage(CoverageRecord{Host: "h", Family: "f", Hunter: "a", Outcome: "blocked", HuntersTotal: 1}) {
		t.Fatal("blocked without reason must be rejected")
	}
	if RecordCoverage(CoverageRecord{Host: "h", Family: "f", Hunter: "a", Outcome: "ran", HuntersTotal: 1}) {
		t.Fatal("coverage with capture off must be false")
	}
}

// Waterfall: httptrace split on plain + TLS, reused connection
// labelled, redirect hops counted, split lands in exchanges.jsonl.
func TestSubstrateWaterfall(t *testing.T) {
	mux := http.NewServeMux()
	mux.HandleFunc("/ok", func(w http.ResponseWriter, r *http.Request) { _, _ = w.Write([]byte("ok")) })
	mux.HandleFunc("/redir", func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, "/ok", http.StatusFound)
	})
	srv := httptest.NewServer(mux)
	defer srv.Close()
	tlsSrv := httptest.NewTLSServer(mux)
	defer tlsSrv.Close()
	dir := t.TempDir()
	if err := StartCapture(dir); err != nil {
		t.Fatal(err)
	}
	defer StopCapture()
	c := NewClient(&Scope{Target: "127.0.0.1", RateLimitPerSec: 100,
		AllowedMethods: []string{"GET", "HEAD"}})
	c.CaptureLabel = "waterfall-lab"
	// httptest TLS uses a self-signed cert; swap in its client
	// transport shape by pointing HTTP at the TLS server client.
	res, err := c.Get(srv.URL + "/ok")
	if err != nil {
		t.Fatal(err)
	}
	if res.Timing == nil || res.Timing.Source != "httptrace" || res.Timing.TotalMs < 0 || res.Timing.Degraded {
		t.Fatalf("plain timing split: %+v", res.Timing)
	}
	res2, err := c.Get(srv.URL + "/ok")
	if err != nil {
		t.Fatal(err)
	}
	if res2.Timing == nil || !res2.Timing.ReusedConn {
		t.Fatalf("keep-alive second request must label reused conn: %+v", res2.Timing)
	}
	res3, err := c.Get(srv.URL + "/redir")
	if err != nil {
		t.Fatal(err)
	}
	if res3.Timing == nil || res3.Status != 200 {
		t.Fatalf("redirect timing: %+v status %d", res3.Timing, res3.Status)
	}
	// TLS split via the httptest TLS client transport.
	c2 := NewClient(&Scope{Target: "127.0.0.1", RateLimitPerSec: 100,
		AllowedMethods: []string{"GET", "HEAD"}})
	c2.HTTP = tlsSrv.Client()
	c2.CaptureLabel = "waterfall-lab"
	resTLS, err := c2.Get(tlsSrv.URL + "/ok")
	if err != nil {
		t.Fatal(err)
	}
	if resTLS.Timing == nil || resTLS.Timing.Source != "httptrace" || resTLS.Timing.Degraded {
		t.Fatalf("TLS timing split: %+v", resTLS.Timing)
	}
	StopCapture()
	data, _ := os.ReadFile(filepath.Join(dir, "exchanges.jsonl"))
	s := string(data)
	for _, want := range []string{`"timing"`, `"source":"httptrace"`, `"reused_conn":true`, `"module":"waterfall-lab"`} {
		if !strings.Contains(s, want) {
			t.Fatalf("captured waterfall missing %s: %s", want, s)
		}
	}
	if v, _ := VerifyJSONLChain(filepath.Join(dir, "exchanges.jsonl")); !v.OK {
		t.Fatalf("waterfall exchanges chain: %+v", v)
	}
}
