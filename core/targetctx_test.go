package core

// Multi-target isolation canary tests (design section 5): two
// lab targets in parallel, canary cookie/host/finding values
// that must never cross. If any canary appears in the other
// target's store, counts or cookie header, isolation is broken.

import (
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"testing"
)

func labScope(target string, extra ...string) *Scope {
	return &Scope{
		Target: target, InScope: append([]string{target}, extra...),
		RateLimitPerSec: 1000, AllowedMethods: []string{"GET", "HEAD"},
	}
}

func twoTargets(t *testing.T) (*TargetManager, *TargetCtx, *TargetCtx) {
	t.Helper()
	m := NewTargetManager()
	a, err := NewTargetCtx("tab-a", labScope("a.example.test"), filepath.Join(t.TempDir(), "a"), 3)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewTargetCtx("tab-b", labScope("b.example.test"), filepath.Join(t.TempDir(), "b"), 100)
	if err != nil {
		t.Fatal(err)
	}
	if err := m.Open(a); err != nil {
		t.Fatal(err)
	}
	if err := m.Open(b); err != nil {
		t.Fatal(err)
	}
	return m, a, b
}

func TestTargetCtxScopeSnapshotImmutable(t *testing.T) {
	sc := labScope("a.example.test")
	a, err := NewTargetCtx("tab-a", sc, t.TempDir(), 0)
	if err != nil {
		t.Fatal(err)
	}
	// Mutating the caller's scope after open must not widen A.
	sc.InScope = append(sc.InScope, "b.example.test")
	sc.OutOfScope = nil
	if a.Scope.HostAllowed("b.example.test") {
		t.Fatal("scope snapshot leaked caller mutation: b allowed in tab-a")
	}
	// Mutating a returned copy must not widen A either.
	cp := a.Scope.Scope()
	cp.InScope = append(cp.InScope, "b.example.test")
	if a.Scope.HostAllowed("b.example.test") {
		t.Fatal("scope snapshot leaked through returned copy")
	}
	if err := a.Scope.Allows("GET", "https://b.example.test/x"); err == nil {
		t.Fatal("cross-target URL allowed by tab-a scope")
	}
	if a.Scope.Hash == "" {
		t.Fatal("scope snapshot hash empty")
	}
}

func TestTargetCtxSessionCanaryNeverCrosses(t *testing.T) {
	_, a, b := twoTargets(t)
	canaryA := "session=CANARY-A-SECRET-111"
	canaryB := "session=CANARY-B-SECRET-222"
	if err := a.BindSession(Session{Role: "test-a", Target: "a.example.test", Cookie: canaryA}); err != nil {
		t.Fatal(err)
	}
	if err := b.BindSession(Session{Role: "test-a", Target: "b.example.test", Cookie: canaryB}); err != nil {
		t.Fatal(err)
	}
	// Cross-bind and unbound bind are refused outright.
	if err := b.BindSession(Session{Role: "test-b", Target: "a.example.test", Cookie: canaryA}); err == nil {
		t.Fatal("target A session bound into tab-b")
	}
	if err := b.BindSession(Session{Role: "test-b", Cookie: canaryA}); err == nil {
		t.Fatal("unbound session bound in multi-target mode")
	}
	ha, err := a.CookieHeaderFor("test-a", "https://a.example.test/me")
	if err != nil || ha != canaryA {
		t.Fatalf("tab-a cookie = %q err=%v", ha, err)
	}
	hb, err := b.CookieHeaderFor("test-a", "https://b.example.test/me")
	if err != nil || hb != canaryB || strings.Contains(hb, "CANARY-A") {
		t.Fatalf("tab-b cookie crossed: %q err=%v", hb, err)
	}
	// Same role name, other target's URL: no cookie at all.
	if _, err := a.CookieHeaderFor("test-a", "https://b.example.test/me"); err == nil {
		t.Fatal("tab-a cookie issued for target B URL")
	}
}

func TestTargetCtxBudgetIsolation(t *testing.T) {
	_, a, b := twoTargets(t) // A cap 3, B cap 100
	for i := 0; i < 3; i++ {
		if err := a.Budget.Reserve(1); err != nil {
			t.Fatal(err)
		}
	}
	if err := a.Budget.Reserve(1); err == nil {
		t.Fatal("tab-a budget over cap")
	}
	if err := b.Budget.Reserve(1); err != nil {
		t.Fatalf("tab-b blocked by tab-a exhaustion: %v", err)
	}
	if used, _ := b.Budget.Snapshot(); used != 1 {
		t.Fatalf("tab-b used=%d want 1", used)
	}
}

func TestTargetCtxCaptureAndFindingsIsolation(t *testing.T) {
	m, a, b := twoTargets(t)
	defer a.CloseCapture()
	defer b.CloseCapture()
	a.RecordExchange(Exchange{Method: "GET", URL: "https://a.example.test/?token=CANARY-A-SECRET-111", Status: 200})
	b.RecordExchange(Exchange{Method: "GET", URL: "https://b.example.test/", Status: 200})
	// Misrouted exchange (stamped tab-b) into A is dropped.
	a.RecordExchange(Exchange{TargetID: "tab-b", Method: "GET", URL: "https://b.example.test/evil", Status: 200})
	a.RecordToolRun(ToolRun{Tool: "probe-a", Argv: []string{"probe", "a.example.test"}})

	if err := a.AddCandidate(Candidate{ID: "C-A1", Module: "h01", Title: "x", URL: "https://a.example.test/1"}); err != nil {
		t.Fatal(err)
	}
	if err := a.AddCandidate(Candidate{ID: "C-A1", Module: "h01", Title: "x dup", URL: "https://a.example.test/1"}); err != nil {
		t.Fatal(err)
	}
	if err := a.AddFinding(Candidate{ID: "F-A1", Module: "h01", Title: "confirmed", URL: "https://a.example.test/2"}); err != nil {
		t.Fatal(err)
	}
	// B's finding filed into A: rejected. Labelled candidate
	// into findings: demoted, never confirmed.
	if err := a.AddFinding(Candidate{ID: "F-B1", Module: "h01", Title: "b bug", URL: "https://b.example.test/9"}); err == nil {
		t.Fatal("target B finding filed into tab-a")
	}
	if err := b.AddFinding(Candidate{ID: "C-B1", Module: "h16_payload", Title: "echo (candidate)", URL: "https://b.example.test/3"}); err != nil {
		t.Fatal(err)
	}

	counts := m.Counts()
	if counts["tab-a"].Candidates != 1 || counts["tab-a"].Confirmed != 1 {
		t.Fatalf("tab-a counts %+v want 1 candidate distinct / 1 confirmed", counts["tab-a"])
	}
	if counts["tab-b"].Candidates != 1 || counts["tab-b"].Confirmed != 0 {
		t.Fatalf("tab-b counts %+v want 1 demoted candidate / 0 confirmed", counts["tab-b"])
	}
	if counts["tab-a"].Exchanges != 1 || counts["tab-b"].Exchanges != 1 {
		t.Fatalf("exchange counts crossed: %+v", counts)
	}

	// Canary scan of both capture stores on disk.
	da, err := os.ReadFile(filepath.Join(a.RunDir, "exchanges.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	db, err := os.ReadFile(filepath.Join(b.RunDir, "exchanges.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(da), "CANARY-A-SECRET") || strings.Contains(string(da), "b.example.test") {
		t.Fatalf("tab-a capture leaked canary/cross-host:\n%s", da)
	}
	if !strings.Contains(string(da), `"target_id":"tab-a"`) {
		t.Fatalf("tab-a exchange missing target_id:\n%s", da)
	}
	if strings.Contains(string(db), "a.example.test") || !strings.Contains(string(db), `"target_id":"tab-b"`) {
		t.Fatalf("tab-b capture crossed:\n%s", db)
	}
}

func TestTargetCtxClientBindsScopeBudgetCapture(t *testing.T) {
	resetCountersForTest()
	var hitsMu sync.Mutex
	hits := map[string]int{}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hitsMu.Lock()
		hits[r.Host]++
		hitsMu.Unlock()
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer srv.Close()
	host := strings.TrimPrefix(srv.URL, "http://") // 127.0.0.1:port
	hostname := strings.Split(host, ":")[0]

	m := NewTargetManager()
	a, err := NewTargetCtx("tab-a", labScope(hostname), filepath.Join(t.TempDir(), "a"), 1)
	if err != nil {
		t.Fatal(err)
	}
	b, err := NewTargetCtx("tab-b", labScope("b.example.test"), filepath.Join(t.TempDir(), "b"), 100)
	if err != nil {
		t.Fatal(err)
	}
	_ = m.Open(a)
	_ = m.Open(b)
	defer a.CloseCapture()
	defer b.CloseCapture()

	// B's client cannot reach A's lab host (scope), A's can once
	// (budget cap 1), then budget stops A without touching B.
	if _, err := b.Client().Get(srv.URL + "/"); err == nil {
		t.Fatal("tab-b client reached out-of-scope lab host")
	}
	if _, err := a.Client().Get(srv.URL + "/"); err != nil {
		t.Fatalf("tab-a lab GET failed: %v", err)
	}
	if _, err := a.Client().Get(srv.URL + "/"); err == nil ||
		!strings.Contains(err.Error(), "budget") {
		t.Fatalf("tab-a second GET must die on its own budget, got %v", err)
	}
	if used, _ := b.Budget.Snapshot(); used != 0 {
		t.Fatalf("tab-b budget touched by tab-a traffic: used=%d", used)
	}
	data, err := os.ReadFile(filepath.Join(a.RunDir, "exchanges.jsonl"))
	if err != nil {
		t.Fatal(err)
	}
	if !strings.Contains(string(data), `"target_id":"tab-a"`) {
		t.Fatalf("client exchange not in tab-a capture:\n%s", data)
	}
	if _, err := os.Stat(filepath.Join(b.RunDir, "exchanges.jsonl")); !os.IsNotExist(err) {
		t.Fatal("tab-b capture written by tab-a/b-blocked traffic")
	}
}

func TestGlobalLimiterAndOASTRouting(t *testing.T) {
	resetCountersForTest()
	m, _, _ := twoTargets(t)
	// Shared host bucket: strictest rate wins across tabs.
	if err := m.Limiter.Wait("shared.example.test", 50); err != nil {
		t.Fatal(err)
	}
	if err := m.Limiter.Wait("shared.example.test", 5); err != nil {
		t.Fatal(err)
	}
	if got := m.Limiter.EffectiveRate("shared.example.test"); got != 5 {
		t.Fatalf("shared limiter rate=%d want strictest 5", got)
	}
	// OAST: callback routes only to the minting target.
	tokA, err := m.OAST.Mint("tab-a")
	if err != nil {
		t.Fatal(err)
	}
	tokB, err := m.OAST.Mint("tab-b")
	if err != nil {
		t.Fatal(err)
	}
	if owner := m.OAST.Record(tokA, "hit token=CANARY-A-SECRET-111"); owner != "tab-a" {
		t.Fatalf("oast owner=%q want tab-a", owner)
	}
	if owner := m.OAST.Record("deadbeefdeadbeef", "unknown"); owner != "" {
		t.Fatalf("unknown oast token routed to %q", owner)
	}
	if len(m.OAST.Hits("tab-a")) != 1 || len(m.OAST.Hits("tab-b")) != 0 {
		t.Fatal("oast hits crossed targets")
	}
	if strings.Contains(m.OAST.Hits("tab-a")[0].Detail, "CANARY-A-SECRET") {
		t.Fatal("oast detail stored unredacted canary")
	}
	_ = tokB
	if m.OAST.Dropped() != 1 {
		t.Fatalf("oast dropped=%d want 1", m.OAST.Dropped())
	}
}

func TestTargetManagerCloseFreezeResumeState(t *testing.T) {
	m, a, b := twoTargets(t)
	if err := a.BindSession(Session{Role: "test-a", Target: "a.example.test", Cookie: "session=CANARY-A-SECRET-111"}); err != nil {
		t.Fatal(err)
	}
	b.SetState(TargetPaused, "429 cooldown")
	if err := m.Close("tab-a"); err != nil {
		t.Fatal(err)
	}
	if _, ok := m.Get("tab-a"); ok {
		t.Fatal("closed tab still open")
	}
	// Closing A leaves B paused-but-open, untouched.
	if st, _ := b.State(); st != TargetPaused {
		t.Fatalf("tab-b state=%s after closing A", st)
	}
	data, err := os.ReadFile(filepath.Join(a.RunDir, "targetctx.json"))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "CANARY-A-SECRET") {
		t.Fatal("freeze file contains session cookie value")
	}
	if !strings.Contains(string(data), `"test-a"`) || !strings.Contains(string(data), "a.example.test") {
		t.Fatalf("freeze file missing roles/target:\n%s", data)
	}
	// Duplicate id / shared run dir refused.
	dup, _ := NewTargetCtx("tab-b", labScope("c.example.test"), filepath.Join(t.TempDir(), "c"), 0)
	if err := m.Open(dup); err == nil {
		t.Fatal("duplicate tab id opened")
	}
	shared, _ := NewTargetCtx("tab-c", labScope("c.example.test"), b.RunDir, 0)
	if err := m.Open(shared); err == nil {
		t.Fatal("shared run dir opened (capture would merge)")
	}
}
