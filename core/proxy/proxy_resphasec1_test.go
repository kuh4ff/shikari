// Resilience Phase C C1 tests (DESIGN.md §6 C1 regression gate):
// health-weighted selection, exponential cooldown, startup
// health check, lazy revalidation, no-behaviour-change without
// proxies, and the proxy_rotated event.
package proxy

import (
	"encoding/json"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core/events"
)

// stubProxy returns a fake forward proxy that answers 200 to any
// request (it never forwards — the health check only needs a
// 2xx/3xx/4xx through the proxy to prove the proxy works).
func stubProxy(t *testing.T) *httptest.Server {
	t.Helper()
	return httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintln(w, "proxy-ok")
	}))
}

func proxyStateByHost(snap ProxySnapshot, host string) *ProxyState {
	for i := range snap.Proxies {
		if snap.Proxies[i].Host == host {
			return &snap.Proxies[i]
		}
	}
	return nil
}

// TestProxyHealthWeightedSelection: 3 proxies (one healthy with
// a perfect score but LAST in round-robin order, one 429-storm,
// one healthy with score 0 FIRST in round-robin order) — the
// highest-score proxy is selected (plain round-robin would pick
// the score-0 proxy first), the storm proxy cools down, and 3
// consecutive 429s on the current proxy switch away mid-window
// (R5, no rotateEvery boundary wait).
func TestProxyHealthWeightedSelection(t *testing.T) {
	p := New(cfgWith(
		"http://proxy1.example.com:8080",
		"http://proxy2.example.com:8080",
		"http://proxy3.example.com:8080",
	))
	p1 := mustURL(t, "http://proxy1.example.com:8080")
	p2 := mustURL(t, "http://proxy2.example.com:8080")
	p3 := mustURL(t, "http://proxy3.example.com:8080")
	// p1: 1 ok + 2 limited -> okRate 1/3, consec429 2 -> score
	// 33 - 50 -> floored at 0. Healthy, but never preferred.
	// It is FIRST in round-robin order, so a plain round-robin
	// Select would pick it — the negative control for this test.
	p.ReportSuccess(p1)
	p.ReportLimited(p1)
	p.ReportLimited(p1)
	// p2: 3x limited -> 429 storm -> cooling.
	p.ReportLimited(p2)
	p.ReportLimited(p2)
	p.ReportLimited(p2)
	// p3: 5 successes -> window all ok, okRate 1.0, score 100.
	// It is LAST in round-robin order.
	for i := 0; i < 5; i++ {
		p.ReportSuccess(p3)
	}
	if p.Healthy() != 2 {
		t.Fatalf("Healthy() = %d, want 2 (proxy2 must be cooling after the storm)", p.Healthy())
	}
	// Rotation boundary (first Select): highest-score healthy
	// proxy wins — proxy3 (100), not proxy1 (0, first in
	// round-robin order).
	got := p.Select()
	if got == nil || got.Host != "proxy3.example.com:8080" {
		t.Fatalf("Select = %v, want proxy3 (score 100 over proxy1 score 0 — round-robin would pick proxy1)", got)
	}
	// R5: 3 consecutive 429s on the current proxy (proxy3)
	// cool it and switch away mid-window — rotate_every is 20
	// and only 1 request was served, so a boundary wait would
	// have kept proxy3. The only healthy proxy left is proxy1.
	p.ReportLimited(p3)
	p.ReportLimited(p3)
	p.ReportLimited(p3)
	if p.Healthy() != 1 {
		t.Fatalf("Healthy() = %d, want 1 (proxy3 + proxy2 cooling)", p.Healthy())
	}
	got = p.Select()
	if got == nil || got.Host != "proxy1.example.com:8080" {
		t.Fatalf("Select after the 429-storm = %v, want proxy1 (mid-window R5 switch)", got)
	}
	// Snapshot pins the accounting: proxy3 cooling with score
	// 0 and 3 limiteds, proxy1 healthy with score 0 and 2
	// limiteds, exactly one rotation recorded (the R5 switch —
	// the first-ever pick is an initial selection, not a
	// rotation).
	snap := p.Snapshot()
	if snap.Total != 3 {
		t.Fatalf("Snapshot.Total = %d, want 3", snap.Total)
	}
	if snap.Rotations != 1 {
		t.Fatalf("Snapshot.Rotations = %d, want 1 (the R5 switch only)", snap.Rotations)
	}
	p3s := proxyStateByHost(snap, "proxy3.example.com:8080")
	if p3s == nil {
		t.Fatal("Snapshot has no proxy3 row")
	}
	if p3s.Score != 0 || p3s.Limited != 3 || p3s.Status != "cooling" {
		t.Fatalf("proxy3 Snapshot = %+v, want score 0, limited 3, cooling", *p3s)
	}
	p1s := proxyStateByHost(snap, "proxy1.example.com:8080")
	if p1s == nil {
		t.Fatal("Snapshot has no proxy1 row")
	}
	if p1s.Score != 0 || p1s.Limited != 2 || p1s.Status != "healthy" {
		t.Fatalf("proxy1 Snapshot = %+v, want score 0, limited 2, healthy", *p1s)
	}
}

// TestProxyR5SwitchSeeded pins the Select-side R5 branch
// itself: a current proxy at 3+ consecutive 429s that is NOT
// cooling (the state a 429-recording path would produce if it
// did not cool) switches to the highest-score proxy at once.
// Via the public API this state cannot arise — ReportLimited
// cools at the 3rd 429 — so the branch is defense-in-depth and
// the state is seeded directly (in-package test).
func TestProxyR5SwitchSeeded(t *testing.T) {
	p := New(cfgWith(
		"http://proxy1.example.com:8080",
		"http://proxy2.example.com:8080",
	))
	if got := p.Select(); got == nil || got.Host != "proxy1.example.com:8080" {
		t.Fatalf("first Select = %v, want proxy1", got)
	}
	// Seed: proxy1 at 3 consecutive 429s, not cooling.
	p.proxies[0].consec429 = 3
	p.proxies[0].window = []bool{false, false, false}
	// Same window (rotate_every=2, 1 request served): the R5
	// branch must switch to proxy2 at once.
	got := p.Select()
	if got == nil || got.Host != "proxy2.example.com:8080" {
		t.Fatalf("Select with current proxy at 3x429 = %v, want proxy2 (R5 switch)", got)
	}
	if p.Rotations() != 1 {
		t.Fatalf("Rotations() = %d, want 1", p.Rotations())
	}
}

// TestProxyCooldownExponential: fails 0→1→2 cools for
// 600s → 1200s → 2400s (base * 2^fails, fails counted BEFORE
// the failure); the 4th failure caps at 3600s; a success resets
// fails to 0, so the next failure cools for the base 600s again.
func TestProxyCooldownExponential(t *testing.T) {
	p := New(cfgWith("http://proxy1.example.com:8080", "http://proxy2.example.com:8080"))
	now := time.Now()
	p.now = func() time.Time { return now }
	p1 := mustURL(t, "http://proxy1.example.com:8080")

	// fails 0 -> 600s.
	p.ReportFailure(p1)
	if p.Healthy() != 1 {
		t.Fatalf("Healthy() = %d, want 1 right after the first failure", p.Healthy())
	}
	now = now.Add(601 * time.Second)
	if p.Healthy() != 2 {
		t.Fatalf("Healthy() = %d, want 2 after the 600s cooldown expires", p.Healthy())
	}
	// fails 1 -> 1200s.
	p.ReportFailure(p1)
	now = now.Add(601 * time.Second)
	if p.Healthy() != 1 {
		t.Fatalf("Healthy() = %d, want 1 after 601s of a 1200s cooldown", p.Healthy())
	}
	now = now.Add(601 * time.Second)
	if p.Healthy() != 2 {
		t.Fatalf("Healthy() = %d, want 2 after the 1200s cooldown expires", p.Healthy())
	}
	// fails 2 -> 2400s.
	p.ReportFailure(p1)
	now = now.Add(1201 * time.Second)
	if p.Healthy() != 1 {
		t.Fatalf("Healthy() = %d, want 1 after 1201s of a 2400s cooldown", p.Healthy())
	}
	now = now.Add(1201 * time.Second)
	if p.Healthy() != 2 {
		t.Fatalf("Healthy() = %d, want 2 after the 2400s cooldown expires", p.Healthy())
	}
	// fails 3 -> 600*2^3 = 4800s, capped at 3600s.
	p.ReportFailure(p1)
	now = now.Add(3599 * time.Second)
	if p.Healthy() != 1 {
		t.Fatalf("Healthy() = %d, want 1 after 3599s of a capped 3600s cooldown", p.Healthy())
	}
	now = now.Add(2 * time.Second)
	if p.Healthy() != 2 {
		t.Fatalf("Healthy() = %d, want 2 after the capped 3600s cooldown expires", p.Healthy())
	}
	// Success resets fails to 0: the next failure cools for
	// the base 600s again.
	p.ReportSuccess(p1)
	p.ReportFailure(p1)
	now = now.Add(601 * time.Second)
	if p.Healthy() != 2 {
		t.Fatalf("Healthy() = %d, want 2 after a success reset + 600s", p.Healthy())
	}
}

// TestProxyHealthCheckStartup: one proxy answers the health
// check (200 through the stub proxy), one is dead (connection
// refused) — the dead one cools down with one warning, the
// hunt does not fail, and the healthy proxy still serves. When
// ALL proxies fail, the pool goes direct (Select nil) with a
// warning per proxy — still no failed hunt.
func TestProxyHealthCheckStartup(t *testing.T) {
	stub := stubProxy(t)
	defer stub.Close()
	dead := "http://127.0.0.1:1"

	cfg := Defaults()
	cfg.RotateEvery = 20
	cfg.CooldownSec = 600
	cfg.HealthCheckURL = "http://example.test/robots.txt"
	cfg.HealthCheckTimeoutSec = 5
	cfg.Proxies = []string{stub.URL, dead}
	p := New(cfg)
	warnings := p.CheckAll()
	if len(warnings) != 1 {
		t.Fatalf("CheckAll warnings = %d, want 1 (the dead proxy)", len(warnings))
	}
	if !strings.Contains(warnings[0], "127.0.0.1:1") {
		t.Fatalf("warning must name the dead proxy host, got %q", warnings[0])
	}
	if strings.Contains(warnings[0], "secret") {
		t.Fatalf("warning must never carry credentials, got %q", warnings[0])
	}
	if p.Healthy() != 1 {
		t.Fatalf("Healthy() = %d, want 1 (the stub proxy)", p.Healthy())
	}
	if got := p.Select(); got == nil || got.String() != stub.URL {
		t.Fatalf("Select after CheckAll = %v, want the stub proxy %s", got, stub.URL)
	}

	// All fail -> direct + one warning per proxy.
	cfg2 := Defaults()
	cfg2.HealthCheckURL = "http://example.test/robots.txt"
	cfg2.HealthCheckTimeoutSec = 5
	cfg2.Proxies = []string{dead, "http://127.0.0.1:2"}
	p2 := New(cfg2)
	warnings = p2.CheckAll()
	if len(warnings) != 2 {
		t.Fatalf("CheckAll warnings = %d, want 2 (both proxies dead)", len(warnings))
	}
	if p2.Healthy() != 0 {
		t.Fatalf("Healthy() = %d, want 0 (all proxies failed)", p2.Healthy())
	}
	if got := p2.Select(); got != nil {
		t.Fatalf("Select with all proxies failed = %v, want nil (direct)", got)
	}
	// No health-check URL configured: CheckAll is a no-op.
	p3 := New(cfgWith("http://proxy1.example.com:8080"))
	if w := p3.CheckAll(); w != nil {
		t.Fatalf("CheckAll with no health_check_url = %v, want nil", w)
	}
}

// TestProxyLazyRevalidation: a cooled proxy whose coolUntil
// passed gets ONE test request before rejoining. Success ->
// fresh (fails 0, score 100) and it serves again. Failure ->
// a DOUBLED cooldown (fails 1 -> 1200s), and it stays out
// until that expires.
func TestProxyLazyRevalidation(t *testing.T) {
	stub := stubProxy(t)
	defer stub.Close()

	cfg := Defaults()
	cfg.RotateEvery = 20
	cfg.CooldownSec = 600
	cfg.HealthCheckURL = "http://example.test/robots.txt"
	cfg.HealthCheckTimeoutSec = 5
	cfg.Proxies = []string{stub.URL}
	p := New(cfg)
	now := time.Now()
	p.now = func() time.Time { return now }
	stubURL := mustURL(t, stub.URL)
	p.ReportFailure(stubURL)
	if p.Healthy() != 0 {
		t.Fatalf("Healthy() = %d, want 0 right after the failure", p.Healthy())
	}
	now = now.Add(601 * time.Second)
	got := p.Select()
	if got == nil || got.String() != stub.URL {
		t.Fatalf("Select after lazy revalidation = %v, want the stub proxy (revalidation success rejoins)", got)
	}
	snap := p.Snapshot()
	if snap.Proxies[0].Fails != 0 {
		t.Fatalf("Snapshot fails = %d, want 0 (successful revalidation resets)", snap.Proxies[0].Fails)
	}
	if snap.Proxies[0].Score != 100 {
		t.Fatalf("Snapshot score = %d, want 100 (fresh after revalidation)", snap.Proxies[0].Score)
	}

	// Failure path: a dead proxy fails revalidation and its
	// cooldown doubles (fails 1 -> 1200s).
	cfg2 := Defaults()
	cfg2.RotateEvery = 20
	cfg2.CooldownSec = 600
	cfg2.HealthCheckURL = "http://example.test/robots.txt"
	cfg2.HealthCheckTimeoutSec = 5
	cfg2.Proxies = []string{"http://127.0.0.1:1"}
	p2 := New(cfg2)
	now2 := time.Now()
	p2.now = func() time.Time { return now2 }
	dead := mustURL(t, "http://127.0.0.1:1")
	p2.ReportFailure(dead) // fails 0 -> 600s.
	now2 = now2.Add(601 * time.Second)
	if got := p2.Select(); got != nil {
		t.Fatalf("Select after failed revalidation = %v, want nil (direct, proxy re-cooling)", got)
	}
	now2 = now2.Add(601 * time.Second)
	if p2.Healthy() != 0 {
		t.Fatalf("Healthy() = %d, want 0 after 601s of the doubled 1200s cooldown", p2.Healthy())
	}
	now2 = now2.Add(601 * time.Second)
	if p2.Healthy() != 1 {
		t.Fatalf("Healthy() = %d, want 1 after the doubled 1200s cooldown expires", p2.Healthy())
	}
}

// TestProxyNoBehaviourChangeWithoutProxies: a nil/empty pool
// behaves exactly as before (direct, same rate, same headers
// — the core-level TestNoBehaviourChangeWithoutProxies pins
// the headers; here the pool itself is pinned): Select nil,
// zero Snapshot, CheckAll nil, all Report*/Rotate* calls
// no-ops, no panic. A pool with proxies but no health-check
// URL never sends a test request — cooling + expiry rejoin
// exactly as before.
func TestProxyNoBehaviourChangeWithoutProxies(t *testing.T) {
	var nilPool *Pool
	if nilPool.Select() != nil {
		t.Fatal("a nil pool must select direct (nil)")
	}
	if snap := nilPool.Snapshot(); snap.Total != 0 || len(snap.Proxies) != 0 {
		t.Fatalf("a nil pool Snapshot = %+v, want zero", snap)
	}
	if nilPool.CheckAll() != nil {
		t.Fatal("a nil pool CheckAll must return nil")
	}
	if nilPool.Rotations() != 0 || len(nilPool.RotationLog()) != 0 {
		t.Fatal("a nil pool must have no rotations")
	}
	if nilPool.Current() != nil {
		t.Fatal("a nil pool Current() must be nil")
	}
	nilPool.ReportFailure(nil)
	nilPool.ReportSuccess(nil)
	nilPool.ReportLimited(nil)
	nilPool.Rotate()
	nilPool.RotateFor("api-only")

	empty := New(nil)
	if empty.Select() != nil {
		t.Fatal("an empty pool must select direct (nil)")
	}
	if snap := empty.Snapshot(); snap.Total != 0 || snap.Requests != 0 {
		t.Fatalf("an empty pool Snapshot = %+v, want zero", snap)
	}
	if err := empty.WriteStatsFile(t.TempDir()); err != nil {
		t.Fatalf("WriteStatsFile on an empty pool must not error: %v", err)
	}

	// No health-check URL: no test request is ever sent.
	p := New(cfgWith("http://proxy1.example.com:8080"))
	p.ReportFailure(mustURL(t, "http://proxy1.example.com:8080"))
	if got := p.Select(); got != nil {
		t.Fatalf("a cooling proxy must not be selected, got %v", got)
	}
	if p.Snapshot().Direct != 1 {
		t.Fatalf("Snapshot.Direct = %d, want 1 (the direct fallback)", p.Snapshot().Direct)
	}
}

// TestProxyRotatedEvent: a forced rotation emits exactly one
// proxy_rotated event (from/to redacted hosts, reason, target
// type) — and the initial pick emits none. Proxies with
// userinfo prove the event never carries credentials.
func TestProxyRotatedEvent(t *testing.T) {
	dir := t.TempDir()
	em, err := events.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	events.SetCurrent(em)
	defer func() { _ = em.Close(); events.SetCurrent(nil) }()

	p := New(cfgWith(
		"http://user:s3cret@proxy1.example.com:8080",
		"http://proxy2.example.com:8080",
	))
	if got := p.Select(); got == nil || got.Host != "proxy1.example.com:8080" {
		t.Fatalf("first Select = %v, want proxy1", got)
	}
	p.Rotate()
	if got := p.Select(); got == nil || got.Host != "proxy2.example.com:8080" {
		t.Fatalf("Select after Rotate = %v, want proxy2", got)
	}
	evs, err := events.ReadAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	var rotated []events.Event
	for _, ev := range evs {
		if ev.Type == events.TypeProxyRotated {
			rotated = append(rotated, ev)
		}
	}
	if len(rotated) != 1 {
		t.Fatalf("got %d proxy_rotated events, want 1 (the forced rotation only)", len(rotated))
	}
	ev := rotated[0]
	if ev.Item != "proxy2.example.com:8080" {
		t.Fatalf("event Item = %q, want the to-host proxy2.example.com:8080", ev.Item)
	}
	if ev.Detail != "proxy1.example.com:8080 -> proxy2.example.com:8080 (rate-limit, unknown)" {
		t.Fatalf("event Detail = %q, want \"proxy1.example.com:8080 -> proxy2.example.com:8080 (rate-limit, unknown)\"", ev.Detail)
	}
	if ev.Verdict != "rate-limit" {
		t.Fatalf("event Verdict = %q, want rate-limit", ev.Verdict)
	}
	for _, s := range []string{ev.Item, ev.Detail} {
		if strings.Contains(s, "s3cret") || strings.Contains(s, "user:") {
			t.Fatalf("event must never carry credentials, got %q", s)
		}
	}
}

// TestProxyRotateForClassOverride pins §1.5 in the Pool: a
// RotateFor("api-only") opens a window on the class cadence
// (rotate_every 2, not the global 20), and a class failure
// cools with the class multiplier (2x base = 1200s).
func TestProxyRotateForClassOverride(t *testing.T) {
	cfg := Defaults()
	cfg.RotateEvery = 20
	cfg.CooldownSec = 600
	cfg.RotationByClass = map[string]ClassRotation{
		"api-only": {RotateEvery: 2, CooldownMultiplier: 2},
	}
	cfg.Proxies = []string{
		"http://proxy1.example.com:8080",
		"http://proxy2.example.com:8080",
		"http://proxy3.example.com:8080",
	}
	p := New(cfg)
	now := time.Now()
	p.now = func() time.Time { return now }
	if got := p.Select(); got == nil || got.Host != "proxy1.example.com:8080" {
		t.Fatalf("first Select = %v, want proxy1", got)
	}
	p.RotateFor("api-only")
	if got := p.Select(); got == nil || got.Host != "proxy2.example.com:8080" {
		t.Fatalf("Select after RotateFor(api-only) = %v, want proxy2", got)
	}
	// Window cadence is now the class's 2: proxy2 serves one
	// more request, then the boundary rotates to proxy3.
	if got := p.Select(); got == nil || got.Host != "proxy2.example.com:8080" {
		t.Fatalf("second Select in the api-only window = %v, want proxy2", got)
	}
	if got := p.Select(); got == nil || got.Host != "proxy3.example.com:8080" {
		t.Fatalf("Select after the api-only window = %v, want proxy3 (rotate_every 2, not the global 20)", got)
	}
	// Class cooldown multiplier: an api-only failure cools
	// for 2x base = 1200s.
	p3 := mustURL(t, "http://proxy3.example.com:8080")
	p.ReportFailureFor(p3, "api-only")
	now = now.Add(601 * time.Second)
	if p.Healthy() != 2 {
		t.Fatalf("Healthy() = %d, want 2 after 601s of a 2x 1200s cooldown", p.Healthy())
	}
	now = now.Add(601 * time.Second)
	if p.Healthy() != 3 {
		t.Fatalf("Healthy() = %d, want 3 after the 1200s cooldown expires", p.Healthy())
	}
	// A class with no override uses the globals.
	if got := p.effectiveRotateEvery("content-blog"); got != 20 {
		t.Fatalf("effectiveRotateEvery(content-blog) = %d, want 20 (global)", got)
	}
}

// TestProxyStatsFileWritesSnapshot pins the proxy-stats.json
// writer (§1.6): Snapshot + rotation log (bounded), redacted
// hosts only, no credentials.
func TestProxyStatsFileWritesSnapshot(t *testing.T) {
	dir := t.TempDir()
	p := New(cfgWith(
		"http://user:s3cret@proxy1.example.com:8080",
		"http://proxy2.example.com:8080",
	))
	if got := p.Select(); got == nil {
		t.Fatal("first Select must pick a proxy")
	}
	p.ReportSuccess(mustURL(t, "http://user:s3cret@proxy1.example.com:8080"))
	p.Rotate()
	if got := p.Select(); got == nil || got.Host != "proxy2.example.com:8080" {
		t.Fatalf("Select after Rotate = %v, want proxy2", got)
	}
	if err := p.WriteStatsFile(dir); err != nil {
		t.Fatalf("WriteStatsFile: %v", err)
	}
	data, err := os.ReadFile(filepath.Join(dir, ProxyStatsFileName))
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(data), "s3cret") {
		t.Fatal("proxy-stats.json must never carry credentials")
	}
	// C2 contract (coordinator follow-up): the rotation LOG
	// array lives under "rotation_log" — never "rotations"
	// (that is the Snapshot's rotation COUNT, a number, in the
	// same object) — and each row's timestamp rides under "ts".
	if !strings.Contains(string(data), `"rotation_log"`) {
		t.Fatal("proxy-stats.json must carry the rotation log under \"rotation_log\"")
	}
	if strings.Contains(string(data), `"rotations":[`) {
		t.Fatal("proxy-stats.json must never carry the rotation log under \"rotations\" (that key is the count)")
	}
	if !strings.Contains(string(data), `"ts"`) {
		t.Fatal("proxy-stats.json rotation rows must carry their timestamp under \"ts\"")
	}
	var doc StatsFile
	if err := json.Unmarshal(data, &doc); err != nil {
		t.Fatalf("proxy-stats.json must unmarshal: %v", err)
	}
	if doc.Snapshot.Total != 2 {
		t.Fatalf("Snapshot.Total = %d, want 2", doc.Snapshot.Total)
	}
	if doc.Snapshot.Requests != 2 {
		t.Fatalf("Snapshot.Requests = %d, want 2", doc.Snapshot.Requests)
	}
	if len(doc.RotationLog) != 1 {
		t.Fatalf("RotationLog = %d entries, want 1", len(doc.RotationLog))
	}
	if doc.RotationLog[0].From != "proxy1.example.com:8080" || doc.RotationLog[0].To != "proxy2.example.com:8080" {
		t.Fatalf("RotationLog[0] = %+v, want proxy1 -> proxy2", doc.RotationLog[0])
	}
	if doc.Snapshot.Proxies[0].Host != "proxy1.example.com:8080" {
		t.Fatalf("Snapshot Proxies[0].Host = %q, want the redacted host", doc.Snapshot.Proxies[0].Host)
	}
	// The file must also decode through the exact shape C2's
	// proxy-detail reader uses (tui/resphasec2.go): nested
	// "snapshot" envelope + top-level "rotation_log", rows with
	// a "ts" string timestamp.
	var c2shape struct {
		Snapshot struct {
			Rotations int `json:"rotations"`
		} `json:"snapshot"`
		RotationLog []struct {
			From       string `json:"from"`
			To         string `json:"to"`
			Reason     string `json:"reason"`
			TargetType string `json:"target_type"`
			TS         string `json:"ts"`
		} `json:"rotation_log"`
	}
	if err := json.Unmarshal(data, &c2shape); err != nil {
		t.Fatalf("proxy-stats.json must decode through C2's reader shape: %v", err)
	}
	if c2shape.Snapshot.Rotations != 1 {
		t.Fatalf("C2-shape snapshot.rotations = %d, want 1", c2shape.Snapshot.Rotations)
	}
	if len(c2shape.RotationLog) != 1 || c2shape.RotationLog[0].TS == "" {
		t.Fatalf("C2-shape rotation_log = %+v, want 1 row with a non-empty ts", c2shape.RotationLog)
	}
}
