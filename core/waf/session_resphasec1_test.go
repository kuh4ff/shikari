// Resilience Phase C C1 test (DESIGN.md §6 C1): the WAF
// Session's rate-limit / ip-reputation branch cools the proxy
// the 429 came from (§1.4) as well as rotating away from it.
package waf

import (
	"testing"

	"shikari/core/events"
	"shikari/core/proxy"
)

// TestSessionRateLimitCoolsProxy: Next on an ip-reputation
// signal (the 429-storm case) returns RetrySame AND cools the
// proxy the 429 came from — Phase B only rotated, so the same
// 429 proxy came back after rotateEvery requests. The next
// Select lands on the other proxy, and the rotation event
// carries the real reason (ip-reputation) and target type
// (e-commerce, the Session's class).
func TestSessionRateLimitCoolsProxy(t *testing.T) {
	dir := t.TempDir()
	em, err := events.Open(dir)
	if err != nil {
		t.Fatal(err)
	}
	events.SetCurrent(em)
	defer func() { _ = em.Close(); events.SetCurrent(nil) }()

	cfg := proxy.Defaults()
	cfg.RotateEvery = 20
	cfg.CooldownSec = 600
	cfg.Proxies = []string{
		"http://proxy1.example.com:8080",
		"http://proxy2.example.com:8080",
	}
	pool := proxy.New(cfg)
	s := NewSession(SessionConfig{
		Tool: "sqli-deep", Target: "hostinger.com",
		TargetType: "e-commerce", RunID: "test", Pool: pool,
	})
	// Establish the current proxy as the request path would
	// (the 429 came from proxy1).
	if got := pool.Select(); got == nil || got.Host != "proxy1.example.com:8080" {
		t.Fatalf("first Select = %v, want proxy1", got)
	}
	_, _, ok := s.Next(SignalIPReputation, "point-1", "param")
	if !ok {
		t.Fatal("Next on ip-reputation must allow a retry (RetrySame)")
	}
	if pool.Healthy() != 1 {
		t.Fatalf("Healthy() = %d, want 1 (proxy1 must be cooling after the 429)", pool.Healthy())
	}
	if snap := pool.Snapshot(); snap.Proxies[0].Fails != 1 {
		t.Fatalf("proxy1 fails = %d, want 1 (ReportFailure cooled it)", snap.Proxies[0].Fails)
	}
	if got := pool.Select(); got == nil || got.Host != "proxy2.example.com:8080" {
		t.Fatalf("Select after Next = %v, want proxy2 (rotated away from the cooled proxy1)", got)
	}
	evs, err := events.ReadAll(dir)
	if err != nil {
		t.Fatal(err)
	}
	found := false
	for _, ev := range evs {
		if ev.Type != events.TypeProxyRotated {
			continue
		}
		found = true
		if ev.Detail != "proxy1.example.com:8080 -> proxy2.example.com:8080 (ip-reputation, e-commerce)" {
			t.Fatalf("event Detail = %q, want \"proxy1.example.com:8080 -> proxy2.example.com:8080 (ip-reputation, e-commerce)\"", ev.Detail)
		}
		if ev.Verdict != "ip-reputation" {
			t.Fatalf("event Verdict = %q, want ip-reputation", ev.Verdict)
		}
	}
	if !found {
		t.Fatal("no proxy_rotated event was emitted for the Session rotation")
	}
}

// TestSessionRateLimitNoPool: the same Next call with no pool
// configured is a no-op on the pool side (no panic, retry
// still allowed) — the pool stays optional.
func TestSessionRateLimitNoPool(t *testing.T) {
	s := NewSession(SessionConfig{
		Tool: "sqli-deep", Target: "hostinger.com", RunID: "test",
	})
	_, _, ok := s.Next(SignalRateLimit, "point-1", "param")
	if !ok {
		t.Fatal("Next on rate-limit must allow a retry (RetrySame) even with no pool")
	}
}
