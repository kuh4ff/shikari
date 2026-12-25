package core

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

// Lab proof: local 429 server. Before fix behaviour would be
// every request hitting the server; now backoff+breaker bound
// the count, other-host lane completes, resume probe bounded.
func TestWave5RateLimit429BackoffBreaker(t *testing.T) {
	resetCountersForTest()
	oldBase, oldCap, oldCool := backoffBase, backoffCap, breakerCooldown
	backoffBase, backoffCap, breakerCooldown = 50*time.Millisecond, 400*time.Millisecond, 600*time.Millisecond
	defer func() { backoffBase, backoffCap, breakerCooldown = oldBase, oldCap, oldCool }()

	var hits atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		w.Header().Set("Retry-After", "1")
		w.WriteHeader(429)
	}))
	defer srv.Close()
	okSrv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(200)
		_, _ = w.Write([]byte("ok"))
	}))
	defer okSrv.Close()

	scope := &Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 100, AllowedMethods: []string{"GET"}}
	c := NewClient(scope)
	start := time.Now()
	sent, blocked := 0, 0
	for i := 0; i < 30; i++ {
		_, err := c.Get(srv.URL + "/same?x=1")
		if err != nil && strings.Contains(err.Error(), "circuit open") {
			blocked++
			continue
		}
		sent++
	}
	elapsed := time.Since(start)
	t.Logf("429 lab: attempts=30 server_hits=%d sent=%d blocked_fastfail=%d elapsed=%s counters=%+v",
		hits.Load(), sent, blocked, elapsed.Round(time.Millisecond), Counters())
	if hits.Load() > 8 {
		t.Fatalf("server hammered: %d hits for 30 attempts (breaker must bound)", hits.Load())
	}
	if blocked == 0 {
		t.Fatal("breaker never fast-failed")
	}
	// other lane (different host:port = different gate key? same
	// hostname 127.0.0.1 - gate is per hostname, so use localhost)
	okScope := &Scope{Target: "localhost", InScope: []string{"localhost"}, RateLimitPerSec: 100, AllowedMethods: []string{"GET"}}
	okClient := NewClient(okScope)
	okURL := strings.Replace(okSrv.URL, "127.0.0.1", "localhost", 1)
	if _, err := okClient.Get(okURL); err != nil {
		t.Fatalf("other lane must complete during 429 pause: %v", err)
	}
	// resume: after cooldown one slow probe passes (bounded)
	time.Sleep(700 * time.Millisecond)
	before := hits.Load()
	_, _ = c.Get(srv.URL + "/same?x=1")
	if hits.Load()-before > 1 {
		t.Fatalf("resume probe unbounded: +%d hits", hits.Load()-before)
	}
	fmt.Println("429 lab bounded OK")
}

func TestWave5GlobalBucketSharedAcrossClients(t *testing.T) {
	resetCountersForTest()
	scope := &Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 20, AllowedMethods: []string{"GET"}}
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { w.WriteHeader(200) }))
	defer srv.Close()
	start := time.Now()
	// 10 clients x 1 request: per-client limiter would allow
	// all instantly; global bucket at 20/s needs ~450ms
	for i := 0; i < 10; i++ {
		c := NewClient(scope)
		if _, err := c.Get(fmt.Sprintf("%s/%d", srv.URL, i)); err != nil {
			t.Fatal(err)
		}
	}
	if el := time.Since(start); el < 300*time.Millisecond {
		t.Fatalf("global bucket not enforced across clients: %s", el)
	}
}

func TestWave5HumanToolError(t *testing.T) {
	got := HumanToolError("arjun", fmt.Errorf("PermissionError: [WinError 5] Access is denied: arjun.bat"))
	if strings.Contains(got, "WinError") || !strings.Contains(got, "permission denied") {
		t.Fatalf("raw error leaked to panel: %s", got)
	}
}

// Lab: burst triggers 429; smoothed same probes ~0 429.
func TestWave5SmoothedVsBurst(t *testing.T) {
	resetCountersForTest()
	var mu sync.Mutex
	var window []time.Time
	var hits, limited atomic.Int64
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		hits.Add(1)
		mu.Lock()
		now := time.Now()
		window = append(window, now)
		recent := 0
		for _, ts := range window {
			if now.Sub(ts) < 200*time.Millisecond {
				recent++
			}
		}
		mu.Unlock()
		if recent > 3 {
			limited.Add(1)
			w.WriteHeader(429)
			return
		}
		w.WriteHeader(200)
	}))
	defer srv.Close()
	// burst: 15 raw concurrent
	start := time.Now()
	var wg sync.WaitGroup
	for i := 0; i < 15; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			resp, err := http.Get(fmt.Sprintf("%s/p%d", srv.URL, i))
			if err == nil {
				resp.Body.Close()
			}
		}(i)
	}
	wg.Wait()
	burst429, burstWall := limited.Load(), time.Since(start)
	// smoothed: same 15 probes through gated client at scope cap 5/s
	resetCountersForTest()
	mu.Lock()
	window = nil
	mu.Unlock()
	limited.Store(0)
	scope := &Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1"}, RateLimitPerSec: 5, AllowedMethods: []string{"GET"}}
	c := NewClient(scope)
	start = time.Now()
	for i := 0; i < 15; i++ {
		if _, err := c.Get(fmt.Sprintf("%s/q%d", srv.URL, i)); err != nil {
			t.Fatal(err)
		}
	}
	smooth429, smoothWall := limited.Load(), time.Since(start)
	t.Logf("burst: 429=%d wall=%s | smoothed: 429=%d wall=%s counters=%+v",
		burst429, burstWall.Round(time.Millisecond), smooth429, smoothWall.Round(time.Millisecond), Counters())
	if burst429 == 0 {
		t.Fatal("lab server must 429 the burst")
	}
	if smooth429 != 0 {
		t.Fatalf("smoothed must avoid 429, got %d", smooth429)
	}
}

// Loopback rate allowance (suite16212 timeout root cause): the
// 5/sec hard cap protects external programs; a loopback twin/lab
// scope's explicit rate must be honoured, an external host must
// stay clamped at 5 even when Validate was skipped, and a later
// explicit scope rate must replace an earlier one (strictest-wins
// left a stale low cap on the host for the whole process).
func TestGateLoopbackRateHonouredExternalClamped(t *testing.T) {
	resetCountersForTest()
	defer resetCountersForTest()

	// External: rate 100 clamps to 5 — 3 slots need >= ~400ms.
	start := time.Now()
	for i := 0; i < 3; i++ {
		if err := hostGateWait("clamp.example.test", 100); err != nil {
			t.Fatal(err)
		}
	}
	if el := time.Since(start); el < 300*time.Millisecond {
		t.Fatalf("external host not clamped to 5/sec: 3 slots in %s", el)
	}

	// Loopback: rate 100 honoured — 20 slots well under the
	// ~3.8s the old clamp to 5/sec imposed.
	start = time.Now()
	for i := 0; i < 20; i++ {
		if err := hostGateWait("127.0.0.1", 100); err != nil {
			t.Fatal(err)
		}
	}
	if el := time.Since(start); el > 1500*time.Millisecond {
		t.Fatalf("loopback rate 100 not honoured: 20 slots in %s", el)
	}

	// Latest explicit scope wins: a slow scope first must not
	// permanently cap a later fast loopback scope.
	resetCountersForTest()
	if err := hostGateWait("127.0.0.1", 5); err != nil {
		t.Fatal(err)
	}
	start = time.Now()
	for i := 0; i < 20; i++ {
		if err := hostGateWait("127.0.0.1", 100); err != nil {
			t.Fatal(err)
		}
	}
	if el := time.Since(start); el > 1500*time.Millisecond {
		t.Fatalf("stale strictest cap survived a later scope: 20 slots in %s", el)
	}

	// Scope Validate mirrors the gate: loopback may exceed 5,
	// external may not.
	if err := (&Scope{Target: "127.0.0.1", RateLimitPerSec: 100}).Validate(); err != nil {
		t.Fatalf("loopback scope rate 100 must validate: %v", err)
	}
	if err := (&Scope{Target: "example.com", RateLimitPerSec: 100}).Validate(); err == nil {
		t.Fatal("external scope rate 100 must not validate")
	}
}
