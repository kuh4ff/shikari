package core

import (
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"
)

// Lane D bug audit regressions (2026-12-18).

func TestLaneDScopeBOMAndListIndent(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "scope.yaml")
	data := "\ufefftarget: example.com\nrate_limit: 3\nin_scope:\n    - api.example.com\n\t- www.example.com\nblocked_paths:\n  - /admin\n  - \n"
	if err := os.WriteFile(p, []byte(data), 0o600); err != nil {
		t.Fatal(err)
	}
	s, err := LoadScope(p)
	if err != nil {
		t.Fatal(err)
	}
	if s.Target != "example.com" || !s.HostAllowed("api.example.com") || !s.HostAllowed("www.example.com") {
		t.Fatalf("BOM/indent parse failed: %+v", s)
	}
	if err := s.Validate(); err != nil {
		t.Fatal(err)
	}
	if !s.PathBlocked("/./admin") || !s.PathBlocked("//admin/x") || !s.PathBlocked("/x/../admin") {
		t.Fatal("blocked path normalisation bypass")
	}
	if s.PathBlocked("/public") {
		t.Fatal("empty blocked entry blocked everything")
	}
	if s.PathBlocked("/administrator") {
		t.Fatal("prefix over-block: /administrator blocked by /admin")
	}
}

func TestLaneDScopeRateStrictAndNilSafe(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "scope.yaml")
	_ = os.WriteFile(p, []byte("target: example.com\nrate_limit: 5abc\n"), 0o600)
	if _, err := LoadScope(p); err == nil {
		t.Fatal("rate_limit 5abc accepted")
	}
	var s *Scope
	if s.HostAllowed("example.com") || s.MethodAllowed("GET") || !s.PathBlocked("/x") {
		t.Fatal("nil scope not fail-closed")
	}
	if err := s.Validate(); err == nil {
		t.Fatal("nil scope Validate passed")
	}
	if s.ScopeTargets() != nil || s.CrawlBases() != nil {
		t.Fatal("nil scope list methods not nil-safe")
	}
}

func TestLaneDRedirectScopeGuard(t *testing.T) {
	s := &Scope{Target: "example.com", BlockedPaths: []string{"/admin"}}
	check := scopeRedirectChecker(s)
	mk := func(raw string) *http.Request {
		u, _ := url.Parse(raw)
		return &http.Request{URL: u}
	}
	if err := check(mk("https://example.com/ok"), nil); err != nil {
		t.Fatalf("in-scope redirect refused: %v", err)
	}
	for _, raw := range []string{
		"https://evil.example.net/ok",
		"https://example.com/admin/panel",
		"https://example.com/./admin",
		"file:///etc/passwd",
	} {
		if err := check(mk(raw), nil); err == nil {
			t.Fatalf("redirect %s allowed", raw)
		}
	}
	via := make([]*http.Request, 10)
	if err := check(mk("https://example.com/ok"), via); err == nil {
		t.Fatal("redirect loop allowed")
	}
	c := NewClient(nil)
	if c.Scope == nil || c.Scope.HostAllowed("example.com") {
		t.Fatal("NewClient(nil) not fail-closed")
	}
	if _, err := c.Get("file:///etc/passwd"); err == nil {
		t.Fatal("file scheme allowed")
	}
	if IsBlocked(nil) {
		t.Fatal("IsBlocked(nil) true")
	}
}

func TestLaneDRateGateHostCaseAndRetryAfterCap(t *testing.T) {
	resetCountersForTest()
	defer resetCountersForTest()
	g1 := gateFor("EXAMPLE.com.", 100)
	g2 := gateFor("example.com", 5)
	if g1 != g2 {
		t.Fatal("host case/dot split the rate lane")
	}
	g1.mu.Lock()
	rate := g1.ratePerSec
	g1.mu.Unlock()
	if rate != 5 {
		t.Fatalf("rate cap = %d, want 5", rate)
	}
	if d := parseRetryAfter("999999999"); d != 300*time.Second {
		t.Fatalf("Retry-After cap = %v", d)
	}
	if d := parseRetryAfter("10"); d != 10*time.Second {
		t.Fatalf("Retry-After 10 = %v", d)
	}
}

func TestLaneDHalfOpenProbeFailureReopens(t *testing.T) {
	resetCountersForTest()
	defer resetCountersForTest()
	host := "halfopen.example.com"
	g := gateFor(host, 5)
	g.mu.Lock()
	g.consecutive429 = breakerThreshold
	g.breakerUntil = time.Now().Add(-time.Second)
	g.mu.Unlock()
	if err := hostGateWait(host, 5); err != nil {
		t.Fatalf("half-open probe refused: %v", err)
	}
	// Second concurrent request must fast-fail, not fall through.
	if err := hostGateWait(host, 5); err == nil {
		t.Fatal("second request fell through half-open breaker")
	}
	// Probe fails with 500: breaker re-opens for a cooldown.
	hostGateReport(host, 500, "")
	if err := hostGateWait(host, 5); err == nil {
		t.Fatal("failed probe left lane open")
	}
}

func TestLaneDCacheCloneIsolation(t *testing.T) {
	resetCountersForTest()
	defer resetCountersForTest()
	r := &Result{Status: 200, Body: "orig", Headers: http.Header{"X-A": []string{"1"}}}
	getCacheStore("https://example.com/", r)
	r.Body = "mutated"
	r.Headers.Set("X-A", "2")
	got, ok := getCacheLookup("https://example.com/")
	if !ok || got.Body != "orig" || got.Headers.Get("X-A") != "1" {
		t.Fatalf("cache corrupted by caller mutation: %+v", got)
	}
	got.Body = "again"
	got2, _ := getCacheLookup("https://example.com/")
	if got2.Body != "orig" {
		t.Fatal("cache lookup returned shared pointer")
	}
}

func TestLaneDSessionFailClosed(t *testing.T) {
	s := Session{
		Role:    "test-a",
		Target:  "example.com",
		Cookie:  "sid=secret",
		Cookies: []SessionCookie{{Name: "sid", Value: "secret", Domain: "example.com"}},
		Headers: map[string]string{"Authorization": "Bearer secret"},
	}
	if got := s.HeaderForURL("://bad url"); got != "" {
		t.Fatalf("cookie blasted at unparseable URL: %q", got)
	}
	h := s.AuthHeaders("https://other.example.net/")
	if _, ok := h["Authorization"]; ok {
		t.Fatal("bearer replayed at non-target host")
	}
	h = s.AuthHeaders("https://api.example.com/")
	if h["Authorization"] == "" {
		t.Fatal("bearer withheld from target subdomain")
	}
}
