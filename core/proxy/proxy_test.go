package proxy

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func mustURL(t *testing.T, raw string) *url.URL {
	t.Helper()
	u, err := url.Parse(raw)
	if err != nil {
		t.Fatal(err)
	}
	return u
}

func cfgWith(proxies ...string) *Config {
	cfg := Defaults()
	cfg.RotateEvery = 2
	cfg.CooldownSec = 600
	cfg.Proxies = proxies
	return cfg
}

// TestProxyPoolRotation: 3 proxies, rotate_every=2 — the
// proxy changes every 2 requests (p1 p1 p2 p2 p3 p3 p1...).
// A dead proxy goes into cooldown and the next proxy is used.
func TestProxyPoolRotation(t *testing.T) {
	p := New(cfgWith(
		"http://proxy1.example.com:8080",
		"http://proxy2.example.com:8080",
		"http://proxy3.example.com:8080",
	))
	want := []string{
		"proxy1.example.com:8080", "proxy1.example.com:8080",
		"proxy2.example.com:8080", "proxy2.example.com:8080",
		"proxy3.example.com:8080", "proxy3.example.com:8080",
		"proxy1.example.com:8080",
	}
	for i, w := range want {
		got := p.Select()
		if got == nil {
			t.Fatalf("Select #%d: got nil, want %s", i+1, w)
		}
		if got.Host != w {
			t.Fatalf("Select #%d: got %s, want %s", i+1, got.Host, w)
		}
	}

	// Kill proxy2: it must be skipped until its cooldown ends.
	p2 := mustURL(t, "http://proxy2.example.com:8080")
	p.ReportFailure(p2)
	seen := map[string]bool{}
	for i := 0; i < 6; i++ {
		if u := p.Select(); u != nil {
			seen[u.Host] = true
		}
	}
	if seen["proxy2.example.com:8080"] {
		t.Fatal("a proxy in cooldown must not be selected")
	}
	if !seen["proxy1.example.com:8080"] || !seen["proxy3.example.com:8080"] {
		t.Fatalf("healthy proxies must still rotate, saw %v", seen)
	}
	if p.Healthy() != 2 {
		t.Fatalf("Healthy() = %d, want 2 (proxy2 cooling down)", p.Healthy())
	}
}

// TestProxyPoolEmptyIsDirect: no pool / no proxies / disabled
// all mean Select returns nil — direct connection.
func TestProxyPoolEmptyIsDirect(t *testing.T) {
	var nilPool *Pool
	if nilPool.Select() != nil {
		t.Fatal("a nil pool must select direct (nil)")
	}
	if New(nil).Select() != nil {
		t.Fatal("a nil config must select direct (nil)")
	}
	cfg := Defaults()
	cfg.Proxies = nil
	if New(cfg).Select() != nil {
		t.Fatal("an empty proxy list must select direct (nil)")
	}
	cfg.Enabled = false
	cfg.Proxies = []string{"http://proxy1.example.com:8080"}
	if New(cfg).Select() != nil {
		t.Fatal("a disabled config must select direct (nil)")
	}
}

// TestProxyConfigValidation: a bad URL is a startup error
// (never a half-run); an unresolvable env reference skips
// that proxy instead of failing the run.
func TestProxyConfigValidation(t *testing.T) {
	dir := t.TempDir()

	bad := filepath.Join(dir, "bad.yaml")
	if err := os.WriteFile(bad, []byte("enabled: true\nproxies:\n  - \"://not a url\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(bad); err == nil {
		t.Fatal("a malformed proxy URL must be a load error")
	}

	badScheme := filepath.Join(dir, "scheme.yaml")
	if err := os.WriteFile(badScheme, []byte("proxies:\n  - \"ftp://proxy.example.com:21\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(badScheme); err == nil {
		t.Fatal("an unsupported proxy scheme must be a load error")
	}

	unknown := filepath.Join(dir, "unknown.yaml")
	if err := os.WriteFile(unknown, []byte("frobnicate: true\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err := Load(unknown); err == nil {
		t.Fatal("an unknown key must be a load error")
	}

	// Missing env var: the proxy is skipped, the run continues.
	t.Setenv("PROXY_TEST_MISSING_VAR", "")
	missing := filepath.Join(dir, "missing.yaml")
	if err := os.WriteFile(missing, []byte("proxies:\n  - \"http://user:${PROXY_TEST_MISSING_VAR}@proxy.example.com:8080\"\n  - \"http://proxy2.example.com:8080\"\n"), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(missing)
	if err != nil {
		t.Fatalf("an unresolvable env reference must not fail the load: %v", err)
	}
	if len(cfg.Proxies) != 1 || cfg.Proxies[0] != "http://proxy2.example.com:8080" {
		t.Fatalf("the unresolvable proxy must be skipped, kept %v", cfg.Proxies)
	}
	if len(cfg.Skipped) != 1 {
		t.Fatalf("the skip must be recorded, got %v", cfg.Skipped)
	}

	// Missing file: direct connection, no error.
	cfg, err = Load(filepath.Join(dir, "does-not-exist.yaml"))
	if err != nil {
		t.Fatalf("a missing proxies.yaml must not error: %v", err)
	}
	if len(cfg.Proxies) != 0 {
		t.Fatalf("a missing proxies.yaml must mean no proxies, got %v", cfg.Proxies)
	}
}

// TestProxyConfigAuthFromEnv: auth comes from an env reference
// (never plaintext in the file); the resolved credential lands
// in the pool URL's userinfo in memory only.
func TestProxyConfigAuthFromEnv(t *testing.T) {
	t.Setenv("PROXY_TEST_AUTH", "alice:s3cret")
	dir := t.TempDir()
	path := filepath.Join(dir, "proxies.yaml")
	body := "proxies:\n  - \"http://proxy1.example.com:8080\"\nauth:\n  proxy1.example.com: \"${PROXY_TEST_AUTH}\"\n"
	if err := os.WriteFile(path, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	cfg, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	p := New(cfg)
	u := p.Select()
	if u == nil {
		t.Fatal("the proxy must be selected")
	}
	if u.User == nil {
		t.Fatal("the env-resolved auth must land in the URL userinfo")
	}
	pw, ok := u.User.Password()
	if !ok || pw != "s3cret" {
		t.Fatalf("the resolved password must be in the userinfo, got user=%v", u.User)
	}
	// And it must never appear in a redacted log line.
	if strings.Contains(RedactURL(u.String()), "s3cret") {
		t.Fatal("RedactURL must strip credentials")
	}
	if strings.Contains(RedactURL(u.String()), "alice") {
		t.Fatal("RedactURL must strip the username too")
	}
}

// TestProxyTransportForwardsThroughProxy: a request sent
// through a pool proxy actually goes through the proxy (the
// fake proxy sees an absolute-URI request), proving the
// transport wiring end to end.
func TestProxyTransportForwardsThroughProxy(t *testing.T) {
	seen := make(chan string, 1)
	fakeProxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// A forward proxy receives the absolute URI.
		seen <- r.URL.String()
		fmt.Fprintln(w, "proxied-ok")
	}))
	defer fakeProxy.Close()

	cfg := Defaults()
	cfg.RotateEvery = 1
	cfg.Proxies = []string{fakeProxy.URL}
	p := New(cfg)
	u := p.Select()
	if u == nil {
		t.Fatal("the fake proxy must be selected")
	}
	client := ClientFor(u, false)
	resp, err := client.Get("http://example.test/some/path")
	if err != nil {
		t.Fatalf("request through the proxy must succeed: %v", err)
	}
	defer resp.Body.Close()
	select {
	case got := <-seen:
		if !strings.Contains(got, "example.test/some/path") {
			t.Fatalf("the proxy must see the absolute target URI, saw %q", got)
		}
	case <-time.After(5 * time.Second):
		t.Fatal("the fake proxy never saw the request")
	}
}

// TestProxyCooldownExpiry: a cooled-down proxy returns to
// rotation once its cooldown passes (short cooldown via the
// test clock).
func TestProxyCooldownExpiry(t *testing.T) {
	p := New(cfgWith("http://proxy1.example.com:8080", "http://proxy2.example.com:8080"))
	now := time.Now()
	p.now = func() time.Time { return now }
	p.ReportFailure(mustURL(t, "http://proxy1.example.com:8080"))
	if p.Healthy() != 1 {
		t.Fatalf("Healthy() = %d, want 1 right after the failure", p.Healthy())
	}
	now = now.Add(601 * time.Second)
	if p.Healthy() != 2 {
		t.Fatalf("Healthy() = %d, want 2 after the cooldown expires", p.Healthy())
	}
}

// TestPoolRotate (Resilience Phase B): Rotate advances the
// rotation to the next healthy proxy at once — the next
// Select lands on a different proxy, without waiting for the
// next rotate_every boundary, and the new proxy serves a full
// window. A 429 rotates the IP, so the next request goes out
// on a new IP. Rotate skips a proxy in cooldown, and is a
// no-op on a nil/empty pool.
func TestPoolRotate(t *testing.T) {
	p := New(cfgWith(
		"http://proxy1.example.com:8080",
		"http://proxy2.example.com:8080",
		"http://proxy3.example.com:8080",
	))
	if got := p.Select(); got == nil || got.Host != "proxy1.example.com:8080" {
		t.Fatalf("first Select = %v, want proxy1", got)
	}
	// The second select would still be proxy1 (same window)
	// — Rotate forces the next one onto proxy2 at once.
	p.Rotate()
	if got := p.Select(); got == nil || got.Host != "proxy2.example.com:8080" {
		t.Fatalf("Select after Rotate = %v, want proxy2", got)
	}
	// The forced rotation starts a new window on proxy2: the
	// next select is still proxy2 (rotate_every=2).
	if got := p.Select(); got == nil || got.Host != "proxy2.example.com:8080" {
		t.Fatalf("Select after the forced rotation = %v, want proxy2 (new window)", got)
	}
	// The window then rotates on to proxy3.
	if got := p.Select(); got == nil || got.Host != "proxy3.example.com:8080" {
		t.Fatalf("Select after the new window = %v, want proxy3", got)
	}
	// Rotate skips a proxy in cooldown: kill proxy1, rotate
	// from proxy3 — the next healthy proxy after proxy3 is
	// proxy2 (proxy1 is cooling down, proxy3 is current).
	p1 := mustURL(t, "http://proxy1.example.com:8080")
	p.ReportFailure(p1)
	p.Rotate()
	if got := p.Select(); got == nil || got.Host != "proxy2.example.com:8080" {
		t.Fatalf("Select after Rotate past a cooling proxy = %v, want proxy2", got)
	}
	// Rotate on a nil/empty pool is a no-op (no panic).
	var nilPool *Pool
	nilPool.Rotate()
	empty := New(cfgWith())
	empty.Rotate()
	if empty.Select() != nil {
		t.Fatal("an empty pool must still select direct (nil) after Rotate")
	}
}
