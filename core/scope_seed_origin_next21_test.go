package core

import (
	"os"
	"path/filepath"
	"testing"
)

// NEXT21: typed scheme+port preserved as seed origin, scope
// matching stays bare-host.
func TestParseSeedOriginNext21(t *testing.T) {
	cases := []struct{ in, origin, host string }{
		{"http://127.0.0.1:12841", "http://127.0.0.1:12841", "127.0.0.1"},
		{"127.0.0.1:12841", "http://127.0.0.1:12841", "127.0.0.1"},
		{"localhost:3000", "http://localhost:3000", "localhost"},
		{"https://example.com:8443", "https://example.com:8443", "example.com"},
		{"example.com:8443", "https://example.com:8443", "example.com"},
		{"http://example.com", "http://example.com", "example.com"},
		{"http://example.com:80", "http://example.com", "example.com"},
		{"https://example.com", "", "example.com"},
		{"https://example.com:443", "", "example.com"},
		{"example.com", "", "example.com"},
		// Pasted deep link: path/query/fragment discarded,
		// never stored (merge fix vs TUI AddTargetToScope).
		{"https://api.example.com/x?y=1#z", "", "api.example.com"},
		{"http://127.0.0.1:12841/deep?x=1", "http://127.0.0.1:12841", "127.0.0.1"},
	}
	for _, c := range cases {
		origin, host, err := ParseSeedOrigin(c.in)
		if err != nil || origin != c.origin || host != c.host {
			t.Errorf("ParseSeedOrigin(%q) = %q,%q,%v want %q,%q", c.in, origin, host, err, c.origin, c.host)
		}
	}
	for _, bad := range []string{
		"http://user:pass@127.0.0.1:12841", // credential never into scope.yaml
		"ftp://example.com:21",
		"http://127.0.0.1:99999",
	} {
		if _, _, err := ParseSeedOrigin(bad); err == nil {
			t.Errorf("ParseSeedOrigin(%q) accepted, want refusal", bad)
		}
	}
}

func TestSeedOriginScopeNext21(t *testing.T) {
	dir := t.TempDir()
	p := filepath.Join(dir, "scope.yaml")
	body := "target: 127.0.0.1\nseed_origin: http://127.0.0.1:12841\nin_scope:\n  - 127.0.0.1\nout_of_scope:\n  - payments.127.0.0.1\nrate_limit: 5\n"
	if err := os.WriteFile(p, []byte(body), 0o644); err != nil {
		t.Fatal(err)
	}
	s, err := LoadScope(p)
	if err != nil {
		t.Fatal(err)
	}
	if err := s.Validate(); err != nil {
		t.Fatalf("validate: %v", err)
	}
	if got := s.CrawlBases(); len(got) != 1 || got[0] != "http://127.0.0.1:12841" {
		t.Fatalf("CrawlBases = %v, want seed origin (not https://127.0.0.1:443)", got)
	}
	// Scope matching unchanged: bare host in, OOS out, other host out.
	if !s.HostAllowed("127.0.0.1") || s.HostAllowed("payments.127.0.0.1") || s.HostAllowed("example.com") {
		t.Fatal("HostAllowed changed by seed origin")
	}
	// --base-url Bases still outrank seed origin.
	s.Bases = []string{"http://127.0.0.1:9999"}
	if got := s.CrawlBases(); got[0] != "http://127.0.0.1:9999" {
		t.Fatalf("Bases must outrank seed origin, got %v", got)
	}
	// Seed origin for a host outside scope is refused (no widening).
	s2 := &Scope{Target: "example.com", InScope: []string{"example.com"},
		SeedOrigin: "http://127.0.0.1:12841", RateLimitPerSec: 5}
	if err := s2.Validate(); err == nil {
		t.Fatal("out-of-scope seed_origin accepted")
	}
	// OOS host seed origin refused even if also in in_scope.
	s3 := &Scope{Target: "example.com", InScope: []string{"example.com", "pay.example.com"},
		OutOfScope: []string{"pay.example.com"}, SeedOrigin: "https://pay.example.com:8443", RateLimitPerSec: 5}
	if err := s3.Validate(); err == nil {
		t.Fatal("OOS seed_origin accepted")
	}
}
