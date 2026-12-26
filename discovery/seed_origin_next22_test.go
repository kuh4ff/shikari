package discovery

import (
	"strings"
	"testing"

	"shikari/core"
)

// NEXT22 (INSTALL-NEXT21 baki): seed-origin hone par discover
// secondary base bina-port (http://host :80) jodta tha. Ab
// fabricated/target-host default-port base seed origin par
// collapse hota hai; evidence base (explicit port / dusra
// host) waisa hi rehta hai.
func TestLiveInScopeBasesSeedOriginNext22(t *testing.T) {
	s := &core.Scope{
		Target:     "127.0.0.1",
		InScope:    []string{"127.0.0.1", "*.example.com", "example.com"},
		SeedOrigin: "http://127.0.0.1:12951",
	}
	results := []SubdomainResult{
		{Name: "127.0.0.1", Live: true},                                            // seed row, no URL
		{Name: "127.0.0.1", Live: true, URL: "http://127.0.0.1"},                   // bina-port secondary
		{Name: "127.0.0.1", Live: true, URL: "https://127.0.0.1"},                  // bina-port secondary
		{Name: "api.example.com", Live: true, URL: "https://api.example.com:8443"}, // evidence, keep
		{Name: "dev.example.com", Live: true},                                      // fabricated -> seed scheme+port
		{Name: "oos.other.com", Live: true, URL: "https://oos.other.com"},          // OOS never
	}
	bases := LiveInScopeBases(results, s)
	joined := strings.Join(bases, ",")
	for _, bad := range []string{"http://127.0.0.1,", "https://127.0.0.1", "oos.other.com"} {
		if strings.Contains(joined+",", bad) && bad != "https://127.0.0.1" {
			t.Fatalf("bina-port/OOS base leaked: %v", bases)
		}
	}
	if strings.Contains(joined, "https://127.0.0.1") {
		t.Fatalf("https bina-port seed base leaked: %v", bases)
	}
	seedCount := 0
	for _, b := range bases {
		if b == "http://127.0.0.1:12951" {
			seedCount++
		}
	}
	if seedCount != 1 {
		t.Fatalf("seed base count=%d want exactly 1 distinct: %v", seedCount, bases)
	}
	if !strings.Contains(joined, "https://api.example.com:8443") {
		t.Fatalf("evidence base rewritten/dropped: %v", bases)
	}
	if !strings.Contains(joined, "http://dev.example.com:12951") {
		t.Fatalf("fabricated base must carry seed scheme+port: %v", bases)
	}
	// No seed origin: purana vyavhaar waisa hi.
	s2 := &core.Scope{Target: "example.com", InScope: []string{"example.com"}}
	b2 := LiveInScopeBases([]SubdomainResult{{Name: "example.com", Live: true}}, s2)
	if len(b2) != 1 || b2[0] != "https://example.com" {
		t.Fatalf("no-seed bases = %v", b2)
	}
}
