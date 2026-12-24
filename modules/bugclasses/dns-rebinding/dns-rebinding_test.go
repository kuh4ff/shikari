package dnsrebinding

import (
	"net"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestIsPrivateIP(t *testing.T) {
	cases := []struct {
		ip   string
		want bool
	}{
		{"127.0.0.1", true},             // loopback
		{"::1", true},                   // loopback v6
		{"10.0.0.5", true},              // RFC1918
		{"172.16.0.1", true},            // RFC1918
		{"192.168.1.1", true},           // RFC1918
		{"169.254.1.1", true},           // link-local
		{"100.64.0.1", true},            // CGNAT shared space
		{"0.0.0.0", true},               // unspecified
		{"8.8.8.8", false},              // public
		{"1.1.1.1", false},              // public
		{"2001:4860:4860::8888", false}, // public v6
		{"172.32.0.1", false},           // just outside 172.16/12
	}
	for _, tc := range cases {
		if got := isPrivateIP(net.ParseIP(tc.ip)); got != tc.want {
			t.Errorf("isPrivateIP(%s) = %v, want %v", tc.ip, got, tc.want)
		}
	}
}

func TestClassifyIPs(t *testing.T) {
	ips := []net.IP{net.ParseIP("8.8.8.8"), net.ParseIP("10.0.0.1")}
	priv, pub := classifyIPs(ips)
	if len(priv) != 1 || len(pub) != 1 {
		t.Fatalf("want 1 private + 1 public, got %v / %v", priv, pub)
	}
}

// TestRunLocalhost uses localhost, which resolves via /etc/hosts to
// 127.0.0.1 without any external DNS. If the sandbox cannot resolve
// localhost this test fails loudly rather than silently passing.
// The target itself (127.0.0.1) is EXCLUDED from the check — it is
// the site under test, not a rebinding candidate — so exactly one
// candidate is expected: the localhost subdomain (-> ::1, 127.0.0.1).
func TestRunLocalhost(t *testing.T) {
	inv := discovery.Inventory{Target: "127.0.0.1", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/", URL: "http://127.0.0.1/", Subdomain: "localhost"},
	}}
	// Wave2-R: localhost must be IN scope to be flagged; an
	// out-of-scope inventory host is never resolved or reported
	// (see TestWave2ROutOfScopeHostNotResolved).
	scope := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1", "localhost"}}
	cands, _ := Hunter{}.Run(nil, inv, scope)
	if len(cands) != 1 {
		t.Fatalf("want 1 candidate (localhost only; target itself is excluded), got %+v", cands)
	}
	local := cands[0]
	if local.URL != "https://localhost" {
		t.Fatalf("want a localhost candidate, got %+v", local)
	}
	if local.Severity != "Low" {
		t.Fatalf("want Low severity, got %+v", local)
	}
	ok, _ := (Hunter{}).Reconfirm(nil, local)
	if !ok {
		t.Fatal("want reconfirm to reproduce localhost private resolution")
	}
}

func TestRunClean(t *testing.T) {
	// 127.0.0.1 as the only host is private, so use a public-only
	// inventory host instead: example.com resolves publicly when DNS
	// is available; skip the test when DNS is unavailable.
	ips, err := net.LookupIP("example.com")
	if err != nil {
		t.Skip("DNS unavailable in sandbox, skipping public-host run test")
	}
	priv, _ := classifyIPs(ips)
	if len(priv) != 0 {
		t.Skip("example.com unexpectedly resolves privately here")
	}
	inv := discovery.Inventory{Target: "example.com", Endpoints: []discovery.Endpoint{
		{Method: "GET", Path: "/", URL: "https://example.com/", Subdomain: "example.com"},
	}}
	scope := &core.Scope{Target: "example.com", InScope: []string{"example.com"}}
	cands, _ := Hunter{}.Run(nil, inv, scope)
	if len(cands) != 0 {
		t.Fatalf("want 0 candidates for public-only hosts, got %+v", cands)
	}
}
