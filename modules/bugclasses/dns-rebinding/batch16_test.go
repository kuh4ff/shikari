package dnsrebinding

import (
	"net"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

func TestBatch16PrivateRangesAndNilScope(t *testing.T) {
	for _, ip := range []string{"192.0.2.1", "198.51.100.1", "203.0.113.1", "240.0.0.1", "0.1.2.3", "::ffff:10.0.0.1", "198.18.0.1"} {
		if !isPrivateIP(net.ParseIP(ip)) {
			t.Errorf("want %s non-routable", ip)
		}
	}
	if isPrivateIP(net.ParseIP("8.8.8.8")) {
		t.Fatal("8.8.8.8 must be public")
	}
	// Nil scope must not panic and must fail closed (P0
	// 2026-12-22): no scope, no hosts dispatched.
	inv := discovery.Inventory{Endpoints: []discovery.Endpoint{{URL: "https://api.x.example/a"}}}
	hosts := inventoryHosts(inv, nil)
	if len(hosts) != 0 {
		t.Fatalf("nil-scope hosts must be empty (fail closed): %v", hosts)
	}
	// Exact-IP reconfirm: wanted 10.0.0.10, resolver returns 10.0.0.1.
	old := lookupIP
	lookupIP = func(host string) ([]net.IP, error) { return []net.IP{net.ParseIP("10.0.0.1")}, nil }
	defer func() { lookupIP = old }()
	ok, _ := Hunter{}.Reconfirm(nil, core.Candidate{URL: "https://h.example", Proof: "host: h.example; private: 10.0.0.10; all: 10.0.0.10"})
	if ok {
		t.Fatal("substring IP reconfirm FP")
	}
}
