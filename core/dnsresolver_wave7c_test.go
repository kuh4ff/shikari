package core

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/http/httptest"
	"net/netip"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/miekg/dns"
)

// labDNSServer serves a wildcard zone: *.lab.test -> 203.0.113.10,
// real.lab.test -> 203.0.113.20 (TEST-NET-3, documentation range).
func labDNSServer(t *testing.T) string {
	t.Helper()
	mux := dns.NewServeMux()
	mux.HandleFunc("lab.test.", func(w dns.ResponseWriter, r *dns.Msg) {
		m := new(dns.Msg)
		m.SetReply(r)
		for _, q := range r.Question {
			ip := "203.0.113.10"
			if strings.HasPrefix(q.Name, "real.") {
				ip = "203.0.113.20"
			}
			if q.Qtype == dns.TypeA {
				m.Answer = append(m.Answer, &dns.A{
					Hdr: dns.RR_Header{Name: q.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60},
					A:   net.ParseIP(ip),
				})
			}
		}
		_ = w.WriteMsg(m)
	})
	pc, err := net.ListenPacket("udp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	srv := &dns.Server{PacketConn: pc, Handler: mux}
	go func() { _ = srv.ActivateAndServe() }()
	t.Cleanup(func() { _ = srv.Shutdown() })
	// Serve TCP on the same port, like every real resolver
	// (RFC 7766). Required in sandboxes that block
	// unconnected UDP replies (sendmsg: operation not
	// permitted — proven 25 Dec 2026: the query reached the
	// handler, the UDP reply was refused, the client timed
	// out): the resolver's TCP fallback then answers the
	// same zone. On a normal machine UDP answers first and
	// TCP is never used.
	ln, err := net.Listen("tcp", pc.LocalAddr().String())
	if err != nil {
		t.Fatal(err)
	}
	tsrv := &dns.Server{Listener: ln, Handler: mux}
	go func() { _ = tsrv.ActivateAndServe() }()
	t.Cleanup(func() { _ = tsrv.Shutdown() })
	return pc.LocalAddr().String()
}

func TestWave7CWildcardLab(t *testing.T) {
	lab := labDNSServer(t)
	r := NewDNSResolver(DNSConfig{Servers: []string{lab}, Pin: true, Timeout: 2 * time.Second})
	ctx := context.Background()
	wild, isWild, err := r.DetectWildcard(ctx, "lab.test")
	if err != nil || !isWild {
		t.Fatalf("DetectWildcard = %v,%v,%v", wild, isWild, err)
	}
	hosts := map[string][]netip.Addr{}
	for _, h := range []string{"real.lab.test", "fake1.lab.test", "fake2.lab.test"} {
		addrs, _, err := r.Resolve(ctx, h)
		if err != nil {
			t.Fatalf("Resolve %s: %v", h, err)
		}
		hosts[h] = addrs
	}
	kept, dropped := FilterWildcardHosts(hosts, wild, "lab.test")
	if len(kept) != 1 || kept[0] != "real.lab.test" || len(dropped) != 2 {
		t.Fatalf("kept=%v dropped=%v", kept, dropped)
	}
	t.Logf("wildcard=%v kept=%v dropped=%v", wild, kept, dropped)
}

func TestWave7CFailoverAndCache(t *testing.T) {
	lab := labDNSServer(t)
	r := NewDNSResolver(DNSConfig{Servers: []string{"127.0.0.1:1", lab}, Pin: true, Timeout: 400 * time.Millisecond})
	ctx := context.Background()
	addrs, source, err := r.Resolve(ctx, "real.lab.test")
	if err != nil || len(addrs) == 0 {
		t.Fatalf("failover resolve: %v %v", addrs, err)
	}
	if !strings.Contains(source, "failover") {
		t.Fatalf("source %q must honestly report failover", source)
	}
	if _, source2, err := r.Resolve(ctx, "real.lab.test"); err != nil || source2 != "cache" {
		t.Fatalf("second resolve source=%q err=%v, want cache", source2, err)
	}
	st := r.Stats()
	if st.Failovers < 1 || st.Hits < 1 || st.Misses < 1 {
		t.Fatalf("stats=%+v", st)
	}
	t.Logf("source=%s stats=%+v", source, st)
}

func TestWave7CDoHWireSim(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if ct := req.Header.Get("Content-Type"); ct != "application/dns-message" {
			t.Errorf("DoH content-type %q", ct)
		}
		buf := make([]byte, 4096)
		n, _ := req.Body.Read(buf)
		q := new(dns.Msg)
		if err := q.Unpack(buf[:n]); err != nil {
			t.Errorf("unpack: %v", err)
			return
		}
		m := new(dns.Msg)
		m.SetReply(q)
		for _, question := range q.Question {
			switch question.Qtype {
			case dns.TypeA:
				m.Answer = append(m.Answer, &dns.A{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 60}, A: net.ParseIP("93.184.216.34")})
			case dns.TypeAAAA:
				m.Answer = append(m.Answer, &dns.AAAA{Hdr: dns.RR_Header{Name: question.Name, Rrtype: dns.TypeAAAA, Class: dns.ClassINET, Ttl: 60}, AAAA: net.ParseIP("2606:2800:220:1:248:1893:25c8:1946")})
			}
		}
		out, _ := m.Pack()
		w.Header().Set("Content-Type", "application/dns-message")
		_, _ = w.Write(out)
	}))
	defer srv.Close()
	r := NewDNSResolver(DNSConfig{DoHURL: srv.URL, Pin: true, Timeout: 2 * time.Second})
	addrs, source, err := r.Resolve(context.Background(), "example.com")
	if err != nil || source != "doh" || len(addrs) != 2 {
		t.Fatalf("doh addrs=%v source=%q err=%v", addrs, source, err)
	}
	var v4, v6 bool
	for _, a := range addrs {
		v4 = v4 || a.Is4()
		v6 = v6 || a.Is6()
	}
	if !v4 || !v6 {
		t.Fatalf("want v4+v6, got %v", addrs)
	}
	t.Logf("doh addrs=%v", addrs)
}

func TestWave7CRebindingPin(t *testing.T) {
	var calls atomic.Int32
	r := NewDNSResolver(DNSConfig{Pin: true})
	r.LookupFunc = func(ctx context.Context, server, host string) ([]netip.Addr, error) {
		if calls.Add(1) == 1 {
			return []netip.Addr{netip.MustParseAddr("93.184.216.34")}, nil
		}
		return []netip.Addr{netip.MustParseAddr("10.0.0.5")}, nil
	}
	ctx := context.Background()
	if _, _, err := r.ResolveValidated(ctx, "target.example", false); err != nil {
		t.Fatalf("first validated resolve: %v", err)
	}
	if _, _, err := r.ForceResolveValidated(ctx, "target.example", false); err == nil ||
		!strings.Contains(err.Error(), "rebinding") && !strings.Contains(err.Error(), "private") {
		t.Fatalf("second resolution to private must be blocked, err=%v", err)
	}
	// Multi-record public+private is blocked outright.
	r2 := NewDNSResolver(DNSConfig{Pin: true})
	r2.LookupFunc = func(ctx context.Context, server, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("93.184.216.34"), netip.MustParseAddr("169.254.169.254")}, nil
	}
	if _, _, err := r2.ResolveValidated(ctx, "target.example", false); err == nil {
		t.Fatal("public+metadata multi-record must be blocked")
	}
	for _, bad := range []string{"10.0.0.1", "127.0.0.1", "::1", "fe80::1", "169.254.169.254", "::ffff:10.0.0.1", "192.168.1.1", "100.64.0.1", "fd00::1"} {
		if !IsForbiddenIP(netip.MustParseAddr(bad)) {
			t.Errorf("IsForbiddenIP(%s)=false", bad)
		}
	}
	if IsForbiddenIP(netip.MustParseAddr("8.8.8.8")) || IsForbiddenIP(netip.MustParseAddr("2606:4700:4700::1111")) {
		t.Error("public IPs must not be forbidden")
	}
}

func TestWave7CPinnedDialScopeGuard(t *testing.T) {
	upstream := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		fmt.Fprintf(w, "host=%s", req.Host)
	}))
	defer upstream.Close()
	port := upstream.URL[strings.LastIndex(upstream.URL, ":")+1:]

	// Hostname resolving to loopback: blocked by default...
	scope := &Scope{Target: "lab.test", InScope: []string{"lab.test"}, RateLimitPerSec: 5, AllowedMethods: []string{"GET"}}
	c := NewClient(scope)
	c.Resolver.LookupFunc = func(ctx context.Context, server, host string) ([]netip.Addr, error) {
		return []netip.Addr{netip.MustParseAddr("127.0.0.1")}, nil
	}
	if _, err := c.Get("http://lab.test:" + port + "/"); err == nil || !strings.Contains(err.Error(), "dns") {
		t.Fatalf("private resolution must be blocked, err=%v", err)
	}
	// ...allowed only with explicit allow_private_ips, and the dial
	// goes to the pinned IP while Host stays the hostname.
	scope2 := &Scope{Target: "lab.test", InScope: []string{"lab.test"}, RateLimitPerSec: 5, AllowedMethods: []string{"GET"}, AllowPrivateIPs: true}
	c2 := NewClient(scope2)
	c2.Resolver.LookupFunc = c.Resolver.LookupFunc
	res, err := c2.Get("http://lab.test:" + port + "/")
	if err != nil || res.Status != 200 || !strings.Contains(res.Body, "host=lab.test") {
		t.Fatalf("pinned dial: res=%+v err=%v", res, err)
	}
	// Out-of-scope dial (e.g. redirect target) is refused at connect.
	if _, err := c2.Get("http://other.example:" + port + "/"); err == nil || !strings.Contains(err.Error(), "scope guard") {
		t.Fatalf("oos must be scope-blocked, err=%v", err)
	}
	t.Logf("pinned body=%q", res.Body)
}

func TestWave7CConfigValidation(t *testing.T) {
	if err := (DNSConfig{Servers: []string{"not-an-ip"}}).Validate(); err == nil {
		t.Fatal("bad resolver must fail validation")
	}
	if err := (DNSConfig{DoHURL: "http://dns.example/dns-query"}).Validate(); err == nil {
		t.Fatal("plain-http DoH to non-loopback must fail validation")
	}
	if err := (DNSConfig{Servers: []string{"1.1.1.1", "[2606:4700:4700::1111]:53"}, DoHURL: "https://cloudflare-dns.com/dns-query", Pin: true}).Validate(); err != nil {
		t.Fatalf("valid config rejected: %v", err)
	}
	t.Setenv("SHIKARI_DNS_RESOLVERS", "9.9.9.9, 1.0.0.1")
	t.Setenv("SHIKARI_DNS_PIN", "0")
	cfg := DNSConfigFromScope(&Scope{Target: "example.com", DNSResolvers: []string{"8.8.8.8"}})
	if len(cfg.Servers) != 2 || cfg.Servers[0] != "9.9.9.9" || cfg.Pin {
		t.Fatalf("env override cfg=%+v", cfg)
	}
}
