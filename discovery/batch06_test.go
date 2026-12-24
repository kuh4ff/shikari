package discovery

import (
	"strings"
	"testing"

	"shikari/core"
)

func TestBatch06OOSSubtreeVeto(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}, OutOfScope: []string{"admin.example.com"}}
	for _, h := range []string{"admin.example.com", "x.admin.example.com", "*.admin.example.com", "ADMIN.example.com."} {
		if subdomainInScope(s, h) {
			t.Fatalf("%s must be OOS-vetoed", h)
		}
	}
	if !subdomainInScope(s, "api.example.com") {
		t.Fatal("api.example.com must stay in scope")
	}
}

func TestBatch06Argv(t *testing.T) {
	sf := strings.Join(SubfinderArgs("example.com", 5), " ")
	for _, want := range []string{"-rl 5", "-timeout 15", "-max-time 3", "-duc"} {
		if !strings.Contains(sf, want) {
			t.Fatalf("subfinder argv %q missing %q", sf, want)
		}
	}
	pd := PurednsResolveArgs("hosts.txt", "resolvers.txt", "massdns", 5)
	if pd[0] != "resolve" {
		t.Fatalf("puredns subcommand must be first: %v", pd)
	}
	joined := strings.Join(pd, " ")
	for _, want := range []string{"--rate-limit 200", "--rate-limit-trusted 20", "-t 10"} {
		if !strings.Contains(joined, want) {
			t.Fatalf("puredns argv %q missing %q", joined, want)
		}
	}
	if alterxLimit != 20000 || maxPermuteSeeds != 200 || maxPermuteGenerated != 20000 {
		t.Fatalf("permute caps limit=%d seeds=%d gen=%d", alterxLimit, maxPermuteSeeds, maxPermuteGenerated)
	}
}

func TestBatch06HakPrivateIPDropped(t *testing.T) {
	s := &core.Scope{Target: "example.com", InScope: []string{"*.example.com"}}
	recs := []DNSRecord{
		{Host: "api.example.com", A: []string{"127.0.0.1", "10.0.0.5", "93.184.216.34"}},
		{Host: "evil.other.com", A: []string{"93.184.216.35"}},
	}
	ips, _ := hakInputIPs(s, recs)
	if len(ips) != 1 || ips[0] != "93.184.216.34" {
		t.Fatalf("hak ips=%v want only public in-scope", ips)
	}
	hosts, err := ParseHakIP2HostLines([]byte("[SSL-SAN] 93.184.216.34 *.example.com\n[DNS-PTR] 93.184.216.34 93.184.216.34\n"))
	if err != nil || len(hosts) != 1 || hosts[0] != "example.com" {
		t.Fatalf("hakip2host hosts=%v err=%v", hosts, err)
	}
}
