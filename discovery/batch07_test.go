package discovery

import (
	"strings"
	"testing"
)

// Batch07 P081-P092 argv pins + parser/scope hardening.
func TestBatch07ArgvPins(t *testing.T) {
	join := func(a []string) string { return strings.Join(a, " ") }
	checks := []struct {
		name string
		argv []string
		want []string
		ban  []string
	}{
		{"shuffledns", ShufflednsArgs("example.com", "w.txt", "r.txt", "massdns"),
			[]string{"-t 20", "-retries 1", "-wt 10", "-sw", "-mode bruteforce"}, []string{"-t 10000"}},
		{"sigsubs", SigsubsArgs("example.com"), []string{"-d example.com", "-silent", "-nC"}, nil},
		{"subEX", SubEXArgs("example.com", "o.txt"), []string{"-i 3", "-o o.txt"}, []string{"-i 10"}},
		{"sdlookup", SdlookupArgs(), []string{"-json", "-c 2"}, nil},
		{"dnsx", DnsxArgs(5), []string{"-rl 5", "-t 10", "-duc", "-omit-raw", "-retry 1"}, []string{"-axfr", "-all"}},
		{"httpx", HttpxArgs(5), []string{"-rl 5", "-t 10", "-duc", "-timeout 10", "-retries 1"},
			[]string{"-follow-redirects", "-tls-probe", "-csp-probe"}},
		{"naabu", NaabuArgs("example.com", 5), []string{"-rate 5", "-c 5", "-duc", "-Pn", "-verify", "-retries 1"},
			[]string{"-rate 100", "-sn", "-p -"}},
	}
	for _, c := range checks {
		s := join(c.argv)
		for _, w := range c.want {
			if !strings.Contains(s, w) {
				t.Errorf("%s argv %q missing %q", c.name, s, w)
			}
		}
		for _, b := range c.ban {
			if strings.Contains(s, b) {
				t.Errorf("%s argv %q contains banned %q", c.name, s, b)
			}
		}
	}
}

func TestBatch07SdlookupPrivateIPFilter(t *testing.T) {
	recs := []DNSRecord{
		{Host: "api.example.com", A: []string{"127.0.0.1", "10.0.0.5", "192.168.1.1", "169.254.1.1", "192.0.2.9"}},
		{Host: "www.example.com", AAAA: []string{"::1", "fe80::1", "2001:db8::1"}},
	}
	ips := sdlookupIPs(recs)
	if len(ips) != 2 {
		t.Fatalf("sdlookupIPs=%v want only 2 public/documentation IPs", ips)
	}
}

func TestBatch07Parsers(t *testing.T) {
	names, err := ParsePurednsLines([]byte("*.api.example.com\nWWW.Example.COM.\napi.example.com\njunk line\n"))
	if err != nil || len(names) != 2 {
		t.Fatalf("ParsePurednsLines=%v err=%v want 2 normalized", names, err)
	}
	ports, err := ParseNaabuJSON([]byte("{\"ip\":\"127.0.0.1\",\"port\":18099,\"protocol\":\"tcp\"}\n{\"ip\":\"127.0.0.1\",\"port\":18099,\"protocol\":\"tcp\"}\n{\"ip\":\"127.0.0.1\",\"port\":99999}\n"))
	if err != nil || len(ports) != 1 || ports[0].Service != "tcp" || ports[0].Host != "127.0.0.1" {
		t.Fatalf("ParseNaabuJSON=%+v err=%v want 1 deduped tcp", ports, err)
	}
	dns, err := ParseDNSXJSON([]byte("{\"host\":\"API.example.com.\",\"a\":[\"192.0.2.1\"]}\n{\"host\":\"api.example.com\",\"a\":[\"192.0.2.2\"]}\n"))
	if err != nil || len(dns) != 1 || dns[0].Host != "api.example.com" {
		t.Fatalf("ParseDNSXJSON=%+v err=%v want 1 normalized", dns, err)
	}
	hx, err := ParseHttpxJSONL([]byte("{\"host\":\"API.example.com\",\"url\":\"https://api.example.com/\",\"status_code\":200}\n{\"host\":\"api.example.com\",\"url\":\"https://api.example.com/\",\"status_code\":200}\n"))
	if err != nil || len(hx) != 1 {
		t.Fatalf("ParseHttpxJSONL=%+v err=%v want 1 deduped", hx, err)
	}
}
