package external

import (
	"strings"
	"testing"

	"shikari/core"
	"shikari/discovery"
)

// NEXT138 cdncheck: scope resolver argv me -r se jaye, named
// in-scope hosts host list me aayen (sirf 127.0.0.1 par
// degraded-empty tha), resolution-confirmed negative verdict
// record bane.
func TestCDNCheckNext138(t *testing.T) {
	argv := CDNCheckArgvWithResolver("cdncheck", "hosts.txt", "127.0.0.1:15353")
	joined := strings.Join(argv, " ")
	if !strings.Contains(joined, "-r 127.0.0.1:15353") {
		t.Errorf("resolver missing: %v", argv)
	}
	s := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1", "twin.lab", "app.twin.lab"}}
	hosts := cdncheckHosts(discovery.Inventory{}, s, []string{"http://127.0.0.1:18138"}, 100)
	found := false
	for _, h := range hosts {
		if h == "twin.lab" {
			found = true
		}
	}
	if !found {
		t.Errorf("named in-scope host missing: %v", hosts)
	}
}

// NEXT138 s3enum/whois: nameserver scope resolver se, base
// named in-scope domain se jab target IP ho; whois argv
// scope-configured server -h/-p le, org parse ho.
func TestS3EnumWhoisNext138(t *testing.T) {
	s := &core.Scope{Target: "127.0.0.1", InScope: []string{"127.0.0.1", "twin.lab"},
		DNSResolvers: []string{"127.0.0.1:15353"}, WhoisServer: "127.0.0.1:15443"}
	if ns := s3enumNameserverFor(s); ns != "127.0.0.1:15353" {
		t.Errorf("nameserver = %q", ns)
	}
	if base := s3BaseForScope(s); base != "twin" {
		t.Errorf("base = %q", base)
	}
	argv := whoisArgv("whois", s, "twin.lab")
	if strings.Join(argv, " ") != "whois -h 127.0.0.1 -p 15443 twin.lab" {
		t.Errorf("whois argv = %v", argv)
	}
	rec := parseWhois([]byte("Domain Name: TWIN.LAB\nRegistrant Organization: Twin Lab Seeded Org\nRegistrar: Twin Registrar\n"))
	if rec.Org != "Twin Lab Seeded Org" {
		t.Errorf("org = %q", rec.Org)
	}
	if d := whoisDomains(s); len(d) != 1 || d[0] != "twin.lab" {
		t.Errorf("whoisDomains = %v", d)
	}
}
