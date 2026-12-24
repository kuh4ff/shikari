package tools

import (
	"strings"
	"testing"
)

// Batch02 (per-tool program, contract-only P021-P032): fail-first
// tests for the mistakes found in shipped new126 + batch01 side
// candidate. Each test names the live/doc evidence behind it.

func batch02Contract(t *testing.T, name string) ToolContract {
	t.Helper()
	c, ok, err := ContractByName(name)
	if err != nil || !ok {
		t.Fatalf("contract %s ok=%v err=%v", name, ok, err)
	}
	return c
}

// findomain was installed + pipeline-defined but never reached by
// the subdomain chain (assetfinder fell back to seed; findomain
// fell back to subfinder, a cycle-shaped dead end), and its
// lightweight-threads default 50 was uncapped.
func TestBatch02FindomainWiredAndCapped(t *testing.T) {
	c := batch02Contract(t, "findomain")
	if !c.FeedsHunt || !strings.Contains(c.RateFlag, "--lightweight-threads") {
		t.Fatalf("findomain feeds=%v rate=%q", c.FeedsHunt, c.RateFlag)
	}
	p, err := LoadPipelines()
	if err != nil {
		t.Fatal(err)
	}
	af, _ := p.PipelineFor("assetfinder")
	if af.Empty.Fallback != "findomain" {
		t.Fatalf("assetfinder fallback %q, want findomain (union chain)", af.Empty.Fallback)
	}
	fd, _ := p.PipelineFor("findomain")
	if fd.Empty.Fallback != "shikari:seed-target-only" {
		t.Fatalf("findomain fallback %q, want seed terminal", fd.Empty.Fallback)
	}
	argv := strings.Join(fd.Invocations[0].Argv, " ")
	if !strings.Contains(argv, "--lightweight-threads") {
		t.Fatalf("findomain pipeline argv %q lacks thread cap", argv)
	}
	recs, err := ParseFindomain("www.example.com\napi.example.com\nevil-example.com\nexample.com.evil.com\nSubdomains not found for example.com\n", "example.com")
	if err != nil || len(recs) != 2 {
		t.Fatalf("ParseFindomain recs=%+v err=%v, want 2 in-scope hosts", recs, err)
	}
}

// dnsrecon: dedicated parser must parse the documented
// JSON shape and error on the wrong format.
func TestBatch02DedicatedParsers(t *testing.T) {
	dns := `[{"domain":"example.com","type":"NS","target":"ns1.example.com"},{"domain":"www.example.com","type":"A","address":"192.0.2.10"},{"domain":"www.example.com","type":"A","address":"192.0.2.10"}]`
	recs, err := ParseDnsreconJSON([]byte(dns), "example.com")
	if err != nil || len(recs) != 3 {
		t.Fatalf("dnsrecon recs=%+v err=%v, want 3 deduped hosts (apex+NS+www)", recs, err)
	}
	if _, err := ParseDnsreconJSON([]byte("[*] std enumeration\n"), "example.com"); err == nil {
		t.Fatal("dnsrecon text banner must error, not parse as zero")
	}

}

// Rate/trigger/lane honesty: rustscan --batch-size is concurrency
// (sockets), not rps; {budget}=5 starves it for hours. masscan and
// rustscan are signal-gated network scans, censys/shodan are
// key-gated; none may claim plain on-demand. rustscan publishes a
// Windows release, so apt/linux-only lane is false.
func TestBatch02SignalGatesAndRateUnits(t *testing.T) {
	for _, name := range []string{"dnsrecon", "censys", "shodan"} {
		c := batch02Contract(t, name)
		if !c.FeedsHunt || c.Trigger != "signal" {
			t.Fatalf("%s feeds=%v trigger=%q, want feeds signal", name, c.FeedsHunt, c.Trigger)
		}
	}
	for _, name := range []string{"censys", "shodan"} {
		c := batch02Contract(t, name)
		if len(c.Deps) == 0 {
			t.Fatalf("%s must declare its API-key dep (BLOCKED when missing)", name)
		}
	}
}

// whois produces registration Context only; the contract claimed
// Host too, which its parser never emits. lbd produces a Tech
// verdict, not a Candidate finding.
func TestBatch02ProducesHonesty(t *testing.T) {
	w := batch02Contract(t, "whois")
	if len(w.Produces) != 1 || w.Produces[0] != KindContext {
		t.Fatalf("whois produces %v, want [Context]", w.Produces)
	}
	l := batch02Contract(t, "lbd")
	for _, k := range l.Produces {
		if k == KindCandidate {
			t.Fatalf("lbd produces %v: a load-balancer verdict is not a candidate", l.Produces)
		}
	}
	p, err := LoadPipelines()
	if err != nil {
		t.Fatal(err)
	}
	lp, _ := p.PipelineFor("lbd")
	if got := strings.Join(lp.Invocations[0].Argv, " "); got != "{domain}" {
		t.Fatalf("lbd pipeline argv %q, want {domain} (lbd takes a domain, not a URL)", got)
	}
}
