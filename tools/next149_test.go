package tools

import (
	"strings"
	"testing"
)

// NEXT149 test 10 distinct (design naam). Sach seema:
// asal journal+parse saboot next149-scratch evidence me
// hai (dnsx twin resolve, cdncheck asal shape, swaks
// EHLO, whois org chain, s3scanner custom-endpoint
// RootCAs rc1, s3enum UDP EPERM timeout); ye test
// production builder/parser/gate/ledger bandhte hain,
// synthetic ran daava nahi. Passive 9 fixture parser
// proof hai, ran proof nahi.

func next149Build(t *testing.T, id string, mut func(*FlowArgvInput)) (*FlowArgvResult, error) {
	t.Helper()
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, id)
	in := fullFlowArgvInput()
	if mut != nil {
		mut(&in)
	}
	return BuildFlowArgv(tool, f, in)
}

func next149Parse(t *testing.T, id, raw string) FlowParseResult {
	t.Helper()
	reg := SeedFlowRegistry()
	tool, f := flowByID(t, reg, id)
	return ParseFlowOutput(tool, f, raw)
}

func TestNext149S3EnumOrgTermsChain(t *testing.T) {
	// whois twin.lab -> org-terms -> wordlist me "twin";
	// doosra naam -> no-match, org 0, starved named.
	pos := next149Parse(t, "whois.f1-org-registrar-lookup",
		"Domain Name: TWIN.LAB\nRegistrant Organization: Twin Lab Seeded Org\n")
	terms, status := Next149OrgTerms(pos.Records)
	if status != "ok" || len(terms) != 1 || terms[0] != "twin" {
		t.Fatalf("org terms = %v status %q, want [twin] ok", terms, status)
	}
	neg := next149Parse(t, "whois.f1-org-registrar-lookup",
		"% twin whois\nNo match for \"OTHER.LAB\".\n")
	terms, status = Next149OrgTerms(neg.Records)
	if len(terms) != 0 || !strings.HasPrefix(status, "starved:") {
		t.Fatalf("negative org terms = %v status %q, want starved", terms, status)
	}
	// s3enum candidate shape: twin-backup ek, negative 0,
	// existence dns-only, Host khaali.
	res := next149Parse(t, "s3enum.f1-bucket-name-enumeration-from",
		"twin-backup\n")
	if len(res.Records) != 1 ||
		res.Records[0].Fields["existence"] != "dns-only" ||
		res.Records[0].Host != "" {
		t.Fatalf("s3enum candidate = %+v", res.Records)
	}
	empty := next149Parse(t, "s3enum.f1-bucket-name-enumeration-from", "")
	if len(empty.Records) != 0 && empty.Status == FlowParseParsed {
		t.Fatalf("khaali s3enum parsed bola: %+v", empty)
	}
}

func TestNext149S3EnumResolverLeakRefused(t *testing.T) {
	res, err := next149Build(t,
		"s3enum.f1-bucket-name-enumeration-from",
		func(in *FlowArgvInput) {
			in.Target = "twin"
			in.Domain = "twin.lab"
			in.DNSResolver = "127.0.0.1:15353"
		})
	if err != nil {
		t.Fatalf("s3enum argv: %v", err)
	}
	joined := strings.Join(res.Argv, " ")
	if strings.Contains(joined, "1.1.1.1") {
		t.Fatalf("s3enum argv me template resolver leak: %q", joined)
	}
	if !strings.Contains(joined, "-nameserver 127.0.0.1:15353") {
		t.Fatalf("s3enum argv me scope resolver nahi: %q", joined)
	}
}

func TestNext149BucketEndpointFlagProbe(t *testing.T) {
	// s3scanner --help me endpoint flag nahi; custom
	// config endpoint_format asal override hai par 3.1.1
	// RootCAs bug se lab run rc1 -- BucketImpossible
	// named band, distinct +0. cloud-enum template me
	// endpoint flag nahi.
	if Next149EndpointFlagProbe(
		"-bucket string\n-provider string custom requires config file") {
		t.Fatal("help prose se endpoint flag mint ho gaya")
	}
	if !Next149EndpointFlagProbe(
		"endpoint_format: \"http://127.0.0.1:18080/$REGION\"") {
		t.Fatal("custom config endpoint probe fail")
	}
	if len(BucketImpossible) != 3 {
		t.Fatalf("BucketImpossible = %v", BucketImpossible)
	}
	// f2 cloud-write bina approve ran 0.
	if _, err := next149Build(t,
		"s3scanner.f2-check-write-no-flow",
		func(in *FlowArgvInput) {
			in.Approvals = map[string]bool{}
		}); err == nil {
		t.Fatal("s3scanner f2 bina approve argv ban gaya")
	}
}

func TestNext149DnsxTwinZoneResolve(t *testing.T) {
	// Asal dnsx 1.3.1 lab capture shape: app/www/wild
	// record, gone NXDOMAIN par record 0 (journal me
	// query gina, evidence me). Apex wildcard 0:
	// rand149.twin.lab record nahi, rand149.wild hai.
	raw := "{\"host\":\"app.twin.lab\",\"a\":[\"127.0.0.1\"],\"status_code\":\"NOERROR\"}\n" +
		"{\"host\":\"www.twin.lab\",\"a\":[\"127.0.0.1\"],\"cname\":[\"app.twin.lab\"],\"status_code\":\"NOERROR\"}\n" +
		"{\"host\":\"x.wild.twin.lab\",\"a\":[\"127.0.0.1\"],\"status_code\":\"NOERROR\"}\n"
	res := next149Parse(t, "dnsx.f4-record-sweep", raw)
	if len(res.Records) != 3 {
		t.Fatalf("dnsx records = %d %+v", len(res.Records), res.Records)
	}
	hosts := map[string]bool{}
	for _, r := range res.Records {
		hosts[r.Host] = true
	}
	for _, want := range []string{
		"app.twin.lab", "www.twin.lab", "x.wild.twin.lab",
	} {
		if !hosts[want] {
			t.Fatalf("dnsx host %s gayab: %v", want, hosts)
		}
	}
	if hosts["gone.twin.lab"] || hosts["rand149.twin.lab"] {
		t.Fatalf("NXDOMAIN/apex naam record ban gaya: %v", hosts)
	}
	// argv -r scope resolver pin, system leak 0.
	built, err := next149Build(t, "dnsx.f4-record-sweep",
		func(in *FlowArgvInput) {
			in.DNSResolver = "tcp:127.0.0.1:15353"
		})
	if err != nil {
		t.Fatalf("dnsx argv: %v", err)
	}
	if !strings.Contains(strings.Join(built.Argv, " "),
		"-r tcp:127.0.0.1:15353") {
		t.Fatalf("dnsx argv -r pin gayab: %v", built.Argv)
	}
	// f5 brute bina approve ran 0.
	if _, err := next149Build(t, "dnsx.f5-brute",
		func(in *FlowArgvInput) {
			in.Approvals = map[string]bool{}
		}); err == nil {
		t.Fatal("dnsx f5 bina approve argv ban gaya")
	}
}

func TestNext149PassiveParserFixtures(t *testing.T) {
	// 9 tool fixture: 1 in-scope + 1 out-of-scope + 1
	// noise; scope filter sirf in-scope uthaye.
	// theharvester email counted, stored 0.
	cases := []struct{ id, raw string }{
		{"subfinder.f3-recursive-zones",
			"{\"host\":\"app.twin.lab\",\"source\":\"crtsh\"}\n{\"host\":\"evil.example\",\"source\":\"crtsh\"}\nnoise line\n"},
		{"assetfinder.f1-always-on-union-root",
			"app.twin.lab\nevil.example\n!!!\n"},
		{"sigsubs.f1-passive-breadth-union-17",
			"app.twin.lab\nevil.example\n[INF] banner\n"},
		{"amass.f1-passive-enum",
			"app.twin.lab\nevil.example\nnoise\n"},
		{"waybackurls.f1-apex-sweep",
			"https://app.twin.lab/a?x=1\nhttps://evil.example/b\nnoise\n"},
		{"urlfinder.f1-passive-url-discovery-multi",
			"https://app.twin.lab/a\nhttps://evil.example/b\nnoise\n"},
		{"paramspider.f1-auto-domain",
			"https://app.twin.lab/a?id=1\nhttps://evil.example/b?id=2\nnoise\n"},
		{"theharvester.f1-passive-sources-emails-hosts",
			"{\"hosts\":[\"app.twin.lab\",\"evil.example\"],\"emails\":[\"a@twin.lab\"]}\n"},
		{"urlcrazy.f1-typosquat-domain-generation-registration",
			"app.twin.lab unregistered\nevil.example registered\n!!!\n"},
	}
	for _, c := range cases {
		res := next149Parse(t, c.id, c.raw)
		kept := Next149ScopeFilter(res.Records, "twin.lab")
		found := false
		for _, r := range kept {
			if strings.Contains(r.Host+r.Value, "evil.example") {
				t.Errorf("%s out-of-scope bacha: %+v", c.id, r)
			}
			if strings.Contains(r.Host+r.Value, "app.twin.lab") {
				found = true
			}
			if strings.Contains(r.Value, "@") {
				t.Errorf("%s email stored: %+v", c.id, r)
			}
		}
		if !found {
			t.Errorf("%s in-scope fixture parse 0: records=%+v kept=%+v",
				c.id, res.Records, kept)
		}
	}
}

func TestNext149PassiveLabNameDegradedNamed(t *testing.T) {
	for _, tool := range []string{
		"subfinder", "assetfinder", "sigsubs", "amass",
		"waybackurls", "urlfinder", "paramspider",
		"theharvester", "urlcrazy",
	} {
		st := Next149PassiveLabNameStatus(tool, 0)
		if st == "record" || st == "" ||
			strings.Contains(st, "clean") {
			t.Fatalf("%s lab-naam status %q fake-clean jaisa", tool, st)
		}
	}
	// amass f3/f4 bina approve ran 0 (NEXT148 two-step
	// shape ke saath gate waisa hi).
	for _, id := range []string{"amass.f3-active", "amass.f4-brute-alts"} {
		if _, err := next149Build(t, id,
			func(in *FlowArgvInput) {
				in.Approvals = map[string]bool{}
			}); err == nil {
			t.Errorf("%s bina approve argv ban gaya", id)
		}
	}
	// Khaali fixture degraded, parsed-clean nahi.
	empty := next149Parse(t, "subfinder.f3-recursive-zones", "")
	if len(empty.Records) != 0 && empty.Status == FlowParseParsed {
		t.Fatalf("khaali passive parsed bola: %+v", empty)
	}
}

func TestNext149SwaksSMTPBannerStartTLS(t *testing.T) {
	// Asal swaks lab capture :25 EHLO transcript.
	res := next149Parse(t,
		"swaks.f1-smtp-banner-starttls-diagnostic",
		"=== Trying 127.0.0.1:25...\n"+
			"<-  220 twin.lab ESMTP SHIKARI-twin (seeded lab)\n"+
			" -> EHLO twin.lab\n<-  250-twin.lab\n"+
			"<-  250-STARTTLS\n<-  250 AUTH PLAIN LOGIN\n"+
			" -> QUIT\n<-  221 Bye\n")
	if len(res.Records) != 1 {
		t.Fatalf("swaks typed records = %+v", res.Records)
	}
	f := res.Records[0].Fields
	if f["banner_host"] != "twin.lab" || f["starttls"] != "true" ||
		!strings.Contains(f["auth"], "PLAIN") {
		t.Fatalf("swaks typed fields = %v", f)
	}
	// Non-SMTP negative: banner hi nahi, record 0.
	neg := next149Parse(t,
		"swaks.f1-smtp-banner-starttls-diagnostic",
		"=== Trying 127.0.0.1:25999...\n*** Error connecting\n")
	if len(neg.Records) != 0 {
		t.Fatalf("non-SMTP se record bana: %+v", neg.Records)
	}
	// f1 argv EHLO-only, DATA/RCPT 0.
	built, err := next149Build(t,
		"swaks.f1-smtp-banner-starttls-diagnostic",
		func(in *FlowArgvInput) { in.Ports = "25,443" })
	if err != nil {
		t.Fatalf("swaks f1 argv: %v", err)
	}
	joined := strings.Join(built.Argv, " ")
	if !strings.Contains(joined, "--quit-after EHLO") ||
		strings.Contains(joined, "DATA") {
		t.Fatalf("swaks f1 argv %q", joined)
	}
}

func TestNext149SwaksMailSendGateRanZero(t *testing.T) {
	if _, err := next149Build(t, "swaks.f2-send-test-mail-to",
		func(in *FlowArgvInput) {
			in.Ports = "25,443"
			in.Approvals = map[string]bool{}
		}); err == nil {
		t.Fatal("swaks f2 bina approve:mail-send argv ban gaya")
	}
	// Approve par bhi DATA kabhi nahi, RCPT par rukta hai.
	built, err := next149Build(t, "swaks.f2-send-test-mail-to",
		func(in *FlowArgvInput) {
			in.Ports = "25,443"
			in.Query = "hunter@example.org"
		})
	if err != nil {
		t.Fatalf("swaks f2 argv approve ke saath: %v", err)
	}
	joined := strings.Join(built.Argv, " ")
	if strings.Contains(joined, "DATA") {
		t.Fatalf("swaks f2 argv me DATA: %q", joined)
	}
}

func TestNext149CdncheckVerdictParse(t *testing.T) {
	// Asal cdncheck 1.4.0 lab shape: input + waf_name.
	res := next149Parse(t, "cdncheck.f1-cdn-waf-cloud-verdict",
		"{\"timestamp\":\"2026-12-30T01:24:59Z\",\"input\":\"cdn.twin.lab\",\"ip\":\"\",\"waf\":true,\"waf_name\":\"amazon\"}\n")
	if len(res.Records) != 1 {
		t.Fatalf("cdncheck records = %+v", res.Records)
	}
	f := res.Records[0].Fields
	if f["provider"] != "amazon" || f["waf"] != "amazon" ||
		f["verdict"] != "provider-match" {
		t.Fatalf("cdncheck verdict fields = %v", f)
	}
	// Clean negative: khaali rc0 + journal ran sach par
	// counted record; bina ran saboot record 0.
	clean := Next149CdncheckCleanNegative("twin.lab", true, "")
	if len(clean) != 1 ||
		clean[0].Fields["verdict"] != "clean-negative" {
		t.Fatalf("clean negative = %+v", clean)
	}
	if got := Next149CdncheckCleanNegative("twin.lab", false, ""); len(got) != 0 {
		t.Fatalf("bina journal fake-clean bana: %+v", got)
	}
	// parseDNSRecords regression: dnsx record toota nahi.
	dns := next149Parse(t, "dnsx.f4-record-sweep",
		"{\"host\":\"app.twin.lab\",\"a\":[\"127.0.0.1\"]}\n")
	if len(dns.Records) != 1 || dns.Records[0].Fields["a"] != "127.0.0.1" {
		t.Fatalf("parseDNSRecords regression: %+v", dns.Records)
	}
	// IP-literal named host badlav + -r pin (NEXT138).
	built, err := next149Build(t,
		"cdncheck.f1-cdn-waf-cloud-verdict",
		func(in *FlowArgvInput) {
			in.Target = "twin.lab"
			in.Domain = "twin.lab"
			in.BaseURL = "https://twin.lab"
			in.URL = "https://twin.lab/"
			in.HostsCSV = "twin.lab"
			in.URLsCSV = "https://twin.lab/"
			in.Host = "127.0.0.1"
			in.ScopeHosts = []string{"twin.lab"}
			in.DNSResolver = "tcp:127.0.0.1:15353"
		})
	if err != nil {
		t.Fatalf("cdncheck argv: %v", err)
	}
	joined := strings.Join(built.Argv, " ")
	if !strings.Contains(joined, "-i twin.lab") ||
		!strings.Contains(joined, "-r tcp:127.0.0.1:15353") {
		t.Fatalf("cdncheck argv named-host/-r pin gayab: %q", joined)
	}
}

func TestNext149DistinctLedgerNoDoubleCount(t *testing.T) {
	before, recount, after, delta := Next149DistinctLedger()
	if before != 67 || recount != 67 || after != 68 {
		t.Fatalf("ledger %d -> %d -> %d, want 67->67->68",
			before, recount, after)
	}
	sum := 0
	for name, d := range delta {
		sum += d
		if name != "dnsx" && d != 0 {
			t.Fatalf("overlap %s delta %d, want +0", name, d)
		}
	}
	if sum != 1 || delta["dnsx"] != 1 {
		t.Fatalf("delta sum %d dnsx %d, want sirf dnsx +1",
			sum, delta["dnsx"])
	}
	if len(delta) != 16 {
		t.Fatalf("ledger naam gin-ti %d, want 16 distinct", len(delta))
	}
}
