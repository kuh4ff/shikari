package tools

// NEXT119 generic P3/P4 specific wave (28 Dec 2026):
// uncover/ncat/theharvester specific sirf producer+parser+
// argv proof par. urlcrazy (JSON shape repo me sabit nahi +
// org.terms precondition aadha) aur whois (-I sibling shape
// sabit nahi) named generic final. jq/pdtm/traceroute/unew/
// uro/wget named final, fake signal 0.
// Probe pehle FAIL sabit: census 141, signal generic,
// parser ip/port/banner/email-count kho deta tha.

import (
	"regexp"
	"sort"
	"strings"
	"testing"
)

func TestNext119CensusSach(t *testing.T) {
	generic := map[string]bool{"host.live": true, "scope.root": true, "host.resolved": true, "host.candidate": true, "endpoint.selected": true, "url.corpus": true, "port.open": true}
	seedRow := regexp.MustCompile(`\.(f\d|fb\d)-`)
	rows, toolsSeen := 0, map[string]bool{}
	specific := map[string]bool{}
	for _, set := range SeedFlowRegistry().Sets {
		for _, f := range set.Flows {
			if !seedRow.MatchString(f.ID) {
				continue
			}
			rows++
			toolsSeen[set.Tool] = true
			for _, sig := range f.Preconditions.Signals {
				if !generic[sig] {
					specific[set.Tool] = true
				}
			}
		}
	}
	if rows != 406 || len(toolsSeen) != 152 || len(specific) != 145 {
		t.Fatalf("rows=%d tools=%d specific=%d, want 406/152/145", rows, len(toolsSeen), len(specific))
	}
	var genericOnly []string
	for tool := range toolsSeen {
		if !specific[tool] {
			genericOnly = append(genericOnly, tool)
		}
	}
	sort.Strings(genericOnly)
	want := []string{"pdtm", "traceroute", "unew", "urlcrazy", "uro", "wget", "whois"}
	if strings.Join(genericOnly, ",") != strings.Join(want, ",") {
		t.Fatalf("generic-only=%v, want %v", genericOnly, want)
	}
}

func next119Flow(t *testing.T, id string) (string, ToolFlow) {
	t.Helper()
	return flowByID(t, SeedFlowRegistry(), id)
}

func next119Signals(t *testing.T, id, want string) {
	t.Helper()
	_, f := next119Flow(t, id)
	if !strings.Contains(strings.Join(f.Preconditions.Signals, ","), want) {
		t.Fatalf("%s signals=%v, want %s producer", id, f.Preconditions.Signals, want)
	}
}

func TestNext119UncoverParser(t *testing.T) {
	next119Signals(t, "uncover.f1-multi-engine-host-discovery", "key:uncover")
	tool, f := next119Flow(t, "uncover.f1-multi-engine-host-discovery")
	if f.Parser != "parseUncoverJSON" {
		t.Fatalf("uncover parser=%q, want parseUncoverJSON dedicated", f.Parser)
	}
	raw := "{\"host\":\"api.example.com\",\"ip\":\"192.0.2.7\",\"port\":8443,\"source\":\"shodan\"}\n" +
		"{\"host\":\"www.example.com\",\"ip\":\"192.0.2.8\",\"port\":\"443\",\"source\":\"censys\"}\n" +
		"not-a-host-line with spaces\n"
	res := ParseFlowOutput(tool, f, raw)
	if len(res.Records) != 2 {
		t.Fatalf("uncover records=%+v, want 2", res.Records)
	}
	r := res.Records[0]
	if r.Host != "api.example.com" || r.Fields["a"] != "192.0.2.7" ||
		r.Fields["port"] != "8443" || r.Fields["source"] != "shodan" ||
		r.Fields["class"] != "uncover-host" {
		t.Fatalf("uncover record=%+v, want host+a+port+source+class", r)
	}
	if res.Records[1].Fields["port"] != "443" {
		t.Fatalf("uncover string port record=%+v", res.Records[1])
	}
}

func TestNext119NcatBannerParser(t *testing.T) {
	next119Signals(t, "ncat.f1-banner-grab-single-in", "port.login-service")
	tool, f := next119Flow(t, "ncat.f1-banner-grab-single-in")
	if f.Parser != "parseBannerLine" {
		t.Fatalf("ncat parser=%q, want parseBannerLine dedicated", f.Parser)
	}
	res := ParseFlowOutput(tool, f, "SSH-2.0-OpenSSH_9.6\r\n")
	if len(res.Records) != 1 {
		t.Fatalf("ncat banner records=%+v, want 1 (banner girna nahi chahiye)", res.Records)
	}
	r := res.Records[0]
	if r.Fields["class"] != "service-banner" ||
		r.Fields["product"] != "OpenSSH" || r.Fields["version"] != "9.6" {
		t.Fatalf("ncat banner record=%+v, want service-banner+product+version", r)
	}
	// Bina version banner bhi record hai, version invent nahi.
	res = ParseFlowOutput(tool, f, "220 mail.example.com ESMTP ready\n")
	if len(res.Records) != 1 || res.Records[0].Fields["class"] != "service-banner" ||
		res.Records[0].Fields["version"] != "" {
		t.Fatalf("ncat plain banner=%+v, want service-banner bina version", res.Records)
	}
}

func TestNext119HarvesterParser(t *testing.T) {
	next119Signals(t, "theharvester.f1-passive-sources-emails-hosts", "yield.thin")
	tool, f := next119Flow(t, "theharvester.f1-passive-sources-emails-hosts")
	if f.Parser != "parseHarvesterJSON" {
		t.Fatalf("theharvester parser=%q, want parseHarvesterJSON dedicated", f.Parser)
	}
	raw := "{\"hosts\":[\"api.example.com:192.0.2.9\",\"www.example.com\"]," +
		"\"emails\":[\"a@example.com\",\"b@example.com\"]}"
	res := ParseFlowOutput(tool, f, raw)
	var hostRec, countRec *ParsedRecord
	for i := range res.Records {
		r := &res.Records[i]
		if r.Host == "api.example.com" {
			hostRec = r
		}
		if r.Fields["class"] == "email-count" {
			countRec = r
		}
		if strings.Contains(r.Value, "@example.com") {
			t.Fatalf("email value record me gaya: %+v (counted, stored kabhi nahi)", r)
		}
	}
	if hostRec == nil || hostRec.Fields["a"] != "192.0.2.9" ||
		hostRec.Fields["source"] != "crtsh" {
		t.Fatalf("harvester host=%+v records=%+v, want a=ip source=crtsh", hostRec, res.Records)
	}
	if countRec == nil || countRec.Fields["count"] != "2" {
		t.Fatalf("harvester email-count=%+v records=%+v, want count=2", countRec, res.Records)
	}
}

func TestNext119NamedGenericFinal(t *testing.T) {
	// Shart sabit nahi: urlcrazy/whois generic hi rahenge,
	// named 6 par fake signal kabhi nahi.
	for id, want := range map[string]string{
		"urlcrazy.f1-typosquat-domain-generation-registration": "scope.root",
		"urlcrazy.f2-homograph-variant-list":                   "scope.root",
		"whois.f1-org-registrar-lookup":                        "scope.root",
		"whois.f2-sibling-domain-lead-scope":                   "scope.root",
		"pdtm.f1-projectdiscovery-tool-install-update":         "scope.root",
		"traceroute.f1-path-diagnostic-to-in":                  "host.resolved",
		"unew.f1-canonical-dedup":                              "url.corpus",
		"uro.f1-superseded-routing-record":                     "scope.root",
		"wget.f1-single-file-fetch-diagnostic":                 "endpoint.selected",
	} {
		_, f := next119Flow(t, id)
		if got := strings.Join(f.Preconditions.Signals, ","); got != want {
			t.Errorf("%s signals=%q, want named generic %q", id, got, want)
		}
	}
	// unew contradiction pakka: seed sach glue-auto hai
	// (f1-canonical-dedup, argv lab-verified positional
	// file); registry ka unew.f1-superseded-routing-record
	// generated stale entry hai -- wo flow id seed me hai
	// hi nahi. Label: named glue final, superseded nahi.
	_, uf := next119Flow(t, "unew.f1-canonical-dedup")
	if uf.Gate == FlowGateManual || uf.SupersededBy != "" {
		t.Fatalf("unew seed=%+v, want glue-auto non-superseded", uf)
	}
	for _, m := range LaneE2ManualFlows {
		if m.FlowID == "unew.f1-canonical-dedup" {
			t.Fatalf("unew canonical-dedup manual registry me hai: %+v", m)
		}
	}
}
