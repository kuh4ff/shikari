package twin

// NEXT129 probe: deep GraphQL + local DNS twin surface
// (design Surface 4+5). Written probe-first: stub /graphql
// answers only GET {__typename}, /graphql-strict does not
// exist, and there is no DNS surface at all -- every check
// below FAILs on the pre-NEXT129 twin.

import (
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"

	"github.com/miekg/dns"
)

func next129Post(t *testing.T, url, body string) (int, string) {
	t.Helper()
	resp, err := http.Post(url, "application/json", strings.NewReader(body))
	if err != nil {
		t.Fatalf("POST %s: %v", url, err)
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(resp.Body)
	return resp.StatusCode, string(b)
}

func TestNext129GraphQLDeepSurface(t *testing.T) {
	srv := httptest.NewServer(New(0).Handler())
	defer srv.Close()
	gql := srv.URL + "/graphql"
	strict := srv.URL + "/graphql-strict"

	// Field-level execution, not a stub echo.
	code, body := next129Post(t, gql, `{"query":"{ viewer { id name role } deal(id: \"123\") { id title owner { name } } }"}`)
	if code != 200 || !strings.Contains(body, `"deal"`) || !strings.Contains(body, `"owner"`) {
		t.Fatalf("field-level query code=%d body=%.300q", code, body)
	}
	// Alias batching honoured (graphql-cop f2 surface).
	code, body = next129Post(t, gql, `{"query":"{a:__typename b:__typename c:__typename}"}`)
	if code != 200 || !strings.Contains(body, `"a":"Query"`) || !strings.Contains(body, `"c":"Query"`) {
		t.Fatalf("alias query code=%d body=%.300q", code, body)
	}
	// Full introspection: schema with query+mutation roots.
	code, body = next129Post(t, gql, `{"query":"{__schema{queryType{name fields{name args{name}}} mutationType{name fields{name}} types{name kind}}}"}`)
	var doc struct {
		Data struct {
			Schema struct {
				QueryType struct {
					Name   string `json:"name"`
					Fields []struct {
						Name string `json:"name"`
						Args []struct {
							Name string `json:"name"`
						} `json:"args"`
					} `json:"fields"`
				} `json:"queryType"`
				MutationType struct {
					Fields []struct {
						Name string `json:"name"`
					} `json:"fields"`
				} `json:"mutationType"`
			} `json:"__schema"`
		} `json:"data"`
	}
	if code != 200 || json.Unmarshal([]byte(body), &doc) != nil ||
		doc.Data.Schema.QueryType.Name != "Query" ||
		len(doc.Data.Schema.QueryType.Fields) < 4 ||
		len(doc.Data.Schema.MutationType.Fields) < 2 {
		t.Fatalf("introspection code=%d body=%.400q", code, body)
	}
	// Field suggestions (clairvoyance surface).
	_, body = next129Post(t, gql, `{"query":"{ usr { id } }"}`)
	if !strings.Contains(body, "Did you mean") || !strings.Contains(body, "user") {
		t.Fatalf("suggestion missing body=%.300q", body)
	}
	// Clairvoyance typeref shape: object field bina
	// subselection = subfields error (schema validation,
	// value nil ho tab bhi), missing required arg ke saath
	// dono error ek saath (graphql-js validation collect).
	_, body = next129Post(t, gql, `{"query":"query { user }"}`)
	if !strings.Contains(body, `Field \"user\" of type \"User\" must have a selection of subfields. Did you mean \"user { ... }\"?`) ||
		!strings.Contains(body, `argument \"id\"`) {
		t.Fatalf("typeref shape body=%.400q", body)
	}
	_, body = next129Post(t, gql, `{"query":"query { viewer }"}`)
	if !strings.Contains(body, `must have a selection of subfields`) {
		t.Fatalf("viewer subfields body=%.300q", body)
	}
	// Recursive schema validation: nested unknown field
	// parent type ke saath (clairvoyance typename probe),
	// random word par suggestion nahi (JW threshold).
	_, body = next129Post(t, gql, `{"query":"query { viewer { IAmWrongField } }"}`)
	if !strings.Contains(body, `Cannot query field \"IAmWrongField\" on type \"User\"`) {
		t.Fatalf("nested unknown body=%.300q", body)
	}
	_, body = next129Post(t, gql, `{"query":"{ aaron }"}`)
	if strings.Contains(body, "Did you mean") {
		t.Fatalf("random word suggestion body=%.300q", body)
	}
	// Apollo-shaped directive errors (graphw00f fingerprint).
	_, body = next129Post(t, gql, `{"query":"query @skip { __typename }"}`)
	if !strings.Contains(body, `Directive \"@skip\" argument \"if\" of type \"Boolean!\" is required`) {
		t.Fatalf("directive error shape body=%.300q", body)
	}
	// Array batching accepted on deep endpoint.
	code, body = next129Post(t, gql, `[{"query":"{__typename}"},{"query":"{version}"}]`)
	if code != 200 || !strings.HasPrefix(strings.TrimSpace(body), "[") {
		t.Fatalf("batch code=%d body=%.300q", code, body)
	}
	// Mutation over GET accepted on deep endpoint (seeded,
	// no state change).
	resp, err := http.Get(gql + "?query=" + "mutation%7B__typename%7D")
	if err != nil {
		t.Fatalf("GET mutation: %v", err)
	}
	b, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.Contains(string(b), `"__typename":"Mutation"`) {
		t.Fatalf("GET mutation code=%d body=%.300q", resp.StatusCode, b)
	}
	// Negative control: strict endpoint refuses GET, hides
	// introspection + suggestions, rejects batching.
	resp, err = http.Get(strict + "?query=%7B__typename%7D")
	if err != nil {
		t.Fatalf("strict GET: %v", err)
	}
	b, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode == 200 && strings.Contains(string(b), `"__typename"`) {
		t.Fatalf("strict GET answered query code=%d body=%.200q", resp.StatusCode, b)
	}
	_, body = next129Post(t, strict, `{"query":"{__schema{queryType{name}}}"}`)
	if strings.Contains(body, `"queryType":{"name":"Query"}`) {
		t.Fatalf("strict introspection leaked body=%.300q", body)
	}
	_, body = next129Post(t, strict, `{"query":"{ usr { id } }"}`)
	if strings.Contains(body, "Did you mean") {
		t.Fatalf("strict suggestion leaked body=%.300q", body)
	}
	code, body = next129Post(t, strict, `[{"query":"{__typename}"}]`)
	if code == 200 && strings.HasPrefix(strings.TrimSpace(body), "[") {
		t.Fatalf("strict batch accepted code=%d body=%.200q", code, body)
	}
	// Strict still answers a benign POST query (it is a real
	// endpoint with hardening, not a 404).
	code, body = next129Post(t, strict, `{"query":"{__typename}"}`)
	if code != 200 || !strings.Contains(body, `"__typename":"Query"`) {
		t.Fatalf("strict benign POST code=%d body=%.300q", code, body)
	}
}

func TestNext129DNSSurface(t *testing.T) {
	srv := New(0)
	addr, stop, err := srv.StartDNSSurface(0)
	if err != nil {
		t.Fatalf("StartDNSSurface: %v", err)
	}
	defer stop()
	if !strings.HasPrefix(addr, "127.0.0.1:") {
		t.Fatalf("dns addr %q not loopback", addr)
	}
	query := func(name string, qtype uint16, tcp bool) *dns.Msg {
		t.Helper()
		m := new(dns.Msg)
		m.SetQuestion(dns.Fqdn(name), qtype)
		m.RecursionDesired = true
		netName := "udp"
		if tcp {
			netName = "tcp"
		}
		c := &dns.Client{Net: netName, Timeout: 3 * time.Second}
		r, _, err := c.Exchange(m, addr)
		if err != nil {
			t.Fatalf("dns %s %s: %v", name, dns.TypeToString[qtype], err)
		}
		return r
	}
	// Dangling CNAME: old -> gone (NXDOMAIN target).
	r := query("old.twin.lab", dns.TypeA, false)
	if r.Rcode != dns.RcodeNameError {
		t.Fatalf("old.twin.lab rcode=%s want NXDOMAIN answers=%v", dns.RcodeToString[r.Rcode], r.Answer)
	}
	foundCNAME := false
	for _, rr := range r.Answer {
		if cn, ok := rr.(*dns.CNAME); ok && strings.Contains(cn.Target, "gone.twin.lab") {
			foundCNAME = true
		}
	}
	if !foundCNAME {
		t.Fatalf("old.twin.lab CNAME answer missing: %v", r.Answer)
	}
	// Clean control: www -> app -> 127.0.0.1 NOERROR.
	r = query("www.twin.lab", dns.TypeA, false)
	if r.Rcode != dns.RcodeSuccess || len(r.Answer) < 2 {
		t.Fatalf("www.twin.lab rcode=%s answers=%v", dns.RcodeToString[r.Rcode], r.Answer)
	}
	// AXFR over TCP returns the zone (SOA first+last).
	r = query("twin.lab", dns.TypeAXFR, true)
	if len(r.Answer) < 8 {
		t.Fatalf("axfr answers=%d want zone records", len(r.Answer))
	}
	if _, ok := r.Answer[0].(*dns.SOA); !ok {
		t.Fatalf("axfr first answer %T want SOA", r.Answer[0])
	}
	// Outside-zone name: REFUSED, never answered (lab boundary).
	r = query("example.com", dns.TypeA, false)
	if r.Rcode != dns.RcodeRefused {
		t.Fatalf("example.com rcode=%s want REFUSED", dns.RcodeToString[r.Rcode])
	}
	// SRV + TXT surface for dnsrecon.
	r = query("_sip._tcp.twin.lab", dns.TypeSRV, false)
	if len(r.Answer) == 0 {
		t.Fatalf("srv answer empty")
	}
	r = query("twin.lab", dns.TypeTXT, false)
	if len(r.Answer) == 0 {
		t.Fatalf("txt answer empty")
	}
	// localhost zone (dnsrecon -d localhost shape).
	r = query("localhost", dns.TypeSOA, false)
	if len(r.Answer) == 0 {
		t.Fatalf("localhost SOA empty")
	}
}
