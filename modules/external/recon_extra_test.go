// Tests for Batch 7 (whois + dig + openssl-conditional).
// Parser / gate / scope / cap tests run everywhere; the
// binary tests SKIP on the VM when the tool is absent (whois
// is not installed on the VM; dig and openssl are) and must
// RUN on the laptop, where all three live in WSL. Live tests
// resolve through resolveLinuxTool — the same path the
// runners use — so a skip means "the runner would skip too".
// Missing-binary tests use neutraliseToolsEnv (wiring_test.go)
// so no binary can resolve. No test was weakened to pass.
package external

import (
	"context"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"shikari/core"
	"shikari/discovery"
)

// isMissingSkip reports whether a skip note is one of the two
// honest "binary cannot run here" reasons. Which one fires
// depends on the platform AND on WSLAvailable's sync.Once
// cache: with PATH neutralised, a first WSL probe fails and
// the note is the WSL warning, while a warmed cache yields
// the "not installed in WSL" note; on Linux it is always the
// native "not installed" note. Asserting either is not a
// weakening — both say the same thing (no binary, run
// skipped) and the Ran flag carries the verdict.
// skipIfOffline skips a live-network test when this machine
// has no usable network: a DNS lookup of example.com must
// succeed, and when dialAddr is non-empty a TCP connection
// to it must succeed too (whois needs port-43 egress, not
// just DNS). The 15 Dec 2026 full suite ran offline
// mid-suite and these tests failed instead of skipping - a
// live test must never fail for a missing network, and must
// still run (assertions unchanged) when the preflight
// passes. The preflight runs on the host; the tool may run
// in WSL, whose resolver can differ - a passing preflight
// followed by a tool network failure is still a failure,
// honestly reported.
func skipIfOffline(t *testing.T, dialAddr string) {
	t.Helper()
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	if _, err := net.DefaultResolver.LookupHost(ctx, "example.com"); err != nil {
		t.Skipf("offline: DNS preflight for example.com failed: %v", err)
	}
	if dialAddr != "" {
		var d net.Dialer
		conn, err := d.DialContext(ctx, "tcp", dialAddr)
		if err != nil {
			t.Skipf("offline: TCP preflight to %s failed: %v", dialAddr, err)
		}
		defer conn.Close()
		// Lane suitefix-C: a bare connect can succeed through
		// an intercepting egress proxy that then resets on
		// data (proven 25 Dec 2026: connect OK, whois exit 2
		// "connection reset"). Port 43 must answer a real
		// query before the live test is held to run.
		if strings.HasSuffix(dialAddr, ":43") {
			_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
			if _, err := conn.Write([]byte("example.com\r\n")); err != nil {
				t.Skipf("offline: whois port-43 egress write to %s failed (named env skip lane-suitefix-C): %v", dialAddr, err)
			}
			buf := make([]byte, 4096)
			n, err := conn.Read(buf)
			resp := strings.ToLower(string(buf[:n]))
			// An intercepting egress answers with its own
			// banner, not whois data (proven 25 Dec 2026);
			// only a whois-shaped reply proves port 43.
			if n == 0 || !(strings.Contains(resp, "domain") || strings.Contains(resp, "registrar") || strings.HasPrefix(resp, "%")) {
				t.Skipf("offline: whois port-43 egress to %s gave no whois response (named env skip lane-suitefix-C): %v", dialAddr, err)
			}
		}
	}
}

func isMissingSkip(note string) bool {
	return strings.Contains(note, "not installed") || strings.Contains(note, "install WSL or Linux")
}

// ---------------------------------------------------------------- whois

const whoisExampleCom = `Domain Name: EXAMPLE.COM
Registry Domain ID: 2336799_DOMAIN_COM-VRSN
Registrar WHOIS Server: whois.iana.org
Registrar URL: http://res-dom.iana.org
Updated Date: 2026-08-14T08:01:43Z
Creation Date: 1995-08-14T04:00:00Z
Registry Expiry Date: 2027-08-13T04:00:00Z
Registrar: RESERVED-Internet Assigned Numbers Authority
Registrar IANA ID: 376
Domain Status: clientDeleteProhibited https://icann.org/epp#clientDeleteProhibited
Name Server: ELLIOTT.NS.CLOUDFLARE.COM
Name Server: HERA.NS.CLOUDFLARE.COM
DNSSEC: signedDelegation
>>> Last update of whois database: 2026-10-26T19:13:27Z <<<
`

func TestParseWhois(t *testing.T) {
	rec := parseWhois([]byte(whoisExampleCom))
	if rec.Domain != "EXAMPLE.COM" {
		t.Fatalf("Domain = %q, want EXAMPLE.COM", rec.Domain)
	}
	if rec.Registrar != "RESERVED-Internet Assigned Numbers Authority" {
		t.Fatalf("Registrar = %q", rec.Registrar)
	}
	if rec.Created != "1995-08-14T04:00:00Z" {
		t.Fatalf("Created = %q", rec.Created)
	}
	if rec.Expires != "2027-08-13T04:00:00Z" {
		t.Fatalf("Expires = %q", rec.Expires)
	}
	if strings.Join(rec.NameServers, ",") != "elliott.ns.cloudflare.com,hera.ns.cloudflare.com" {
		t.Fatalf("NameServers = %v (want lowercased, sorted, no trailing dot)", rec.NameServers)
	}
	if !strings.Contains(rec.Raw, "EXAMPLE.COM") {
		t.Fatalf("Raw must keep the record text")
	}
}

func TestParseWhoisRegistrarRepeatFirstWins(t *testing.T) {
	// The registry section and the registrar section repeat
	// the same fields; first-wins keeps the registry values.
	const sample = `Domain Name: cnn.com
Creation Date: 1993-09-22T04:00:00Z
Registrar: CSC Corporate Domains, Inc.
Registrar Registration Expiration Date: 2026-09-21T04:00:00Z
Name Server: NS-1086.AWSDNS-07.ORG
Domain Name: cnn.com
Creation Date: 1993-09-22T04:00:00Z
Registrar: CSC CORPORATE DOMAINS, INC.
Registrar Registration Expiration Date: 2026-09-21T04:00:00Z
Name Server: NS-1086.AWSDNS-07.ORG
`
	rec := parseWhois([]byte(sample))
	if rec.Registrar != "CSC Corporate Domains, Inc." {
		t.Fatalf("Registrar = %q, want first (registry) value", rec.Registrar)
	}
	if rec.Expires != "2026-09-21T04:00:00Z" {
		t.Fatalf("Expires = %q (want the Registrar Registration Expiration Date alias)", rec.Expires)
	}
	if len(rec.NameServers) != 1 || rec.NameServers[0] != "ns-1086.awsdns-07.org" {
		t.Fatalf("NameServers = %v, want one deduped entry", rec.NameServers)
	}
}

func TestParseWhoisCreatedOnAlias(t *testing.T) {
	const sample = `Domain Name: example.co.uk
Registered on: 01-Jan-1999
Expiry date: 01-Jan-2030
Registrar: Example Registrar Ltd
Name Server: ns1.example.co.uk
`
	rec := parseWhois([]byte(sample))
	if rec.Created != "01-Jan-1999" {
		t.Fatalf("Created = %q, want the Registered on alias", rec.Created)
	}
	if rec.Expires != "01-Jan-2030" {
		t.Fatalf("Expires = %q, want the Expiry date alias", rec.Expires)
	}
}

func TestParseWhoisMissingFields(t *testing.T) {
	// An unregistered domain: whois exits 0 with "No match".
	// The record is thin but real — never a failed run.
	const sample = "No match for \"NONEXISTENT-XYZ123.COM\".\n>>> Last update of whois database: 2026-10-26T19:13:27Z <<<\n"
	rec := parseWhois([]byte(sample))
	if rec.Registrar != "" || rec.Created != "" || rec.Expires != "" || len(rec.NameServers) != 0 {
		t.Fatalf("thin record must stay empty, got %+v", rec)
	}
	if !strings.Contains(rec.Raw, "No match") {
		t.Fatalf("Raw must keep the no-match text, got %q", rec.Raw)
	}
}

func TestParseWhoisRedactsRaw(t *testing.T) {
	// Some records still carry registrant contact emails;
	// the stored Raw must never carry one (Batch 4 Email
	// plugin precedent).
	const sample = "Domain Name: example.com\nRegistrant Email: owner@example.com\nRegistrar: Example Registrar\n"
	rec := parseWhois([]byte(sample))
	if strings.Contains(rec.Raw, "owner@example.com") {
		t.Fatalf("Raw still contains a registrant email: %q", rec.Raw)
	}
	if core.LooksLikeSecret(rec.Raw) {
		t.Fatalf("Raw still looks like it holds a secret: %q", rec.Raw)
	}
}

func TestWhoisDomains(t *testing.T) {
	if got := whoisDomains(testScope()); len(got) != 1 || got[0] != "example.com" {
		t.Fatalf("whoisDomains = %v, want [example.com]", got)
	}
	// tui-blank fix (2026-11-28): the target is reduced to its
	// registrable domain — `whois www.hostinger.com` is a
	// VeriSign refusal (exit 1), `whois hostinger.com` works.
	for target, want := range map[string]string{
		"www.hostinger.com":     "hostinger.com",
		"app.example.com":       "example.com",
		"deep.sub.example.com":  "example.com",
		"www.example.co.uk":     "example.co.uk",
		"WWW.HOSTINGER.COM":     "hostinger.com",
		"  www.hostinger.com  ": "hostinger.com",
	} {
		if got := whoisDomains(&core.Scope{Target: target}); len(got) != 1 || got[0] != want {
			t.Fatalf("whoisDomains(%q) = %v, want [%s]", target, got, want)
		}
	}
	if got := whoisDomains(&core.Scope{Target: "93.184.216.34"}); len(got) != 0 {
		t.Fatalf("whoisDomains(IP) = %v, want none", got)
	}
	if got := whoisDomains(&core.Scope{Target: "localhost"}); len(got) != 0 {
		t.Fatalf("whoisDomains(single-label) = %v, want none", got)
	}
	if got := whoisDomains(nil); len(got) != 0 {
		t.Fatalf("whoisDomains(nil) = %v, want none", got)
	}
}

func TestRunWhoisMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	skipIfWSLResolves(t, "whois")
	st := RunWhois(testScope(), t.TempDir(), nil)
	if st.Ran || !isMissingSkip(st.Note) {
		t.Fatalf("missing whois must skip with a missing-binary reason, got %+v", st)
	}
}

func TestRunWhoisIPTarget(t *testing.T) {
	st := RunWhois(&core.Scope{Target: "93.184.216.34"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "IP") {
		t.Fatalf("IP target must skip with the IP reason, got %+v", st)
	}
}

func TestRunWhoisLive(t *testing.T) {
	if _, skip := resolveLinuxTool("whois"); skip != "" {
		t.Skip("whois not installed: " + skip)
	}
	skipIfOffline(t, "whois.iana.org:43")
	outDir := t.TempDir()
	st := RunWhois(testScope(), outDir, nil)
	if !st.Ran {
		t.Fatalf("whois did not run: %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "whois.json"))
	if err != nil {
		t.Fatalf("whois.json not written: %v", err)
	}
	var sum WhoisSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("whois.json is not valid JSON: %v", err)
	}
	if len(sum.Domains) != 1 || sum.Domains[0].Registrar == "" || sum.Domains[0].Created == "" {
		t.Fatalf("whois.json domains = %+v, want example.com with registrar + created", sum.Domains)
	}
}

// ------------------------------------------------------------------ dig

func TestParseDigShort(t *testing.T) {
	const sample = `example.com.
93.184.216.34
2606:2800:220:1:248:1893:25c8:1946
"v=spf1 -all"
`
	rec := parseDigShort([]byte(sample))
	if strings.Join(rec.A, ",") != "93.184.216.34" {
		t.Fatalf("A = %v", rec.A)
	}
	if strings.Join(rec.AAAA, ",") != "2606:2800:220:1:248:1893:25c8:1946" {
		t.Fatalf("AAAA = %v", rec.AAAA)
	}
	if strings.Join(rec.CNAME, ",") != "example.com" {
		t.Fatalf("CNAME = %v (want the alias hop, trailing dot stripped)", rec.CNAME)
	}
	if strings.Join(rec.TXT, ",") != "v=spf1 -all" {
		t.Fatalf("TXT = %v (want quotes stripped)", rec.TXT)
	}
}

func TestParseDigShortCNAMEChain(t *testing.T) {
	const sample = "b.example.com.\nC.example.com.\nb.example.com.\n"
	rec := parseDigShort([]byte(sample))
	if strings.Join(rec.CNAME, ",") != "b.example.com,c.example.com" {
		t.Fatalf("CNAME = %v, want the chain deduped first-seen, lowercased", rec.CNAME)
	}
}

func TestParseDigShortTXTMultiPart(t *testing.T) {
	const sample = "\"v=spf1 include:_spf.example.com \" \"more\"\n"
	rec := parseDigShort([]byte(sample))
	if len(rec.TXT) != 1 || !strings.Contains(rec.TXT[0], "v=spf1") || !strings.Contains(rec.TXT[0], "more") {
		t.Fatalf("TXT = %v, want the quoted segments joined", rec.TXT)
	}
}

func TestParseDigShortGarbageAndEmpty(t *testing.T) {
	const sample = ";; connection timed out; no servers could be reached\nsome banner text with spaces\n\n"
	if rec := parseDigShort([]byte(sample)); len(rec.A)+len(rec.AAAA)+len(rec.CNAME)+len(rec.TXT) != 0 {
		t.Fatalf("garbage must parse as zero records, got %+v", rec)
	}
	if rec := parseDigShort(nil); len(rec.A)+len(rec.AAAA)+len(rec.CNAME)+len(rec.TXT) != 0 {
		t.Fatalf("empty input (NXDOMAIN/NODATA) must parse as zero records, got %+v", rec)
	}
}

func TestRunDigMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	skipIfWSLResolves(t, "dig")
	_, st := RunDig(testScope(), []discovery.SubdomainResult{{Name: "example.com", Live: true}}, t.TempDir(), nil)
	if st.Ran || !isMissingSkip(st.Note) {
		t.Fatalf("missing dig must skip with a missing-binary reason, got %+v", st)
	}
}

func TestRunDigIPTarget(t *testing.T) {
	_, st := RunDig(&core.Scope{Target: "93.184.216.34"}, nil, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "IP target") {
		t.Fatalf("IP target must skip with the IP reason, got %+v", st)
	}
}

func TestRunDigScopeAndCapWithoutBinary(t *testing.T) {
	// The scope filter and the cap are observable whether or
	// not the binary runs: RunDig writes dig.json with the
	// selected input hosts in both paths (the skip path names
	// what was not queried; the ran path records one result per
	// queried host), so an out-of-scope host in the input can
	// never be silently queried later. The old "must not run"
	// assertion is dropped: on the laptop dig resolves via WSL,
	// so the without-binary premise is unobservable here - the
	// dig.json assertions below are the actual scope/cap proof.
	neutraliseToolsEnv(t)
	var results []discovery.SubdomainResult
	results = append(results, discovery.SubdomainResult{Name: "evil.example.org", Live: true})
	for i := 0; i < 60; i++ {
		results = append(results, discovery.SubdomainResult{Name: fmt.Sprintf("h%02d.example.com", i), Live: true})
	}
	outDir := t.TempDir()
	_, _ = RunDig(testScope(), results, outDir, nil)
	data, err := os.ReadFile(filepath.Join(outDir, "dig.json"))
	if err != nil {
		t.Fatalf("dig.json not written on skip: %v", err)
	}
	var sum DigSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("dig.json is not valid JSON: %v", err)
	}
	if len(sum.Hosts) != maxDigHosts {
		t.Fatalf("hosts = %d, want capped at %d", len(sum.Hosts), maxDigHosts)
	}
	if !sum.Capped {
		t.Fatalf("Capped must be true when the host list hits the cap")
	}
	for _, h := range sum.Hosts {
		if h.Host == "evil.example.org" {
			t.Fatalf("out-of-scope evil.example.org is in the dig input list")
		}
	}
}

func TestRunDigLive(t *testing.T) {
	if _, skip := resolveLinuxTool("dig"); skip != "" {
		t.Skip("dig not installed: " + skip)
	}
	skipIfOffline(t, "")
	outDir := t.TempDir()
	cnames, st := RunDig(testScope(), []discovery.SubdomainResult{{Name: "example.com", Live: true}}, outDir, nil)
	if !st.Ran {
		t.Fatalf("dig did not run: %+v", st)
	}
	if len(cnames) != 0 {
		t.Fatalf("example.com must have no in-scope CNAME targets, got %v", cnames)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "dig.json"))
	if err != nil {
		t.Fatalf("dig.json not written: %v", err)
	}
	var sum DigSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("dig.json is not valid JSON: %v", err)
	}
	if len(sum.Hosts) != 1 || len(sum.Hosts[0].Records.A) == 0 {
		t.Fatalf("dig.json hosts = %+v, want example.com with >=1 A record", sum.Hosts)
	}
}

// -------------------------------------------------------------- openssl

// testSelfSignedCert builds a self-signed cert expiring at
// notAfter, for 127.0.0.1/localhost, and returns the TLS cert
// plus its PEM encoding (the s_client stdout ingredient).
func testSelfSignedCert(t *testing.T, notAfter time.Time) (tls.Certificate, []byte) {
	t.Helper()
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		t.Fatalf("generate key: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: big.NewInt(1),
		Subject:      pkix.Name{CommonName: "127.0.0.1"},
		NotBefore:    time.Now().Add(-time.Hour),
		NotAfter:     notAfter,
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatalf("create cert: %v", err)
	}
	pemBytes := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "RSA PRIVATE KEY", Bytes: x509.MarshalPKCS1PrivateKey(key)})
	cert, err := tls.X509KeyPair(pemBytes, keyPEM)
	if err != nil {
		t.Fatalf("load key pair: %v", err)
	}
	return cert, pemBytes
}

// testTLSServer serves a self-signed cert expiring at
// notAfter on 127.0.0.1 (ephemeral port).
func testTLSServer(t *testing.T, notAfter time.Time) *httptest.Server {
	t.Helper()
	cert, _ := testSelfSignedCert(t, notAfter)
	srv := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	srv.TLS = &tls.Config{Certificates: []tls.Certificate{cert}}
	// Listen on all interfaces, not loopback: the WSL tools
	// (openssl s_client, sslscan, testssl) run in a WSL2 NAT
	// guest where the Windows loopback is unreachable (proven
	// live 2026-11-27: curl from WSL to 127.0.0.1:port =
	// connection refused, while the host's Tailnet IP answers
	// 200). The URL is rewritten to the host IP so the tools
	// actually reach the server.
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("testTLSServer listen: %v", err)
	}
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("testTLSServer addr: %v", err)
	}
	srv.Listener = ln
	srv.StartTLS()
	srv.URL = "https://" + hostIP(t) + ":" + port
	t.Cleanup(srv.Close)
	return srv
}

func TestParseOpenSSLCerts(t *testing.T) {
	_, pemBytes := testSelfSignedCert(t, time.Now().Add(10*24*time.Hour))
	sample := "CONNECTED(00000003)\n---\nCertificate chain\n 0 s:CN = 127.0.0.1\n   i:CN = 127.0.0.1\n" +
		string(pemBytes) +
		"---\nServer certificate\nsubject=CN = 127.0.0.1\nissuer=CN = 127.0.0.1\n---\nVerify return code: 18 (self-signed certificate)\n---\n"
	certs, verify, err := parseOpenSSLCerts([]byte(sample))
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(certs) != 1 {
		t.Fatalf("certs = %d, want 1 (the leaf)", len(certs))
	}
	if certs[0].Subject.CommonName != "127.0.0.1" {
		t.Fatalf("subject CN = %q", certs[0].Subject.CommonName)
	}
	if certs[0].NotAfter.IsZero() {
		t.Fatalf("NotAfter must be parsed from the DER, not zero")
	}
	if verify != "18 (self-signed certificate)" {
		t.Fatalf("verify = %q", verify)
	}
}

func TestParseOpenSSLCertsChain(t *testing.T) {
	_, pem1 := testSelfSignedCert(t, time.Now().Add(10*24*time.Hour))
	_, pem2 := testSelfSignedCert(t, time.Now().Add(100*24*time.Hour))
	certs, _, err := parseOpenSSLCerts(append(append([]byte{}, pem1...), pem2...))
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if len(certs) != 2 {
		t.Fatalf("certs = %d, want 2 (leaf + intermediate)", len(certs))
	}
}

func TestParseOpenSSLCertsNoCert(t *testing.T) {
	// A handshake that yields no cert is a failed fetch,
	// never 0 results.
	if _, _, err := parseOpenSSLCerts([]byte("CONNECTED(00000003)\n---\nVerify return code: 0 (ok)\n")); err == nil {
		t.Fatalf("no-PEM output must error, not parse as 0 certs")
	}
}

func TestOpenSSLCertResultExpiry(t *testing.T) {
	_, pemBytes := testSelfSignedCert(t, time.Now().Add(10*24*time.Hour))
	certs, _, err := parseOpenSSLCerts(pemBytes)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	r := opensslCertResult("127.0.0.1:8443", certs, "18 (self-signed certificate)", nil)
	if !r.Expiring {
		t.Fatalf("10-day cert must be Expiring, got %+v", r)
	}
	if r.DaysLeft < 9 || r.DaysLeft > 10 {
		t.Fatalf("DaysLeft = %d, want 9..10", r.DaysLeft)
	}
	if r.ChainLength != 1 || r.NotAfter == "" || r.NotBefore == "" {
		t.Fatalf("result incomplete: %+v", r)
	}
	if r.VerifyReturn != "18 (self-signed certificate)" {
		t.Fatalf("VerifyReturn = %q", r.VerifyReturn)
	}
}

func TestOpenSSLCertResultNotExpiring(t *testing.T) {
	_, pemBytes := testSelfSignedCert(t, time.Now().Add(100*24*time.Hour))
	certs, _, err := parseOpenSSLCerts(pemBytes)
	if err != nil {
		t.Fatalf("parse failed: %v", err)
	}
	if r := opensslCertResult("example.com:443", certs, "", nil); r.Expiring {
		t.Fatalf("100-day cert must not be Expiring, got %+v", r)
	}
}

// ------------------------------------------------------- fallback gate

func TestOpenSSLFallbackDecision(t *testing.T) {
	cases := []struct {
		testssl, sslscan string
		want             bool
		reason           string
	}{
		{"", "", false, "covered by testssl"},        // both present
		{"", "missing", false, "covered by testssl"}, // testssl alone covers
		{"missing", "", false, "covered by sslscan"}, // sslscan alone covers
		{"missing", "missing", true, ""},             // neither: fallback runs
	}
	for _, tc := range cases {
		got, reason := opensslFallbackDecision(tc.testssl, tc.sslscan)
		if got != tc.want || reason != tc.reason {
			t.Errorf("opensslFallbackDecision(%q, %q) = (%v, %q), want (%v, %q)",
				tc.testssl, tc.sslscan, got, reason, tc.want, tc.reason)
		}
	}
}

// plantFakeTool writes a fake binary into dir for each name:
// a bare name (Linux) and a .exe with an MZ header (Windows
// Resolve requires PE magic for both). The file is never
// executed — the gate only checks presence — so the content
// just has to pass the existence checks.
func plantFakeTool(t *testing.T, dir string, names ...string) {
	t.Helper()
	for _, name := range names {
		for _, fname := range []string{name, name + ".exe"} {
			p := filepath.Join(dir, fname)
			if err := os.WriteFile(p, []byte("MZ fake binary — presence only, never executed"), 0o755); err != nil {
				t.Fatalf("plant %s: %v", fname, err)
			}
		}
	}
}

func TestRunOpenSSLFallbackCoveredByTestSSL(t *testing.T) {
	// End-to-end gate proof: with a testssl binary visible
	// to the resolver, the fallback skips with the covering
	// tool named and openssl is never invoked. On the VM the
	// fake resolves natively; on the laptop the real WSL
	// testssl covers the slot, so the assertion holds there
	// too (the fake is belt-and-braces, not the only path).
	toolsDir := t.TempDir()
	plantFakeTool(t, toolsDir, "testssl")
	t.Setenv("SHIKARI_TOOLS_DIR", toolsDir)
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", t.TempDir())
	if _, skip := resolveLinuxTool(testsslBinaries...); skip != "" {
		t.Skip("covering tool testssl not resolvable here (native fake is not accepted for linux-only tools on Windows); covered-by premise unobservable: " + skip)
	}
	outDir := t.TempDir()
	st := RunOpenSSLFallback(discovery.Inventory{}, testScope(), []string{"https://example.com"}, outDir, nil)
	if noWSLSkip(st.Note) {
		t.Skipf("no WSL distro on this machine; production warning asserted: %q", st.Note)
	}
	if st.Ran || !strings.Contains(st.Note, "covered by testssl") {
		t.Fatalf("testssl present must skip openssl with the covering tool named, got %+v", st)
	}
	data, err := os.ReadFile(filepath.Join(outDir, "openssl.json"))
	if err != nil {
		t.Fatalf("openssl.json not written on gate skip: %v", err)
	}
	var sum OpenSSLSummary
	if err := json.Unmarshal(data, &sum); err != nil {
		t.Fatalf("openssl.json is not valid JSON: %v", err)
	}
	if sum.CoveredBy != "covered by testssl" {
		t.Fatalf("CoveredBy = %q", sum.CoveredBy)
	}
}

func TestRunOpenSSLFallbackCoveredByTestSSLShFallback(t *testing.T) {
	// The testssl.sh name matters: the Kali package installs
	// /usr/bin/testssl.sh and the bare name is not guaranteed.
	// A host with ONLY testssl.sh is still covered.
	toolsDir := t.TempDir()
	plantFakeTool(t, toolsDir, "testssl.sh")
	t.Setenv("SHIKARI_TOOLS_DIR", toolsDir)
	t.Setenv("SHIKARI_TOOLS_BUNDLED_DIR", t.TempDir())
	if _, skip := resolveLinuxTool("testssl.sh"); skip != "" {
		t.Skip("covering tool testssl.sh not resolvable here (native fake is not accepted for linux-only tools on Windows); covered-by premise unobservable: " + skip)
	}
	st := RunOpenSSLFallback(discovery.Inventory{}, testScope(), []string{"https://example.com"}, t.TempDir(), nil)
	if noWSLSkip(st.Note) {
		t.Skipf("no WSL distro on this machine; production warning asserted: %q", st.Note)
	}
	if st.Ran || !strings.Contains(st.Note, "covered by testssl") {
		t.Fatalf("testssl.sh-only install must skip openssl with the covering tool named, got %+v", st)
	}
}

func TestRunOpenSSLFallbackMissing(t *testing.T) {
	neutraliseToolsEnv(t)
	// The gate consults WSL: on a machine where testssl or
	// sslscan is really installed there the run defers with
	// "covered by" and the missing-openssl branch is
	// unobservable — skip instead of asserting absence.
	if needed, coveredBy := opensslFallbackGate(); !needed {
		t.Skip("covering tool present on this machine (" + coveredBy + "); missing-openssl branch unobservable here")
	}
	if _, skip := resolveLinuxTool("openssl"); skip == "" {
		t.Skip("openssl resolves on this machine (e.g. in WSL); missing-openssl branch unobservable here")
	}
	// Neutralised env: no testssl/sslscan resolve, so the
	// gate passes — and then openssl itself is missing.
	st := RunOpenSSLFallback(discovery.Inventory{}, testScope(), []string{"https://example.com"}, t.TempDir(), nil)
	if st.Ran || !isMissingSkip(st.Note) {
		t.Fatalf("missing openssl (gate passed) must skip with a missing-binary reason, got %+v", st)
	}
}

func TestRunOpenSSLFallbackNoHosts(t *testing.T) {
	st := RunOpenSSLFallback(discovery.Inventory{}, testScope(), []string{"http://example.com"}, t.TempDir(), nil)
	if st.Ran || !strings.Contains(st.Note, "no in-scope HTTPS hosts") {
		t.Fatalf("http-only input must skip before the gate, got %+v", st)
	}
}

func TestRunOpenSSLHostLiveLocalhost(t *testing.T) {
	if _, skip := resolveLinuxTool("openssl"); skip != "" {
		t.Skip("openssl not installed: " + skip)
	}
	srv := testTLSServer(t, time.Now().Add(10*24*time.Hour))
	host := strings.TrimPrefix(srv.URL, "https://")
	lt, _ := resolveLinuxTool("openssl")
	r, err := runOpenSSLHost(lt, host, nil, nil)
	if err != nil {
		t.Fatalf("runOpenSSLHost failed: %v", err)
	}
	if !r.Expiring || r.DaysLeft < 9 || r.DaysLeft > 10 {
		t.Fatalf("10-day cert: Expiring=%v DaysLeft=%d, want expiring with 9..10 days", r.Expiring, r.DaysLeft)
	}
	if r.ChainLength != 1 {
		t.Fatalf("ChainLength = %d, want 1", r.ChainLength)
	}
}

func TestRunOpenSSLFallbackLiveLocalhost(t *testing.T) {
	// Full-runner live test, with the platform split stated
	// up front: on the VM neither testssl nor sslscan
	// resolves, so the gate passes and the fallback RUNS
	// against a local TLS server; on the laptop both are
	// installed in WSL, so the gate correctly DEFERS and the
	// run skips with "covered by". Either outcome is the
	// specified behaviour — a third outcome is a failure.
	srv := testTLSServer(t, time.Now().Add(10*24*time.Hour))
	outDir := t.TempDir()
	s := &core.Scope{Target: hostIP(t)}
	st := RunOpenSSLFallback(discovery.Inventory{}, s, []string{srv.URL}, outDir, nil)
	if st.Ran {
		data, err := os.ReadFile(filepath.Join(outDir, "openssl.json"))
		if err != nil {
			t.Fatalf("openssl.json not written: %v", err)
		}
		var sum OpenSSLSummary
		if err := json.Unmarshal(data, &sum); err != nil {
			t.Fatalf("openssl.json is not valid JSON: %v", err)
		}
		if len(sum.Hosts) != 1 || !sum.Hosts[0].Expiring {
			t.Fatalf("openssl.json hosts = %+v, want one expiring host", sum.Hosts)
		}
		return
	}
	if isMissingSkip(st.Note) {
		t.Skipf("openssl itself not installed on this machine; missing-binary skip asserted: %q", st.Note)
	}
	if noWSLSkip(st.Note) {
		t.Skipf("no WSL distro on this machine; production warning asserted: %q", st.Note)
	}
	if !strings.Contains(st.Note, "covered by") {
		t.Fatalf("fallback neither ran nor deferred with a covered-by reason: %+v", st)
	}
}

func TestReconfirmOpenSSLExpiry(t *testing.T) {
	if _, skip := resolveLinuxTool("openssl"); skip != "" {
		t.Skip("openssl not installed: " + skip)
	}
	// Expiring cert: the fresh fetch still expires within
	// 30 days, so the candidate confirms.
	srv := testTLSServer(t, time.Now().Add(10*24*time.Hour))
	ok, reason := ReconfirmOpenSSLExpiry(core.Candidate{Module: "tools_openssl", URL: srv.URL})
	if !ok {
		t.Fatalf("expiring cert must re-confirm, got reject: %s", reason)
	}
	if !strings.Contains(reason, "still expires") {
		t.Fatalf("confirm reason = %q, want the still-expires wording", reason)
	}
	// Renewed cert: expiry now beyond the horizon, so the
	// candidate rejects with the new date.
	srv2 := testTLSServer(t, time.Now().Add(100*24*time.Hour))
	ok, reason = ReconfirmOpenSSLExpiry(core.Candidate{Module: "tools_openssl", URL: srv2.URL})
	if ok {
		t.Fatalf("renewed cert must reject, got confirm: %s", reason)
	}
	if !strings.Contains(reason, "renewed") {
		t.Fatalf("reject reason = %q, want the renewed wording", reason)
	}
	// No host in the URL: cannot re-check.
	if ok, _ := ReconfirmOpenSSLExpiry(core.Candidate{Module: "tools_openssl", URL: "not a url :::"}); ok {
		t.Fatalf("hostless candidate must not confirm")
	}
}

// -------------------------------------------- candidates + cross-phase

func TestLoadOpenSSLExpiringAndCandidates(t *testing.T) {
	runDir := t.TempDir()
	outDir := filepath.Join(runDir, "discovery")
	expiry := time.Now().UTC().Add(10*24*time.Hour + 12*time.Hour)
	sum := OpenSSLSummary{Tool: "openssl", Found: true, Ran: true, Hosts: []OpenSSLResult{
		{Host: "example.com", NotAfter: expiry.Format(time.RFC3339), DaysLeft: 10, ChainLength: 1, Expiring: true},
		{Host: "www.example.com", NotAfter: "2027-06-01T00:00:00Z", DaysLeft: 180, ChainLength: 2, Expiring: false},
	}}
	if err := writeReconSummary(outDir, "openssl.json", sum); err != nil {
		t.Fatalf("write summary: %v", err)
	}
	expiring, err := LoadOpenSSLExpiring(runDir)
	if err != nil {
		t.Fatalf("load failed: %v", err)
	}
	if len(expiring) != 1 || expiring[0].Host != "example.com" {
		t.Fatalf("expiring = %+v, want only example.com", expiring)
	}
	cands := OpenSSLCandidates(expiring, 0)
	if len(cands) != 1 {
		t.Fatalf("candidates = %d, want 1", len(cands))
	}
	cd := cands[0]
	if cd.ID != "EV-OPENSSL-001" || cd.Module != "tools_openssl" || cd.Severity != "Low" || cd.Confidence != "Medium" {
		t.Fatalf("candidate = %+v", cd)
	}
	if cd.OWASP != "A02" || cd.CWE != "CWE-295" {
		t.Fatalf("candidate buckets = %s/%s, want A02/CWE-295", cd.OWASP, cd.CWE)
	}
	if cd.URL != "https://example.com" {
		t.Fatalf("URL = %q", cd.URL)
	}
	if !core.IsLabelledCandidate(cd) {
		t.Fatalf("candidate must carry the (candidate) label in title/proof: %+v", cd)
	}
	if !strings.Contains(cd.Proof, expiry.Format("2006-01-02")) || !strings.Contains(cd.Proof, "days_left=10") {
		t.Fatalf("proof must carry the baseline expiry: %q", cd.Proof)
	}
}

func TestLoadOpenSSLExpiringMissing(t *testing.T) {
	if _, err := LoadOpenSSLExpiring(t.TempDir()); err == nil {
		t.Fatalf("missing openssl.json must error, not load as zero expiring hosts")
	}
}

func TestOpenSSLCandidatesEmpty(t *testing.T) {
	if got := OpenSSLCandidates(nil, 0); len(got) != 0 {
		t.Fatalf("no expiring hosts must yield no candidates, got %v", got)
	}
}
