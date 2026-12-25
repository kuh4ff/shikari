package intercept

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"io"
	"math/big"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"shikari/core"
)

// issueServerCert signs a short-lived TLS server certificate
// for the test upstream from the test CA (DNS localhost + IP
// 127.0.0.1 SANs, so the same cert serves both loopback hosts).
func issueServerCert(t *testing.T, ca *CA) tls.Certificate {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatalf("generate server key: %v", err)
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		t.Fatalf("serial: %v", err)
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: "test-upstream"},
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(time.Hour),
		KeyUsage:     x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		DNSNames:     []string{"localhost"},
		IPAddresses:  []net.IP{net.ParseIP("127.0.0.1")},
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.cert, key.Public(), ca.key)
	if err != nil {
		t.Fatalf("create server cert: %v", err)
	}
	cert, err := tls.X509KeyPair(
		pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}),
		mustECKeyPEM(t, key),
	)
	if err != nil {
		t.Fatalf("server key pair: %v", err)
	}
	return cert
}

func mustECKeyPEM(t *testing.T, key *ecdsa.PrivateKey) []byte {
	t.Helper()
	der, err := x509.MarshalECPrivateKey(key)
	if err != nil {
		t.Fatalf("marshal server key: %v", err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
}

// startProxy serves px on an ephemeral loopback listener and
// returns the proxy URL (http://127.0.0.1:<port>).
func startProxy(t *testing.T, px *Proxy) string {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("listen proxy: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() { _ = http.Serve(ln, px) }()
	return "http://" + ln.Addr().String()
}

// browserClient builds a client that proxies through proxyURL
// and trusts only the test CA.
func browserClient(t *testing.T, proxyURL string, caPool *x509.CertPool) *http.Client {
	t.Helper()
	pu, err := url.Parse(proxyURL)
	if err != nil {
		t.Fatalf("parse proxy URL: %v", err)
	}
	return &http.Client{
		Transport: &http.Transport{
			Proxy:           http.ProxyURL(pu),
			TLSClientConfig: &tls.Config{RootCAs: caPool},
		},
		Timeout: 10 * time.Second,
	}
}

func proxyTestScope() *core.Scope {
	return &core.Scope{
		Target:          "127.0.0.1",
		InScope:         []string{"127.0.0.1", "localhost"},
		RateLimitPerSec: 5,
		AllowedMethods:  []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
	}
}

func TestCAFiles0600ReloadAndNoLeafOnDisk(t *testing.T) {
	dir := t.TempDir()
	ca, err := LoadOrCreateCA(dir, false)
	if err != nil {
		t.Fatalf("LoadOrCreateCA: %v", err)
	}
	// The 0600 check runs only off Windows: on Windows,
	// os.WriteFile(path, data, 0600) does not enforce Unix
	// permission bits and Go reports mode 0666, so the
	// assertion is Windows-invalid (production still requests
	// 0600 at write time in ca.go). The reload/regen checks
	// below still run on every OS.
	if runtime.GOOS != "windows" {
		for _, f := range []string{"shikari-ca.pem", "shikari-ca-key.pem"} {
			info, err := os.Stat(filepath.Join(dir, f))
			if err != nil {
				t.Fatalf("stat %s: %v", f, err)
			}
			if info.Mode().Perm() != 0o600 {
				t.Errorf("%s mode = %o, want 0600", f, info.Mode().Perm())
			}
		}
	}
	fp1 := ca.Fingerprint()
	ca2, err := LoadOrCreateCA(dir, false)
	if err != nil {
		t.Fatalf("reload CA: %v", err)
	}
	if got := ca2.Fingerprint(); got != fp1 {
		t.Errorf("reloaded fingerprint = %s, want %s (same CA)", got, fp1)
	}
	// Regen: new fingerprint, old files kept as .bak.
	ca3, err := LoadOrCreateCA(dir, true)
	if err != nil {
		t.Fatalf("regen CA: %v", err)
	}
	if ca3.Fingerprint() == fp1 {
		t.Error("regenerated CA has the same fingerprint as the old one")
	}
	for _, f := range []string{"shikari-ca.pem.bak", "shikari-ca-key.pem.bak"} {
		if _, err := os.Stat(filepath.Join(dir, f)); err != nil {
			t.Errorf("regen backup %s missing: %v", f, err)
		}
	}
}

func TestProxyMITMLoop(t *testing.T) {
	caDir := t.TempDir()
	outDir := t.TempDir()
	ca, err := LoadOrCreateCA(caDir, false)
	if err != nil {
		t.Fatalf("LoadOrCreateCA: %v", err)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(ca.CertPEM()) {
		t.Fatal("append CA cert to pool")
	}

	// One TLS upstream, reachable as both 127.0.0.1 and
	// localhost (same listener, same server cert).
	upstream := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		fmt.Fprintf(w, "%s %s ua=%s body=%s", r.Method, r.URL.RequestURI(), r.Header.Get("User-Agent"), string(body))
	}))
	upstream.TLS = &tls.Config{Certificates: []tls.Certificate{issueServerCert(t, ca)}}
	upstream.StartTLS()
	defer upstream.Close()

	rec, err := NewRecorder(outDir, "20261201-000000-abcd", "20261201-000000-abcd")
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	px := NewProxy(proxyTestScope(), ca, rec, nil, "20261201-000000-abcd", "20261201-000000-abcd", "127.0.0.1:0", outDir, "", "", nil)
	// The proxy's upstream transport must trust the test CA
	// (white-box: the test is in-package).
	px.transport.TLSClientConfig.RootCAs = caPool
	proxyURL := startProxy(t, px)

	client := browserClient(t, proxyURL, caPool)

	// 1. TLS via 127.0.0.1 (IP SAN leaf).
	tlsURL := upstream.URL + "/echo?x=1"
	resp, err := client.Get(tlsURL)
	if err != nil {
		t.Fatalf("GET %s via proxy: %v", tlsURL, err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("TLS GET status = %d, want 200", resp.StatusCode)
	}
	if got := string(body); got != "GET /echo?x=1 ua=Go-http-client/1.1 body=" {
		t.Errorf("TLS echo = %q", got)
	}

	// 2. TLS via localhost (DNS SAN leaf — a different leaf
	// cert for a different host, same CA).
	localURL := strings.Replace(upstream.URL, "127.0.0.1", "localhost", 1) + "/echo2"
	resp, err = client.Get(localURL)
	if err != nil {
		t.Fatalf("GET %s via proxy: %v", localURL, err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("localhost TLS GET status = %d, want 200", resp.StatusCode)
	}
	if got := string(body); !strings.HasPrefix(got, "GET /echo2") {
		t.Errorf("localhost TLS echo = %q", got)
	}

	// 3. Plain HTTP forwarding.
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "plain %s", r.URL.Path)
	}))
	defer plain.Close()
	resp, err = client.Get(plain.URL + "/plain")
	if err != nil {
		t.Fatalf("plain GET via proxy: %v", err)
	}
	body, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if string(body) != "plain /plain" {
		t.Errorf("plain echo = %q", string(body))
	}

	// 4. The recorded requests: 3 lines, 2 distinct hosts,
	// redacted headers, no live values. Record handler
	// goroutine me response copy ke BAAD hota hai (summary
	// ko body length chahiye), isliye client ke body padh
	// lene se record ka ho jana proven nahi -- deadline
	// tak poll karo (next6 suite flake root fix: parallel
	// load me lines=2 aaya tha, record khoya nahi tha).
	var lines []map[string]any
	deadline := time.Now().Add(5 * time.Second)
	for {
		if err := rec.Flush(); err != nil {
			t.Fatalf("Flush: %v", err)
		}
		lines = readJSONL(t, filepath.Join(outDir, "requests.jsonl"))
		if len(lines) == 3 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(lines) != 3 {
		t.Fatalf("requests.jsonl lines = %d, want 3", len(lines))
	}
	hosts := map[string]bool{}
	for _, l := range lines {
		hosts[l["host"].(string)] = true
	}
	if len(hosts) != 2 || !hosts["127.0.0.1"] || !hosts["localhost"] {
		t.Errorf("recorded hosts = %v, want {127.0.0.1, localhost}", hosts)
	}
	// 5. Two hosts got two distinct leaf certs from the same CA.
	leafA, err := ca.CertFor("127.0.0.1")
	if err != nil {
		t.Fatalf("CertFor 127.0.0.1: %v", err)
	}
	leafB, err := ca.CertFor("localhost")
	if err != nil {
		t.Fatalf("CertFor localhost: %v", err)
	}
	certA, _ := x509.ParseCertificate(leafA.Certificate[0])
	certB, _ := x509.ParseCertificate(leafB.Certificate[0])
	if certA.SerialNumber.Cmp(certB.SerialNumber) == 0 {
		t.Error("leaf certs for two hosts share a serial — not distinct leaves")
	}
	if certA.Issuer.CommonName != certB.Issuer.CommonName {
		t.Errorf("leaf issuers differ: %q vs %q (want the same CA)", certA.Issuer.CommonName, certB.Issuer.CommonName)
	}
	if _, err := certA.Verify(x509.VerifyOptions{Roots: caPool}); err != nil {
		t.Errorf("leaf 127.0.0.1 does not verify against the CA: %v", err)
	}
	// 6. No leaf cert ever hit the disk — only the two CA files.
	entries, err := os.ReadDir(caDir)
	if err != nil {
		t.Fatalf("ReadDir caDir: %v", err)
	}
	if len(entries) != 2 {
		names := make([]string, 0, len(entries))
		for _, e := range entries {
			names = append(names, e.Name())
		}
		t.Errorf("CA dir holds %v, want only the two CA files (leaves are in-memory only)", names)
	}
	// 7. responses.jsonl has a paired summary per request.
	respLines := readJSONL(t, filepath.Join(outDir, "responses.jsonl"))
	if len(respLines) != 3 {
		t.Fatalf("responses.jsonl lines = %d, want 3", len(respLines))
	}
	for i, l := range respLines {
		if l["status"].(float64) != 200 {
			t.Errorf("response %d status = %v, want 200", i, l["status"])
		}
	}
	_ = rec.Close()
}

func TestProxyOutOfScopeForwardedNeverRecorded(t *testing.T) {
	caDir := t.TempDir()
	outDir := t.TempDir()
	ca, err := LoadOrCreateCA(caDir, false)
	if err != nil {
		t.Fatalf("LoadOrCreateCA: %v", err)
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Echo the User-Agent so a rule (if any) would show.
		fmt.Fprintf(w, "ok ua=%s", r.Header.Get("User-Agent"))
	}))
	defer plain.Close()

	// Scope allows ONLY 127.0.0.1 — localhost is out of scope
	// even though it resolves to the same loopback address.
	scope := &core.Scope{
		Target:          "127.0.0.1",
		InScope:         []string{"127.0.0.1"},
		RateLimitPerSec: 5,
		AllowedMethods:  []string{"GET", "HEAD", "POST", "PUT", "PATCH", "DELETE", "OPTIONS"},
	}
	rec, err := NewRecorder(outDir, "20261201-000000-abcd", "20261201-000000-abcd")
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	px := NewProxy(scope, ca, rec, nil, "20261201-000000-abcd", "20261201-000000-abcd", "127.0.0.1:0", outDir, "", "", nil)
	proxyURL := startProxy(t, px)
	client := &http.Client{Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) {
		return url.Parse(proxyURL)
	}}, Timeout: 10 * time.Second}

	// Out-of-scope request: forwarded (200, body intact) but
	// NEVER recorded.
	outURL := strings.Replace(plain.URL, "127.0.0.1", "localhost", 1) + "/oos"
	resp, err := client.Get(outURL)
	if err != nil {
		t.Fatalf("out-of-scope GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 || !strings.HasPrefix(string(body), "ok ua=") {
		t.Fatalf("out-of-scope forward = %d %q, want 200 ok", resp.StatusCode, string(body))
	}
	// In-scope request: recorded.
	resp, err = client.Get(plain.URL + "/in")
	if err != nil {
		t.Fatalf("in-scope GET: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("in-scope GET status = %d", resp.StatusCode)
	}
	if err := rec.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	raw, _ := os.ReadFile(filepath.Join(outDir, "requests.jsonl"))
	if strings.Contains(string(raw), "/oos") {
		t.Error("requests.jsonl contains the out-of-scope request — it must NEVER be recorded")
	}
	lines := readJSONL(t, filepath.Join(outDir, "requests.jsonl"))
	if len(lines) != 1 {
		t.Fatalf("requests.jsonl lines = %d, want 1 (in-scope only)", len(lines))
	}
	if lines[0]["path"] != "/in" {
		t.Errorf("recorded path = %v, want /in", lines[0]["path"])
	}
	if got := rec.OutOfScopeForwarded(); got != 1 {
		t.Errorf("OutOfScopeForwarded = %d, want 1", got)
	}
	_ = rec.Close()
}

func TestProxyNilScopeForwardsWithoutRecording(t *testing.T) {
	outDir := t.TempDir()
	ca, err := LoadOrCreateCA(t.TempDir(), false)
	if err != nil {
		t.Fatalf("LoadOrCreateCA: %v", err)
	}
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprint(w, "ok")
	}))
	defer plain.Close()
	rec, err := NewRecorder(outDir, "20261201-000000-abcd", "20261201-000000-abcd")
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	px := NewProxy(nil, ca, rec, nil, "20261201-000000-abcd", "20261201-000000-abcd", "127.0.0.1:0", outDir, "", "", nil)
	proxyURL := startProxy(t, px)
	client := &http.Client{Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) {
		return url.Parse(proxyURL)
	}}, Timeout: 10 * time.Second}
	resp, err := client.Get(plain.URL + "/x")
	if err != nil {
		t.Fatalf("GET with nil scope: %v", err)
	}
	_, _ = io.ReadAll(resp.Body)
	resp.Body.Close()
	if resp.StatusCode != 200 {
		t.Fatalf("status = %d, want 200 (browsing continues)", resp.StatusCode)
	}
	if err := rec.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	if got := rec.Count(); got != 0 {
		t.Errorf("recorded = %d with nil scope, want 0", got)
	}
	_ = rec.Close()
}

func TestProxyRulesOnLiveTraffic(t *testing.T) {
	caDir := t.TempDir()
	outDir := t.TempDir()
	ca, err := LoadOrCreateCA(caDir, false)
	if err != nil {
		t.Fatalf("LoadOrCreateCA: %v", err)
	}
	// Upstream echoes the User-Agent it received.
	plain := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		fmt.Fprintf(w, "ua=%s", r.Header.Get("User-Agent"))
	}))
	defer plain.Close()
	rules, _, err := LoadRules([]byte(`{"rules": [
		{"name": "ua", "direction": "request", "location": "header", "match": "^User-Agent:.*$", "replace": "User-Agent: SHIKARI-r1-test"}
	]}`))
	if err != nil {
		t.Fatalf("LoadRules: %v", err)
	}
	rec, err := NewRecorder(outDir, "20261201-000000-abcd", "20261201-000000-abcd")
	if err != nil {
		t.Fatalf("NewRecorder: %v", err)
	}
	px := NewProxy(proxyTestScope(), ca, rec, rules, "20261201-000000-abcd", "20261201-000000-abcd", "127.0.0.1:0", outDir, "", "", nil)
	proxyURL := startProxy(t, px)
	client := &http.Client{Transport: &http.Transport{Proxy: func(*http.Request) (*url.URL, error) {
		return url.Parse(proxyURL)
	}}, Timeout: 10 * time.Second}
	req, _ := http.NewRequest("GET", plain.URL+"/ruled", nil)
	req.Header.Set("User-Agent", "Browser/1.0")
	resp, err := client.Do(req)
	if err != nil {
		t.Fatalf("GET: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	resp.Body.Close()
	if got := string(body); got != "ua=SHIKARI-r1-test" {
		t.Errorf("upstream saw %q, want the rule-rewritten User-Agent", got)
	}
	// The record keeps the BROWSER's request (pre-rule), not
	// the rewritten one.
	if err := rec.Flush(); err != nil {
		t.Fatalf("Flush: %v", err)
	}
	lines := readJSONL(t, filepath.Join(outDir, "requests.jsonl"))
	if len(lines) != 1 {
		t.Fatalf("requests.jsonl lines = %d, want 1", len(lines))
	}
	headers, _ := lines[0]["headers"].(map[string]any)
	if got := headers["User-Agent"]; got != "Browser/1.0" {
		t.Errorf("recorded User-Agent = %v, want the browser's original Browser/1.0", got)
	}
	_ = rec.Close()
}
