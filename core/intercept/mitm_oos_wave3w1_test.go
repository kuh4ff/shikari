package intercept

import (
	"crypto/tls"
	"crypto/x509"
	"io"
	"net/http"
	"net/http/httptest"
	"net/url"
	"strings"
	"testing"
	"time"

	"shikari/core"
)

// Wave3-W1 (W2b live defect): an out-of-scope CONNECT must be a
// raw TCP tunnel presenting the UPSTREAM certificate untouched -
// never a SHIKARI MITM leaf. Before the fix handleCONNECT MITMed
// every host and only the recording decision was scope-gated, so
// example.com (out of scope) received a SHIKARI leaf despite the
// help claiming "forwarded untouched".
func TestWave3W1OOSConnectRawTunnelNoLeaf(t *testing.T) {
	caDir := t.TempDir()
	ca, err := LoadOrCreateCA(caDir, false)
	if err != nil {
		t.Fatal(err)
	}
	// Upstream TLS server with a cert NOT issued by the SHIKARI
	// CA (httptest self-signed, CN 127.0.0.1).
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("oos-upstream-ok"))
	}))
	defer upstream.Close()

	outDir := t.TempDir()
	rec, err := NewRecorder(outDir, "wave3w1-oos", "wave3w1-oos")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec.Close() }()
	// Scope target is example.com only: 127.0.0.1 is out of scope.
	scope := &core.Scope{Target: "example.com", InScope: []string{"example.com"}, RateLimitPerSec: 5}
	px := NewProxy(scope, ca, rec, nil, "wave3w1-oos", "wave3w1-oos", "127.0.0.1:0", outDir, "", "", nil)
	proxyURL := startProxy(t, px)
	pu, _ := url.Parse(proxyURL)

	var peer *x509.Certificate
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(pu),
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true, // test only: capture peer cert
				VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
					if len(raw) > 0 {
						peer, _ = x509.ParseCertificate(raw[0])
					}
					return nil
				},
			},
		},
		Timeout: 10 * time.Second,
	}
	resp, err := client.Get(upstream.URL + "/")
	if err != nil {
		t.Fatalf("OOS CONNECT fetch: %v", err)
	}
	body, _ := io.ReadAll(resp.Body)
	_ = resp.Body.Close()
	if !strings.Contains(string(body), "oos-upstream-ok") {
		t.Fatalf("OOS tunnel body = %q, want upstream marker", body)
	}
	if peer == nil {
		t.Fatal("no peer certificate captured")
	}
	if strings.Contains(peer.Issuer.CommonName, "SHIKARI") || strings.Contains(peer.Subject.CommonName, "SHIKARI") {
		t.Fatalf("OOS CONNECT presented a SHIKARI leaf (issuer %q subject %q) - must tunnel raw", peer.Issuer.CommonName, peer.Subject.CommonName)
	}
	if rec.Count() != 0 {
		t.Fatalf("OOS traffic recorded %d request(s), want 0", rec.Count())
	}
	if rec.OutOfScopeForwarded() == 0 {
		t.Fatal("OOS tunnel must count as forwarded-unrecorded")
	}
}

// In-scope CONNECT still MITMs with a SHIKARI leaf (the fix must
// not break interception for authorized hosts).
func TestWave3W1InScopeConnectStillMITM(t *testing.T) {
	caDir := t.TempDir()
	ca, err := LoadOrCreateCA(caDir, false)
	if err != nil {
		t.Fatal(err)
	}
	upstream := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = w.Write([]byte("in-scope-ok"))
	}))
	defer upstream.Close()
	outDir := t.TempDir()
	rec, err := NewRecorder(outDir, "wave3w1-in", "wave3w1-in")
	if err != nil {
		t.Fatal(err)
	}
	defer func() { _ = rec.Close() }()
	px := NewProxy(proxyTestScope(), ca, rec, nil, "wave3w1-in", "wave3w1-in", "127.0.0.1:0", outDir, "", "", nil)
	proxyURL := startProxy(t, px)
	pu, _ := url.Parse(proxyURL)
	var peer *x509.Certificate
	client := &http.Client{
		Transport: &http.Transport{
			Proxy: http.ProxyURL(pu),
			TLSClientConfig: &tls.Config{
				InsecureSkipVerify: true,
				VerifyPeerCertificate: func(raw [][]byte, _ [][]*x509.Certificate) error {
					if len(raw) > 0 {
						peer, _ = x509.ParseCertificate(raw[0])
					}
					return nil
				},
			},
		},
		Timeout: 10 * time.Second,
	}
	// Upstream cert is not system-trusted, so the MITM forward
	// may 502; the leaf presentation is what this test pins.
	resp, err := client.Get(upstream.URL + "/")
	if err == nil {
		_, _ = io.Copy(io.Discard, resp.Body)
		_ = resp.Body.Close()
	}
	if peer == nil {
		t.Fatalf("no peer certificate captured (err=%v)", err)
	}
	if !strings.Contains(peer.Issuer.CommonName, "SHIKARI") {
		t.Fatalf("in-scope CONNECT issuer = %q, want SHIKARI leaf", peer.Issuer.CommonName)
	}
}
