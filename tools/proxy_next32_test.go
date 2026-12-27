package tools

import (
	"encoding/base64"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

func clearProxyEnv(t *testing.T) {
	t.Helper()
	for _, n := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy", "NO_PROXY", "no_proxy",
		"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "AWS_CA_BUNDLE", "GIT_SSL_CAINFO", "PIP_CERT"} {
		t.Setenv(n, "")
	}
}

// Authenticated proxy: 407 without auth, success with the
// credentials from ALL_PROXY alone (the var Go stdlib ignores).
func TestDownloadClientAllProxyAuth(t *testing.T) {
	clearProxyEnv(t)
	var sawAuth bool
	proxy := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		want := "Basic " + base64.StdEncoding.EncodeToString([]byte("alice:s3cret-pass"))
		if r.Header.Get("Proxy-Authorization") != want {
			w.WriteHeader(http.StatusProxyAuthRequired)
			return
		}
		sawAuth = true
		_, _ = io.WriteString(w, "via-proxy:"+r.URL.Host)
	}))
	defer proxy.Close()
	proxyURL := strings.Replace(proxy.URL, "http://", "http://alice:s3cret-pass@", 1)
	t.Setenv("ALL_PROXY", proxyURL)

	client, err := downloadHTTPClient(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Get("http://example.test/asset.zip")
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if resp.StatusCode != 200 || !sawAuth || !strings.Contains(string(body), "via-proxy:example.test") {
		t.Fatalf("status=%d sawAuth=%v body=%s", resp.StatusCode, sawAuth, body)
	}

	// Wrong credentials: 407 surfaces, password never in text.
	t.Setenv("ALL_PROXY", strings.Replace(proxy.URL, "http://", "http://alice:wr0ng-pass@", 1))
	client, _ = downloadHTTPClient(5 * time.Second)
	resp2, err := client.Get("http://example.test/asset.zip")
	if err != nil {
		t.Fatal(err)
	}
	defer resp2.Body.Close()
	if resp2.StatusCode != http.StatusProxyAuthRequired {
		t.Fatalf("want 407, got %d", resp2.StatusCode)
	}
	if strings.Contains(RedactProxySecrets("dial via "+os.Getenv("ALL_PROXY")+" failed"), "wr0ng-pass") {
		t.Fatal("proxy password leaked through redaction")
	}
}

func TestDownloadClientNoProxyBypass(t *testing.T) {
	clearProxyEnv(t)
	target := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, "direct")
	}))
	defer target.Close()
	// Dead proxy + NO_PROXY covering loopback: direct must win.
	t.Setenv("ALL_PROXY", "http://alice:s3cret-pass@127.0.0.1:1")
	t.Setenv("NO_PROXY", "127.0.0.1,localhost")
	client, err := downloadHTTPClient(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Get(target.URL)
	if err != nil {
		t.Fatalf("NO_PROXY bypass failed: %v", err)
	}
	defer resp.Body.Close()
	body, _ := io.ReadAll(resp.Body)
	if string(body) != "direct" {
		t.Fatalf("body=%s", body)
	}
	if !noProxyMatch("example.com", "sub.example.com:443") || noProxyMatch(".example.com", "example.com") {
		t.Fatal("domain NO_PROXY matching wrong")
	}
	if !noProxyMatch("10.0.0.0/8", "10.1.2.3:80") || noProxyMatch("10.0.0.0/8", "192.168.1.1") {
		t.Fatal("CIDR NO_PROXY matching wrong")
	}
}

func TestProxyUnsupportedSchemeNamedAndRedacted(t *testing.T) {
	clearProxyEnv(t)
	t.Setenv("HTTPS_PROXY", "ftp://alice:s3cret-pass@proxy.example:21")
	client, err := downloadHTTPClient(5 * time.Second)
	if err != nil {
		t.Fatal(err)
	}
	_, err = client.Get("https://example.test/x")
	if err == nil || !strings.Contains(err.Error(), "unsupported proxy scheme") {
		t.Fatalf("want named unsupported-scheme error, got %v", err)
	}
	if strings.Contains(err.Error(), "s3cret-pass") {
		t.Fatalf("credentials leaked in error: %v", err)
	}
}

func TestCABundleAliasNamedError(t *testing.T) {
	clearProxyEnv(t)
	bad := filepath.Join(t.TempDir(), "ca.pem")
	if err := os.WriteFile(bad, []byte("not a pem"), 0o644); err != nil {
		t.Fatal(err)
	}
	t.Setenv("CURL_CA_BUNDLE", bad)
	if _, err := downloadHTTPClient(time.Second); err == nil || !strings.Contains(err.Error(), "CURL_CA_BUNDLE") {
		t.Fatalf("want named CA bundle error, got %v", err)
	}
}

func TestInstallChildEnvNormalises(t *testing.T) {
	env := InstallChildEnv([]string{"PATH=/usr/bin", "ALL_PROXY=http://alice:s3cret-pass@proxy:8080", "CURL_CA_BUNDLE=/etc/ca.pem", "no_proxy=localhost"})
	get := func(k string) string {
		v, _ := envValue(env, k)
		// exact-spelling check
		for _, e := range env {
			if strings.HasPrefix(e, k+"=") {
				return strings.TrimPrefix(e, k+"=")
			}
		}
		return v
	}
	for _, k := range []string{"HTTP_PROXY", "http_proxy", "HTTPS_PROXY", "https_proxy", "all_proxy"} {
		if get(k) != "http://alice:s3cret-pass@proxy:8080" {
			t.Fatalf("%s=%q", k, get(k))
		}
	}
	for _, k := range []string{"SSL_CERT_FILE", "REQUESTS_CA_BUNDLE", "PIP_CERT"} {
		if get(k) != "/etc/ca.pem" {
			t.Fatalf("%s=%q", k, get(k))
		}
	}
	if get("NO_PROXY") != "localhost" {
		t.Fatalf("NO_PROXY=%q", get("NO_PROXY"))
	}
	// Existing values never overwritten.
	env2 := InstallChildEnv([]string{"http_proxy=http://lower:1", "HTTP_PROXY=http://upper:2"})
	if get2 := func() string {
		for _, e := range env2 {
			if strings.HasPrefix(e, "http_proxy=") {
				return strings.TrimPrefix(e, "http_proxy=")
			}
		}
		return ""
	}(); get2 != "http://lower:1" {
		t.Fatalf("existing lowercase overwritten: %q", get2)
	}
}
