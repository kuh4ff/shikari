package tools

// Proxy/CA-aware install downloads (NEXT32 human lane).
//
// Root causes behind Lane A's "Proxy Authentication Required"
// while curl to the same URL returned 200:
//   - Go's http.ProxyFromEnvironment (DefaultTransport) reads
//     only HTTP(S)_PROXY/NO_PROXY and caches them once per
//     process; it NEVER reads ALL_PROXY/all_proxy, which curl,
//     pip and apt users commonly set as the only proxy var.
//   - Go's x509 reads SSL_CERT_FILE/SSL_CERT_DIR only; a
//     corporate CA provided as CURL_CA_BUNDLE /
//     REQUESTS_CA_BUNDLE / AWS_CA_BUNDLE / GIT_SSL_CAINFO was
//     honoured by curl/pip/git but invisible to the Go
//     downloader, so TLS through an intercepting proxy failed.
//   - Child installers disagree on case: pip/urllib prefers
//     lowercase http_proxy, apt reads lowercase, Go prefers
//     uppercase. A user exporting only one case got a working
//     curl and a broken pip/go/apt child.
// Fix: downloads use an explicit client built fresh from the
// environment on every call (scheme proxy, ALL_PROXY fallback,
// NO_PROXY bypass, CA-bundle aliases), and every install child
// process gets a normalised env (both cases filled, CA aliases
// filled). Proxy credentials are never printed: every error
// path runs through RedactProxySecrets.

import (
	"crypto/tls"
	"crypto/x509"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"strings"
	"time"
)

// proxyEnvNames in precedence order per scheme. ALL_PROXY is
// the fallback curl/pip users set; Go stdlib ignores it.
var (
	httpProxyEnvNames  = []string{"HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy"}
	httpsProxyEnvNames = []string{"HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"}
	noProxyEnvNames    = []string{"NO_PROXY", "no_proxy"}
	// caBundleEnvNames are the CA-bundle variables other tools
	// honour; the Go downloader accepts any of them.
	caBundleEnvNames = []string{"SSL_CERT_FILE", "CURL_CA_BUNDLE", "REQUESTS_CA_BUNDLE", "AWS_CA_BUNDLE", "GIT_SSL_CAINFO", "PIP_CERT"}
)

func firstEnvValue(names []string) (string, string) {
	for _, n := range names {
		if v := strings.TrimSpace(os.Getenv(n)); v != "" {
			return v, n
		}
	}
	return "", ""
}

// parseProxyValue parses one proxy env value. A bare host[:port]
// gets the http scheme (curl/Go convention). Unsupported
// schemes are a named error, never a silent direct connection
// or a generic failure; the value itself (which may carry
// credentials) is never included in the error.
func parseProxyValue(raw, envName string) (*url.URL, error) {
	v := strings.TrimSpace(raw)
	if v == "" {
		return nil, nil
	}
	if !strings.Contains(v, "://") {
		v = "http://" + v
	}
	u, err := url.Parse(v)
	if err != nil {
		return nil, fmt.Errorf("proxy env %s is set but does not parse as a proxy URL (value withheld: it may carry credentials) - fix %s to http://[user:pass@]host:port form", envName, envName)
	}
	switch strings.ToLower(u.Scheme) {
	case "http", "https", "socks5", "socks5h":
	default:
		return nil, fmt.Errorf("proxy env %s uses unsupported proxy scheme %q (supported: http, https, socks5, socks5h; value withheld) - point %s at an http proxy or unset it", envName, u.Scheme, envName)
	}
	if u.Host == "" {
		return nil, fmt.Errorf("proxy env %s is set but names no proxy host (value withheld) - fix %s to http://[user:pass@]host:port form", envName, envName)
	}
	return u, nil
}

// noProxyMatch reports whether host (with optional port) is
// excluded by a NO_PROXY list: "*" excludes all, a domain entry
// matches itself and subdomains, a leading-dot entry matches
// subdomains only, IP/CIDR entries match IP hosts, and an entry
// may carry a port. Loopback always bypasses (Go/curl rule).
func noProxyMatch(list, hostport string) bool {
	host := hostport
	port := ""
	if h, p, err := net.SplitHostPort(hostport); err == nil {
		host, port = h, p
	}
	host = strings.Trim(strings.ToLower(host), "[]")
	if host == "localhost" {
		return true
	}
	if ip := net.ParseIP(host); ip != nil && ip.IsLoopback() {
		return true
	}
	for _, entry := range strings.Split(list, ",") {
		entry = strings.TrimSpace(strings.ToLower(entry))
		if entry == "" {
			continue
		}
		if entry == "*" {
			return true
		}
		eHost, ePort := entry, ""
		if h, p, err := net.SplitHostPort(entry); err == nil {
			eHost, ePort = h, p
		}
		eHost = strings.Trim(eHost, "[]")
		if ePort != "" && port != "" && ePort != port {
			continue
		}
		if _, cidr, err := net.ParseCIDR(eHost); err == nil {
			if ip := net.ParseIP(host); ip != nil && cidr.Contains(ip) {
				return true
			}
			continue
		}
		if ip := net.ParseIP(eHost); ip != nil {
			if host == eHost {
				return true
			}
			continue
		}
		if strings.HasPrefix(eHost, ".") {
			if strings.HasSuffix(host, eHost) {
				return true
			}
			continue
		}
		if host == eHost || strings.HasSuffix(host, "."+eHost) {
			return true
		}
	}
	return false
}

// proxyForRequest is the Transport.Proxy func for install
// downloads: fresh env read per request (no once-per-process
// cache), ALL_PROXY fallback, NO_PROXY bypass. A malformed or
// unsupported proxy value is a named error, not a silent
// direct dial that then fails as a mystery 407/timeout.
func proxyForRequest(req *http.Request) (*url.URL, error) {
	names := httpProxyEnvNames
	if strings.EqualFold(req.URL.Scheme, "https") {
		names = httpsProxyEnvNames
	}
	raw, envName := firstEnvValue(names)
	if raw == "" {
		return nil, nil
	}
	if noProxy, _ := firstEnvValue(noProxyEnvNames); noProxy != "" && noProxyMatch(noProxy, req.URL.Host) {
		return nil, nil
	} else if noProxyMatch("", req.URL.Host) {
		return nil, nil // loopback bypass even with no NO_PROXY set
	}
	return parseProxyValue(raw, envName)
}

// caBundlePool builds a root pool from the first CA-bundle env
// var that names a readable PEM file, layered on the system
// pool. A set-but-unreadable/invalid bundle is a named error:
// silently ignoring it is how a corporate-CA user got a TLS
// failure with no wajah.
func caBundlePool() (*x509.CertPool, error) {
	for _, name := range caBundleEnvNames {
		path := strings.TrimSpace(os.Getenv(name))
		if path == "" {
			continue
		}
		data, err := os.ReadFile(path)
		if err != nil {
			return nil, fmt.Errorf("CA bundle env %s names %s but it cannot be read (%v) - fix the path or unset %s", name, path, err, name)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(data) {
			return nil, fmt.Errorf("CA bundle env %s (%s) contains no PEM certificates - point it at a PEM CA bundle or unset %s", name, path, name)
		}
		return pool, nil
	}
	return nil, nil
}

// downloadHTTPClient is the client every tool-download fetch
// uses: explicit proxy-from-env (ALL_PROXY included) and
// CA-bundle aliases, instead of http.DefaultClient whose
// transport caches proxy env once and ignores both.
func downloadHTTPClient(timeout time.Duration) (*http.Client, error) {
	pool, err := caBundlePool()
	if err != nil {
		return nil, err
	}
	tr := &http.Transport{
		Proxy: proxyForRequest,
		DialContext: (&net.Dialer{
			Timeout:   30 * time.Second,
			KeepAlive: 30 * time.Second,
		}).DialContext,
		ForceAttemptHTTP2:     true,
		MaxIdleConns:          10,
		IdleConnTimeout:       90 * time.Second,
		TLSHandshakeTimeout:   15 * time.Second,
		ExpectContinueTimeout: 1 * time.Second,
	}
	if pool != nil {
		tr.TLSClientConfig = &tls.Config{RootCAs: pool, MinVersion: tls.VersionTLS12}
	}
	c := &http.Client{Transport: tr}
	if timeout > 0 {
		c.Timeout = timeout
	}
	return c, nil
}

// RedactProxySecrets strips proxy credentials from any text
// headed for a log/report/error: userinfo in URLs, plus the
// exact proxy env values and their passwords wherever a child
// tool echoed them back in stderr.
func RedactProxySecrets(s string) string {
	if s == "" {
		return s
	}
	out := proxyUserinfoRe.ReplaceAllString(s, "$1<redacted>@")
	for _, names := range [][]string{httpProxyEnvNames, httpsProxyEnvNames} {
		for _, name := range names {
			v := strings.TrimSpace(os.Getenv(name))
			if v == "" {
				continue
			}
			if strings.Contains(out, v) {
				out = strings.ReplaceAll(out, v, "<proxy-env-redacted>")
			}
			if u, err := url.Parse(v); err == nil && u.User != nil {
				if pw, ok := u.User.Password(); ok && pw != "" {
					out = strings.ReplaceAll(out, pw, "<redacted>")
					if esc := url.QueryEscape(pw); esc != pw {
						out = strings.ReplaceAll(out, esc, "<redacted>")
					}
				}
				if un := u.User.Username(); un != "" {
					// Username alone is not a credential, but
					// user:pass pairs echoed without a URL
					// shape still leak the pair; the password
					// replace above already broke the pair.
					_ = un
				}
			}
		}
	}
	return out
}

var proxyUserinfoRe = regexp.MustCompile(`(?i)([a-z][a-z0-9+.-]*://)[^/@\s"']+@`)

// InstallChildEnv normalises an env slice for install child
// processes (go/pip/apt/git/npm): both proxy cases filled from
// whichever is set (ALL_PROXY fills HTTP(S) when they are
// absent), NO_PROXY both cases, and CA-bundle aliases filled
// from whichever bundle var is set. Existing values are never
// overwritten. Values are passed through, never logged.
func InstallChildEnv(env []string) []string {
	out := append([]string(nil), env...)
	get := func(names ...string) string {
		for _, n := range names {
			if v, ok := envValue(out, n); ok && strings.TrimSpace(v) != "" {
				// envValue is case-insensitive, so confirm the
				// exact spelling exists before trusting it as
				// "this case is set".
				for _, e := range out {
					if k, val, found := strings.Cut(e, "="); found && k == n && strings.TrimSpace(val) != "" {
						return val
					}
				}
			}
		}
		return ""
	}
	setIfAbsent := func(name, value string) {
		if value == "" {
			return
		}
		for _, e := range out {
			if k, val, found := strings.Cut(e, "="); found && k == name && strings.TrimSpace(val) != "" {
				return
			}
		}
		out = setEnvValue(out, name, value)
	}
	httpProxy := get("HTTP_PROXY", "http_proxy", "ALL_PROXY", "all_proxy")
	httpsProxy := get("HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy")
	allProxy := get("ALL_PROXY", "all_proxy")
	setIfAbsent("HTTP_PROXY", httpProxy)
	setIfAbsent("http_proxy", httpProxy)
	setIfAbsent("HTTPS_PROXY", httpsProxy)
	setIfAbsent("https_proxy", httpsProxy)
	setIfAbsent("ALL_PROXY", allProxy)
	setIfAbsent("all_proxy", allProxy)
	noProxy := get("NO_PROXY", "no_proxy")
	setIfAbsent("NO_PROXY", noProxy)
	setIfAbsent("no_proxy", noProxy)
	ca := get(caBundleEnvNames...)
	for _, name := range caBundleEnvNames {
		setIfAbsent(name, ca)
	}
	return out
}
