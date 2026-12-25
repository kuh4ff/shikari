// Host-reachable test servers for the WSL-routed tools.
//
// WSL2 NAT cannot reach the Windows loopback: from inside WSL,
// 127.0.0.1 is the guest itself, so every WSL tool (whatweb,
// sslscan, nikto, wpscan, openssl s_client) fails against an
// httptest server on 127.0.0.1 (proven live 2026-11-27: curl
// from WSL to 127.0.0.1:port = connection refused, while the
// host's Tailnet IP answers 200). Native Windows tools reach
// loopback fine, so this helper is only needed for the
// WSL-routed live tests. The server listens on 0.0.0.0 and the
// URL uses the host's non-loopback IP (Tailnet 100.64/10
// preferred - proven reachable from WSL through the Windows
// firewall).
package external

import (
	"net"
	"net/http"
	"net/http/httptest"
	"runtime"
	"strings"
	"testing"

	"shikari/core"
)

// hostIP returns the host's first non-loopback IPv4 address,
// preferring a Tailnet (100.64/10) address, which is proven
// reachable from WSL. Skips the test when none exists.
func hostIP(t *testing.T) string {
	t.Helper()
	// Lane suitefix-C: only Windows routes these tools through
	// WSL2 NAT (loopback unreachable there). On Linux/macOS the
	// tools run natively and loopback is the reachable address;
	// the first non-loopback IPv4 here (198.19.0.2/30 host0)
	// hairpins into the gateway, which answers garbage instead
	// of the test server (proven 25 Dec 2026: curl to the host
	// IP got HTTP/0.9, curl to 127.0.0.1 got the page).
	if runtime.GOOS != "windows" {
		return "127.0.0.1"
	}
	ifaces, err := net.Interfaces()
	if err != nil {
		t.Skipf("no network interfaces: %v", err)
	}
	var first string
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipnet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip4 := ipnet.IP.To4()
			if ip4 == nil || ip4.IsLinkLocalUnicast() {
				continue
			}
			if strings.HasPrefix(ip4.String(), "100.") {
				return ip4.String()
			}
			if first == "" {
				first = ip4.String()
			}
		}
	}
	if first == "" {
		t.Skip("no non-loopback IPv4 address for a host-reachable test server")
	}
	return first
}

// hostScope is a scope whose target is the host IP, so a
// host-reachable server URL passes the scope filter.
func hostScope(t *testing.T) *core.Scope {
	t.Helper()
	ip := hostIP(t)
	return &core.Scope{Target: ip, InScope: []string{ip}}
}

// newHostHTTPServer starts an HTTP server on 0.0.0.0 and
// returns its host-IP URL.
func newHostHTTPServer(t *testing.T, h http.Handler) string {
	t.Helper()
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("host HTTP server listen: %v", err)
	}
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("host HTTP server addr: %v", err)
	}
	srv := &http.Server{Handler: h}
	go srv.Serve(ln)
	t.Cleanup(func() { _ = srv.Close() })
	return "http://" + hostIP(t) + ":" + port
}

// newHostTLSServer starts a TLS server on 0.0.0.0 and returns
// its host-IP URL. The cert is httptest's generated one (CN
// 127.0.0.1) - the WSL tools do not verify certificates, they
// only need the handshake to complete.
func newHostTLSServer(t *testing.T, h http.Handler) string {
	t.Helper()
	srv := httptest.NewUnstartedServer(h)
	ln, err := net.Listen("tcp", "0.0.0.0:0")
	if err != nil {
		t.Fatalf("host TLS server listen: %v", err)
	}
	_, port, err := net.SplitHostPort(ln.Addr().String())
	if err != nil {
		t.Fatalf("host TLS server addr: %v", err)
	}
	srv.Listener = ln
	srv.StartTLS()
	t.Cleanup(srv.Close)
	return "https://" + hostIP(t) + ":" + port
}
