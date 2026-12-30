package twin

import (
	"bufio"
	"crypto/tls"
	"fmt"
	"net"
	"strings"
	"testing"
	"time"
)

// NEXT125: HTTPS/TLS twin surface probe. Modern + weak + SNI +
// STARTTLS + client-cert listeners, loopback only, seeded certs.
func TestNext125TLSSurface(t *testing.T) {
	srv := New(0)
	surf, stop, err := srv.StartTLSSurface(TLSPorts{})
	if err != nil {
		t.Fatalf("StartTLSSurface: %v", err)
	}
	defer stop()
	for name, addr := range map[string]string{
		"modern": surf.Modern, "weak": surf.Weak, "sni": surf.SNI,
		"starttls": surf.StartTLS, "clientcert": surf.ClientCert,
	} {
		if !strings.HasPrefix(addr, "127.0.0.1:") {
			t.Fatalf("%s addr %q not loopback", name, addr)
		}
	}
	dial := func(addr, serverName string, min, max uint16) *tls.Conn {
		t.Helper()
		c, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", addr,
			&tls.Config{InsecureSkipVerify: true, ServerName: serverName, MinVersion: min, MaxVersion: max}) //nolint:gosec // lab seeded self-signed
		if err != nil {
			t.Fatalf("dial %s sni=%s: %v", addr, serverName, err)
		}
		return c
	}
	// Modern: TLS1.3, SAN variety incl. internal name not in inventory.
	c := dial(surf.Modern, "localhost", tls.VersionTLS12, tls.VersionTLS13)
	st := c.ConnectionState()
	if st.Version != tls.VersionTLS13 {
		t.Fatalf("modern version %x want TLS1.3", st.Version)
	}
	sans := strings.Join(st.PeerCertificates[0].DNSNames, ",")
	for _, want := range []string{"localhost", "admin.localhost", "internal.localhost", "vault.internal.localhost"} {
		if !strings.Contains(sans, want) {
			t.Fatalf("modern SANs %q missing %s", sans, want)
		}
	}
	_ = c.Close()
	// Weak: TLS1.0 accepted, expired cert, CN mismatch name.
	c = dial(surf.Weak, "localhost", tls.VersionTLS10, tls.VersionTLS10)
	st = c.ConnectionState()
	if st.Version != tls.VersionTLS10 {
		t.Fatalf("weak version %x want TLS1.0", st.Version)
	}
	cert := st.PeerCertificates[0]
	if !cert.NotAfter.Before(time.Now()) {
		t.Fatalf("weak cert NotAfter %v not expired", cert.NotAfter)
	}
	if strings.Contains(strings.Join(cert.DNSNames, ","), "localhost") && cert.Subject.CommonName == "localhost" {
		t.Fatalf("weak cert should mismatch localhost: CN=%q SAN=%v", cert.Subject.CommonName, cert.DNSNames)
	}
	_ = c.Close()
	// Modern must refuse TLS1.0 (negative control).
	if _, err := tls.DialWithDialer(&net.Dialer{Timeout: 5 * time.Second}, "tcp", surf.Modern,
		&tls.Config{InsecureSkipVerify: true, ServerName: "localhost", MinVersion: tls.VersionTLS10, MaxVersion: tls.VersionTLS10}); err == nil { //nolint:gosec
		t.Fatal("modern listener accepted TLS1.0")
	}
	// SNI vhost: two names, two different certs; no-SNI default third.
	cn := func(serverName string) string {
		cc := dial(surf.SNI, serverName, tls.VersionTLS12, tls.VersionTLS13)
		defer func() { _ = cc.Close() }()
		return cc.ConnectionState().PeerCertificates[0].Subject.CommonName
	}
	if a, b, d := cn("localhost"), cn("internal.localhost"), cn(""); a == b || a == d || b == d {
		t.Fatalf("SNI certs not distinct: localhost=%q internal=%q default=%q", a, b, d)
	}
	// Client-cert optional: handshake completes without a cert,
	// server asked for one.
	c = dial(surf.ClientCert, "localhost", tls.VersionTLS12, tls.VersionTLS13)
	_ = c.Close()
	// STARTTLS SMTP: greeting, EHLO advertises STARTTLS, upgrade works.
	conn, err := net.DialTimeout("tcp", surf.StartTLS, 5*time.Second)
	if err != nil {
		t.Fatalf("starttls dial: %v", err)
	}
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	r := bufio.NewReader(conn)
	line, _ := r.ReadString('\n')
	if !strings.HasPrefix(line, "220") {
		t.Fatalf("smtp greeting %q", line)
	}
	fmt.Fprintf(conn, "EHLO localhost\r\n")
	ehlo := ""
	for !strings.Contains(ehlo, "250 ") {
		l, err := r.ReadString('\n')
		if err != nil {
			t.Fatalf("ehlo read: %v (%q)", err, ehlo)
		}
		ehlo += l
	}
	if !strings.Contains(ehlo, "STARTTLS") {
		t.Fatalf("EHLO does not advertise STARTTLS: %q", ehlo)
	}
	fmt.Fprintf(conn, "STARTTLS\r\n")
	line, _ = r.ReadString('\n')
	if !strings.HasPrefix(line, "220") {
		t.Fatalf("starttls reply %q", line)
	}
	tc := tls.Client(conn, &tls.Config{InsecureSkipVerify: true, ServerName: "localhost"}) //nolint:gosec
	if err := tc.Handshake(); err != nil {
		t.Fatalf("starttls handshake: %v", err)
	}
	if len(TLSImpossible) == 0 {
		t.Fatal("TLSImpossible named list empty")
	}
}
