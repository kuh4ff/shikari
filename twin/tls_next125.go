package twin

// NEXT125 HTTPS/TLS twin surface (design: shikari-https-cms-twin-
// prep-2026-12-28 Surface 1). The twin was HTTP-only, so
// surface.tls never minted and tlsx/sslscan/testssl/sslyze stayed
// starved -- correct routing, missing lab surface. Five loopback
// listeners, each a different TLS behaviour because each tool
// measures a different thing:
//
//   Modern     TLS1.2+1.3, SAN variety incl. an internal name
//              that is in no inventory (tlsx SAN mining must find
//              a NEW host candidate, not just dump a cert).
//   Weak       TLS1.0/1.1 + CBC/3DES, expired cert, CN/SAN
//              mismatch (sslscan/sslyze/testssl weakness rows
//              must name the weakness from tool output).
//   SNI        GetCertificate vhost: two names, two certs, plus a
//              distinct no-SNI default (sslscan f3, tlsx f2).
//   StartTLS   plain SMTP greeting, EHLO advertises STARTTLS,
//              real TLS upgrade (testssl f2 starttls shape).
//   ClientCert RequestClientCert: handshake completes with no
//              client cert, request visible (sslyze f3).
//
// Seeded self-signed certs generated in-process per start; no key
// material ever touches disk. Loopback only, same hard rule as
// the HTTP twin. What Go crypto/tls cannot honestly serve stays
// named in TLSImpossible -- never faked.

import (
	"bufio"
	"crypto/rand"
	"crypto/rsa"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"strings"
	"sync"
	"time"
)

// TLSImpossible names TLS behaviours the lab cannot honestly
// serve. Journal/report must carry these as degraded/named,
// never as PASS.
var TLSImpossible = []string{
	"SSLv2/SSLv3: Go crypto/tls cannot serve them (needs openssl s_server legacy provider, separate listener)",
	"RC4/export-grade/NULL ciphers: not in Go crypto/tls",
	"real CA chain / public trust / OCSP stapling: lab certs are self-signed by construction",
	"insecure renegotiation: Go crypto/tls does not support it (sslyze f3 that part stays empty)",
}

// TLSPorts picks listener ports; 0 = ephemeral (tests). Serve
// defaults: Modern 8443, Weak 9443 (both recognised by
// lane3TLSSurface without a service name), SNI 10443,
// ClientCert 11443, StartTLS 2525.
type TLSPorts struct {
	Modern, Weak, SNI, ClientCert, StartTLS int
}

// DefaultTLSPorts is the `twin serve` TLS surface layout.
func DefaultTLSPorts() TLSPorts {
	return TLSPorts{Modern: 8443, Weak: 9443, SNI: 10443, ClientCert: 11443, StartTLS: 2525}
}

// TLSSurface carries the bound loopback addresses.
type TLSSurface struct {
	Modern, Weak, SNI, ClientCert, StartTLS string
}

func twinCert(cn string, sans []string, notBefore, notAfter time.Time) (tls.Certificate, error) {
	key, err := rsa.GenerateKey(rand.Reader, 2048)
	if err != nil {
		return tls.Certificate{}, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	if err != nil {
		return tls.Certificate{}, err
	}
	tmpl := &x509.Certificate{
		SerialNumber: serial,
		Subject:      pkix.Name{CommonName: cn, Organization: []string{"SHIKARI twin (seeded lab)"}},
		NotBefore:    notBefore, NotAfter: notAfter,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
	}
	for _, s := range sans {
		if ip := net.ParseIP(s); ip != nil {
			tmpl.IPAddresses = append(tmpl.IPAddresses, ip)
		} else {
			tmpl.DNSNames = append(tmpl.DNSNames, s)
		}
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return tls.Certificate{}, err
	}
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key}, nil
}

// StartTLSSurface binds the five TLS listeners on 127.0.0.1 and
// serves the twin Handler over the HTTPS ones. Any bind failure
// closes everything already bound and returns the error named --
// a half surface must never look like a whole one.
func (s *Server) StartTLSSurface(ports TLSPorts) (TLSSurface, func(), error) {
	now := time.Now()
	modern, err := twinCert("localhost",
		[]string{"localhost", "admin.localhost", "internal.localhost", "vault.internal.localhost", "127.0.0.1"},
		now.Add(-time.Hour), now.Add(90*24*time.Hour))
	if err != nil {
		return TLSSurface{}, nil, err
	}
	// Weak: expired + name mismatch (cert claims a different host).
	weak, err := twinCert("legacy.other.localhost",
		[]string{"legacy.other.localhost"},
		now.Add(-400*24*time.Hour), now.Add(-30*24*time.Hour))
	if err != nil {
		return TLSSurface{}, nil, err
	}
	sniLocal, err := twinCert("localhost", []string{"localhost", "127.0.0.1"},
		now.Add(-time.Hour), now.Add(90*24*time.Hour))
	if err != nil {
		return TLSSurface{}, nil, err
	}
	sniInternal, err := twinCert("internal.localhost", []string{"internal.localhost"},
		now.Add(-time.Hour), now.Add(90*24*time.Hour))
	if err != nil {
		return TLSSurface{}, nil, err
	}
	sniDefault, err := twinCert("default.localhost", []string{"default.localhost"},
		now.Add(-time.Hour), now.Add(90*24*time.Hour))
	if err != nil {
		return TLSSurface{}, nil, err
	}

	var closers []func()
	stop := func() {
		for _, c := range closers {
			c()
		}
	}
	fail := func(err error) (TLSSurface, func(), error) {
		stop()
		return TLSSurface{}, nil, err
	}
	serveHTTPS := func(port int, cfg *tls.Config) (string, error) {
		ln, err := tls.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port), cfg)
		if err != nil {
			return "", err
		}
		srv := &http.Server{
			Handler:           s.Handler(),
			ReadHeaderTimeout: 5 * time.Second,
			ReadTimeout:       10 * time.Second,
			WriteTimeout:      30 * time.Second,
			IdleTimeout:       60 * time.Second,
		}
		closers = append(closers, func() { _ = srv.Close() })
		go func() { _ = srv.Serve(ln) }()
		return ln.Addr().String(), nil
	}

	var surf TLSSurface
	if surf.Modern, err = serveHTTPS(ports.Modern, &tls.Config{
		Certificates: []tls.Certificate{modern},
		MinVersion:   tls.VersionTLS12,
	}); err != nil {
		return fail(fmt.Errorf("twin tls modern: %w", err))
	}
	if surf.Weak, err = serveHTTPS(ports.Weak, &tls.Config{
		Certificates: []tls.Certificate{weak},
		MinVersion:   tls.VersionTLS10,
		MaxVersion:   tls.VersionTLS12,
		CipherSuites: []uint16{
			tls.TLS_RSA_WITH_3DES_EDE_CBC_SHA,
			tls.TLS_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_RSA_WITH_AES_256_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA,
			tls.TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256,
		},
		// sslscan/sslyze probe cipher-by-cipher; server
		// preference would hide the weak ones they measure.
		PreferServerCipherSuites: false,
	}); err != nil {
		return fail(fmt.Errorf("twin tls weak: %w", err))
	}
	if surf.SNI, err = serveHTTPS(ports.SNI, &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(hello *tls.ClientHelloInfo) (*tls.Certificate, error) {
			switch strings.ToLower(hello.ServerName) {
			case "localhost":
				return &sniLocal, nil
			case "internal.localhost":
				return &sniInternal, nil
			default:
				return &sniDefault, nil
			}
		},
	}); err != nil {
		return fail(fmt.Errorf("twin tls sni: %w", err))
	}
	if surf.ClientCert, err = serveHTTPS(ports.ClientCert, &tls.Config{
		Certificates: []tls.Certificate{sniLocal},
		MinVersion:   tls.VersionTLS12,
		ClientAuth:   tls.RequestClientCert,
	}); err != nil {
		return fail(fmt.Errorf("twin tls clientcert: %w", err))
	}
	if surf.StartTLS, err = s.serveStartTLS(ports.StartTLS, &tls.Config{
		Certificates: []tls.Certificate{sniLocal},
		MinVersion:   tls.VersionTLS12,
	}, &closers); err != nil {
		return fail(fmt.Errorf("twin tls starttls: %w", err))
	}
	return surf, stop, nil
}

// serveStartTLS is a minimal SMTP STARTTLS listener: greeting,
// EHLO advertising STARTTLS, upgrade, then a post-TLS EHLO/QUIT
// loop. Seeded lab behaviour only; it accepts no mail.
func (s *Server) serveStartTLS(port int, cfg *tls.Config, closers *[]func()) (string, error) {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return "", err
	}
	var wg sync.WaitGroup
	*closers = append(*closers, func() { _ = ln.Close(); wg.Wait() })
	go func() {
		for {
			conn, err := ln.Accept()
			if err != nil {
				return
			}
			wg.Add(1)
			go func() {
				defer wg.Done()
				handleStartTLS(conn, cfg)
			}()
		}
	}()
	return ln.Addr().String(), nil
}

func handleStartTLS(conn net.Conn, cfg *tls.Config) {
	defer func() { _ = conn.Close() }()
	_ = conn.SetDeadline(time.Now().Add(30 * time.Second))
	r := bufio.NewReader(conn)
	fmt.Fprintf(conn, "220 localhost ESMTP SHIKARI-twin (seeded lab)\r\n")
	upgraded := false
	for {
		line, err := r.ReadString('\n')
		if err != nil {
			return
		}
		verb := strings.ToUpper(strings.Fields(strings.TrimSpace(line) + " ")[0])
		switch verb {
		case "EHLO", "HELO":
			if upgraded {
				fmt.Fprintf(conn, "250-localhost\r\n250 AUTH\r\n")
			} else {
				fmt.Fprintf(conn, "250-localhost\r\n250-STARTTLS\r\n250 AUTH\r\n")
			}
		case "STARTTLS":
			if upgraded {
				fmt.Fprintf(conn, "503 already in TLS\r\n")
				continue
			}
			fmt.Fprintf(conn, "220 2.0.0 Ready to start TLS\r\n")
			tc := tls.Server(conn, cfg)
			if err := tc.Handshake(); err != nil {
				return
			}
			conn = tc
			r = bufio.NewReader(tc)
			upgraded = true
		case "QUIT":
			fmt.Fprintf(conn, "221 bye\r\n")
			return
		default:
			fmt.Fprintf(conn, "502 command not implemented (seeded lab)\r\n")
		}
	}
}
