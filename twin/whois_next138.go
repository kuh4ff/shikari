package twin

// NEXT138 twin whois surface. org.terms-known ka producer
// whois org field hai, par twin target 127.0.0.1 par whois
// NA tha (private IP, registry record hi nahi) aur named
// in-scope twin.lab ka query public registry ko leak hota.
// Scope-configured whois_server (127.0.0.1:15443) is loopback
// server ko point karta hai: seeded twin.lab record, org
// field ke saath, taaki whois -> org.terms-known ->
// s3enum chain lab me sach me chale. Bahari registry 0,
// asal registration claim 0 -- record khud seeded kehta hai.

import (
	"bufio"
	"fmt"
	"net"
	"strings"
	"time"
)

// DefaultWhoisPort is the twin whois listener port (scope
// whois_server carries it; 43 needs privilege).
const DefaultWhoisPort = 15443

// WhoisImpossible names what the lab cannot honestly serve.
var WhoisImpossible = []string{
	"real registry record / referral chain: twin serves one seeded twin.lab record only, other names get a seeded no-match",
	"bucket existence on the public S3 namespace: twin DNS seeds one lab bucket name, public-namespace proof stays unclaimed",
}

// twinWhoisRecord is the seeded registration context. Org
// name is deliberately lab-shaped so org-derived bucket
// terms stay inside the lab namespace.
func twinWhoisRecord(domain string) string {
	d := strings.ToUpper(strings.TrimSpace(strings.TrimSuffix(domain, ".")))
	if d != "TWIN.LAB" && !strings.HasSuffix(d, ".TWIN.LAB") {
		return fmt.Sprintf("%% SHIKARI twin whois (seeded, loopback only)\nNo match for \"%s\".\n", d)
	}
	return "% SHIKARI twin whois (seeded, loopback only - not a real registry)\n" +
		"Domain Name: TWIN.LAB\n" +
		"Registry Domain ID: TWIN-LAB-SEEDED\n" +
		"Registrar WHOIS Server: whois.twin.lab\n" +
		"Registrar: Twin Lab Registrar (seeded)\n" +
		"Creation Date: 2026-12-29T00:00:00Z\n" +
		"Registry Expiry Date: 2027-12-29T00:00:00Z\n" +
		"Registrant Organization: Twin Lab Seeded Org\n" +
		"Name Server: NS1.TWIN.LAB\n" +
		"DNSSEC: unsigned\n"
}

// StartWhoisSurface binds the twin whois server on loopback
// TCP. Port 0 = ephemeral (tests).
func (s *Server) StartWhoisSurface(port int) (string, func(), error) {
	ln, err := net.Listen("tcp", fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return "", nil, err
	}
	done := make(chan struct{})
	go func() {
		for {
			conn, aerr := ln.Accept()
			if aerr != nil {
				return
			}
			go serveWhoisConn(conn)
		}
	}()
	stop := func() {
		close(done)
		_ = ln.Close()
	}
	return ln.Addr().String(), stop, nil
}

func serveWhoisConn(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(5 * time.Second))
	line, err := bufio.NewReader(conn).ReadString('\n')
	if err != nil && line == "" {
		return
	}
	// whois client flags (-I, --no-recursion) travel in argv,
	// not on the wire; the query is the bare domain. Take the
	// last field defensively.
	fields := strings.Fields(strings.TrimSpace(line))
	q := ""
	if len(fields) > 0 {
		q = fields[len(fields)-1]
	}
	_, _ = conn.Write([]byte(twinWhoisRecord(q)))
}
