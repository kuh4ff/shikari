package twin

// NEXT129 local-DNS twin surface (design Surface 5).
// A loopback-only authoritative server for two seeded
// zones, so dnsx/dig/dnsrecon/subjack measure real DNS
// behaviour instead of starving on dns.cname-dangling:
//
//   twin.lab: app A 127.0.0.1 (clean), www CNAME app
//     (clean control chain), old CNAME gone.twin.lab
//     (dangling: target NXDOMAIN), api A, mail A + MX,
//     ns1 A + NS, apex TXT (SPF shape), _sip._tcp SRV
//     (dnsrecon srv surface), *.wild.twin.lab A wildcard
//     under a subzone -- an apex wildcard would answer
//     gone.twin.lab and destroy the dangling proof, so
//     the wildcard lives where it cannot mask it.
//   localhost: SOA/NS/MX/TXT/SRV/A so dnsrecon -d
//     localhost (scope.root shape) and dig AXFR localhost
//     have a real zone; admin/internal.localhost A
//     127.0.0.1 (scope names resolve to loopback here,
//     never to a wildcard address outside the lab).
//
// AXFR answers over TCP only (UDP AXFR is REFUSED, like a
// real authoritative server). Names outside the seeded
// zones are REFUSED -- the twin never answers for the
// public DNS, and tools pointed here cannot leak queries
// into a fake-clean verdict. Provider takeover
// fingerprints (S3/GitHub Pages/Heroku bodies) cannot be
// honestly served in a lab; see DNSImpossible.

import (
	"fmt"
	"io"
	"net"
	"strings"
	"time"

	"github.com/miekg/dns"
)

// DNSImpossible names what the lab cannot honestly serve.
var DNSImpossible = []string{
	"real provider takeover fingerprint (S3/GitHub Pages/Heroku 'no such bucket/app' body on public DNS): lab proves dangling CNAME only, provider-fingerprint verdict stays degraded/named",
	"dnsrecon custom resolver port: dnsrecon queries port 53 only (source-verified), so its twin proof needs the opportunistic :53 bind; when :53 is unavailable dnsrecon degrades by name, never fake-clean",
	"subzy/SubOver custom resolver: neither tool has a resolver flag (--help verified), so with a custom scope resolver they are named-blocked instead of leaking twin.lab queries to the system resolver",
	"public recursive resolution: outside-zone names are REFUSED by design, the twin is authoritative for seeded zones only",
}

// DefaultDNSPort is the twin DNS listener port. 53 needs
// privilege/conflicts on user machines, so the primary
// listener is unprivileged and scope dns_resolvers carries
// the port; twin serve additionally tries :53
// opportunistically for port-53-only tools (dnsrecon),
// named in its output either way.
const DefaultDNSPort = 15353

// DNSSurface carries the bound loopback addresses.
type DNSSurface struct {
	Addr    string // primary ip:port (127.0.0.1:15353 shape)
	Port53  string // opportunistic :53 addr, "" when unavailable
	Port53E string // named reason when Port53 is ""
}

type dnsRecord struct {
	name string // fqdn lower
	rr   dns.RR
}

func twinZoneRecords() []dnsRecord {
	mk := func(s string) dns.RR {
		rr, err := dns.NewRR(s)
		if err != nil {
			panic("twin dns seed: " + err.Error())
		}
		return rr
	}
	lines := []string{
		// twin.lab apex
		"twin.lab. 300 IN SOA ns1.twin.lab. admin.twin.lab. 2026122901 7200 3600 1209600 300",
		"twin.lab. 300 IN NS ns1.twin.lab.",
		"twin.lab. 300 IN MX 10 mail.twin.lab.",
		`twin.lab. 300 IN TXT "v=spf1 -all"`,
		`twin.lab. 300 IN TXT "shikari-twin-seeded-dns"`,
		"twin.lab. 300 IN A 127.0.0.1",
		"ns1.twin.lab. 300 IN A 127.0.0.1",
		"mail.twin.lab. 300 IN A 127.0.0.1",
		"app.twin.lab. 300 IN A 127.0.0.1",
		"api.twin.lab. 300 IN A 127.0.0.1",
		"www.twin.lab. 300 IN CNAME app.twin.lab.",
		// Dangling: gone.twin.lab deliberately has no record
		// and no apex wildcard answers for it.
		"old.twin.lab. 300 IN CNAME gone.twin.lab.",
		"_sip._tcp.twin.lab. 300 IN SRV 10 5 5060 app.twin.lab.",
		"_xmpp-server._tcp.twin.lab. 300 IN SRV 10 5 5269 app.twin.lab.",
		"*.wild.twin.lab. 300 IN A 127.0.0.1",
		// localhost zone (scope.root = localhost lab shape)
		"localhost. 300 IN SOA ns1.twin.lab. admin.twin.lab. 2026122901 7200 3600 1209600 300",
		"localhost. 300 IN NS ns1.twin.lab.",
		"localhost. 300 IN MX 10 mail.twin.lab.",
		`localhost. 300 IN TXT "v=spf1 -all"`,
		"localhost. 300 IN A 127.0.0.1",
		"localhost. 300 IN AAAA ::1",
		"admin.localhost. 300 IN A 127.0.0.1",
		"internal.localhost. 300 IN A 127.0.0.1",
		"_sip._tcp.localhost. 300 IN SRV 10 5 5060 localhost.",
		// NEXT138 lab bucket seed: s3enum base "twin" +
		// word "backup" ka ek seeded bucket naam, sirf twin
		// resolver par. Public S3 namespace ka daava nahi --
		// query loopback se bahar jaati hi nahi, aur baki
		// har candidate NXDOMAIN negative control hai.
		"s3.amazonaws.com. 300 IN SOA ns1.twin.lab. admin.twin.lab. 2026122901 7200 3600 1209600 300",
		"s3.amazonaws.com. 300 IN A 127.0.0.1",
		"twin-backup.s3.amazonaws.com. 300 IN CNAME s3.amazonaws.com.",
	}
	out := make([]dnsRecord, 0, len(lines))
	for _, line := range lines {
		rr := mk(line)
		out = append(out, dnsRecord{name: strings.ToLower(rr.Header().Name), rr: rr})
	}
	return out
}

var twinDNSRecords = twinZoneRecords()

func twinZoneOf(name string) string {
	name = strings.ToLower(dns.Fqdn(name))
	switch {
	case name == "twin.lab." || strings.HasSuffix(name, ".twin.lab."):
		return "twin.lab."
	case name == "localhost." || strings.HasSuffix(name, ".localhost."):
		return "localhost."
	case name == "s3.amazonaws.com." || strings.HasSuffix(name, ".s3.amazonaws.com."):
		// NEXT138 seeded lab bucket zone (see records).
		return "s3.amazonaws.com."
	}
	return ""
}

func twinRecordsFor(name string, qtype uint16) []dns.RR {
	name = strings.ToLower(dns.Fqdn(name))
	var out []dns.RR
	for _, rec := range twinDNSRecords {
		if rec.name == name && rec.rr.Header().Rrtype == qtype {
			out = append(out, rec.rr)
		}
	}
	if len(out) == 0 && strings.HasSuffix(name, ".wild.twin.lab.") && qtype == dns.TypeA {
		// Wildcard synthesis: answer under the queried name.
		rr, _ := dns.NewRR(name + " 300 IN A 127.0.0.1")
		out = append(out, rr)
	}
	return out
}

func twinNameExists(name string) bool {
	name = strings.ToLower(dns.Fqdn(name))
	for _, rec := range twinDNSRecords {
		if rec.name == name {
			return true
		}
	}
	// Empty non-terminals exist (wild.twin.lab, _tcp.twin.lab).
	for _, rec := range twinDNSRecords {
		if strings.HasSuffix(rec.name, "."+name) {
			return true
		}
	}
	return strings.HasSuffix(name, ".wild.twin.lab.")
}

func twinSOA(zone string) dns.RR {
	for _, rec := range twinDNSRecords {
		if rec.name == zone && rec.rr.Header().Rrtype == dns.TypeSOA {
			return rec.rr
		}
	}
	return nil
}

// twinDNSAnswer builds the authoritative answer for one
// question. tcp=false + AXFR is REFUSED (real servers do
// not zone-transfer over UDP).
func twinDNSAnswer(q dns.Question, tcp bool) (rcode int, answer, authority []dns.RR) {
	name := strings.ToLower(dns.Fqdn(q.Name))
	zone := twinZoneOf(name)
	if zone == "" {
		return dns.RcodeRefused, nil, nil
	}
	if q.Qtype == dns.TypeAXFR {
		if !tcp || name != zone {
			return dns.RcodeRefused, nil, nil
		}
		soa := twinSOA(zone)
		answer = append(answer, soa)
		for _, rec := range twinDNSRecords {
			if twinZoneOf(rec.name) == zone && rec.rr.Header().Rrtype != dns.TypeSOA {
				answer = append(answer, rec.rr)
			}
		}
		answer = append(answer, soa)
		return dns.RcodeSuccess, answer, nil
	}
	// CNAME chase: answer the CNAME plus the target's
	// records; a dangling target turns the whole answer
	// NXDOMAIN with the CNAME present (dnsx dangling shape).
	if cnames := twinRecordsFor(name, dns.TypeCNAME); len(cnames) > 0 && q.Qtype != dns.TypeCNAME {
		target := cnames[0].(*dns.CNAME).Target
		answer = append(answer, cnames...)
		if !twinNameExists(target) {
			return dns.RcodeNameError, answer, []dns.RR{twinSOA(zone)}
		}
		answer = append(answer, twinRecordsFor(target, q.Qtype)...)
		return dns.RcodeSuccess, answer, nil
	}
	answer = twinRecordsFor(name, q.Qtype)
	if len(answer) > 0 {
		return dns.RcodeSuccess, answer, nil
	}
	if twinNameExists(name) {
		// NODATA: name exists, type does not.
		return dns.RcodeSuccess, nil, []dns.RR{twinSOA(zone)}
	}
	return dns.RcodeNameError, nil, []dns.RR{twinSOA(zone)}
}

// twinDNSRespond packs the authoritative answer for one
// wire query. The transport loop below is hand-written
// instead of miekg/dns Server: that server sets
// IP_PKTINFO socket options and answers with sendmsg
// source-address control data, which restricted
// environments refuse (sendmsg: operation not permitted,
// lab-proven NEXT129) -- a plain ReadFrom/WriteTo loop
// answers everywhere and keeps the twin dependency-light.
func twinDNSRespond(wire []byte, tcp bool) []byte {
	req := new(dns.Msg)
	if err := req.Unpack(wire); err != nil {
		return nil
	}
	resp := new(dns.Msg)
	resp.SetReply(req)
	resp.Authoritative = true
	resp.RecursionAvailable = false
	if len(req.Question) == 0 {
		resp.Rcode = dns.RcodeFormatError
	} else {
		rcode, answer, authority := twinDNSAnswer(req.Question[0], tcp)
		resp.Rcode = rcode
		resp.Answer = answer
		resp.Ns = authority
	}
	out, err := resp.Pack()
	if err != nil {
		return nil
	}
	return out
}

// StartDNSSurface binds the twin DNS server on loopback
// UDP+TCP. Port 0 = ephemeral (tests); the returned addr
// is the primary 127.0.0.1:port. IPv6 loopback is bound
// when available, tolerated absent (NEXT126 rule).
func (s *Server) StartDNSSurface(port int) (string, func(), error) {
	surf, stop, err := s.StartDNSSurfaceFull(port, false)
	return surf.Addr, stop, err
}

// StartDNSSurfaceFull optionally also binds :53 (same
// zones) for port-53-only tools; failure there is named
// in the surface, never fatal to the primary listener.
func (s *Server) StartDNSSurfaceFull(port int, tryPort53 bool) (DNSSurface, func(), error) {
	var closers []func()
	closeAll := func() {
		for _, c := range closers {
			c()
		}
	}
	bindUDP := func(addr string) (string, error) {
		pc, err := twinDNSListenUDP(addr)
		if err != nil {
			return "", err
		}
		closers = append(closers, func() { _ = pc.Close() })
		go func() {
			buf := make([]byte, 4096)
			for {
				n, remote, err := pc.ReadFromUDP(buf)
				if err != nil {
					return
				}
				if out := twinDNSRespond(buf[:n], false); out != nil {
					_ = twinDNSReplyUDP(pc, remote, out)
				}
			}
		}()
		return pc.LocalAddr().String(), nil
	}
	bindTCP := func(addr string) error {
		ln, err := net.Listen("tcp", addr)
		if err != nil {
			return err
		}
		closers = append(closers, func() { _ = ln.Close() })
		go func() {
			for {
				conn, err := ln.Accept()
				if err != nil {
					return
				}
				go twinDNSServeTCP(conn)
			}
		}()
		return nil
	}
	udpAddr, err := bindUDP(fmt.Sprintf("127.0.0.1:%d", port))
	if err != nil {
		return DNSSurface{}, nil, fmt.Errorf("twin dns udp listen: %w", err)
	}
	_, portStr, _ := net.SplitHostPort(udpAddr)
	actualPort := 0
	_, _ = fmt.Sscanf(portStr, "%d", &actualPort)
	if err := bindTCP(fmt.Sprintf("127.0.0.1:%d", actualPort)); err != nil {
		closeAll()
		return DNSSurface{}, nil, fmt.Errorf("twin dns tcp listen: %w", err)
	}
	// IPv6 loopback, tolerated absent.
	_, _ = bindUDP(fmt.Sprintf("[::1]:%d", actualPort))
	_ = bindTCP(fmt.Sprintf("[::1]:%d", actualPort))
	surf := DNSSurface{Addr: udpAddr}
	if tryPort53 && actualPort != 53 {
		if _, err := bindUDP("127.0.0.1:53"); err != nil {
			surf.Port53E = err.Error()
		} else if err := bindTCP("127.0.0.1:53"); err != nil {
			surf.Port53E = err.Error()
		} else {
			surf.Port53 = "127.0.0.1:53"
		}
	}
	return surf, closeAll, nil
}

// twinDNSServeTCP answers length-prefixed DNS over TCP
// (AXFR path), one connection, bounded reads.
func twinDNSServeTCP(conn net.Conn) {
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(10 * time.Second))
	for {
		var lenBuf [2]byte
		if _, err := io.ReadFull(conn, lenBuf[:]); err != nil {
			return
		}
		size := int(lenBuf[0])<<8 | int(lenBuf[1])
		if size <= 0 || size > 65535 {
			return
		}
		wire := make([]byte, size)
		if _, err := io.ReadFull(conn, wire); err != nil {
			return
		}
		out := twinDNSRespond(wire, true)
		if out == nil {
			return
		}
		var outLen [2]byte
		outLen[0] = byte(len(out) >> 8)
		outLen[1] = byte(len(out))
		if _, err := conn.Write(append(outLen[:], out...)); err != nil {
			return
		}
	}
}
