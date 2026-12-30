package core

// NEXT147 lease AK4 derivation lane (30 Dec 2026 IST).
//
// Counting/semantics lab proof (next147-scratch evidence,
// twin 127.0.0.1:18147 HTTP marker + 127.0.0.2:53 DNS
// counting resolver, harmless marker + benign control):
//   dnsrecon f2 srv: 206 DNS queries gin kar twin resolver
//     par, f1 std,axfr: +230 queries, dono --threads 1
//     sequential, -n 127.0.0.2 --tcp containment (AXFR NS
//     server ko seedha jata hai, approve:dns gate waisa
//     hi). Query gin-ti fixed list se bandhi hai (srv
//     naam-soochi + std record type), resolver badalne se
//     gin-ti nahi badhti -- isliye census argv (bina
//     -n/--tcp, threads 1, typ srv ya std,axfr, ek
//     domain) bhi wahi bound rakhta hai. crt/zonewalk/
//     brt cover nahi: crt bahari egress, zonewalk HF,
//     brt apni bounded-wordlist derivation par.
//   jwt_tool f2: upstream -rt/--rate flag fresh proof
//     (jwtconf.ini argvals rate ignored hai, staged conf
//     proxy=False lazmi). -rt 60 = 60 calls/60s burst-cap
//     (ratelimit limits(calls=60,period=60)); -rt 6 par
//     playbook 240s timeout tak paced raha, twin journal
//     gin-ti saboot. Host -t URL se bandha, request file
//     staged relative path hi. Bina -rt lease nahi.
//   subjs f2: builder sach tools/pipelines.json live
//     variant bounded-stdin (-i /dev/stdin -c 1), lab
//     2 URL in -> 2 fetch -> 1 JS out gin kar. File-input
//     shape leaseNext117Rate refuse karti hai waisi hi.
// Gate/approve/manual/scope untouched: derivation sirf
// lease slice deti hai, approve unlock 0 (dnsrecon f1
// approve:dns, jwt_tool f2 approve:exploit waisa hi).

import (
	"net"
	"net/url"
	"strconv"
	"strings"
)

// next147ExactLease handles only the NEXT147 proven AK4
// shapes. handled=false = fall through unchanged.
func next147ExactLease(tool string, argv []string, stdin string) (hosts []string, rate int, ok bool, handled bool) {
	switch tool {
	case "dnsrecon":
		return next147DnsreconLease(argv, stdin)
	case "jwt_tool":
		return next147JwtToolLease(argv, stdin)
	}
	return nil, 0, false, false
}

func next147DnsreconLease(argv []string, stdin string) (hosts []string, rate int, ok bool, handled bool) {
	if strings.TrimSpace(stdin) != "" {
		// Census template stdin host line hai; dnsrecon
		// srv/std argv stdin padhta nahi (brt wordlist
		// alag derivation). Ek host line bardasht.
		if len(strings.Fields(stdin)) != 1 {
			return nil, 0, false, false
		}
	}
	seen := map[string]bool{}
	domain, typ := "", ""
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		switch tok {
		case "--tcp":
			if seen[tok] {
				return nil, 0, false, false
			}
			seen[tok] = true
		case "-d", "--threads", "-j", "-t", "-n":
			if seen[tok] || i+1 >= len(argv) {
				return nil, 0, false, false
			}
			seen[tok] = true
			val := argv[i+1]
			i++
			switch tok {
			case "-d":
				domain = strings.ToLower(strings.TrimSpace(val))
			case "--threads":
				if val != "1" {
					return nil, 0, false, false
				}
			case "-t":
				typ = val
			case "-n":
				if net.ParseIP(strings.TrimSpace(val)) == nil {
					return nil, 0, false, false
				}
			case "-j":
				if val == "" || strings.ContainsAny(val, " \t") {
					return nil, 0, false, false
				}
			}
		default:
			return nil, 0, false, false
		}
	}
	if typ == "crt" && (seen["-n"] || seen["--tcp"]) {
		return nil, 0, false, true
	}
	if typ != "srv" && typ != "std,axfr" {
		return nil, 0, false, false
	}
	if !seen["--threads"] || domain == "" ||
		strings.Contains(domain, ",") {
		return nil, 0, false, false
	}
	if domain != "localhost" && !hostnameRe.MatchString(domain) {
		return nil, 0, false, false
	}
	return []string{domain}, 1, true, true
}

func next147JwtToolLease(argv []string, stdin string) (hosts []string, rate int, ok bool, handled bool) {
	if strings.TrimSpace(stdin) != "" {
		// Census template stdin host line hai; jwt argv
		// stdin padhta nahi. Host line ko input maan-na
		// galat hoga, par census supply mirror yahi hai.
		// Sirf ek host-shaped line bardasht, baki refuse.
		lines := strings.Fields(stdin)
		if len(lines) != 1 {
			return nil, 0, false, false
		}
	}
	seen := map[string]bool{}
	host, mode, reqFile := "", "", ""
	ratePerMin := 0
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		switch tok {
		case "-i", "--insecure", "-np", "--noproxy":
			if seen[tok] {
				return nil, 0, false, false
			}
			seen[tok] = true
		case "-r", "--request", "-t", "--targeturl",
			"-M", "--mode", "-rt", "--rate",
			"-cv", "--canaryvalue":
			if seen[tok] || i+1 >= len(argv) {
				return nil, 0, false, false
			}
			seen[tok] = true
			val := argv[i+1]
			i++
			switch tok {
			case "-r", "--request":
				reqFile = val
			case "-t", "--targeturl":
				u, err := url.Parse(strings.TrimSpace(val))
				if err != nil || u.Hostname() == "" ||
					(u.Scheme != "http" && u.Scheme != "https") {
					return nil, 0, false, true
				}
				host = strings.ToLower(u.Hostname())
			case "-M", "--mode":
				mode = val
			case "-rt", "--rate":
				n, err := strconv.Atoi(strings.TrimSpace(val))
				if err != nil {
					return nil, 0, false, true
				}
				ratePerMin = n
			}
		default:
			return nil, 0, false, false
		}
	}
	// Exact proven shape hi: staged request file (relative,
	// traversal nahi), ek target host, playbook mode,
	// -rt 60 (60/min burst-cap = nominal 1/s). Ek bhi
	// kadam gayab = handled refuse, lease nahi.
	if reqFile == "" || strings.HasPrefix(reqFile, "/") ||
		strings.Contains(reqFile, "..") ||
		strings.ContainsAny(reqFile, " \t") {
		return nil, 0, false, true
	}
	if host == "" || mode != "pb" || ratePerMin != 60 {
		return nil, 0, false, true
	}
	if host != "localhost" && net.ParseIP(host) == nil &&
		!hostnameRe.MatchString(host) {
		return nil, 0, false, true
	}
	return []string{host}, 1, true, true
}
