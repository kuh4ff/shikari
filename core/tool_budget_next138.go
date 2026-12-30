package core

// NEXT138 lease derivation lane (29 Dec 2026 IST): twin lab
// hunt B journal me do exact proven shape lease-uncovered
// blocked hue --
//   cdncheck f1 -i twin.lab -silent -jsonl -duc -retry 1
//     -r 127.0.0.1:15353 (scope resolver): ek named host,
//     ek DNS resolve + bundled provider-data local match,
//     target HTTP 0. -r sirf resolver chun-ta hai.
//   whois f1/f2/f3 -h 127.0.0.1 -p 15443 [-I|--no-recursion]
//     twin.lab (scope whois_server): ek TCP query configured
//     server ko, registry referral chain 0.
// Ek bhi token allowlist se bahar = handled=false, purani
// trap chain waisi hi refuse karti hai. Census argv (bina
// -r / bina -h) is shape me aata hi nahi, census number
// nahi badalta. Gate/approve/scope untouched.

import (
	"net"
	"strings"
)

func next138ExactLease(tool string, argv []string, stdin string) (hosts []string, rate int, ok bool, handled bool) {
	if strings.TrimSpace(stdin) != "" {
		return nil, 0, false, false
	}
	switch tool {
	case "cdncheck":
		return next138CDNCheckLease(argv)
	case "whois":
		return next138WhoisLease(argv)
	}
	return nil, 0, false, false
}

func next138CDNCheckLease(argv []string) ([]string, int, bool, bool) {
	seen := map[string]bool{}
	host := ""
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		switch tok {
		case "-silent", "-jsonl", "-duc":
			if seen[tok] {
				return nil, 0, false, false
			}
			seen[tok] = true
		case "-i", "-retry", "-r":
			if seen[tok] || i+1 >= len(argv) {
				return nil, 0, false, false
			}
			seen[tok] = true
			val := argv[i+1]
			i++
			switch tok {
			case "-i":
				host = strings.ToLower(strings.TrimSpace(val))
			case "-retry":
				if val != "1" {
					return nil, 0, false, false
				}
			case "-r":
				if _, _, err := net.SplitHostPort(val); err != nil && net.ParseIP(val) == nil {
					return nil, 0, false, false
				}
			}
		default:
			return nil, 0, false, false
		}
	}
	if len(seen) != 6 || host == "" || !hostnameRe.MatchString(host) {
		return nil, 0, false, false
	}
	return []string{host}, 1, true, true
}

func next138WhoisLease(argv []string) ([]string, int, bool, bool) {
	seen := map[string]bool{}
	domain := ""
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		switch tok {
		case "-I", "--no-recursion":
			if seen[tok] {
				return nil, 0, false, false
			}
			seen[tok] = true
		case "-h", "-p":
			if seen[tok] || i+1 >= len(argv) {
				return nil, 0, false, false
			}
			seen[tok] = true
			val := argv[i+1]
			i++
			if tok == "-h" && net.ParseIP(val) == nil && !hostnameRe.MatchString(strings.ToLower(val)) {
				return nil, 0, false, false
			}
			if tok == "-p" {
				for _, c := range val {
					if c < '0' || c > '9' {
						return nil, 0, false, false
					}
				}
			}
		default:
			if strings.HasPrefix(tok, "-") || domain != "" {
				return nil, 0, false, false
			}
			domain = strings.ToLower(strings.TrimSpace(tok))
		}
	}
	if !seen["-h"] || domain == "" || !hostnameRe.MatchString(domain) {
		return nil, 0, false, false
	}
	return []string{domain}, 1, true, true
}
