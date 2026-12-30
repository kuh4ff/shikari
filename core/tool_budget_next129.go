package core

// NEXT129 lease derivation lane (29 Dec 2026 IST):
// GraphQL/DNS twin lab hunt A journal me teen exact
// proven shape lease-uncovered blocked hue --
//   subjack f1/f2 with operator resolvers file
//     (-r multiflow-inputs/resolvers-operator.txt):
//     purani derivation -r ko widening maan refuse
//     karti thi, par -r sirf resolver chun-ta hai,
//     query count wahi CNAME-fingerprint bound
//     (threads 1, bina -a HTTP sirf fingerprint
//     match par, nominal 4/host lease7 precedent).
//   dnsrecon f2 srv / f1 std,axfr with configured
//     resolver (-n 127.0.0.1 --tcp): threads 1
//     sequential, -t exact srv ya std,axfr hi;
//     crt cover nahi (crt.sh bahari egress, lab
//     leak), brt/zonewalk purani derivation/gate
//     par hi rahenge.
//   dig localhost proof queries (@resolver -p port
//     +noall +answer localhost A/AXFR/CNAME):
//     single-label localhost hostnameRe se bahar
//     tha (NEXT118 pattern), ek query exact shape.
// Ek bhi token allowlist se bahar = handled=false,
// purani trap chain waisi hi refuse karti hai.
// Gate/approve/manual/scope untouched: derivation
// sirf lease slice deti hai, approve unlock 0
// (dnsrecon f1/dig f2 approve:dns waisa hi).

import (
	"net"
	"strings"
)

// next129ExactLease handles only the NEXT129 proven
// shapes. handled=false = fall through unchanged.
func next129ExactLease(tool string, argv []string, stdin string) (hosts []string, rate int, ok bool, handled bool) {
	switch tool {
	case "subjack":
		return next129SubjackLease(argv, stdin)
	case "dnsrecon":
		return next129DnsreconLease(argv, stdin)
	case "dig":
		return next129DigLease(argv, stdin)
	}
	return nil, 0, false, false
}

func next129SubjackLease(argv []string, stdin string) (hosts []string, rate int, ok bool, handled bool) {
	seen := map[string]bool{}
	domain := ""
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		switch tok {
		case "-ssl", "-v":
			if seen[tok] {
				return nil, 0, false, false
			}
			seen[tok] = true
		case "-t", "-timeout", "-o", "-r", "-d":
			if seen[tok] || i+1 >= len(argv) {
				return nil, 0, false, false
			}
			seen[tok] = true
			val := argv[i+1]
			i++
			switch tok {
			case "-t":
				if val != "1" {
					return nil, 0, false, false
				}
			case "-timeout":
				if val != "10" {
					return nil, 0, false, false
				}
			case "-d":
				domain = strings.ToLower(strings.TrimSpace(val))
			case "-o", "-r":
				if val == "" || strings.ContainsAny(val, " \t") {
					return nil, 0, false, false
				}
			}
		default:
			return nil, 0, false, false
		}
	}
	if !seen["-t"] || !seen["-r"] {
		return nil, 0, false, false
	}
	if domain != "" {
		if strings.TrimSpace(stdin) != "" ||
			!hostnameRe.MatchString(domain) {
			return nil, 0, false, false
		}
		return []string{domain}, 1, true, true
	}
	hs, hok := lease7StdinHosts(stdin)
	if !hok || len(hs) == 0 || len(hs)*4 > lease7MaxNominal {
		return nil, 0, false, false
	}
	return hs, 1, true, true
}

func next129DnsreconLease(argv []string, stdin string) (hosts []string, rate int, ok bool, handled bool) {
	if strings.TrimSpace(stdin) != "" {
		return nil, 0, false, false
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
	// srv (auto) + std,axfr (approve:dns gate upar hai)
	// hi cover; brt/zonewalk handled=false. crt with a
	// configured resolver refuse handled: crt.sh is
	// external egress the operator resolver cannot
	// contain (hunt A2 journal: crt ran for localhost).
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
	// Sirf configured-resolver shape cover hai (lab
	// proven -n + --tcp); bina resolver srv/std purani
	// lease-uncovered named waisi hi (lease5/succ pin).
	if !seen["-n"] || !seen["--tcp"] {
		return nil, 0, false, false
	}
	if domain != "localhost" && !hostnameRe.MatchString(domain) {
		return nil, 0, false, false
	}
	return []string{domain}, 1, true, true
}

func next129DigLease(argv []string, stdin string) (hosts []string, rate int, ok bool, handled bool) {
	if strings.TrimSpace(stdin) != "" {
		return nil, 0, false, false
	}
	i := 1
	// Optional @resolver [-p port] exact.
	if i < len(argv) && strings.HasPrefix(argv[i], "@") {
		if net.ParseIP(strings.TrimPrefix(argv[i], "@")) == nil {
			return nil, 0, false, false
		}
		i++
		if i < len(argv) && argv[i] == "-p" {
			if i+1 >= len(argv) {
				return nil, 0, false, false
			}
			port := argv[i+1]
			for _, r := range port {
				if r < '0' || r > '9' {
					return nil, 0, false, false
				}
			}
			if port == "" {
				return nil, 0, false, false
			}
			i += 2
		}
	}
	rest := argv[i:]
	if len(rest) != 4 || rest[0] != "+noall" || rest[1] != "+answer" {
		return nil, 0, false, false
	}
	host := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(rest[2]), "."))
	switch rest[3] {
	case "A", "AAAA", "CNAME", "AXFR", "SOA", "NS", "MX", "TXT", "SRV":
	default:
		return nil, 0, false, false
	}
	if host != "localhost" && !hostnameRe.MatchString(host) {
		return nil, 0, false, false
	}
	return []string{host}, 1, true, true
}
