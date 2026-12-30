package core

// NEXT117 lease derivation lane (28 Dec 2026 IST):
// lease-uncovered 47 me se 2 flow bounded proof par
// cover, 1 flow honest named final, fake cover 0.
//
// sigsubs f2 (-sE chaos,github): passive dataset query,
// target fetch 0 -- f1 bina -sE laneL passiveLeaseRate
// se pehle se covered hai. Local bin/sigsubs --help
// (28 Dec 17:00 IST): -d domain, -sE comma sources
// exclude, -sU sources use, -sL list, -nC, -silent --
// source exclude karna surface ghataata hai, badhaata
// nahi. Refusal ki asal wajah derivation trap thi:
// -sE body "se" count-body "seeds" ka single-dash
// 2-akshar abbrev padta hai (NEXT34 abbrev round-5,
// har copied trap round me wahi rule) -- probe FAIL
// 17:01 IST sabit. Fix trap rounds ko dheela karna
// nahi hai: exact-shape allowlist derivation trap
// chain se pehle sirf proven argv roop ko lease deti
// hai; ek bhi token allowlist se bahar ho to handled
// false, purani trap chain waisi hi refuse karti hai.
//
// subjs f1 bounded stdin: local bin/subjs lab (28 Dec,
// 127.0.0.1 counting server): -i /dev/stdin file ki
// tarah padhta hai (native stdin bhi chalta hai, -i -
// fail hai), per input URL exactly 1 fetch, page ke
// 10 JS asset + other-host JS extract hote hain fetch
// nahi, redirect +1 hop (sequential, lease4 redirect
// accounting precedent), bare-host line 0 fetch.
// Shape: -i exact /dev/stdin, -c explicit 1 (vendor
// default 10 parallel burst refuse), stdin 1..20
// URL/host line, nominal <=20 (lease4 bound). Badi
// list derivation refuse karti hai -- flow lease-
// uncovered named, unleased burst kabhi nahi. Supply
// sach: bridge urls stdin 1 URL deta hai; legacy
// discover runner cap-200 file shape alag hai aur
// waisa hi lease-uncovered named rehta hai (derivation
// file input refuse karti hai). f2 live-check title
// ka argv subjs extraction dup hai, httpx hand-off
// argv me hai hi nahi -- f2 honest named, ek proof
// dono par chipkaya nahi.
//
// massdns f1 honest named final: upstream help (Kali/
// GitHub blechschmidt, 28 Dec check) -s/--hashmap-size
// concurrent lookups hai (default 10000), rate/QPS
// flag hai hi nahi; -c/--resolve-count default 50
// attempts/name, -i retry interval hai pacing nahi.
// NEXT116 ka "rate cap 50" label galat tha -- is lane
// me title/control/notes sach kiye gaye (-s 50
// concurrency cap hai, rate nahi). Input file size
// derivation ko dikhta nahi, bulk permutation title
// par <=20 stdin cap function loss hai, binary bin/
// me absent hai (flags_verified false waisa hi) --
// bounded cover ka proof nahi banta, lease-uncovered
// named final, approve:dns gate waisa hi sacred.
//
// Gate/approve/manual/scope untouched: derivation
// sirf lease slice deti hai, approve unlock 0.

import (
	"net/url"
	"strconv"
	"strings"
)

// next117ExactLease handles only the proven sigsubs
// passive shape. handled=false means fall through to
// the trap chain unchanged.
func next117ExactLease(tool string, argv []string, stdin string) (hosts []string, rate int, ok bool, handled bool) {
	if tool != "sigsubs" {
		return nil, 0, false, false
	}
	domain := ""
	seen := map[string]bool{}
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		switch tok {
		case "-silent", "-nC":
			if seen[tok] {
				return nil, 0, false, false
			}
			seen[tok] = true
		case "-d", "-sE", "-sU":
			if seen[tok] || i+1 >= len(argv) {
				return nil, 0, false, false
			}
			seen[tok] = true
			val := argv[i+1]
			i++
			if tok == "-d" {
				domain = strings.ToLower(strings.TrimSpace(val))
			} else {
				// Source naam list hi hai: chhote
				// akshar/ank/hyphen/comma, host ya
				// URL roop kabhi nahi.
				for _, src := range strings.Split(val, ",") {
					if src == "" {
						return nil, 0, false, false
					}
					for _, r := range src {
						if !(r >= 'a' && r <= 'z' ||
							r >= '0' && r <= '9' || r == '-') {
							return nil, 0, false, false
						}
					}
				}
			}
		default:
			return nil, 0, false, false
		}
	}
	if domain == "" || strings.Contains(domain, ",") ||
		!hostnameRe.MatchString(domain) {
		return nil, 0, false, false
	}
	// -sE/-sU me se ek hi: dono saath proven shape nahi.
	if seen["-sE"] && seen["-sU"] {
		return nil, 0, false, false
	}
	hosts = []string{domain}
	// Stdin host/URL line lease me jod-na over-reserve
	// safe hai (main derivation waisa hi karti hai);
	// junk line handled=false, trap chain refuse karegi.
	for _, line := range lease4StdinLines(stdin) {
		h := line
		if strings.Contains(line, "://") {
			u, err := url.Parse(line)
			if err != nil || u.Hostname() == "" {
				return nil, 0, false, false
			}
			h = u.Hostname()
		} else {
			h = strings.Split(line, ":")[0]
		}
		h = strings.ToLower(strings.TrimSpace(h))
		if !hostnameRe.MatchString(h) {
			return nil, 0, false, false
		}
		found := false
		for _, have := range hosts {
			if have == h {
				found = true
			}
		}
		if !found {
			if len(hosts) >= 500 {
				return nil, 0, false, false
			}
			hosts = append(hosts, h)
		}
	}
	return hosts, 1, true, true
}

// leaseNext117Rate reports rate=1 for the proven subjs
// bounded-stdin shape (header lab evidence).
func leaseNext117Rate(tool string, argv []string, stdin string) bool {
	if tool != "subjs" {
		return false
	}
	// Exact allowlist: -i /dev/stdin, -c 1, optional
	// -t positive timeout. -ua/extra flag proven shape
	// me nahi -- refuse, named.
	seen := map[string]bool{}
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		name, val, hasVal := tok, "", false
		if eq := strings.Index(tok, "="); eq > 0 && strings.HasPrefix(tok, "-") {
			name, val, hasVal = tok[:eq], tok[eq+1:], true
		}
		if seen[name] {
			return false
		}
		seen[name] = true
		if !hasVal {
			if i+1 >= len(argv) {
				return false
			}
			val = argv[i+1]
			i++
		}
		switch name {
		case "-i":
			if val != "/dev/stdin" {
				return false
			}
		case "-c":
			if val != "1" {
				return false
			}
		case "-t":
			n, err := strconv.Atoi(val)
			if err != nil || n < 1 || n > 60 {
				return false
			}
		default:
			return false
		}
	}
	if !seen["-i"] || !seen["-c"] {
		return false
	}
	lines := lease4StdinLines(stdin)
	if len(lines) == 0 || len(lines) > lease4MaxRequests {
		return false
	}
	for _, line := range lines {
		if strings.Contains(line, "://") {
			u, err := url.Parse(line)
			if err != nil || u.Hostname() == "" ||
				(u.Scheme != "http" && u.Scheme != "https") {
				return false
			}
			continue
		}
		// Bare host line: lab me 0 fetch, nominal
		// accounting me 1 gin-na safe hai. Slash/
		// space wala token host nahi, refuse.
		if strings.ContainsAny(line, "/ ") ||
			!hostnameRe.MatchString(strings.ToLower(strings.Split(line, ":")[0])) {
			return false
		}
	}
	return true
}
