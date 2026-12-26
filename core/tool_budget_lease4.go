package core

// Lease next4 lane (25 Dec 2026): 72 lease-uncovered me se
// woh shapes cover hain jinka bound argv + lab count se
// proven hai.
//
// Bounded-stdin mechanism (next3 precedent flip, wajah ke
// saath): next3 ne stdin-single shapes isliye named rakhe
// the kyunki asal stdin list operator-sized hai aur census
// ka 1-line stdin fiction tha -- bina bound ke cover fake
// hota. Yahan bound derivation ke andar hai: BudgetFromArgv
// ko asal stdin milta hai (flow executor aur generic runner
// dono wahi stdin pass karte hain jo tool ko jaata hai), aur
// ye shapes sirf tab lease dete hain jab stdin se nominal
// request count <= lease4MaxRequests ho aur concurrency
// explicit 1 ho. Bound se badi list derivation refuse
// karti hai -- flow lease-uncovered named rehta hai, census
// ki 1 line sirf usi bounded shape ka ek instance hai,
// cover ka aadhaar nahi. Per-line count lab-proven hai
// (25 Dec, local HTTP/TLS server):
//   hakrawler -d 1 -t 1: 1 GET/seed, links fetch nahi hote
//     (3 seed = 3 request; -d 2 links fetch karta hai,
//     isliye depth explicit 1 hi accept).
//   jsleak: 1 GET/URL, concurrency flag hai hi nahi
//     (local bin/jsleak help: -pattern/-json/-timeout).
//   gxss -c 1: 1 GET/param (3-param URL = 3 request,
//     bina param = 0; redirect follow nahi karta).
//   airixss -c 1: 1 GET/URL, subresource fetch nahi
//     (script/img wala page bhi 1 request).
//   hakip2host -t 1: 1 TLS connect/IP + PTR resolver query
//     (2 IP = 2 connect; custom resolver/port refuse).
// Redirect chain (hakrawler/jsleak/airixss follow karte
// hain) same-host sequential hops hain -- getJS/jsubfinder
// single-fetch precedent jaisa hi nominal-count accounting
// hai, rate=1 pacing ka daava nahi (graphw00f 44 sequential
// precedent; yahan bound 20 usse sakht hai).
// Concurrency absent = vendor default (gxss/airixss 50,
// hakip2host 32, hakrawler 8) parallel burst hai, isliye
// explicit 1 pin zaroori hai, absent refuse.
//
// sslyze --reneg single scan command: lab (sslyze 7.0.1
// venv, local TLS server, 25 Dec) --reneg only = 4
// connection, --heartbleed only = 2, --certinfo only = 6,
// jabki default full shape = 606 connection (named hi
// raha). Kali 6.3.1 help me bhi --reneg/--slow_connection
// wahi flags hain. Dusra scan command, targets file,
// dusra positional target, starttls/tunnel/client-cert --
// sab refuse. f3 renegotiation flow ka title-sahi variant
// hai; f1 JSON / f2 Mozilla-config full shape named rahe.
//
// Gate/approve/manual/scope untouched: ye derivation sirf
// lease slice deti hai.

import (
	"net/url"
	"strconv"
	"strings"
)

// lease4MaxRequests bounds nominal sequential requests for
// bounded-stdin shapes (graphw00f 44 precedent se sakht).
const lease4MaxRequests = 20

// lease4StdinLines returns non-empty stdin lines.
func lease4StdinLines(stdin string) []string {
	var lines []string
	for _, line := range strings.Split(stdin, "\n") {
		if line = strings.TrimSpace(line); line != "" {
			lines = append(lines, line)
		}
	}
	return lines
}

// lease4ExplicitOne requires flag present with value 1
// (absent = vendor-default parallelism, refuse).
func lease4ExplicitOne(argv []string, names ...string) bool {
	// NEXT16B: kam se kam ek occurrence, aur har
	// occurrence 1 -- duplicate 1 phir 50 tool parser
	// ke liye 50 hai, pin jhootha ho jata tha.
	seen := false
	for _, name := range names {
		for _, v := range argvFlagValues(argv, name) {
			seen = true
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil || n != 1 {
				return false
			}
		}
	}
	return seen
}

// leaseNext4Rate reports rate=1 for the proven shapes below.
func leaseNext4Rate(tool string, argv []string, stdin string) bool {
	switch tool {
	case "hakrawler":
		// Depth-1 link extraction, 1 GET/seed lab-proven.
		if !lease4ExplicitOne(argv, "-t") {
			return false
		}
		if !lease4ExplicitOne(argv, "-d") {
			return false // absent default depth 2 fetches links
		}
		lines := lease4StdinLines(stdin)
		return len(lines) >= 1 && len(lines) <= lease4MaxRequests
	case "jsleak":
		// 1 GET/URL sequential; pattern file local hai.
		lines := lease4StdinLines(stdin)
		return len(lines) >= 1 && len(lines) <= lease4MaxRequests
	case "gxss":
		// 1 GET/param lab-proven; POST data shape refuse
		// (param count argv se proven nahi).
		if argvHasFlag(argv, "-d") {
			return false
		}
		if !lease4ExplicitOne(argv, "-c") {
			return false
		}
		params := 0
		for _, line := range lease4StdinLines(stdin) {
			if u, err := url.Parse(line); err == nil && u.RawQuery != "" {
				for _, pair := range strings.Split(u.RawQuery, "&") {
					if strings.TrimSpace(pair) != "" {
						params++
					}
				}
			}
		}
		lines := lease4StdinLines(stdin)
		return len(lines) >= 1 && params <= lease4MaxRequests
	case "airixss":
		// 1 GET/URL lab-proven, subresource fetch nahi.
		if !lease4ExplicitOne(argv, "-c") {
			return false
		}
		lines := lease4StdinLines(stdin)
		return len(lines) >= 1 && len(lines) <= lease4MaxRequests
	case "hakip2host":
		// 1 TLS connect/IP + PTR query lab-proven. Custom
		// resolver/port/protocol refuse: resolver target-
		// side ho sakta hai (hakrevdns precedent).
		if argvHasFlag(argv, "-r", "-p", "-protocol") {
			return false
		}
		if !lease4ExplicitOne(argv, "-t") {
			return false
		}
		lines := lease4StdinLines(stdin)
		return len(lines) >= 1 && len(lines) <= lease4MaxRequests
	case "sslyze":
		// --reneg single scan command, 4 connection
		// lab-proven; full shape 606, named. Sirf ye
		// ek scan command + --slow_connection + ek
		// positional host:port accept hai.
		if !argvHasFlagBeforeTerminator(argv, "--reneg") ||
			!argvHasFlagBeforeTerminator(argv, "--slow_connection") {
			return false
		}
		// NEXT17: sslyze argparse hai, --heart =
		// --heartbleed abbreviation refusal list se
		// bach jaata tha. Long-flag allowlist hi
		// sach hai: pin + output/sni/quiet exact,
		// baaki har --long refuse.
		if argvLongNotAllowed(argv, "--reneg",
			"--slow_connection", "--quiet",
			"--json_out", "--sni") {
			return false
		}
		// NEXT18: proven shape me single-dash
		// token hai hi nahi; koi bhi aaye to
		// named refuse (argparse short widening
		// ka raasta band).
		for _, a := range argv[1:] {
			if strings.HasPrefix(a, "-") &&
				!strings.HasPrefix(a, "--") {
				return false
			}
		}
		if argvHasFlag(argv,
			"--targets_in", "--starttls", "--xmpp_to",
			"--https_tunnel", "--cert", "--key", "--keyform",
			"--pass", "--certinfo", "--certinfo_ca_file",
			"--sslv2", "--sslv3", "--tlsv1", "--tlsv1_1",
			"--tlsv1_2", "--tlsv1_3", "--heartbleed",
			"--robot", "--openssl_ccs", "--compression",
			"--fallback", "--early_data", "--ems", "--resum",
			"--resum_attempts", "--http_headers",
			"--elliptic_curves", "--supported_groups",
			"--mozilla_config", "--tls_config", "--ech",
			"--custom_tls_config", "--update_trust_stores") {
			return false
		}
		positional := 0
		for i := 1; i < len(argv); i++ {
			a := argv[i]
			if strings.HasPrefix(a, "-") {
				if (a == "--json_out" || a == "--sni") &&
					i+1 < len(argv) {
					i++
				}
				continue
			}
			host := strings.Split(a, ":")[0]
			if !hostnameRe.MatchString(strings.ToLower(host)) {
				return false
			}
			positional++
		}
		return positional == 1
	}
	return false
}
