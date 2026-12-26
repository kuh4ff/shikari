package core

// Lease next-tranche lane (25 Dec 2026): 82 lease-uncovered
// me se sirf woh shapes cover hain jinka bound argv se proven
// hai -- passive/local (target ko 0 request), single-fetch,
// ya single-check few-shot. Rate=1 target-load accounting hai,
// pacing ka daava nahi: bounded sequential probe fast server
// par 1 req/sec se tez ja sakta hai (graphw00f precedent).
// Concurrency ko rate nahi banaya: list/file/wordlist widening,
// custom resolver, extra-check flags -- sab refuse, flow named
// lease-uncovered rehta hai. Gate/approve/manual/scope
// untouched; ye derivation sirf lease slice deti hai.

import "strings"

// leaseNext2Rate reports rate=1 for the proven shapes below.
func leaseNext2Rate(tool string, argv []string) bool {
	switch tool {
	case "getjs":
		// Single-page JS extraction. Proof: local bin/getJS
		// -h (25 Dec): --url "The url to get the javascript
		// sources from", --complete "append the domain to
		// the path" (local string completion, koi fetch
		// nahi), --resolve "Output only existing files"
		// (har JS file fetch = target-dependent count,
		// refuse), --input file list (refuse). Upstream
		// 003random/getJS v2 README bhi yahi: -complete
		// autofill relative URLs, -resolve alag fetch mode,
		// -threads default 2 (pin/absent-1 hi accept).
		// Ek --url = ek page fetch, sequential.
		if argvHasFlag(argv, "--input", "-input", "--resolve", "-resolve") {
			return false
		}
		urls := 0
		for _, name := range []string{"--url", "-url"} {
			if v, ok := argvFlagValue(argv, name); ok {
				if !strings.Contains(v, "://") {
					return false
				}
				urls++
			}
		}
		if urls != 1 || succURLTokens(argv) != 1 {
			return false
		}
		// NEXT16B: har --method occurrence GET (duplicate
		// GET phir POST pehle pass ho jata tha).
		for _, name := range []string{"--method", "-method"} {
			for _, v := range argvFlagValues(argv, name) {
				if !strings.EqualFold(strings.TrimSpace(v), "GET") {
					return false
				}
			}
		}
		return succFlagIntAtMost(argv, 1, "-threads", "--threads")
	case "cdncheck":
		// Single-host CDN/WAF/cloud verdict, passive.
		// Proof: upstream projectdiscovery/cdncheck README
		// (25 Dec): -i/-input "list of ip / dns to process",
		// -retry "maximum number of retries for dns
		// resolution", -r resolver list; provider data
		// compiled sources_data.json (CIDR/ASN/CNAME) binary
		// ke andar hai. Domain check = DNS resolve (A/CNAME)
		// + local range/CNAME match; target host ko HTTP
		// request 0. List/file/comma shape refuse (host
		// underivable + count operator-sized), custom
		// resolver refuse (resolver target-side ho sakta
		// hai, hakrevdns precedent), -t concurrency hai
		// rate nahi -- absent/1 hi accept (upstream current
		// help me -t hai hi nahi; purana template -t 2
		// hata diya gaya).
		if argvHasFlag(argv, "-r", "-resolver", "--resolver") {
			return false
		}
		v, ok := argvFlagValue(argv, "-i")
		if !ok {
			v, ok = argvFlagValue(argv, "-input")
		}
		if !ok {
			v, ok = argvFlagValue(argv, "--input")
		}
		if !ok || strings.ContainsAny(v, ",/") ||
			!hostnameRe.MatchString(strings.ToLower(strings.TrimSpace(v))) {
			return false
		}
		// Dusra -i token list widening hai.
		n := 0
		for _, a := range argv {
			if a == "-i" || a == "-input" || a == "--input" ||
				strings.HasPrefix(a, "-i=") || strings.HasPrefix(a, "-input=") {
				n++
			}
		}
		if n != 1 {
			return false
		}
		return succFlagIntAtMost(argv, 1, "-t", "-retry", "--retry")
	case "urlcrazy":
		// Homograph/variant LIST generation, local only.
		// Proof: upstream urbanadventurer/urlcrazy README
		// (25 Dec): -r/--no-resolve "Do not resolve DNS",
		// -p/--popularity "Check domain popularity with
		// Google" (third-party query, refuse), usage
		// "[options] domain". Bina -r ke har variant DNS
		// resolve hota hai (~2000 variant) -- woh f1
		// registration-check shape named rehti hai; -r ke
		// saath sirf local generation, network 0.
		if !argvHasFlagBeforeTerminator(argv, "-r", "--no-resolve") { // NEXT16B: -- ke baad -r positional hai
			return false
		}
		if argvHasFlag(argv, "-p", "--popularity") {
			return false
		}
		// NEXT17: urlcrazy Ruby OptionParser hai,
		// --pop = --popularity abbreviation refusal
		// se bachta tha (lab verify). Long
		// allowlist: --no-resolve pin + value wale
		// --format/--output/--keyboard exact,
		// baaki refuse.
		if argvLongNotAllowed(argv, "--no-resolve",
			"--format", "--output", "--keyboard") {
			return false
		}
		// NEXT18: bundle -rp popularity bhi hai
		// (Ruby bundle), exact -p check use dekhta
		// hi nahi tha.
		if argvBundledShortHas(argv, "p") {
			return false
		}
		positional := 0
		for i := 1; i < len(argv); i++ {
			a := argv[i]
			if strings.HasPrefix(a, "-") {
				// Value wale flags ka value positional nahi.
				if (a == "-f" || a == "--format" || a == "-o" ||
					a == "--output" || a == "-k" || a == "--keyboard") &&
					i+1 < len(argv) {
					i++
				}
				continue
			}
			if !hostnameRe.MatchString(strings.ToLower(a)) {
				return false
			}
			positional++
		}
		return positional == 1
	case "testssl":
		// Header single-check few-shot. Proof: local
		// testssl --help (25 Dec, system binary): "single
		// check as <options> (testssl URI does everything
		// except -E and -g)", -h/--header "tests HSTS,
		// HPKP, server/app banner, security headers,
		// cookie, reverse proxy, IPv4 address" -- ek URI
		// par header fetch set, baaki check categories
		// nahi chalte. Dusra check flag, --file mass
		// testing, --mx, -t/--starttls, --parallel,
		// --phone-out (external CRL/OCSP) -- sab refuse.
		// Full/deep shape (bina -h) named rehti hai:
		// sequential unbounded check set hai.
		header := 0
		for _, a := range argv {
			if a == "-h" || a == "--header" || a == "--headers" {
				header++
			}
		}
		if header != 1 || succURLTokens(argv) != 1 {
			return false
		}
		// NEXT18: bundle/attached widening check
		// flag (-ep, -p443) exact-naam refusal
		// list se bach jata tha.
		if argvBundledShortHas(argv, "eEsSpPgGxXcUHICTRBWALFJD") ||
			argvAttachedShortHas(argv, "eEsSpPgGxXcUHICTRBWALFJD") {
			return false
		}
		return !argvHasFlag(argv,
			"--file", "-iL", "--mx", "-t", "--starttls",
			"--parallel", "--mode", "--phone-out",
			"-e", "--each-cipher", "-E", "--cipher-per-proto",
			"-s", "--std", "--categories", "-f", "--fs", "--nsa",
			"-p", "--protocols", "-g", "--grease",
			"-S", "--server-defaults", "-P", "--server-preference",
			"-x", "--single-cipher", "-c", "--client-simulation",
			"-U", "--vulnerable", "-H", "--heartbleed",
			"-I", "--ccs", "-T", "--ticketbleed", "--BB", "--robot",
			"--SI", "-R", "--renegotiation", "-C", "--compression",
			"-B", "--breach", "-O", "--poodle", "-Z", "--tls-fallback",
			"-W", "--sweet32", "-A", "--beast", "-L", "--lucky13",
			"--WS", "--winshock", "-F", "--freak", "-J", "--logjam",
			"-D", "--drown", "-4", "--rc4", "-9", "--full", "--bugs")
	case "subjack":
		// Single-domain fingerprint-targeted takeover check.
		// Proof: local bin/subjack -h (25 Dec): -d "Single
		// domain to check", -w wordlist list mode, -a "Send
		// requests to every URL, not just those with
		// identified CNAMEs" (default: CNAME fingerprint
		// match par hi HTTP check), -srv "adds ~28 DNS
		// queries per domain", -ns/-axfr/-mail/-ar extra
		// check sets, -r custom resolvers, -t concurrent
		// threads. Ek -d, -t absent/1, koi extra-check
		// flag nahi = CNAME resolve + zyada se zyada ek
		// fingerprint HTTP request, sequential.
		if argvHasFlag(argv, "-w", "-a", "-ar", "-axfr",
			"-mail", "-ns", "-srv", "-r") {
			return false
		}
		v, ok := argvFlagValue(argv, "-d")
		if !ok || strings.ContainsAny(v, ",/") ||
			!hostnameRe.MatchString(strings.ToLower(strings.TrimSpace(v))) {
			return false
		}
		n := 0
		for _, a := range argv {
			if a == "-d" || strings.HasPrefix(a, "-d=") {
				n++
			}
		}
		if n != 1 {
			return false
		}
		return succFlagIntAtMost(argv, 1, "-t")
	}
	return false
}
