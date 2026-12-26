package core

// ALLRUN successor Lane-2 (25 Dec 2026): lease+flags.
//
// Root cause recap: PlanFlowExec fail-closes a network argv
// when BudgetFromArgv derives no (hosts, rate). Lane L covered
// pacing/passive/few-shot shapes; bache hue lease-uncovered me
// se sirf wohi shapes yahan cover hain jinka bound argv se hi
// proven hai aur host source asal hai (argv URL/domain ya
// declared stdin list) -- census stdin fiction par koi cover
// nahi. Concurrency-only list scanners, DNS-bulk wordlist
// modes, sequential unbounded scanners aur host-underivable
// cloud/keyword shapes named lease-uncovered rehte hain:
// rate reserve karna wahan jhootha hota.
//
// Gate/approve/manual sacred: ye derivation sirf lease slice
// deti hai; approve class, per-run confirmation, exploit
// choke aur manual check PlanFlowExec me pehle hi chalte
// hain aur yahan se kabhi unlock nahi hote.

import (
	"strconv"
	"strings"
)

// parseRateFlagValue parses a rate-flag value: bare req/sec
// integer, or unit-suffixed "N/s" / "N/m" (schemathesis
// --rate-limit shape, upstream v4 CLI docs). /m converts to
// ceil(N/60) req/sec so the reserved slice never under-counts
// the tool's own cap. Anything else is not a rate.
func parseRateFlagValue(v string) (int, bool) {
	raw := strings.TrimSpace(v)
	if strings.HasSuffix(raw, "/s") {
		n, err := strconv.Atoi(strings.TrimSuffix(raw, "/s"))
		if err != nil || n <= 0 {
			return 0, false
		}
		return n, true
	}
	if strings.HasSuffix(raw, "/m") {
		n, err := strconv.Atoi(strings.TrimSuffix(raw, "/m"))
		if err != nil || n <= 0 {
			return 0, false
		}
		return (n + 59) / 60, true
	}
	n, err := strconv.Atoi(raw)
	if err != nil || n <= 0 {
		return 0, false
	}
	return n, true
}

// renderRateFlagValue renders the granted lease slice in the
// same unit shape the argv already carries: "5/s" rewritten
// to a bare "2" is invalid schemathesis argv (the bug this
// lane fixes), so the suffix is preserved, /m scaled x60.
func renderRateFlagValue(cur string, rate int) string {
	raw := strings.TrimSpace(cur)
	switch {
	case strings.HasSuffix(raw, "/s"):
		return strconv.Itoa(rate) + "/s"
	case strings.HasSuffix(raw, "/m"):
		return strconv.Itoa(rate*60) + "/m"
	default:
		return strconv.Itoa(rate)
	}
}

func succFlagIntAtMost(argv []string, limit int, names ...string) bool {
	// NEXT16B: har occurrence check -- tool parser
	// duplicate flag ki aakhri value leta hai, pehli
	// pin value ke peeche badi value chhup nahi sakti.
	for _, name := range names {
		for _, v := range argvFlagValues(argv, name) {
			n, err := strconv.Atoi(strings.TrimSpace(v))
			if err != nil || n <= 0 || n > limit {
				return false
			}
		}
	}
	return true
}

// succPassiveLeaseRate: rate=1 for shapes that send zero
// requests to the target host (third-party dataset/resolver
// query only), host source asal argv/stdin se. Active or
// bulk modes refuse, flow named rehta hai.
func succPassiveLeaseRate(tool string, argv []string, stdin string) bool {
	switch tool {
	case "dnsrecon":
		// -t crt only: cert-transparency (crt.sh) name query
		// for the -d domain; target host ko 0 request.
		// std/axfr/srv/brt/zonewalk DNS modes refuse -- woh
		// authoritative/resolver bulk hain, koi delay flag
		// proven nahi (man/Kali: --threads/--lifetime only).
		// NEXT16B: ek hi -t (duplicate crt phir axfr
		// passive lease le leta tha) aur bundled widening
		// (-as) refuse.
		typs := argvFlagValues(argv, "-t")
		if len(typs) != 1 || strings.TrimSpace(typs[0]) != "crt" {
			return false
		}
		if argvBundledShortHas(argv, "asbykwz") {
			return false
		}
		if _, ok := argvFlagValue(argv, "-d"); !ok {
			return false
		}
		if argvHasFlag(argv, "-D", "--dictionary", "-w", "--wordlist") {
			return false
		}
		// NEXT17: dnsrecon argparse abbreviation
		// (--dict/--typ axfr/--ran/--threa 50) aur
		// exact-long duplicate (--type axfr) dono
		// passive lease le lete the. Long allowlist:
		// --threads pin exact, baaki refuse.
		if argvLongNotAllowed(argv, "--threads") {
			return false
		}
		// NEXT18: attached domain/dictionary
		// duplicate (-dother.example.com,
		// -D/tmp/words) pin se bach jata tha.
		if argvAttachedShortHas(argv, "dD") {
			return false
		}
		return succFlagIntAtMost(argv, 1, "--threads", "-threads")
	case "sdlookup":
		// stdin IPs -> Shodan InternetDB third-party API
		// (VM --help: -c concurrency, -json/-csv/-open).
		// Target IP ko 0 request; censys/shodan dataset
		// precedent. Concurrency template-pinned 2; usse
		// zyada shape refuse.
		if !stdinHasHostLine(stdin) {
			return false
		}
		return succFlagIntAtMost(argv, 2, "-c", "--concurrency")
	case "hakrevdns":
		// stdin IPs -> PTR lookups via resolver (VM --help:
		// -t threads, -d domain-only output). Target IP ko
		// 0 request. Custom resolver/port flags refuse:
		// resolver target-side ho sakta hai, woh shape
		// passive nahi rehti.
		if !stdinHasHostLine(stdin) {
			return false
		}
		if argvHasFlag(argv, "-r", "--resolver", "-R", "--resolvers-file",
			"-p", "--port", "-P", "--protocol") {
			return false
		}
		return succFlagIntAtMost(argv, 2, "-t", "--threads")
	}
	return false
}

func succURLTokens(argv []string) int {
	n := 0
	for _, a := range argv {
		if strings.Contains(a, "://") {
			n++
		}
	}
	return n
}

// succFewShotLeaseRate: rate=1 for single-target sequential
// probes with a bounded request count by construction.
// List/file/findall modes refuse.
func succFewShotLeaseRate(tool string, argv []string) bool {
	switch tool {
	case "wafw00f":
		// One positional URL, sequential WAF fingerprint
		// (upstream: a handful of requests, observed 2-12).
		// -i input-file list mode aur -a/--findall deep mode
		// refuse -- argv me woh shape hai hi nahi, aur aaye
		// to named lease-uncovered rahe.
		if argvHasFlag(argv, "-i", "--input", "-a", "--findall") {
			return false
		}
		// NEXT16B: bundled -av / attached -ifile bhi
		// findall/input hai (argparse bundle).
		if argvBundledShortHas(argv, "ai") {
			return false
		}
		// NEXT18: attached input file (-i/tmp/urls)
		// bundle check se bach jata tha (pure-letter
		// nahi hai).
		if argvAttachedShortHas(argv, "ai") {
			return false
		}
		// NEXT17: wafw00f argparse abbreviation
		// --finda/--inp refusal se bachta tha.
		// Long allowlist: --verbose exact, baaki
		// refuse (output long bhi named rahega,
		// safe disha).
		if argvLongNotAllowed(argv, "--verbose") {
			return false
		}
		return succURLTokens(argv) == 1
	case "graphql-cop":
		// One -t URL, fixed light-check set (12 tests,
		// sequential). Dusra URL token ya file mode refuse.
		if argvHasFlag(argv, "-f", "--file", "--input") {
			return false
		}
		// NEXT17: graphql-cop argparse abbreviation
		// --fil refusal se bachta tha. Long
		// allowlist khaali: proven shape -t URL hi
		// hai, har --long refuse.
		if argvLongNotAllowed(argv) {
			return false
		}
		// NEXT18: attached file mode (-f/tmp/x)
		// refusal se bach jata tha; attached
		// -t<url> target gin-ta hai.
		if argvAttachedShortHas(argv, "f") {
			return false
		}
		n := 0
		for _, a := range argv {
			if a == "-t" || strings.HasPrefix(a, "-t=") ||
				(len(a) > 2 && a[0] == '-' && a[1] == 't') {
				n++
			}
		}
		return n == 1 && succURLTokens(argv) == 1
	}
	return false
}
