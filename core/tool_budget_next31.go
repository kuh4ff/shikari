package core

// NEXT31 lease lane (27 Dec 2026): honest bounded cover 0
// -- lease-uncovered 40 waisa hi (21 tool). Har uncovered
// flow seeded argv extraction se ek-ek dobara examine
// hua (443 census, gap argv list is lane me): cewl -d 2
// spider-graph, clairvoyance --concurrent-requests 1
// wordlist-count, cloud-enum -t 1 keyword third-party,
// cloudlist provider-API argv-bahar, crlfuzz -c 2
// 168/URL, dnsrecon --threads 1 srv 68, joomscan 1209
// component, jwt_tool config-side rate, kxss stdin
// 15/param burst, lbd hardcoded, nextr4y asset-count,
// nosqli ~183, s3enum/s3scanner bucket-file third-party,
// shortscan --concurrency 2 258, smuggler config-
// mutation, sslyze/testssl full shape, titus/trufflehog
// third-party verify, urlcrazy ~2000 DNS. Installed
// cewl/cloud_enum/dnsrecon/testssl --help is lane me
// dobara: delay/rate flag 0 (dnsrecon --lifetime timeout
// hai pacing nahi, testssl --parallel ulta hai, cewl
// -d 0 seeded spider title badal dega -- supply shape
// census fiction nahi banaya). Number fake cover se
// nahi giraya, payable 0 alag, confirmed real 0.
//
// Naya trap parivar band hua (probe is lane me, temp test
// copy par phir hataya: 98 shape, 80 derive; lab counting
// 127.0.0.1 is lane me: curl single=1, [a-e]=5,
// [1-10:2]=5, [a-e:2]=3, {a,b,c}=3, -g [a-e]=1,
// {1..10} literal=1 trap nahi named; dig multi-type
// A AAAA MX par "extra type option" warning, ek hi query
// -- trap nahi named; dig +trace/+nssearch --help:
// trace delegation root se / search all authoritative
// nameservers; openssl s_client -help: -reconnect drop
// and re-make connection; ncat --help: --exec/--sh-exec/
// --lua-exec command, --keep-open multiple connections,
// --max-conns simultaneous):
//
//  1. Curl glob round-2 count-context me: letter bracket
//     [a-z] aur step bracket [1-10:2]/[a-e:2] NEXT29
//     digit/brace glob se bach jaate the, single-shot
//     rate=1 par lab me 5/5/3 request gaye. -g/--globoff
//     literal hai exempt. Rate/pacing pin ho to cap/delay
//     har request par hai, honest hai.
//  2. Single-shot widening: dig +trace/+nssearch (root
//     se delegation / saare authoritative NS, ek query
//     nahi), openssl s_client -reconnect (connection
//     drop karke dobara, ek handshake nahi), ncat
//     exec parivar (--exec/-e/--sh-exec/-c/--lua-exec
//     command chalata hai, lease ke bahar request) aur
//     listen-multi (--keep-open/-k/--max-conns/-m kai
//     connection). Seeded whois -I referral follow
//     nominal bound ke andar hai, trap nahi named;
//     dig multi-type upar lab se ek query hai.
//  3. Synonym round-4: pacing parallelism naam
//     (--max-connections/--connections/--sockets/
//     --coroutines/--tasks/--async/--multiprocess/
//     --cpu-count/--agents/--clients/--sessions/
//     --max-concurrency) pacing context me delay ko
//     thread-guna kar dete the, derivation par=1 padhti
//     thi. Rate pin ho to global cap hai, wahan honest
//     named. Rate-override naam (--override-rate/
//     --rate-override/--force-rate/--bypass-rate-limit/
//     --ignore-rate-limit/--disable-throttling) pin ke
//     saath derive hote the.
//  4. Code-load / config-home round-4: --plugin/
//     --script/--module/--extension/--load/--require/
//     --import/--exec/--command/--hook code chalata hai
//     jo lease ke bahar request kar sakta hai; --home/
//     --workdir config discovery badalta hai jo
//     derivation ko dikhta nahi. Seeded exact-tool
//     exemption census se: nmap --script (rate pin ke
//     andar scripted service), ghidra -import (offline
//     staged binary). Template-dir/templates rate cap
//     ke andar request definition hai, trap nahi named.
//  5. Count round-3 count-context me: --repeat/
//     --iterations/--rounds/--passes/--cycles/--count/
//     --num/--samples value-aware (<=1 nominal ke andar
//     exempt), --full-scan/--scan-all/--deep/
//     --thorough/--everything/--all-checks/--complete
//     nominal count argv se bahar badhate the;
//     --max-urls cap hai, <=20 exempt, usse bada
//     count-context nominal se bahar hai. Seeded
//     getJS --complete exact-tool exempt hai.
//  6. Abbrev round-2 (NEXT30 named baki ka hissa):
//     NEXT30 synonym/config body ka >=5 akshar prefix
//     roop (--no-lim, --optio) exact-match trap se bach
//     jaata tha, argparse/OptionParser asal flag padhta
//     hai. --limit seeded shodan/alterx cap hai exact
//     exempt (limitless ka prefix hone par bhi).
//     Generic -r/-c/-D ab bhi trap nahi (seeded matlab
//     alag hai, NEXT30 named waisa hi); sslscan
//     --targets file / nuclei -l list rate-pacing
//     context me global cap/delay ke andar honest hai,
//     trap nahi named.
//
// Census-safe: candidate token census is lane me (443
// flow argv extraction): upar wale token seeded argv me
// sirf named exact-tool exemption roop me hain (nmap
// --script, ghidra -import, getJS --complete) --
// discovery census test dobara PASS proof hai.
// Gate/approve/manual/scope untouched, unlock 0,
// tightening bhi census par 0.

import (
	"regexp"
	"strings"
)

// next31PacingParBodies: pacing parallelism synonym
// round-4, sirf pacing context me (rate pin = global cap).
var next31PacingParBodies = []string{
	"max-connections", "connections", "sockets",
	"coroutines", "tasks", "async", "multiprocess",
	"cpu-count", "agents", "clients", "sessions",
	"max-concurrency",
}

// next31OverrideBodies: rate-override synonym round-4.
var next31OverrideBodies = []string{
	"override-rate", "rate-override", "force-rate",
	"bypass-rate-limit", "ignore-rate-limit",
	"disable-throttling",
}

// next31CodeLoadBodies: code-load / config-home round-4.
var next31CodeLoadBodies = []string{
	"plugin", "script", "module", "extension", "load",
	"require", "import", "exec", "command", "hook",
	"home", "workdir",
}

// next31CountBodies: count-multiplier round-3, sirf
// count-context me.
var next31CountBodies = []string{
	"repeat", "iterations", "rounds", "passes",
	"cycles", "count", "num", "samples", "full-scan",
	"scan-all", "deep", "thorough", "everything",
	"all-checks", "complete", "max-urls",
}

var (
	next31GlobLetterRe = regexp.MustCompile(
		`\[[a-zA-Z]-[a-zA-Z](:[0-9]+)?\]`)
	next31GlobStepRe = regexp.MustCompile(
		`\[[0-9]+-[0-9]+:[0-9]+\]`)
)

// next31ExactIn reports exact/flat body match (NEXT30
// hisaab, abbrev alag se neeche hai).
func next31ExactIn(body string, list []string) bool {
	flat := strings.ReplaceAll(body, "-", "")
	for _, b := range list {
		if body == b || flat ==
			strings.ReplaceAll(b, "-", "") {
			return true
		}
	}
	return false
}

// argvNext31Trap is the combined NEXT31 guard for the
// three derivation/rewrite choke points.
func argvNext31Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	globOff := false
	for _, tok := range argv {
		if tok == "-g" || tok == "--globoff" {
			globOff = true
		}
		// Single-shot widening, exact tool/token hi.
		switch tool {
		case "dig":
			if tok == "+trace" || tok == "+nssearch" {
				return true
			}
		case "openssl":
			if tok == "-reconnect" {
				return true
			}
		case "ncat":
			switch tok {
			case "--exec", "-e", "--sh-exec", "-c",
				"--lua-exec", "--keep-open", "-k",
				"--max-conns", "-m":
				return true
			}
			if strings.HasPrefix(tok, "--exec=") ||
				strings.HasPrefix(tok, "--sh-exec=") ||
				strings.HasPrefix(tok, "--lua-exec=") ||
				strings.HasPrefix(tok, "--max-conns=") {
				return true
			}
		}
		// Curl glob round-2 count-context me.
		if countContext && !globOff &&
			strings.Contains(tok, "://") &&
			(next31GlobLetterRe.MatchString(tok) ||
				next31GlobStepRe.MatchString(tok)) {
			return true
		}
	}
	for i, tok := range argv {
		body, flagVal, isFlag := next29FlagBody(tok)
		if !isFlag {
			continue
		}
		name := tok
		if eq := strings.Index(tok, "="); eq > 0 {
			name = tok[:eq]
		}
		if next18ExactRead[name] ||
			next19SynonymExempt[name] {
			continue
		}
		if name == "--wait" && tool == "whatweb" {
			continue
		}
		if name == "-config" && tool == "zaproxy" {
			continue
		}
		// Seeded exact-tool exemption (census proof
		// file header me).
		if body == "script" && tool == "nmap" {
			continue
		}
		if body == "import" && tool == "ghidra" {
			continue
		}
		if body == "complete" && tool == "getjs" {
			continue
		}
		if pacingPin && !ratePin &&
			next31ExactIn(body, next31PacingParBodies) {
			return true
		}
		if next31ExactIn(body, next31OverrideBodies) {
			return true
		}
		if next31ExactIn(body, next31CodeLoadBodies) {
			return true
		}
		// Abbrev round-2: NEXT30 synonym/config body
		// ka >=5 akshar prefix, --limit seeded exempt.
		if len(body) >= 5 && body != "limit" {
			for _, list := range [][]string{
				next30SynonymBodies,
				next30ConfigBodies,
			} {
				for _, b := range list {
					if body != b &&
						strings.HasPrefix(b, body) {
						return true
					}
				}
			}
		}
		if countContext &&
			next31ExactIn(body, next31CountBodies) {
			// Value-aware: repeat/iterations aadi
			// <=1 nominal ke andar hai, max-urls
			// cap <=20 nominal bound ke andar hai.
			switch body {
			case "repeat", "iterations", "rounds",
				"passes", "cycles", "count", "num",
				"samples":
				if n, ok := next29CountValue(
					argv, i, flagVal); ok && n <= 1 {
					continue
				}
			case "max-urls":
				if n, ok := next29CountValue(
					argv, i, flagVal); ok && n <= 20 {
					continue
				}
			}
			return true
		}
	}
	return false
}
