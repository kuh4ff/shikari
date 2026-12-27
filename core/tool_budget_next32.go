package core

// NEXT32 lease lane (27 Dec 2026): honest bounded cover 0
// -- lease-uncovered 40 waisa hi (21 tool, 443 census
// argv ek-ek is lane me dobara extraction se: trufflehog
// verify-secret third-party file-count, cewl -d 2 spider-
// graph, dnsrecon std,axfr/srv/zonewalk --threads 1
// concurrency-only count argv-bahar, nextr4y asset-count,
// cloud_enum -t 1 keyword third-party, cloudlist provider-
// API host argv-bahar, joomscan -u default/component 1209,
// kxss stdin-url 15/param burst (binary installed nahi,
// 1-param supply shape census stdin badle bina cover
// nahi -- fiction nahi banaya), lbd hardcoded, nosqli
// scan ~183, s3enum wordlist+suffixlist file-content
// third-party, s3scanner bucket-file, shortscan
// --concurrency 2 par 258, sslyze multi-command full
// shape (--reneg variant pehle se covered), testssl full
// shape (-h variant pehle se covered), urlcrazy bina -r
// ~2000 DNS resolve, clairvoyance --concurrent-requests 1
// wordlist-count, jwt_tool -r request-file -M pb config-
// side count, crlfuzz -l list -c 2 par 168/URL, titus
// --validate third-party, smuggler -x config-mutation).
// Installed cewl/cloud_enum/dnsrecon/testssl --help is
// lane me dobara: delay/rate flag 0 (cloud_enum/dnsrecon
// threads hi hai, dnsrecon --lifetime timeout hai,
// testssl --parallel ulta hai). Number fake cover se
// nahi giraya, payable 0 alag, confirmed real 0.
//
// Naya trap parivar band hua (probe is lane me, temp test
// copy par phir hataya: 168+33 shape, 154 derive pehle,
// fix baad 44 derive -- bache honest/named hain;
// lab counting sirf 127.0.0.1 is lane me: argparse
// --opti/--opt/--no-l/--plug/--batc/--scrip/--templ sab
// asal flag parse hue; curl single=1, --resolve fake-host
// ->127 req=1 land, --connect-to req=1 land, -r range=1,
// -c jar + -D hdr=1 honest; python3 -c code -rl 1 argv
// ke saath req=5; wget -r recursive req=4 lekin wget
// derivation pehle se refuse hai named; Go flag lab
// -wait 1 <url> -threads 1 par threads=25 default raha,
// pin pehle ho to threads=1; ncat do host/port par error,
// hits 0/0 over-reserve safe named):
//
//  1. Abbrev round-3 (NEXT31 named baki band + NEXT31
//     body bhi): double-dash body >=3 akshar jo synonym/
//     config/override/code-load/redirect body ka proper
//     prefix hai (--opt/--opti/--no-l/--limi/--unca/
//     --send/--simu/--infl/--fano/--flag/--args/--envf/
//     --plug/--scrip/--modu/--overr/--bypas/--hom aadi)
//     exact-match trap se bach jaata tha, argparse asal
//     flag padhta hai (lab upar). Pacing-par abbrev sirf
//     pacing context, count abbrev sirf count-context
//     (value-aware repeat<=1 / cap<=20 exempt). Single-
//     dash abbrev nahi (seeded -ext/-scan/-all Go-style
//     hai, parser abbrev long-flag feature hai). Seeded
//     exact exemption census se: --limit/--max (x8
//     pacing)/--all/--target/--url/--host body, nmap
//     script-prefix, ghidra import-prefix, getJS
//     complete-prefix, sqlmap/commix/ghauri/gpg batch-
//     prefix, exact-read naam (--rate derivation padhti
//     hai, rate=5 over-reserve honest).
//  2. Plural/suffix round: --plugins/--scripts/
//     --modules/--extensions/--hooks/--commands/
//     --plugin-dir/--script-dir/--module-path/
//     --exec-cmd/--hook-script/--home-dir/--loads/
//     --imports aur config/override/redirect suffix
//     roop exact trap se bach jaate the. Nmap script-*
//     (--script-args asal hai, rate cap ke andar) aur
//     ghidra import-* exact-tool exempt. Pacing-par
//     suffix pacing context, count suffix/plural
//     (--repeats/--deep-scan) count-context me.
//  3. Templates count-context me (NEXT31 named ka
//     hissa): --template/--templates/--template-dir
//     request-definition hai; rate/pacing pin ho to
//     cap/delay har request par hai honest named waisa
//     hi, count-context (single/few-shot nominal) me
//     template count argv se bahar hai trap hai.
//  4. List/range count-context me: --all (double-dash,
//     gau --all archive source badhata hai; subfinder
//     -all single-dash seeded aur nuclei --all rate-cap
//     honest hai), --wordlist/
//     --dictionary/--payloads/--input/--inputs/
//     --target-list/--url-list/--host-list/
//     --domain-list/--user-list/--pass-list/--cidr/
//     --subnet/--range/--port-range/--all-ports aur
//     cap-naam --max-requests/--urls/--hosts/
//     --targets/--top-ports (value<=20 exempt,
//     wafme0w --max-requests seeded cap exempt)
//     nominal count file/range content me chhupate
//     the. Rate/pacing context me cap/delay har
//     request par hai honest named (nmap --top-ports
//     --max-rate ke saath waisa hi derive).
//  5. Concurrency-pin positional-stop (NEXT31 named
//     band): pacing pin ke baad bare URL/host aur uske
//     baad concurrency pin (--threads/-t laneL-par
//     aadi) Go flag parser padhta hi nahi (lab:
//     threads=25 default), derivation par=1 padh kar
//     rate under-reserve karti thi. Rate pin ho to
//     global cap honest hai trap nahi. Subcommand+URL
//     (dalfox url --delay --worker seeded) aur value-
//     flag URL (gospider -s) exempt; seeded whatweb
//     -t URL se pehle hai census waisa hi. Keemat
//     named: Ruby/GNU permute parser ka positional-
//     first pacing shape lease khoyega, safe disha.
//  6. Env-home/config assignment: HOME=/tmp/h /
//     XDG_CONFIG_HOME= / *_CONFIG= / *_HOME= argv ke
//     kisi bhi position me (argv0 samet) config
//     discovery badalta hai jo derivation ko dikhta
//     nahi, --home trap ka env roop hai. Value
//     position (-config/-H/-o/-d ke baad, seeded
//     zaproxy/syft shape) exempt. env -i honest named
//     (config default, pin asal hai).
//  7. Host-redirect: --resolve/--connect-to/--ip
//     lease host se alag jagah request bhejta hai
//     (lab: fake host ka req 127.0.0.1 land hua),
//     reservation host jhootha hai. --proxy transport
//     hai target host reserve rehta hai trap nahi
//     named; --dns-servers count waisa hi named.
//     --openssl <path> code-load hai (testssl --help:
//     use this openssl binary), body trap me hai.
//  8. Interpreter/shell code: python3/sh/bash -c,
//     node/ruby/perl -e, php -r, python -m code
//     chalata hai, invented -rl pin ke saath derive
//     hota tha (lab: python3 -c req=5, -rl 1 argv
//     me tha). Seeded census me interpreter argv0 0.
//     Ncat listen (-l/--listen) single-shot nahi hai,
//     host stdin se fiction banta tha; seeded ncat
//     client shape waisa hi, manual listener flow
//     argv-bahar hai.
//  Generic -r/-c/-D ab bhi trap nahi, proof ke saath
//  named: curl -r range/-c jar/-D hdr lab req=1 honest,
//  wget -r lab req=4 lekin wget derivation pehle se
//  refuse hai (lease shape hi nahi), nuclei -c rate
//  cap ke andar honest, whatweb/testssl -c pacing/few
//  derivation pehle se refuse, ncat -c/-l aur testssl
//  -D exact-tool band hai. Seeded -r/-c/-D matlab alag
//  hai (census: -r 14 flow, -c 63, -D 2).
//
// Census-safe: candidate token census is lane me (443
// flow argv extraction): upar wale token seeded argv me
// sirf named exemption roop me hain (--max x8 pacing,
// --all git/subfinder, --wordlist john offline/s3enum
// uncovered, --top-ports nmap rate-context, whatweb -t
// pin-first) -- discovery census test dobara PASS proof
// hai. Gate/approve/manual/scope untouched, unlock 0,
// tightening bhi census par 0.

import (
	"strings"
)

// next32RedirectBodies: host-redirect / code-binary naam.
var next32RedirectBodies = []string{
	"resolve", "connect-to", "openssl",
}

// next32CountBodies: list/range/template count-context
// naam (NEXT30/31 count ke aage).
var next32CountBodies = []string{
	"template", "templates", "template-dir",
	"templates-dir", "template-file", "template-path",
	"wordlist", "dictionary", "dictionaries",
	"payloads", "input", "inputs", "target-list",
	"url-list", "host-list", "domain-list",
	"subdomain-list", "user-list", "pass-list",
	"password-list", "username-list", "cidr", "subnet",
	"subnets", "range", "ranges", "port-range",
	"all-ports", "top-ports", "max-requests", "urls",
	"hosts", "targets", "repeats", "deep-scan",
}

// next32SuffixBases: plural/suffix trap ke base, har
// context me (code-load/config/override/redirect).
var next32SuffixBases = []string{
	"plugin", "script", "module", "extension", "hook",
	"command", "load", "import", "exec", "require",
	"home", "workdir", "override-rate", "rate-override",
	"force-rate", "bypass-rate-limit",
	"ignore-rate-limit", "disable-throttling",
	"resolve", "connect-to", "openssl",
	"options", "opts", "flags", "args-file", "envfile",
	"dotenv", "yaml", "toml",
}

// next32AbbrevExemptBodies: seeded exact body jo kisi
// trap body ka prefix hai lekin asal seeded/read naam
// hai (census proof file header me).
var next32AbbrevExemptBodies = map[string]bool{
	"limit": true, "max": true, "all": true,
	"target": true, "url": true, "host": true,
	"rate": true,
}

// next32PrefixOf reports whether body is a proper
// prefix of any list body (exact match alag hisaab hai).
func next32PrefixOf(body string, list []string) (string, bool) {
	for _, b := range list {
		if body != b && strings.HasPrefix(b, body) {
			return b, true
		}
	}
	return "", false
}

// next32SuffixOf reports plural (base+s) ya hyphen-
// suffix (base-*) roop.
func next32SuffixOf(body string, list []string) (string, bool) {
	for _, b := range list {
		if body == b+"s" || strings.HasPrefix(body, b+"-") {
			return b, true
		}
	}
	return "", false
}

// next32ConcurrencyPositionalStop: pacing context me
// bare positional ke baad concurrency pin (lab proof
// file header me).
func next32ConcurrencyPositionalStop(argv []string) bool {
	tool := ToolNameFromArgv0(argv[0])
	ratePin, pacingPin := next29PinContext(argv)
	if ratePin || !pacingPin {
		return false
	}
	isConc := func(name string) bool {
		switch name {
		case "--threads", "-threads", "--worker",
			"-worker", "--workers", "-workers",
			"--concurrency", "-concurrency",
			"--max-threads", "-max-threads":
			return true
		case "-t", "-c":
			return laneLParFlags[tool][name]
		}
		return false
	}
	posIdx := -1
	for i := 1; i < len(argv); i++ {
		tok := argv[i]
		if tok == "--" {
			break
		}
		name := tok
		if eq := strings.Index(tok, "="); eq > 0 &&
			strings.HasPrefix(tok, "-") {
			name = tok[:eq]
		}
		if isConc(name) {
			// Concurrency pin positional se pehle
			// hai to parser use padhta hai, honest;
			// positional ke baad wala pin hi trap hai.
			return posIdx >= 0
		}
		if strings.HasPrefix(tok, "-") ||
			strings.HasPrefix(tok, "+") ||
			strings.HasPrefix(tok, "@") {
			continue
		}
		prev := argv[i-1]
		if strings.HasPrefix(prev, "-") &&
			!strings.Contains(prev, "=") &&
			next30ValueFlags[prev] {
			continue // asal flag value hai
		}
		isURL := strings.Contains(tok, "://")
		isHost := hostnameRe.MatchString(
			strings.ToLower(strings.Split(tok, ":")[0])) &&
			!strings.HasSuffix(tok, ".py") &&
			!strings.HasSuffix(tok, ".json") &&
			!strings.HasSuffix(tok, ".txt")
		if !isURL && !isHost {
			continue
		}
		if i == 2 && !strings.HasPrefix(argv[1], "-") &&
			next30SubcommandPairs[tool+" "+argv[1]] {
			continue // subcommand ke baad wala URL
		}
		if posIdx < 0 {
			posIdx = i
		}
	}
	return false
}

// argvNext32Trap is the combined NEXT32 guard for the
// three derivation/rewrite choke points.
func argvNext32Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	if next32ConcurrencyPositionalStop(argv) {
		return true
	}
	// Interpreter/shell code + ncat listen exact-tool.
	interp := strings.TrimRight(tool, "0123456789.")
	switch interp {
	case "python", "sh", "bash", "zsh", "perl",
		"ruby", "node", "php":
		for _, tok := range argv[1:] {
			if tok == "-c" || tok == "-e" ||
				tok == "-r" || tok == "-m" {
				return true
			}
		}
	}
	if tool == "testssl" {
		// -6 also IPv6 / --assume-http protocol fail
		// par HTTP checks jodta hai -- few-shot header
		// nominal se bahar hai (testssl --help).
		for _, tok := range argv[1:] {
			if tok == "-6" || tok == "--assume-http" {
				return true
			}
		}
	}
	if tool == "ncat" {
		for _, tok := range argv[1:] {
			if tok == "-l" || tok == "--listen" {
				return true
			}
		}
	}
	// Env-home/config assignment kisi bhi position me.
	for i, tok := range argv {
		m := next19AssignRe.FindStringSubmatch(tok)
		if m == nil || m[1] != strings.ToUpper(m[1]) {
			continue
		}
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "-o", "--output",
				"-d", "--data":
				continue // asal flag value hai
			}
		}
		name := m[1]
		if name == "HOME" || strings.Contains(name, "CONFIG") ||
			strings.HasSuffix(name, "_HOME") {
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
		if next18ExactRead[name] {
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
		scriptFamily := body == "script" ||
			strings.HasPrefix(body, "script-") ||
			body == "scripts"
		if scriptFamily && tool == "nmap" {
			continue
		}
		importFamily := body == "import" ||
			strings.HasPrefix(body, "import-") ||
			body == "imports"
		if importFamily && tool == "ghidra" {
			continue
		}
		if (body == "complete" ||
			strings.HasPrefix(body, "complete-")) &&
			tool == "getjs" {
			continue
		}
		if body == "max-requests" && tool == "wafme0w" {
			continue
		}
		// Host-redirect exact (--ip len-2 body abbrev
		// hisaab se bahar hai, exact hi trap hai).
		if body == "ip" ||
			next31ExactIn(body, next32RedirectBodies) {
			return true
		}
		// Plural/suffix har context me.
		if base, ok := next32SuffixOf(
			body, next32SuffixBases); ok {
			_ = base
			return true
		}
		// --all double-dash count-context me source/
		// check set argv se bahar badhata hai (gau
		// --all); single-dash -all seeded hai.
		if countContext && name == "--all" {
			return true
		}
		// Count list/range/template exact count-context.
		if countContext &&
			next31ExactIn(body, next32CountBodies) {
			switch body {
			case "top-ports", "max-requests", "urls",
				"hosts", "targets":
				if n, ok := next29CountValue(
					argv, i, flagVal); ok && n <= 20 {
					continue
				}
			case "repeats":
				if n, ok := next29CountValue(
					argv, i, flagVal); ok && n <= 1 {
					continue
				}
			}
			return true
		}
		// Count suffix/plural count-context me.
		if countContext {
			if _, ok := next32SuffixOf(body,
				next31CountBodies); ok {
				return true
			}
			if _, ok := next32SuffixOf(body,
				next32CountBodies); ok {
				return true
			}
		}
		// Pacing-par suffix sirf pacing context me.
		if pacingPin && !ratePin {
			if _, ok := next32SuffixOf(body,
				next31PacingParBodies); ok {
				return true
			}
		}
		// Abbrev round-3: double-dash hi, body >=3.
		if !strings.HasPrefix(tok, "--") ||
			len(body) < 3 ||
			next32AbbrevExemptBodies[body] {
			continue
		}
		// Batch-prefix seeded boolean tool par exempt.
		if _, ok := next32PrefixOf(body,
			[]string{"batch"}); ok &&
			next30BatchExemptTools[tool] {
			continue
		}
		if base, ok := next32PrefixOf(body,
			[]string{"script"}); ok && tool == "nmap" {
			_ = base
			continue
		}
		if _, ok := next32PrefixOf(body,
			[]string{"import"}); ok && tool == "ghidra" {
			continue
		}
		if _, ok := next32PrefixOf(body,
			[]string{"complete"}); ok && tool == "getjs" {
			continue
		}
		for _, list := range [][]string{
			next30SynonymBodies, next30ConfigBodies,
			next31OverrideBodies, next31CodeLoadBodies,
			next32RedirectBodies,
		} {
			if _, ok := next32PrefixOf(body, list); ok {
				return true
			}
		}
		if pacingPin && !ratePin {
			if _, ok := next32PrefixOf(body,
				next31PacingParBodies); ok {
				return true
			}
		}
		if countContext {
			for _, list := range [][]string{
				next31CountBodies, next30CountBodies,
				next32CountBodies,
			} {
				base, ok := next32PrefixOf(body, list)
				if !ok {
					continue
				}
				// Value-aware cap/repeat abbrev
				// nominal bound ke andar exempt.
				switch base {
				case "repeat", "iterations",
					"rounds", "passes", "cycles",
					"count", "num", "samples",
					"repeats":
					if n, vok := next29CountValue(
						argv, i, flagVal); vok && n <= 1 {
						continue
					}
				case "max-urls", "max-requests",
					"urls", "hosts", "targets",
					"top-ports":
					if n, vok := next29CountValue(
						argv, i, flagVal); vok && n <= 20 {
						continue
					}
				}
				return true
			}
		}
	}
	return false
}
