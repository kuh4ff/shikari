package core

// NEXT33 lease lane (27 Dec 2026): honest bounded cover 0
// -- lease-uncovered 40 waisa hi (21 tool, 443 census argv
// ek-ek is lane me dobara extraction se: cewl -d 2 spider-
// graph, clairvoyance --concurrent-requests 1 wordlist-
// count, cloud_enum -t 1 keyword third-party, cloudlist
// provider-API host argv-bahar, crlfuzz -l list -c 2 par
// 168/URL, dnsrecon std,axfr/srv/zonewalk --threads 1
// concurrency-only count argv-bahar, joomscan -u
// default/component 1209, jwt_tool -r request-file -M pb
// config-side count, kxss stdin-url param-burst, lbd
// hardcoded, nextr4y asset-count, nosqli scan ~183,
// s3enum wordlist+suffixlist third-party, s3scanner
// bucket-file, shortscan --concurrency 2 par 258, smuggler
// -x config-mutation, sslyze multi-command full shape
// (--reneg variant pehle se covered), testssl full shape
// (-h variant pehle se covered), titus --validate
// third-party, trufflehog verify-secret file-count,
// urlcrazy -n bina -r ~2000 DNS resolve). Installed
// cewl/cloud_enum/dnsrecon/testssl --help is lane me
// dobara: delay/rate flag 0 (threads hi hai, dnsrecon
// --lifetime timeout hai, testssl --parallel ulta hai).
// Number fake cover se nahi giraya, payable 0 alag,
// confirmed real 0, muse.ai NOT PROBED.
//
// Naya trap parivar band hua (probe is lane me, temp test
// copy par phir hataya: 207 shape x rate/pacing/count
// base + 25 structural shape, derive aksar teeno
// context me; regression 108 refuse + 2 host-overflow
// + 29 positive control pin hai;
// lab counting sirf 127.0.0.1 is lane me: argparse
// --no/--op/--un/--pl/--te 2-akshar abbrev asal flag
// parse hue aur --global-rate 5 --endpoint lab par req=5
// (pin -rl 1 derivation rate=1 deti thi); Perl
// Getopt::Long -opti/-plug/-templ single-dash abbrev aur
// --op/--pl parse hue; urljoin //127.0.0.1 host badal
// deta hai; LD_PRELOAD/NODE_OPTIONS/RUBYOPT env code
// asal req=1 land hua, control 0; --daemon parent-exit
// ke baad req land hua; stdin-url tool 60 line=60 req,
// comma-url tool 3 URL=3 req; curl //host aur https:host
// rc=3 refuse karta hai -- woh roop generic urljoin
// tool ke liye trap hai, curl ke liye over-reserve safe
// named; xargs/parallel/ssh/docker/watch/find/npx/uvx
// structural shape pehle se refuse hain, firejail nuclei
// sandbox hai rate/host waisa hi honest named):
//
//  1. Suffix synonym round: *-rate / *-delay (global-rate,
//     min-rate, scan-rate, max-delay, scan-delay aadi) aur
//     *-multiplier har context me, *-threads /
//     *-concurrency / *-workers sirf pacing context me
//     (rate pin global cap honest hai; findomain
//     --lightweight-threads passive count-context census
//     waisa hi) pin ke saath derive hote the. Concat roop
//     (globalrate/scandelay) bhi. Exact-read naam
//     (--max-rate/-rate/--ratelimit) exempt hain.
//  2. Negation/speed synonym: disable/skip/without/no +
//     delay/sleep/throttle/wait/pause/rate-limit,
//     enable-turbo/quick/accelerate/quota/max-per-second
//     derive hote the. Seeded --skip (xsstrike) /
//     --disable-redirects / --no-color aadi pacing-naam
//     nahi hain, census waisa hi. Generic --cap/--budget/
//     --ceiling/--allowance plain-meaning ambiguous hai,
//     named baki hai trap nahi.
//  3. Pacing parallelism round-5 (sirf pacing context):
//     worker-pool/thread-pool/queue/queue-size/shards/
//     replicas/subprocesses/children/goroutines/spawn/
//     slots/semaphore/backlog/pending/lanes/fibers.
//  4. Code-load synonym + concat: shell/interpreter/
//     executable/binary/editor/pager/browser/chrome-path/
//     browser-path/helper/launcher/runner/driver/argfile/
//     response-file/from-file/chdir/cwd/directory/
//     data-dir/base-dir/install-dir aur --bin (puredns
//     --bin massdns seeded exact-tool exempt) derive hote
//     the. Concat/camel roop plugindir/scriptpath/
//     modulepath/templatedir/configdir/optionsfile/
//     homedir aur digit roop plugin2/config2/template2
//     bhi. Generic --file/--prefix/--root/-C named baki
//     hai (seeded grype --file offline, git/govulncheck
//     -C offline, plain meaning ambiguous).
//  5. Daemon/watch/loop: daemon/background/detach/watch/
//     loop/forever/continuous/monitor/serve/server/
//     listen/every/schedule/service -- lease khatm hone
//     ke baad bhi request ja sakta hai (lab daemon upar),
//     single/few-shot nominal bhi jhootha hai.
//  6. Host-widening bare value: -target/--hostname/
//     --target-host/--endpoint/--base-url/--address/
//     --addr/--site/--domains/--fqdn/--dest/
//     --destination/--url/-url ke baad bare hostname ya
//     hostname/path ya comma-host-list derivation ke host
//     hisaab me aata hi nahi tha (URL value counted hai,
//     honest hai; seeded --url URL value aur subzy
//     --target comma-host census waisa hi). Host-flag
//     value hostname/path (--host other/path) bhi host
//     miss karta tha. Protocol-relative //host/path aur
//     https:host token, aur ek token me comma-joined do
//     URL alag host ke saath (same-host jsubfinder seeded
//     census waisa hi) bhi. List-file (-l/--target-list)
//     rate context me pehle wala named honest hisaab
//     waisa hi hai (nuclei/tlsx -l staged census).
//  7. Abbrev round-4 (NEXT32 named baki band): double-
//     dash 2-akshar proper-prefix (--no/--op/--un/--pl/
//     --te/--ho aadi, lab argparse+Perl upar; seeded
//     --iw exact exempt) aur single-dash >=3 proper-
//     prefix (-opti/-plug/-scrip/-templ/-no-l/-hom,
//     Perl Getopt::Long lab upar) trap body ka. Pacing
//     body abbrev sirf pacing, count body sirf count
//     context me. Seeded exact exemption census se:
//     -ext/-scan/-all/-sub/-connect/-crawl/--skip/
//     --limit/--max/--target/--url/--host/--rate body,
//     nmap script, ghidra import, getJS complete,
//     zaproxy -config, whatweb --wait, sqlmap/commix/
//     ghauri/gpg batch, puredns --bin, schemathesis
//     --checks.
//  8. Colon/plus pin round: --rate:100/--worker:50/
//     --workers:50/--max-threads:50/+worker=50 duplicate
//     pin ke peeche chhupte the (NEXT29 colon/plus hisaab
//     ke aage). -rl100/--threads50/--delay2 pehle se
//     refuse hain, named.
//  9. Count synonym round (sirf count context, value
//     <=20 exempt): page-limit/result-limit/scan-count/
//     probe-count/request-count/total-requests/
//     num-requests/number-of-requests/probes/
//     payload-count/max-checks/checks (numeric >20;
//     schemathesis --checks naam-list exempt)/
//     max-examples/per-page (censys 20 census waisa hi)
//     aur *-count/*-requests suffix (afrog
//     -brute-max-requests 0 value-exempt census waisa).
// 10. Env code-load assignment: LD_PRELOAD/LD_LIBRARY_
//     PATH/DYLD_*/PYTHONPATH/PYTHONSTARTUP/RUBYOPT/
//     RUBYLIB/NODE_OPTIONS/PERL5OPT/PERL5LIB/
//     JAVA_TOOL_OPTIONS/_JAVA_OPTIONS/OPENSSL_CONF/PATH/
//     WGETRC kisi bhi position me (lab upar req land
//     hua). Value position (-config/-H/-o/-d ke baad)
//     exempt hai. HTTPS_PROXY transport hai, --proxy
//     precedent par named honest hai trap nahi.
// 11. Host truncation: stdin/argv/comma-list me 500 se
//     zyada distinct host derivation chup-chaap 500 par
//     kaat deti thi (probe stdin 600/1500 aur argv 501
//     URL hosts=500 derive) -- bache host reserve hi
//     nahi hote the. Ab distinct-host overflow par
//     BudgetFromArgv refuse karta hai (tool_budget.go).
//     Same-host repeat honest hai, census stdin 1 line
//     waisa hi.
//
// Census-safe: candidate token census is lane me (443
// flow argv extraction, 290 distinct flag token): upar
// wale token seeded argv me sirf named exemption roop
// me hain -- discovery census test dobara PASS proof
// hai. Gate/approve/manual/scope untouched, unlock 0,
// tightening bhi census par 0.

import (
	"regexp"
	"strings"
)

// next33NegationBodies: pacing negation + speed synonym.
var next33NegationBodies = []string{
	"disable-delay", "skip-delay", "without-delay",
	"no-sleep", "no-wait", "no-pause", "disable-sleep",
	"skip-throttle", "disable-throttle", "skip-sleep",
	"without-throttle", "no-rate", "disable-rate",
	"enable-turbo", "quick", "accelerate", "quota",
	"max-per-second",
}

// next33PacingParBodies: pacing parallelism round-5,
// sirf pacing context me.
var next33PacingParBodies = []string{
	"worker-pool", "thread-pool", "queue", "queue-size",
	"shards", "replicas", "subprocesses", "children",
	"goroutines", "spawn", "slots", "semaphore",
	"backlog", "pending", "lanes", "fibers",
}

// next33CodeLoadBodies: code-load / config-dir synonym
// round-5, har context me.
var next33CodeLoadBodies = []string{
	"shell", "interpreter", "executable", "binary",
	"editor", "pager", "browser", "chrome-path",
	"browser-path", "helper", "launcher", "runner",
	"driver", "argfile", "response-file", "from-file",
	"chdir", "cwd", "directory", "data-dir", "base-dir",
	"install-dir",
}

// next33DaemonBodies: lease ke baad bhi chalne wala
// roop, har context me.
var next33DaemonBodies = []string{
	"daemon", "background", "detach", "watch", "loop",
	"forever", "continuous", "monitor", "serve",
	"server", "listen", "every", "schedule", "service",
}

// next33HostBodies: bare-host value wala flag jise
// derivation host hisaab me nahi leti (value-aware).
var next33HostBodies = []string{
	"hostname", "target-host", "endpoint", "base-url",
	"address", "addr", "site", "domains", "fqdn",
	"dest", "destination", "url", "targets",
	"hosts", "urls",
}

// next33CountBodies: count synonym round, sirf count
// context me, value <=20 exempt.
var next33CountBodies = []string{
	"page-limit", "result-limit", "scan-count",
	"probe-count", "request-count", "total-requests",
	"num-requests", "number-of-requests", "probes",
	"payload-count", "max-checks", "checks",
	"max-examples", "per-page",
}

// next33ConcatBases: concat/camel/digit suffix base
// (plugindir, scriptpath, config2 aadi).
var next33ConcatBases = []string{
	"plugin", "script", "module", "template", "config",
	"options", "home",
}

// next33SeededExemptBodies: seeded exact body jo kisi
// trap body ka proper prefix hai lekin asal seeded naam
// hai (census proof file header me).
var next33SeededExemptBodies = map[string]bool{
	"iw": true, "ext": true, "scan": true, "all": true,
	"sub": true, "connect": true, "crawl": true,
	"skip": true, "limit": true, "max": true,
	"payload": true,
	"target":  true, "url": true, "host": true,
	"rate": true,
}

var (
	next33ColonPinRe = regexp.MustCompile(
		`^(--rate|-rate|--worker|-worker|--workers|-workers|--max-threads|-max-threads|--pause|-pause):`)
	next33PlusSlashPinRe = regexp.MustCompile(
		`^[+/](rate|worker|workers|max-threads|pause)(=|:|$)`)
	next33SchemeColonRe = regexp.MustCompile(
		`^https?:[a-z0-9-]+(\.[a-z0-9-]+)+(/|$)`)
	next33VersionPinRe = regexp.MustCompile(
		`^(rate|delay)-v[0-9]+$`)
)

// next33AlwaysBodies: har context me trap body list
// (abbrev hisaab ke liye).
func next33AlwaysBodies() [][]string {
	return [][]string{
		next19SynonymBodies, next29SynonymBodies,
		next29ConfigBodies, next30SynonymBodies,
		next30ConfigBodies, next31OverrideBodies,
		next31CodeLoadBodies, next32RedirectBodies,
		next33NegationBodies, next33CodeLoadBodies,
		next33DaemonBodies,
	}
}

func next33PacingBodies() [][]string {
	return [][]string{
		next31PacingParBodies, next33PacingParBodies,
	}
}

func next33CountBodyLists() [][]string {
	return [][]string{
		next31CountBodies, next30CountBodies,
		next32CountBodies, next33CountBodies,
	}
}

// next33AbbrevTrap reports proper-prefix abbreviation
// (double-dash len>=2, single-dash len>=3) of a trap
// body in the matching context.
func next33AbbrevTrap(argv []string, i int, tok, body, flagVal string, ratePin, pacingPin bool) bool {
	if next33SeededExemptBodies[body] {
		return false
	}
	double := strings.HasPrefix(tok, "--")
	if double && len(body) < 2 {
		return false
	}
	if !double && len(body) < 3 {
		return false
	}
	lists := next33AlwaysBodies()
	if pacingPin && !ratePin {
		lists = append(lists, next33PacingBodies()...)
	}
	if !ratePin && !pacingPin {
		lists = append(lists, next33CountBodyLists()...)
	}
	for _, list := range lists {
		base, ok := next32PrefixOf(body, list)
		if !ok {
			continue
		}
		// Value-aware count abbrev nominal bound ke
		// andar exempt hai (NEXT32 hisaab: repeat<=1,
		// cap<=20; --repeat 1 / --repea 1 / --urls 20
		// positive control census waisa hi).
		if !ratePin && !pacingPin {
			if n, vok := next29CountValue(
				argv, i, flagVal); vok {
				switch base {
				case "repeat", "iterations", "rounds",
					"passes", "cycles", "count", "num",
					"samples", "repeats":
					if n <= 1 {
						continue
					}
				case "max-urls", "max-requests", "urls",
					"hosts", "targets", "top-ports",
					"per-page", "max-examples", "checks",
					"url-list", "target-list", "host-list",
					"domain-list", "urls-file",
					"targets-file", "hosts-file":
					if n <= 20 {
						continue
					}
				}
			}
		}
		return true
	}
	return false
}

// next33HostValueTrap reports a bare-host flag value
// derivation does not reserve.
func next33HostValueTrap(argv []string, i int, name, body, flagVal string) bool {
	v := flagVal
	if v == "" && i+1 < len(argv) {
		v = argv[i+1]
	}
	if v == "" || strings.Contains(v, "://") {
		return false // URL value counted hai, honest hai
	}
	isHostBody := next31ExactIn(body, next33HostBodies) ||
		name == "-target"
	isHostFlag := hostFlagNames[name] || name == "-target" ||
		name == "--url" || name == "-url"
	if !isHostBody && !isHostFlag {
		return false
	}
	// hostname/path: pehla segment dotted hostname hai,
	// derivation addHost use miss karti hai.
	if isHostFlag && strings.Contains(v, "/") {
		first := strings.Split(v, "/")[0]
		first = strings.Split(first, ":")[0]
		if hostnameRe.MatchString(strings.ToLower(first)) {
			return true
		}
	}
	if !isHostBody {
		return false
	}
	// Bare hostname ya comma-host-list value. Wahi
	// host argv URL/host-flag se pehle se reserve hai
	// to honest hai (-target example.com + URL
	// example.com positive control census waisa hi).
	reserved := map[string]bool{}
	for _, tok := range argv {
		if strings.Contains(tok, "://") {
			rest := tok[strings.Index(tok, "://")+3:]
			h := strings.Split(rest, "/")[0]
			h = strings.Split(h, ":")[0]
			if at := strings.LastIndex(h, "@"); at >= 0 {
				h = h[at+1:]
			}
			reserved[strings.ToLower(h)] = true
		}
	}
	for _, h := range strings.Split(v, ",") {
		h = strings.Split(strings.TrimSpace(h), ":")[0]
		h = strings.Split(h, "/")[0]
		h = strings.ToLower(h)
		if hostnameRe.MatchString(h) && !reserved[h] {
			return true
		}
	}
	return false
}

// next33CommaURLTrap reports one token carrying two
// scheme URLs with distinct hosts (same-host seeded
// jsubfinder census waisa hi).
func next33CommaURLTrap(tok string) bool {
	hosts := map[string]bool{}
	rest := tok
	for {
		idx := strings.Index(rest, "://")
		if idx < 0 {
			break
		}
		rest = rest[idx+3:]
		host := rest
		for _, sep := range []string{"/", "?", "#", ",", ";", "|"} {
			if j := strings.Index(host, sep); j >= 0 {
				host = host[:j]
			}
		}
		if at := strings.LastIndex(host, "@"); at >= 0 {
			host = host[at+1:]
		}
		host = strings.ToLower(strings.Split(host, ":")[0])
		if host != "" {
			hosts[host] = true
		}
	}
	return len(hosts) > 1
}

// next33EnvTrap reports env code-load assignment in
// any argv position (value position exempt).
func next33EnvTrap(argv []string) bool {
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
		switch name {
		case "LD_PRELOAD", "LD_LIBRARY_PATH", "PATH",
			"PYTHONPATH", "PYTHONSTARTUP", "RUBYOPT",
			"RUBYLIB", "NODE_OPTIONS", "PERL5OPT",
			"PERL5LIB", "JAVA_TOOL_OPTIONS",
			"_JAVA_OPTIONS", "OPENSSL_CONF", "WGETRC":
			return true
		}
		if strings.HasPrefix(name, "DYLD_") ||
			strings.HasPrefix(name, "LD_") {
			return true
		}
	}
	return false
}

// argvNext33Trap is the combined NEXT33 guard for the
// three derivation/rewrite choke points.
func argvNext33Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	if next33EnvTrap(argv) {
		return true
	}
	for _, tok := range argv {
		if next33ColonPinRe.MatchString(tok) ||
			next33PlusSlashPinRe.MatchString(tok) {
			return true
		}
		if strings.HasPrefix(tok, "//") {
			host := strings.Split(tok[2:], "/")[0]
			host = strings.Split(host, ":")[0]
			if hostnameRe.MatchString(
				strings.ToLower(host)) {
				return true
			}
		}
		if next33SchemeColonRe.MatchString(
			strings.ToLower(tok)) {
			return true
		}
		if next33CommaURLTrap(tok) {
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
		if (body == "script" ||
			strings.HasPrefix(body, "script-") ||
			strings.HasPrefix(body, "script")) &&
			tool == "nmap" {
			continue
		}
		if (body == "import" ||
			strings.HasPrefix(body, "import-")) &&
			tool == "ghidra" {
			continue
		}
		if (body == "complete" ||
			strings.HasPrefix(body, "complete-")) &&
			tool == "getjs" {
			continue
		}
		if body == "bin" && tool == "puredns" {
			continue
		}
		if body == "checks" && tool == "schemathesis" {
			continue
		}
		if body == "per-origin-rate" && tool == "wafme0w" {
			continue // seeded per-origin cap proof
		}
		if body == "batch" &&
			next30BatchExemptTools[tool] {
			continue
		}
		if next33HostValueTrap(argv, i, name, body, flagVal) {
			return true
		}
		// Suffix *-rate/*-delay/*-multiplier har
		// context me, concat roop samet.
		if strings.HasSuffix(body, "-rate") ||
			strings.HasSuffix(body, "-delay") ||
			strings.HasSuffix(body, "-multiplier") ||
			next33VersionPinRe.MatchString(body) {
			return true
		}
		// Suffix *-threads/*-concurrency/*-workers
		// sirf pacing context me.
		if pacingPin && !ratePin &&
			(strings.HasSuffix(body, "-threads") ||
				strings.HasSuffix(body, "-concurrency") ||
				strings.HasSuffix(body, "-workers")) {
			return true
		}
		// Exact/flat synonym round har context me.
		if next31ExactIn(body, next33NegationBodies) ||
			next31ExactIn(body, next33CodeLoadBodies) ||
			next31ExactIn(body, next33DaemonBodies) ||
			body == "bin" {
			return true
		}
		if pacingPin && !ratePin &&
			next31ExactIn(body, next33PacingParBodies) {
			return true
		}
		// Concat/camel/digit code-load roop.
		if body != "hostname" {
			for _, base := range next33ConcatBases {
				if base == "template" && !countContext {
					continue // rate/pacing cap ke andar
					// templates honest hai (NEXT32)
				}
				if strings.HasPrefix(body, base) &&
					len(body) > len(base) {
					rest := body[len(base):]
					if rest[0] >= 'a' && rest[0] <= 'z' ||
						rest[0] >= '0' && rest[0] <= '9' {
						return true
					}
				}
			}
		}
		// Count synonym sirf count context me,
		// value <=20 exempt.
		if countContext {
			isCount := next31ExactIn(
				body, next33CountBodies) ||
				strings.HasSuffix(body, "-count") ||
				strings.HasSuffix(body, "-requests")
			if isCount {
				if n, ok := next29CountValue(
					argv, i, flagVal); ok && n <= 20 {
					continue
				}
				return true
			}
		}
		// Abbrev round-4: double-dash len>=2,
		// single-dash len>=3 proper-prefix.
		if next33AbbrevTrap(argv, i, tok, body, flagVal, ratePin, pacingPin) {
			return true
		}
	}
	return false
}
