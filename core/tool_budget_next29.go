package core

// NEXT29 lease lane (27 Dec 2026): honest bounded cover 0
// -- lease-uncovered 40 waisa hi (21 tool, NEXT14 hisaab).
// Har uncovered flow dobara examine hua: koi naya asal
// bounded argv/rate/delay proof ke saath nahi mila
// (cewl/cloud_enum/dnsrecon/testssl installed --help is
// lane me dobara: delay/rate flag 0; baaki tool pipelines
// verification notes + NEXT12/14 measured count waisi hi
// khadi -- crlfuzz 168/URL, kxss 13/param, nosqli ~183,
// joomscan 1209 component, clairvoyance wordlist-count,
// s3*/cloud third-party host, sslyze/testssl full shape
// 606/43-connection, shortscan 258, lbd hardcoded 50,
// nextr4y asset-count, jwt_tool config-side rate,
// smuggler config-mutation, titus/trufflehog third-party
// verify, urlcrazy ~2000 DNS, dnsrecon srv 68, cewl
// spider-graph). Number fake cover se nahi giraya.
//
// Naya trap parivar band hua (probe is lane me, temp test
// copy par phir hataya: 337 shape, A-family 73/74 derive
// har base par; lab counting server 127.0.0.1 is lane me:
// curl single=1, glob [1-20]=20, {a..j}=10, --retry 2
// =3, -L redirect chain n=10 =11, -K config 15 URL +1
// =16, --next x3=3; Go stdlib flag positional ke baad
// -rl 1 ignore, default rl=150 raha; argparse @args
// bare argfile --delay 5 ko 0 kar gaya):
//
//  1. Count-multiplier count-bound shape par: few-shot/
//     single/bounded-stdin derivation nominal count
//     (<=20) par rate=1 reservation deti hai, lekin
//     --retries 100 / --max-redirs 50 / -L / --depth 10 /
//     --recursive / --limit 10000 / curl glob URL /
//     --next us count ko argv se bahar badha deta tha,
//     derivation derive karti thi. Rate-pin ya pacing-pin
//     shape par ye token honest hain (cap/delay har
//     request par lagta hai) -- trap sirf count-context
//     me hai. Value-aware exemption seeded proof se:
//     retry/retries <=1 (shuffledns -retries 1, cdncheck
//     -retry 1 seeded), max-redirs <=5 (curl seeded 0/5,
//     nominal 6 <=20), depth <=1 (gotator -depth 1
//     seeded offline), --limit shodan/alterx exact
//     (seeded passive-API/offline permutation).
//  2. Synonym round-2: --num-threads/--max-workers/
//     --worker-count/--processes/--procs/--forks/
//     --instances/--req-rate/--request-rate/--rate-cap/
//     --speed-limit/--throughput/--tps/--rpm/
//     --requests-per-minute/--per-minute/--throttle-rate/
//     --burst*/--job*/--no-delay/--no-rate-limit/
//     --disable-rate-limit/--no-throttle/--unlimited aur
//     synonym-prefix roop (--delay-ms/--interval-ms/
//     --cooldown-ms/--jobs-count/--parallel-max --
//     NEXT19 synonym body ke aage -suffix wala roop
//     trap se bach jata tha) pin ke saath derive hote
//     the. NEXT19 jaisa hi hisaab: exact/flat/abbrev>=4
//     + prefix-suffix, exact-read naam exempt.
//  3. Config round-2: --configfile/--conf/--settings/
//     --profile/--preset/--rcfile/--defaults-file/
//     --properties/--set/--define/--env/-env aur curl
//     -K config pin ke saath derive hote the -- config
//     content derivation ko dikhta nahi (lab: -K 15 URL
//     chhupa tha). -c/-D generic trap nahi (seeded
//     concurrency/dictionary, NEXT19 named waisa hi).
//  4. Positional-ke-baad pin: Go stdlib flag parser
//     pehle positional par ruk jata hai (lab: url ke
//     baad -rl 1 ignore, default 150) lekin derivation
//     pin padh ke rate=1 lease deti thi. Rate/pacing
//     pin bare positional (URL/host/bare token jiska
//     pichhla token flag nahi) ke baad aaye aur usi
//     class ka pin pehle na ho to refuse. Threads/
//     concurrency pin is trap me nahi (cobra subcommand
//     shape subzy run --concurrency 1 seeded hai).
//     Keemat named: GNU/Ruby permute parser (sslscan/
//     whatweb) ka positional-first shape bhi lease
//     khoyega -- seeded argv pin-first hai, census
//     waisa hi, safe disha.
//  5. Wrapper round-3: setpriv/python3.12 -m/java -jar
//     ke peeche cewl invented --delay se derive hota
//     tha (probe D-family 3/42). Wrapper list + versioned
//     interpreter normalize (python3.12/ruby3.2/perl5/
//     node18) badha.
//  6. Bare argfile @args/@- (argparse lab proof upar),
//     colon/long-rl/+flag//flag pin roop (-rl:100,
//     --rl 100, --wait:0, +rl, /rl duplicate pin ke
//     peeche chhupte the), aur env-assignment pacing-
//     naam tool ke baad positional position me bhi
//     (RATE_LIMIT=100 derivation ignore karti thi;
//     -config/-H/-o value position exempt, zaproxy/
//     syft seeded shape waisa hi).
//
// Census-safe: seeded token census is lane me (443 flow
// argv extraction): upar wale synonym/config token seeded
// argv me 0, count token sirf value-aware exemption wale
// roop me hain -- discovery census test dobara PASS
// proof hai. Gate/approve/manual/scope untouched,
// unlock 0, tightening bhi census par 0.

import (
	"regexp"
	"strconv"
	"strings"
)

// next29SynonymBodies: pacing/parallelism/rate synonym
// jo derivation nahi padhti (NEXT19 list ke aage).
var next29SynonymBodies = []string{
	"num-threads", "nthreads", "max-workers",
	"worker-count", "max-worker", "processes", "procs",
	"forks", "instances", "req-rate", "request-rate",
	"rate-cap", "speed-limit", "throughput", "tps",
	"rpm", "requests-per-minute", "per-minute",
	"throttle-rate", "burst", "burst-size",
	"burst-limit", "job", "job-count", "no-delay",
	"no-rate-limit", "disable-rate-limit",
	"no-throttle", "unlimited", "turbo",
	"aggressive", "fast-mode", "timing",
}

// next29ConfigBodies: config-content flag jo derivation
// ko dikhta nahi (NEXT19 config list ke aage).
var next29ConfigBodies = []string{
	"configfile", "conf", "settings", "profile",
	"preset", "rcfile", "defaults-file", "properties",
	"set", "define", "env",
}

// next29SynonymPrefixHeads: in head ke aage -suffix wala
// body bhi wahi synonym hai (--delay-ms, --interval-ms).
var next29SynonymPrefixHeads = []string{
	"delay", "sleep", "pause", "wait", "interval",
	"cooldown", "backoff", "jobs", "parallel",
	"throttle", "concurrency", "threads", "workers",
	"burst", "retries", "retry",
}

var (
	next29GlobBraceRe   = regexp.MustCompile(`\{[^}]*,[^}]*\}`)
	next29GlobBracketRe = regexp.MustCompile(`\[[0-9]+-[0-9]+\]`)
	next29ColonPinRe    = regexp.MustCompile(
		`^(--rl|-rl|--delay|-delay|--sleep|-sleep|--wait|-wait|--throttle|-throttle|--threads|-threads|--concurrency|-concurrency|--rate-limit|-rate-limit|--max-rate|-max-rate):`)
	next29PlusSlashPinRe = regexp.MustCompile(
		`^[+/](rl|rate|rate-limit|max-rate|delay|sleep|wait|throttle|threads|concurrency)(=|:|$)`)
)

// next29BodyMatch reports exact/flat/abbrev>=4 match
// against a body list (NEXT19 hisaab).
func next29BodyMatch(body string, list []string) bool {
	flat := strings.ReplaceAll(body, "-", "")
	for _, syn := range list {
		synFlat := strings.ReplaceAll(syn, "-", "")
		if body == syn || flat == synFlat {
			return true
		}
		if len(body) >= 4 && strings.HasPrefix(syn, body) {
			return true
		}
		if len(flat) >= 4 && strings.HasPrefix(synFlat, flat) {
			return true
		}
	}
	return false
}

// next29FlagBody normalizes a flag token to its body:
// dashes stripped, lower, underscore -> hyphen, =value
// and :value cut.
func next29FlagBody(tok string) (string, string, bool) {
	if !strings.HasPrefix(tok, "-") || tok == "-" ||
		tok == "--" || strings.HasPrefix(tok, "---") {
		return "", "", false
	}
	name, val := tok, ""
	if eq := strings.Index(tok, "="); eq > 0 {
		name, val = tok[:eq], tok[eq+1:]
	}
	body := strings.ReplaceAll(
		strings.ToLower(strings.TrimLeft(name, "-")),
		"_", "-")
	return body, val, true
}

// next29PinContext reports whether argv carries a clean
// rate pin / pacing pin derivation actually reads.
func next29PinContext(argv []string) (ratePin, pacingPin bool) {
	tool := ""
	if len(argv) > 0 {
		tool = ToolNameFromArgv0(argv[0])
	}
	noRate := argvHasNoRateOrPacingTool(argv)
	for i, tok := range argv {
		if tok == "--" {
			break
		}
		name, val, hasVal := tok, "", false
		if eq := strings.Index(tok, "="); eq > 0 &&
			strings.HasPrefix(tok, "-") {
			name, val, hasVal = tok[:eq], tok[eq+1:], true
		}
		v := val
		if !hasVal && i+1 < len(argv) {
			v = argv[i+1]
		}
		if rateFlagNames[name] && !noRate &&
			next19CleanRateValue(v) {
			ratePin = true
		}
		if isPacingFlag(tool, name) &&
			next19CleanPacingValue(tool, name, v) {
			pacingPin = true
		}
		if an, av, ok := attachedPacingFlag(tool, name); ok &&
			next19CleanPacingValue(tool, an, av) {
			pacingPin = true
		}
	}
	return ratePin, pacingPin
}

// next29CountValue reads a count-flag value (attached
// =value ya agla token), clean non-negative int hi.
func next29CountValue(argv []string, i int, val string) (int, bool) {
	v := val
	if v == "" && i+1 < len(argv) {
		v = argv[i+1]
	}
	n, err := strconv.Atoi(v)
	if err != nil || n < 0 {
		return 0, false
	}
	return n, true
}

// argvNext29Trap is the combined NEXT29 guard for the
// three derivation/rewrite choke points.
func argvNext29Trap(argv []string) bool {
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
	}
	// Positional-ke-baad pin hisaab: bare positional
	// index aur pehla rate/pacing pin index.
	posIdx, pinIdx := -1, -1
	for i, tok := range argv {
		if tok == "--" {
			break
		}
		name := tok
		if eq := strings.Index(tok, "="); eq > 0 &&
			strings.HasPrefix(tok, "-") {
			name = tok[:eq]
		}
		if pinIdx < 0 && (rateFlagNames[name] ||
			isPacingFlag(tool, name)) {
			pinIdx = i
		}
		// Positional sirf URL/host shape hai: bare
		// subcommand shabd (dalfox url, gobuster dir,
		// puredns resolve, wpprobe scan seeded cobra
		// shape) positional-stop nahi hai, aur
		// subcommand ke turant baad wala URL bhi wahi
		// parser shape hai (kr brute <url> --delay
		// seeded). Go-flag tool par bare shabd ke
		// baad pin wala roop named baki hai.
		if posIdx < 0 && i > 0 &&
			!strings.HasPrefix(tok, "-") &&
			!strings.HasPrefix(argv[i-1], "-") &&
			(strings.Contains(tok, "://") ||
				hostnameRe.MatchString(
					strings.ToLower(
						strings.Split(tok, ":")[0])) &&
					!strings.HasSuffix(tok, ".py") &&
					!strings.HasSuffix(tok, ".pl") &&
					!strings.HasSuffix(tok, ".rb") &&
					!strings.HasSuffix(tok, ".js")) &&
			!(i == 2 &&
				!strings.HasPrefix(argv[1], "-")) {
			posIdx = i
		}
	}
	if posIdx >= 0 && pinIdx > posIdx {
		// Go flag parser positional par rukta hai --
		// baad wala pin tool padhega hi nahi, lease
		// jhootha hai. Pin pehle ho to ye shape nahi.
		return true
	}
	for i, tok := range argv {
		// Bare argfile: @args/@- argparse asal file
		// padhta hai (lab proof); dig @1.1.1.1 /
		// @resolver.example dot wala exempt hai.
		if strings.HasPrefix(tok, "@") && len(tok) > 1 {
			rest := tok[1:]
			if rest == "-" ||
				!strings.Contains(rest, ".") &&
					!strings.Contains(rest, "/") {
				return true
			}
		}
		// Colon / +flag / /flag pin roop duplicate pin
		// ke peeche chhupte the.
		if next29ColonPinRe.MatchString(tok) ||
			next29PlusSlashPinRe.MatchString(tok) {
			return true
		}
		// Env-assignment pacing-naam kisi bhi position
		// me (value position exempt: -config/-H/-o/-d
		// ke baad wala token asal value hai).
		if m := next19AssignRe.FindStringSubmatch(tok); m != nil &&
			i > 0 {
			prev := argv[i-1]
			if prev != "-config" && prev != "--config" &&
				prev != "-H" && prev != "--header" &&
				prev != "-o" && prev != "--output" &&
				prev != "-d" && prev != "--data" {
				upper := strings.ToUpper(m[1])
				for _, kw := range []string{
					"RATE", "THREAD", "DELAY", "SLEEP",
					"THROTTLE", "CONCURRENT", "RPS",
					"QPS", "INTERVAL", "PARALLEL",
					"WORKER",
				} {
					if strings.Contains(upper, kw) {
						return true
					}
				}
			}
		}
		// Curl glob URL count-context me: ek token,
		// kai request (lab [1-20]=20). -g/--globoff
		// ho to literal hai, honest.
		if countContext && !globOff &&
			strings.Contains(tok, "://") &&
			(next29GlobBraceRe.MatchString(tok) ||
				next29GlobBracketRe.MatchString(tok)) {
			return true
		}
		body, val, isFlag := next29FlagBody(tok)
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
		// --rl long roop: derivation -rl padhti hai,
		// --rl duplicate pin ke peeche chhup jata tha.
		if body == "rl" && strings.HasPrefix(tok, "--") {
			return true
		}
		// Curl -K config (attached -Kfile samet).
		if name == "-K" ||
			strings.HasPrefix(tok, "-K") && len(tok) > 2 &&
				!strings.HasPrefix(tok, "--") {
			return true
		}
		if next29BodyMatch(body, next29SynonymBodies) ||
			next29BodyMatch(body, next29ConfigBodies) {
			return true
		}
		for _, head := range next29SynonymPrefixHeads {
			if strings.HasPrefix(body, head+"-") {
				return true
			}
		}
		if !countContext {
			continue
		}
		// Count-multiplier sirf count-context me.
		switch body {
		case "retries", "retry", "attempts",
			"max-retries", "max-retry":
			if n, ok := next29CountValue(argv, i, val); !ok || n > 1 {
				return true
			}
		case "max-redirects", "max-redirs", "redirects",
			"max-redirect", "max-redir":
			if n, ok := next29CountValue(argv, i, val); !ok || n > 5 {
				return true
			}
		case "follow-redirects", "follow-redirect",
			"location", "next":
			return true
		case "depth", "crawl-depth", "max-depth":
			if n, ok := next29CountValue(argv, i, val); !ok || n > 1 {
				return true
			}
		case "recursive", "recursion":
			return true
		case "limit", "page-size", "batch-size",
			"chunk-size", "max-items", "max-results":
			// shodan --limit seeded passive-API cap,
			// alterx -limit seeded offline permutation
			// cap -- dono exact tool exempt.
			if tool != "shodan" && tool != "alterx" {
				return true
			}
		}
		if tok == "-L" {
			// curl -L redirect chain count-context me;
			// feroxbuster -L depth / hydra -L userlist
			// rate/pacing context me upar bach jaate
			// hain.
			return true
		}
	}
	return false
}
