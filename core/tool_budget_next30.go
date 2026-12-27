package core

// NEXT30 lease lane (27 Dec 2026): honest bounded cover 0
// -- lease-uncovered 40 waisa hi (21 tool). Har uncovered
// flow ek-ek dobara examine hua (seeded argv extraction
// census se + installed cewl/cloud_enum/dnsrecon/testssl
// --help dobara: delay/rate flag 0; dnsrecon --lifetime
// timeout hai pacing nahi, testssl timeout bhi waisa hi;
// baaki wajah NEXT29 wali khadi -- crlfuzz 168/URL, kxss
// 13/param, nosqli ~183, joomscan 1209 component,
// clairvoyance wordlist-count, s3*/cloud third-party
// host, sslyze/testssl full 606/43-connection, shortscan
// 258, lbd hardcoded 50, nextr4y asset-count, jwt_tool
// config-side rate, smuggler config-mutation,
// titus/trufflehog third-party verify, urlcrazy ~2000
// DNS, dnsrecon srv 68, cewl spider-graph, s3scanner
// bucket-file content argv se bahar). Number fake cover
// se nahi giraya.
//
// Naya trap parivar band hua (probe is lane me, temp test
// copy par phir hataya: 110+13 shape, 80+9 derive; lab
// counting 127.0.0.1 is lane me: curl single=1, -Ls
// redirect chain n=10 =11, http --follow chain=11, -sK
// config 15 URL +1=16; dig local UDP counting: single=1,
// 3 naam=3 query, -ffile 3 naam=3, +retry=2 single=3;
// Go stdlib flag lab: -silent <url> -rl 1 par rl=150
// raha, scan -u <url> -rl 1 par rl=150, -u <url> scan
// -rl 1 par rl=150, -silent -u <url> -rl 1 par rl=1):
//
//  1. Positional round-2 (NEXT29 named baki band):
//     boolean flag ke baad URL/host positional
//     (-silent <url> -rl 1, sslscan --no-colour <host>
//     --sleep=200) aur bare-shabd positional (nuclei
//     scan -u <url> -rl 1, -u <url> scan -rl 1, -silent
//     scan ...) ke baad pin Go flag parser padhta hi
//     nahi, derivation rate=1 lease deti thi. Seeded
//     subcommand jodi (dalfox url, gobuster dir, kr
//     brute, subzy run, amass enum, puredns resolve,
//     schemathesis run, wpprobe scan aadi census
//     extraction se) exempt hai; value-flag ke baad wala
//     URL/word asal value hai (gospider -s <url> -k 1,
//     puredns --bin massdns --rate-limit seeded waisa
//     hi). Keemat named: unknown value-flag wala shape
//     (-site <url> -rl 1) aur GNU/Ruby permute parser ka
//     positional-first shape lease khoyega -- seeded
//     argv pin-first/value-flag hai, safe disha.
//  2. Bundle count/config: curl -Ls/-sSL bundled -L
//     count-context me redirect chain chhupata tha
//     (lab 11), -sK bundled config pin ke saath bhi
//     (lab 16), http --follow/-F aur --redirect
//     count-context me waisa hi. Rate/pacing context me
//     -L/--follow honest hai (cap/delay har request).
//  3. Count round-2 count-context me: --tries/--attempt/
//     --max-pages/--pages/--spider/--mirror/--level/
//     --crawl/--recurse/--max-crawl-depth/
//     --timing-template aur list-file (--input-file/
//     --targets-file -- count file content me chhupa)
//     nominal count argv se bahar badhate the. --level
//     sqlmap/commix pacing context me hai, wahan honest.
//     Generic -r trap nahi (puredns/shuffledns resolver,
//     bandit recursive, urlcrazy seeded matlab alag --
//     named baki, -c/-D jaisa hi).
//  4. Dig multi-query: singleShot dig har shape ko rate=1
//     deta tha -- 3 naam=3 query, -ffile attached list,
//     +retry=2/+tries=100 retry multiplier (lab upar).
//     Seeded dig ek naam + type (A/AXFR/CNAME) hai,
//     waisa hi derive hota hai. Openssl double -connect
//     last-wins ek connection hai, dono host reserve
//     over-reserve safe -- trap nahi, named.
//  5. Synonym round-3 + unlimited suffix (NEXT29 named):
//     --unlimited-*/--no-limit/--nolimit/--limitless/
//     --uncapped/--max-speed/--full-speed aur
//     --qps-limit/--rps-limit/--per-second-limit/
//     --rate-per-min/--max-qps/--min-interval/
//     --request-interval/--send-rate/--simultaneous/
//     --inflight/--in-flight/--fanout pin ke saath
//     derive hote the. --batch synonym hai lekin
//     sqlmap/commix/ghauri/gpg seeded boolean exempt
//     exact tool par. -T5/--timing-template rate/pacing
//     context me honest named waisa hi (cap/delay har
//     request), count-context me upar band hai.
//  6. Config round-3: --rc/--ini/--yaml/--toml/
//     --options/--opts/--flags/--args-file/--envfile/
//     --dotenv pin ke saath derive hote the -- config
//     content derivation ko dikhta nahi.
//  Wrapper round-4 probe (busybox/chroot/nsenter/
//  firejail/docker/podman/ssh/nice/ionice/taskset/
//  timeout/stdbuf/nohup/env -i/watch/cmd/wsl/capsh ke
//  peeche cewl invented --delay) 0/18 derive -- pehle
//  se band hai, naya fix nahi chahiye tha, named sach.
//
// Census-safe: candidate token census is lane me (443
// flow argv extraction): upar wale token seeded argv me
// sirf named exemption roop me hain (--batch/--level
// pacing, -r generic nahi, dig ek naam, subcommand
// jodi) -- discovery census test dobara PASS proof hai.
// Gate/approve/manual/scope untouched, unlock 0,
// tightening bhi census par 0.

import (
	"regexp"
	"strconv"
	"strings"
)

// next30SynonymBodies: synonym round-3 (NEXT19/29 ke aage).
var next30SynonymBodies = []string{
	"no-limit", "nolimit", "limitless", "uncapped",
	"max-speed", "full-speed", "qps-limit", "rps-limit",
	"per-second-limit", "rate-per-min", "max-qps",
	"min-interval", "request-interval", "send-rate",
	"simultaneous", "inflight", "in-flight", "fanout",
	"batch",
}

// next30ConfigBodies: config round-3.
var next30ConfigBodies = []string{
	"rc", "ini", "yaml", "toml", "options", "opts",
	"flags", "args-file", "envfile", "dotenv",
}

// next30CountBodies: count-multiplier round-2, sirf
// count-context me (rate/pacing pin ho to cap/delay har
// request par lagta hai, honest hai).
var next30CountBodies = []string{
	"tries", "attempt", "max-pages", "pages", "spider",
	"mirror", "level", "crawl", "recurse",
	"max-crawl-depth", "timing-template", "follow",
	"redirect", "input-file", "targets-file",
	"target-file", "urls-file", "hosts-file",
	"host-file", "list-file",
}

// next30BatchExemptTools: --batch seeded boolean hai
// (sqlmap/commix/ghauri census argv, gpg --batch),
// synonym trap wahan nahi lagta.
var next30BatchExemptTools = map[string]bool{
	"sqlmap": true, "commix": true, "ghauri": true,
	"gpg": true,
}

// next30SubcommandPairs: seeded cobra/subcommand jodi
// (tool argv0 naam + pehla bare shabd) census extraction
// se -- inke baad pin asal parser padhta hai.
var next30SubcommandPairs = map[string]bool{
	"amass enum": true, "apktool d": true,
	"burpsuite burp-import": true, "censys search": true,
	"dalfox url": true, "gf lab": true, "git clone": true,
	"gitleaks dir": true, "gitleaks git": true,
	"gitleaks stdin": true, "gobuster dir": true,
	"gowitness scan":                      true,
	"interactsh-server oast-store-review": true,
	"jsluice query":                       true, "jsluice secrets": true,
	"jsluice urls": true, "jsubfinder search": true,
	"kr brute": true, "kiterunner brute": true,
	"nextr4y scan": true, "nosqli scan": true,
	"openssl s_client": true, "puredns resolve": true,
	"schemathesis run": true, "shodan search": true,
	"subzy run": true, "titus scan": true,
	"trivy config": true, "trivy fs": true,
	"trufflehog filesystem": true, "unfurl json": true,
	"unfurl keys": true, "wpprobe scan": true,
}

// next30ValueFlags: flag jiske baad wala token asal
// value hai (URL/word positional-stop nahi hai). Seeded
// PREVURL extraction + aam value flag. Is list se bahar
// wala flag boolean mana jata hai -- unknown value-flag
// shape lease khoyega, safe disha named hai.
var next30ValueFlags = map[string]bool{
	"-u": true, "--url": true, "-url": true,
	"-h": true, "--host": true, "-host": true,
	"-i": true, "-jsurl": true, "-quickurl": true,
	"-s": true, "-t": true, "-target": true,
	"--target": true, "-d": true, "--domain": true,
	"-domain": true, "-connect": true, "-p": true,
	"-o": true, "--output": true, "-output": true,
	"-w": true, "--wordlist": true, "-wordlist": true,
	"-l": true, "--list": true, "-f": true,
	"--file": true, "-r": true, "-A": true,
	"-H": true, "--header": true, "-e": true,
	"-x": true, "-j": true, "-c": true, "-m": true,
	"-k": true, "-a": true, "-b": true, "-L": true,
	"-P": true, "-mode": true, "--mode": true,
	"--bin": true, "--format": true, "-format": true,
	"--output-format": true, "--whitelist-domain": true,
	"--warnings": true, "--json_out": true,
	"-bucket-file": true, "--bucket-file": true,
	"-suffixlist": true, "-nameserver": true,
	"--technique": true, "--proxy": true,
	"--exclude": true, "--method": true, "-X": true,
	"-Format": true, "-ask": true, "-Tuning": true,
	"-q": true, "--query": true,
	"--data": true, "--cookie": true,
}

var next30BareWordRe = regexp.MustCompile(
	`^[a-z][a-z0-9_-]*$`)

// next30PositionalStop reports whether argv carries a
// positional-stop token (boolean-flag-ke-baad URL/host
// ya bare shabd) jiske baad pehla rate/pacing pin aata
// hai aur pin pehle nahi hai -- Go flag parser wahan ruk
// jata hai (lab proof file header me), pin tool padhega
// hi nahi, lease jhootha hai.
func next30PositionalStop(argv []string) bool {
	tool := ToolNameFromArgv0(argv[0])
	pinIdx := -1
	for i, tok := range argv {
		if tok == "--" {
			break
		}
		name := tok
		if eq := strings.Index(tok, "="); eq > 0 &&
			strings.HasPrefix(tok, "-") {
			name = tok[:eq]
		}
		if rateFlagNames[name] || isPacingFlag(tool, name) {
			pinIdx = i
			break
		}
	}
	if pinIdx < 0 {
		return false
	}
	for i := 1; i < pinIdx; i++ {
		tok := argv[i]
		if tok == "--" {
			break
		}
		if strings.HasPrefix(tok, "-") ||
			strings.HasPrefix(tok, "+") ||
			strings.HasPrefix(tok, "@") {
			continue
		}
		prev := argv[i-1]
		prevIsFlag := strings.HasPrefix(prev, "-")
		prevHasEq := prevIsFlag &&
			strings.Contains(prev, "=")
		if prevIsFlag && !prevHasEq &&
			next30ValueFlags[prev] {
			continue // asal flag value hai
		}
		if prevHasEq {
			continue // attached pin/value ke baad wala
			// token pin-ke-baad hai, pin pehle wala
			// hisaab pinIdx se alag hai; yahan sirf
			// pin se pehle ke token dekh rahe hain
			// aur attached-value flag positional
			// stop nahi hai
		}
		isURL := strings.Contains(tok, "://")
		isHost := hostnameRe.MatchString(
			strings.ToLower(strings.Split(tok, ":")[0])) &&
			!strings.HasSuffix(tok, ".py") &&
			!strings.HasSuffix(tok, ".pl") &&
			!strings.HasSuffix(tok, ".rb") &&
			!strings.HasSuffix(tok, ".js") &&
			!strings.HasSuffix(tok, ".json") &&
			!strings.HasSuffix(tok, ".txt")
		isWord := next30BareWordRe.MatchString(tok)
		if !isURL && !isHost && !isWord {
			continue
		}
		if isWord && i == 1 &&
			next30SubcommandPairs[tool+" "+tok] {
			continue // seeded subcommand parser shape
		}
		if isWord && i == 1 &&
			(argvWrapperNames[normalizeNoRateToolName(argv[0])] ||
				next19AssignRe.MatchString(argv[0])) {
			continue // wrapper/envassign ke baad asal
			// tool naam hai (wsl nuclei, FOO=1 nuclei
			// positive control), positional-stop nahi
		}
		if (isURL || isHost) && i == 2 &&
			!strings.HasPrefix(argv[1], "-") &&
			next30SubcommandPairs[tool+" "+argv[1]] {
			continue // subcommand ke baad wala URL
		}
		if isWord && prevIsFlag && !prevHasEq {
			// Boolean flag ke baad bare shabd:
			// positional-stop hai (lab -silent scan).
			return true
		}
		if isWord && !prevIsFlag {
			// Bare shabd value/URL/host ke baad:
			// -u <url> scan -rl 1 lab shape. Pehla
			// token subcommand exemption upar hai;
			// dig type (A/AXFR uppercase) is regex
			// me aata hi nahi.
			return true
		}
		if isURL || isHost {
			// Boolean flag ke baad URL/host, ya
			// bare token ke baad URL/host (NEXT29
			// wala roop bhi yahan hai, dohari raksha).
			return true
		}
	}
	return false
}

// next30DigTrap: dig multi-query / -ffile / +retry
// multiplier single-shot rate=1 ko jhootha banata hai
// (lab counting header me).
func next30DigTrap(argv []string) bool {
	if ToolNameFromArgv0(argv[0]) != "dig" {
		return false
	}
	names := 0
	for _, tok := range argv[1:] {
		if strings.HasPrefix(tok, "-f") && len(tok) > 2 {
			return true // -ffile attached list
		}
		if strings.HasPrefix(tok, "+retry=") ||
			strings.HasPrefix(tok, "+tries=") {
			v := tok[strings.Index(tok, "=")+1:]
			if n, err := strconv.Atoi(v); err != nil || n > 1 {
				return true
			}
			continue
		}
		if strings.HasPrefix(tok, "-") ||
			strings.HasPrefix(tok, "+") ||
			strings.HasPrefix(tok, "@") {
			continue
		}
		if hostnameRe.MatchString(strings.ToLower(tok)) {
			names++
		}
	}
	return names > 1
}

// argvNext30Trap is the combined NEXT30 guard for the
// three derivation/rewrite choke points.
func argvNext30Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next30PositionalStop(argv) {
		return true
	}
	if next30DigTrap(argv) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	for i, tok := range argv {
		// Bundle short flag: -Ls/-sSL me L redirect
		// chain hai (count-context), -sK me K config
		// hai (har context). Single-dash lambe naam
		// (-silent/-jsonl) bundle nahi hain: L/K
		// uppercase hi bundle akshar hai aur token
		// chhota hai.
		if len(tok) >= 3 && len(tok) <= 5 &&
			tok[0] == '-' && tok[1] != '-' &&
			next30BareWordRe.MatchString(
				strings.ToLower(tok[1:])) &&
			strings.ToLower(tok[1:]) != tok[1:] {
			if strings.Contains(tok, "K") {
				return true
			}
			if countContext && strings.Contains(tok, "L") {
				return true
			}
		}
		if countContext && tok == "-F" {
			return true // http --follow short roop
		}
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
		if strings.HasPrefix(body, "unlimited-") ||
			strings.HasPrefix(body, "unlimited_") {
			return true
		}
		// Synonym/config exact/flat hi: abbrev hisaab
		// --limit ko limitless samajh kar seeded
		// shodan/alterx shape rok deta tha.
		flatBody := strings.ReplaceAll(body, "-", "")
		exactIn := func(list []string) bool {
			for _, b := range list {
				if body == b || flatBody ==
					strings.ReplaceAll(b, "-", "") {
					return true
				}
			}
			return false
		}
		if body == "batch" && next30BatchExemptTools[tool] {
			// Seeded boolean, synonym nahi hai wahan.
		} else if exactIn(next30SynonymBodies) {
			return true
		}
		if exactIn(next30ConfigBodies) {
			return true
		}
		if countContext {
			// Count body exact/flat hi: abbrev hisaab
			// --target ko targets-file samajh kar
			// seeded subzy shape rok deta tha.
			flat := strings.ReplaceAll(body, "-", "")
			for _, cb := range next30CountBodies {
				if body == cb || flat ==
					strings.ReplaceAll(cb, "-", "") {
					// Value-aware: -crawl 0
					// webanalyze seeded single-page
					// hai, --tries 1/--level 1
					// nominal count ke andar hai.
					switch cb {
					case "tries", "attempt", "pages",
						"max-pages", "level", "crawl",
						"max-crawl-depth":
						if n, ok := next29CountValue(
							argv, i, flagVal); ok && n <= 1 {
							continue
						}
					}
					return true
				}
			}
		}
	}
	return false
}
