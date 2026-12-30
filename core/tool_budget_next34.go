package core

// NEXT34 lease lane (27 Dec 2026): honest bounded cover 0
// -- lease-uncovered 40 waisa hi (21 tool, 443 census argv
// is lane me dobara extraction se ek-ek: trufflehog
// filesystem --concurrency=1 file-count verify-secret,
// cewl -d 2 spider-graph, dnsrecon std,axfr/srv/zonewalk
// --threads 1 concurrency-only, nextr4y scan asset-count,
// cloud_enum -t 1 keyword third-party, cloudlist provider-
// API host argv-bahar, joomscan -u default/component,
// kxss stdin param-burst, lbd hardcoded, nosqli scan,
// s3enum wordlist+suffixlist third-party, s3scanner
// bucket-file, shortscan --concurrency 2, sslyze multi-
// command full shape, testssl full shape, urlcrazy -n
// bina -r, clairvoyance --concurrent-requests 1 wordlist-
// count, jwt_tool -r request-file config-side count,
// crlfuzz -l list -c 2, titus --validate third-party,
// smuggler -x config-mutation). Koi naya asal bounded
// argv/rate/delay proof nahi mila, number fake cover se
// nahi giraya, payable 0 alag, confirmed real 0,
// muse.ai NOT PROBED.
//
// Naya trap parivar band hua (probe is lane me, temp test
// copy par phir hataya: 156+35 shape, 98+ derive pehle;
// lab counting sirf 127.0.0.1 is lane me: curl URL +
// positional bare 127.0.0.1:port/path = 2 req, derivation
// hosts sirf URL wala; nohup/setsid/nice wrapper ke
// peeche curl req land; argparse --o 1-akshar abbrev
// asal --options parse + --reqs-per-sec 3 par req=3
// (pin -rl 1 derivation rate=1 deti thi); --follow-
// redirects par /redir + /other dono req land, host
// reservation se bahar; BASH_ENV script ka extra req
// main req ke saath; Perl Getopt::Long +options=/-plug=/
// -op teeno parse hue; Go flag --global.rate=3 par
// req=3; NODE_PATH module load par req land; duplicate
// rate pin derivation max leti hai rate=5 over-reserve
// honest hai trap nahi, userinfo URL rate context me
// dono host reserve honest hai, env/timeout/stdbuf/
// busybox/taskset/flock/chrt/script wrapper pehle se
// refuse hain named):
//
//  1. Wrapper argv0 round-2: nohup/setsid/nice/sudo/
//     doas/ionice ke peeche asal tool + invented pin
//     derive hota tha (lab upar req land), derivation
//     tool naam wrapper padhti hai, seeded exemption
//     (puredns --bin aadi) bhi naam se dhokha kha sakti
//     thi. Seeded census argv0 me wrapper 0.
//  2. Positional bare host: URL/host-flag se reserve
//     host ke saath positional bare hostname/IP[:port]
//     [/path] derivation host hisaab me aata hi nahi tha
//     (lab upar 2 req, hosts=1). Value-aware hai:
//     reserved khaali ho to trap nahi (nmap/gau positional
//     target waisa hi), wahi host positional honest hai,
//     flag-value token positional nahi gina jaata.
//  3. Host-value separator/userinfo round: --endpoint
//     user@other / other#frag / other?x / other;api /
//     other|api / =//other/path aur --endpoints plural
//     derivation host miss karti thi (NEXT33 bare/comma/
//     path ke aage). Wahi host value honest hai, URL
//     value counted hai.
//  4. Rate synonym round-6: reqs-per-sec/hits-per-
//     second/bandwidth/bwlimit/rate-limiting/gap/
//     spacing/jitter/min-wait/max-wait aur *-per-second/
//     *-per-sec/*-per-minute/*-per-min suffix har
//     context me pin ke saath derive hote the (lab
//     reqs-per-sec upar).
//  5. Pacing parallelism round-6 (sirf pacing context):
//     connection-pool/parallelism/max-parallel/thread-
//     count/worker-num/max-inflight/degree.
//  6. Code-load round-6: preload/eval/execute/callback/
//     handler/middleware/addon/addons/bootstrap/startup/
//     init/entry/settings-file/profile-dir/conf-file/
//     ini-file/curlrc/options-file/config-file har
//     context me.
//  7. Daemon round-2: cron/periodic/poll/polling/
//     recurring/timer/repeat-every har context me --
//     lease ke baad bhi request ja sakta hai.
//  8. Redirect host-widening: follow-redirects/follow-
//     redirect/allow-redirects/redirects/max-redirects
//     har context me (lab upar doosra host req land;
//     --location/-L pehle se refuse hai, seeded
//     --disable-redirects ulta hai census waisa hi).
//  9. Count synonym round-2 (sirf count context):
//     brute-force/fuzz/enumerate/expand/ports/port-list/
//     paths/routes/params/methods/users/passwords/
//     credentials/corpus aur multiplier mutations/
//     variants/seeds (value<=1 exempt; rate/pacing pin
//     ho to cap/delay har request par honest hai,
//     wpscan --enumerate pacing seeded census waisa hi).
// 10. Dot/plus flag form: --global.rate=100 (Go flag
//     lab upar req=3) / --rate.limit=100 dot roop aur
//     +options=/+daemon/+plugin Perl roop (lab upar
//     parse) duplicate pin ke peeche chhupte the. Slash
//     roop (/config:) lab proof nahi, named baki hai.
// 11. Abbrev round-5: double-dash 1-akshar (--o/--e,
//     argparse lab upar) aur single-dash 2-akshar
//     (-op/-pl, Perl lab upar) trap body ka proper
//     prefix derive hota tha; naye NEXT34 body ka abbrev
//     har lambai par bhi. Seeded exact exemption census
//     se: single-dash 2-akshar seeded body (pn/ac/bs/cl/
//     en/ep/fs/jc/mc/nc/oj/ox/ob/or/ot/ow/qs/rl/ss/su/
//     sv/sf/sw/td/tv/wt) aur --seed/--path plain-meaning
//     (schemathesis --seed pacing seeded).
// 12. Env code-load round-2: BASH_ENV/ENV/ZDOTDIR/
//     NODE_PATH/CLASSPATH/PERL5DB/PYTHONBREAKPOINT kisi
//     bhi position me (lab BASH_ENV/NODE_PATH upar req
//     land). Value position exempt hai. SSL_CERT_FILE
//     trust-store hai lease count/host nahi, named
//     honest hai trap nahi.
//
// Census-safe: candidate token census is lane me (443
// flow argv extraction, 290 distinct flag token): upar
// wale token seeded argv me sirf named exemption roop
// me hain (--enumerate pacing x5, --seed pacing,
// --disable-redirects x9, single-dash 2-akshar upar
// wala set, wrapper argv0 0) -- discovery census test
// dobara PASS proof hai. Gate/approve/manual/scope
// untouched, unlock 0, tightening bhi census par 0.

import (
	"strings"
)

// next34RateBodies: rate synonym round-6, har context me.
var next34RateBodies = []string{
	"reqs-per-sec", "hits-per-second", "bandwidth",
	"bwlimit", "rate-limiting", "gap", "spacing",
	"jitter", "min-wait", "max-wait",
}

// next34PacingParBodies: pacing parallelism round-6,
// sirf pacing context me.
var next34PacingParBodies = []string{
	"connection-pool", "parallelism", "max-parallel",
	"thread-count", "worker-num", "max-inflight",
	"degree",
}

// next34CodeLoadBodies: code-load round-6, har context.
var next34CodeLoadBodies = []string{
	"preload", "eval", "execute", "callback", "handler",
	"middleware", "addon", "addons", "bootstrap",
	"startup", "init", "entry", "settings-file",
	"profile-dir", "conf-file", "ini-file", "curlrc",
	"options-file", "config-file",
}

// next34DaemonBodies: daemon round-2, har context me.
var next34DaemonBodies = []string{
	"cron", "periodic", "poll", "polling", "recurring",
	"timer", "repeat-every",
}

// next34RedirectBodies: redirect host-widening, har
// context me.
var next34RedirectBodies = []string{
	"follow-redirects", "follow-redirect",
	"allow-redirects", "redirects", "max-redirects",
}

// next34CountBodies: count synonym round-2, sirf count
// context me (multiplier value<=1 exempt alag hisaab).
var next34CountBodies = []string{
	"brute-force", "fuzz", "enumerate", "expand",
	"ports", "port-list", "paths", "routes", "params",
	"methods", "users", "passwords", "credentials",
	"corpus", "mutations", "variants", "seeds",
}

// next34WrapperArgv0: wrapper ke peeche asal tool chhupa
// hai, derivation naam wrapper padhti hai.
var next34WrapperArgv0 = map[string]bool{
	"nohup": true, "setsid": true, "nice": true,
	"sudo": true, "doas": true, "ionice": true,
	// env/timeout/stdbuf/busybox/taskset/flock/chrt/
	// script pehle se refuse hain, env -i honest hai
	// (NEXT33 positive control) -- yahan nahi hain.
}

// next34SeededExemptBodies: seeded exact body jo kisi
// trap body ka proper prefix hai (census proof header).
var next34SeededExemptBodies = map[string]bool{
	"pn": true, "ac": true, "bs": true, "cl": true,
	"en": true, "ep": true, "fs": true, "jc": true,
	"mc": true, "nc": true, "oj": true, "ox": true,
	"ob": true, "or": true, "ot": true, "ow": true,
	"qs": true, "rl": true, "ss": true, "su": true,
	"sv": true, "sf": true, "sw": true, "td": true,
	"tv": true, "wt": true, "seed": true, "path": true,
}

func next34AlwaysBodies() [][]string {
	return [][]string{
		next34RateBodies, next34CodeLoadBodies,
		next34DaemonBodies, next34RedirectBodies,
	}
}

// next34ReservedHosts: URL token + host-flag value se
// reserve host set (derivation wahi gin-ti hai).
func next34ReservedHosts(argv []string) map[string]bool {
	reserved := map[string]bool{}
	for i, tok := range argv {
		if strings.Contains(tok, "://") {
			rest := tok[strings.Index(tok, "://")+3:]
			h := strings.Split(rest, "/")[0]
			h = strings.Split(h, ":")[0]
			if at := strings.LastIndex(h, "@"); at >= 0 {
				h = h[at+1:]
			}
			reserved[strings.ToLower(h)] = true
		}
		name := tok
		val := ""
		if eq := strings.Index(tok, "="); eq > 0 {
			name, val = tok[:eq], tok[eq+1:]
		}
		if hostFlagNames[name] {
			if val == "" && i+1 < len(argv) {
				val = argv[i+1]
			}
			for _, h := range strings.Split(val, ",") {
				h = strings.Split(strings.TrimSpace(h), ":")[0]
				h = strings.Split(h, "/")[0]
				reserved[strings.ToLower(h)] = true
			}
		}
	}
	return reserved
}

// next34HostPart extracts a bare host from a value part
// (userinfo/port/path/query/fragment kata hua).
func next34HostPart(part string) string {
	part = strings.TrimSpace(part)
	if at := strings.LastIndex(part, "@"); at >= 0 {
		part = part[at+1:]
	}
	for _, sep := range []string{"/", "?", "#", ":"} {
		if j := strings.Index(part, sep); j >= 0 {
			part = part[:j]
		}
	}
	return strings.ToLower(part)
}

// next34HostValueTrap reports host-flag value roop jo
// NEXT33 bare/comma/path hisaab se bach jaata tha.
func next34HostValueTrap(argv []string, i int, name, body, flagVal string, reserved map[string]bool) bool {
	isHostBody := next31ExactIn(body, next33HostBodies) ||
		body == "endpoints" || name == "-target"
	isHostFlag := hostFlagNames[name] || name == "-target" ||
		name == "--url" || name == "-url"
	if !isHostBody && !isHostFlag {
		return false
	}
	v := flagVal
	if v == "" && i+1 < len(argv) {
		v = argv[i+1]
	}
	if v == "" || strings.Contains(v, "://") {
		return false // URL value counted hai, honest hai
	}
	v = strings.TrimPrefix(v, "//")
	for _, part := range strings.FieldsFunc(v, func(r rune) bool {
		return r == ',' || r == ';' || r == '|'
	}) {
		h := next34HostPart(part)
		if hostnameRe.MatchString(h) && !reserved[h] {
			return true
		}
	}
	return false
}

// next34PositionalHostTrap reports positional bare host
// jo reserve set me nahi hai (reserved khaali ho to
// positional target hi asal hai, trap nahi).
func next34PositionalHostTrap(argv []string, reserved map[string]bool) bool {
	if len(reserved) == 0 {
		return false
	}
	for i, tok := range argv {
		if i == 0 || strings.HasPrefix(tok, "-") ||
			strings.Contains(tok, "://") ||
			strings.Contains(tok, "=") {
			continue
		}
		if i > 0 && strings.HasPrefix(argv[i-1], "-") &&
			argv[i-1] != "--" {
			continue // flag value hai, positional nahi
		}
		for _, part := range strings.FieldsFunc(tok, func(r rune) bool {
			return r == ',' || r == ';' || r == '|'
		}) {
			// File positional host nahi hai
			// (python3 nuclei.py positive control).
			low := strings.ToLower(part)
			isFile := false
			for _, ext := range []string{
				".py", ".txt", ".json", ".yaml",
				".yml", ".xml", ".csv", ".log",
				".out", ".html", ".js", ".sh",
				".pl", ".rb", ".php", ".go",
				".conf", ".ini", ".list", ".md",
			} {
				if strings.HasSuffix(low, ext) {
					isFile = true
				}
			}
			if isFile {
				continue
			}
			h := next34HostPart(part)
			if hostnameRe.MatchString(h) && !reserved[h] {
				return true
			}
		}
	}
	return false
}

// next34EnvTrap reports env code-load round-2 assignment
// (value position exempt, NEXT33 hisaab).
func next34EnvTrap(argv []string) bool {
	for i, tok := range argv {
		m := next19AssignRe.FindStringSubmatch(tok)
		if m == nil {
			continue
		}
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "-o", "--output",
				"-d", "--data":
				continue
			}
		}
		switch m[1] {
		case "BASH_ENV", "ENV", "ZDOTDIR", "NODE_PATH",
			"CLASSPATH", "PERL5DB", "PYTHONBREAKPOINT":
			return true
		}
	}
	return false
}

// next34BodyTrap reports exact/suffix trap body match
// dot/plus roop ke liye bhi (body hyphen roop me).
func next34BodyTrap(body string, ratePin, pacingPin bool) bool {
	if strings.HasSuffix(body, "-per-second") ||
		strings.HasSuffix(body, "-per-sec") ||
		strings.HasSuffix(body, "-per-minute") ||
		strings.HasSuffix(body, "-per-min") ||
		strings.HasSuffix(body, "-rate") ||
		strings.HasSuffix(body, "-delay") ||
		body == "rate-limit" {
		return true
	}
	for _, list := range next34AlwaysBodies() {
		if next31ExactIn(body, list) {
			return true
		}
	}
	for _, list := range next33AlwaysBodies() {
		if next31ExactIn(body, list) {
			return true
		}
	}
	if pacingPin && !ratePin &&
		next31ExactIn(body, next34PacingParBodies) {
		return true
	}
	if !ratePin && !pacingPin &&
		next31ExactIn(body, next34CountBodies) {
		return true
	}
	return false
}

// next34AbbrevTrap reports abbrev round-5: purane body
// par double-dash 1 / single-dash 2 akshar, naye NEXT34
// body par har lambai proper-prefix.
func next34AbbrevTrap(argv []string, i int, tok, body, flagVal string, ratePin, pacingPin bool) bool {
	if next33SeededExemptBodies[body] ||
		next34SeededExemptBodies[body] {
		return false
	}
	// Exact purana body abbrev nahi hai (--repeat count
	// body hai, repeat-every ka abbrev nahi; exact
	// hisaab purane trap/count rule ka hai).
	for _, list := range next33AlwaysBodies() {
		if next31ExactIn(body, list) {
			return false
		}
	}
	for _, list := range next33CountBodyLists() {
		if next31ExactIn(body, list) {
			return false
		}
	}
	double := strings.HasPrefix(tok, "--")
	if !double && len(body) < 2 {
		return false // single-dash 1-akshar short flag hai
	}
	newLists := next34AlwaysBodies()
	if pacingPin && !ratePin {
		newLists = append(newLists, next34PacingParBodies)
	}
	if !ratePin && !pacingPin {
		newLists = append(newLists, next34CountBodies)
	}
	for _, list := range newLists {
		base, ok := next32PrefixOf(body, list)
		if !ok {
			continue
		}
		// --repea 1 count nominal ke andar honest hai
		// (repeat value-aware NEXT33 hisaab), repeat-
		// every exact roop phir bhi daemon trap hai.
		if base == "repeat-every" && !ratePin &&
			!pacingPin {
			if n, vok := next29CountValue(
				argv, i, flagVal); vok && n <= 1 {
				continue
			}
		}
		return true
	}
	// Purane body: sirf nayi lambai (double 1, single 2)
	// NEXT33 hisaab ke aage hai.
	if double && len(body) != 1 {
		return false
	}
	if !double && len(body) != 2 {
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
		if _, ok := next32PrefixOf(body, list); ok {
			return true
		}
	}
	return false
}

// argvNext34Trap is the combined NEXT34 guard for the
// three derivation/rewrite choke points.
func argvNext34Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next34WrapperArgv0[tool] {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	if next34EnvTrap(argv) {
		return true
	}
	reserved := next34ReservedHosts(argv)
	if next34PositionalHostTrap(argv, reserved) {
		return true
	}
	for _, tok := range argv {
		// Plus roop: +options=/+daemon (Perl lab).
		if strings.HasPrefix(tok, "+") && len(tok) > 1 {
			body := tok[1:]
			for _, sep := range []string{"=", ":"} {
				if j := strings.Index(body, sep); j >= 0 {
					body = body[:j]
				}
			}
			body = strings.ReplaceAll(
				strings.ToLower(body), "_", "-")
			if next34BodyTrap(body, ratePin, pacingPin) {
				return true
			}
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
		if strings.HasPrefix(body, "script") &&
			tool == "nmap" {
			continue
		}
		if strings.HasPrefix(body, "import") &&
			tool == "ghidra" {
			continue
		}
		if strings.HasPrefix(body, "complete") &&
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
			continue
		}
		if body == "batch" &&
			next30BatchExemptTools[tool] {
			continue
		}
		if next34HostValueTrap(argv, i, name, body, flagVal, reserved) {
			return true
		}
		// Dot roop: --global.rate=100 (Go flag lab).
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next34BodyTrap(dotBody, ratePin, pacingPin) {
				return true
			}
			continue
		}
		if strings.HasSuffix(body, "-per-second") ||
			strings.HasSuffix(body, "-per-sec") ||
			strings.HasSuffix(body, "-per-minute") ||
			strings.HasSuffix(body, "-per-min") {
			return true
		}
		for _, list := range next34AlwaysBodies() {
			if next31ExactIn(body, list) {
				return true
			}
		}
		if pacingPin && !ratePin &&
			next31ExactIn(body, next34PacingParBodies) {
			return true
		}
		if countContext &&
			next31ExactIn(body, next34CountBodies) {
			switch body {
			case "mutations", "variants", "seeds":
				if n, ok := next29CountValue(
					argv, i, flagVal); ok && n <= 1 {
					continue
				}
			}
			return true
		}
		if next34AbbrevTrap(argv, i, tok, body, flagVal, ratePin, pacingPin) {
			return true
		}
	}
	return false
}
