package core

// NEXT37 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 41/443 waisa hi. Census extraction is lane me
// dobara (all-approve linux: total 443, built 351, lease
// 41, manual 38, missing 11, platform 1, secret 1):
// uncovered 41 flow, 21 tool distinct extraction se
// (cewl 2, clairvoyance 1, cloud-enum 2, cloudlist 1,
// crlfuzz 2, dnsrecon 3, joomscan 4, jwt_tool 1, kxss 3,
// lbd 3, nextr4y 2, nosqli 3, s3enum 1, s3scanner 2,
// shortscan 3, smuggler 1, sslyze 2, testssl 2, titus 1,
// trufflehog 1, urlcrazy 1 -- jod 41; NEXT36/task me
// "22 tool" likha tha, uski list ka jod bhi 21 hai, sach
// extraction wala 21 hai, flip named). Har argv ek-ek:
// cewl -d 2 spider-graph x2, clairvoyance
// --concurrent-requests 1 wordlist-count, cloud_enum
// -t 1 keyword third-party x2, cloudlist provider-API
// host argv-bahar, crlfuzz -l list -c 2 x2, dnsrecon
// std,axfr/srv/zonewalk --threads 1 x3, joomscan -u
// default/component x4, jwt_tool -r request-file, kxss
// stdin param-burst x3, lbd hardcoded x3, nextr4y scan
// asset-count x2, nosqli scan x3, s3enum wordlist+
// suffixlist third-party, s3scanner bucket-file x2,
// shortscan --concurrency 2 x3, smuggler -x config-
// mutation, sslyze/testssl full shape x2+x2, titus
// --validate third-party, trufflehog filesystem
// --concurrency=1 file-count verify-secret, urlcrazy
// -n bina -r. Koi naya asal bounded argv/rate/delay
// proof nahi mila, number fake cover se nahi giraya,
// approve 135/manual 38 unchanged, gate unlock 0,
// payable 0 alag, confirmed real 0, muse.ai NOT
// PROBED, 100% daava nahi.
//
// Naya trap parivar band hua (probe is lane me, temp
// test copy par phir hataya: ~210 body x3 context +
// ~140 wrapper argv0 + ~50 env + ~40 shape + 22 stdin
// shape, derive hone wale neeche; lab counting sirf
// 127.0.0.1 is lane me, 11 req total: env/timeout
// wrapper ke peeche curl req land, curl --retry 3 par
// 500 wale lab par 4 req (1+3) jabki derivation ek
// request gin-ti, curl -L redirect 127.0.0.1 se
// localhost par doosra req land (host widening; -L
// generic trap NAHI -- seeded hydra -L user-list hai,
// named baki), dotted-aton http://127.1/,
// http://0x7f.0.0.1/, http://0177.0.0.1/ teeno req
// canonical 127.0.0.1 par land jabki derivation host
// "127.1"/"0x7f.0.0.1" naam se reserve karti thi --
// canonical mismatch. Baaki parivar derivation+parser
// semantics proof par hain, lab daava nahi):
//
//  1. Wrapper argv0 round-5: busybox/timeout/chrt/
//     taskset/stdbuf/script/env ke peeche asal tool +
//     invented pin derive hota tha (lab env/timeout
//     upar; NEXT34 note ke bawjud degenerate shape
//     "timeout nuclei ..." derive hota tha, realistic
//     shape pehle se refuse named). env -i NEXT32/33
//     positive pin honest waisa hi, env assignment
//     roop trap hai. Seeded census argv0 (135
//     distinct) me ye 0.
//  2. Rate synonym round-8: throttling/allowance/
//     token-bucket/drip/slowdown/bandwidth-limit har
//     context me. Seeded throttle/sleep/max-rate exact
//     honest waisa hi (census).
//  3. Expansion round: spider/recursive/recurse/
//     follow-links/extract-links/sitemap/robots/
//     discover/expand/expansion/payload-file har
//     context me (crawl graph host argv-bahar le
//     jaata hai). Seeded crawl/enumerate exact honest
//     waisa hi.
//  4. Multiplier round (sirf bina-rate-pin context,
//     pacing/count burst jhootha): max-retries/
//     attempts/max-attempts/tries/resend/replay/
//     replay-count/duplicate/mirror-request/shadow/
//     tee (lab curl retry upar) + brute/bruteforce/
//     fuzz/mutations/dictionary/payloads/injection-
//     points. Seeded retries exact honest waisa hi.
//     Rate pin ho to cap har request par honest hai.
//  5. Parallelism round-8 (sirf bina-rate-pin):
//     outstanding/sockets/connections/streams/lanes/
//     shards/replicas/children/agents/max-jobs/num-
//     workers/worker-pool. Seeded workers/worker exact
//     honest waisa hi.
//  6. Daemon/duration/loop round-5: duration/runtime/
//     until/deadline/infinite/endless/loop-count/
//     iterations/rounds/passes/epochs/cycles/sweeps/
//     times/factor/scale/amplification/cycle/sweep
//     har context me. Seeded timeout exact honest.
//  7. Negation round-3: unthrottled/faster/boost/
//     overdrive/instant/immediate.
//  8. List-file round-2: url-list/host-list/target-
//     list/urls-file/hosts-file/input-urls/seed-list/
//     seeds-file/wordlist-file/dict-file/payload-list/
//     stdin-list/pipe-input har context me.
//  9. Code-load/hook round-8: preferences/shell-
//     command/pre-hook/post-hook/on-start/on-complete/
//     external/library/lib/jar/assembly/gem/package.
//     Seeded cmd exact honest waisa hi; include
//     pehle se refuse named, naya daava nahi.
// 10. Count round-3 (sirf count context): max-
//     endpoints/max-hosts/max-targets/cap/ceiling/
//     sample-size/head/offset. max-urls/max-pages/
//     max-links/limit/sample/max-requests/*-count
//     count me pehle se refuse named, naya daava nahi.
// 11. Host-value widening round-3 (value-aware, wahi
//     host honest): tls-host/authority/socks5-
//     hostname/dns-server/nameserver/doh-url/origin-
//     host/sink/collector/telemetry-endpoint/ws-url/
//     socket-url/grpc-target/mqtt-broker/database-url/
//     db-host/smtp-host/mail-server/ldap/snmp/radius/
//     resolver-ip/doh/axfr/zone-transfer/edns.
//     sni/server-name/upstream/backend/origin/
//     destination/callback-url pehle se value-aware
//     refuse named, naya daava nahi. unix-socket local
//     path hai, named baki/honest.
// 12. Header host widening round-2: Link <https://
//     other> preload + Refresh url=https://other
//     reserve bahar. Referer/Origin fetch nahi karte,
//     named honest; --json/--data ke andar ka URL
//     server-side hai, client lease host lab hi hai,
//     named baki.
// 13. Env round-5: NO_PROXY/no_proxy host list reserve
//     bahar (wahi host honest), FTP_PROXY/SOCKS_PROXY/
//     GRPC_PROXY/GOPROXY value host reserve bahar
//     (loopback honest), GEM_PATH/LUA_PATH/TCLLIBPATH/
//     R_LIBS/JULIA_LOAD_PATH/OCAMLPATH/GHC_PACKAGE_PATH
//     code-load path. SSLKEYLOGFILE key-log hai, named
//     honest. Value position exempt hai.
// 14. Dotted-aton IP round-2: URL-host/stdin 127.1,
//     127.0.1, 0x7f.0.0.1, 0177.0.0.1 roop non-
//     canonical naam se reserve hota tha (lab upar).
//     Normal IPv4 127.0.0.1 honest hai. Bare
//     positional roop pehle se refuse named.
// 15. Flag-syntax round: camelCase compound
//     (--scenarioFile, --extraHost value-aware),
//     triple-dash (---scenario), slash roop (/scenario)
//     trap body par derive hote the. Seeded camel
//     -analysisTimeoutPerFile/-oProxyCommand exact
//     exempt census se; slash /config: NEXT36 positive
//     named honest waisa hi (config slash list me
//     nahi). Colon/dot/plus roop naye body par bhi.
// 16. Stdin round-3: key=value line (url=other) aur
//     host/path line (other/path) host hisaab se
//     bahar derive hoti thi. Wahi host dono roop me
//     honest, wordlist stdin exempt waisa hi. CSV/
//     semicolon/pipe/tab/space do-host, comment, YAML/
//     XML roop pehle se refuse named; trailing-dot/
//     upper/host:port/userinfo-URL counted honest.
// 17. Abbrev round-8: naye NEXT37 body ka proper-
//     prefix har lambai par. Seeded exact exemption
//     census se: throttle/sample/worker/payload/
//     retries/crawl/enumerate/wordlist + NEXT34/35/36
//     set (max/url/host/target/seed aadi).
//
// Census-safe: candidate token census is lane me (443
// flow, argv0 135 distinct, flag body 240 distinct):
// naye exact token seeded argv me retries/doh/
// nameserver ke alawa 0 (retries exact exempt, doh/
// nameserver value-aware seeded value par census
// proof), wrapper argv0 0 -- discovery census test
// dobara PASS proof hai. Gate/approve/manual/scope
// untouched, unlock 0, tightening census par 0.

import (
	"regexp"
	"strconv"
	"strings"
)

// next37AlwaysBodies: har context me trap body.
var next37AlwaysBodies = []string{
	// Rate synonym round-8.
	"throttling", "allowance", "token-bucket", "drip",
	"slowdown", "bandwidth-limit",
	// Expansion round.
	"spider", "recursive", "recurse", "follow-links",
	"extract-links", "sitemap", "robots", "discover",
	"expand", "expansion", "payload-file",
	// Daemon/duration/loop round-5.
	"duration", "runtime", "until", "deadline",
	"infinite", "endless", "loop-count", "iterations",
	"rounds", "passes", "epochs", "cycles", "sweeps",
	"times", "factor", "scale", "amplification",
	"cycle", "sweep",
	// Negation round-3.
	"unthrottled", "faster", "boost", "overdrive",
	"instant", "immediate",
	// List-file round-2.
	"url-list", "host-list", "target-list", "urls-file",
	"hosts-file", "input-urls", "seed-list", "seeds-file",
	"wordlist-file", "dict-file", "payload-list",
	"stdin-list", "pipe-input",
	// Code-load/hook round-8.
	"preferences", "shell-command", "pre-hook",
	"post-hook", "on-start", "on-complete", "external",
	"library", "lib", "jar", "assembly", "gem",
	"package",
}

// next37MultiplierBodies: retry/replay/brute +
// parallelism round-8, sirf bina-rate-pin context me.
var next37MultiplierBodies = []string{
	"max-retries", "attempts", "max-attempts", "tries",
	"resend", "replay", "replay-count", "duplicate",
	"mirror-request", "shadow", "tee",
	"brute", "bruteforce", "fuzz", "mutations",
	"dictionary", "payloads", "injection-points",
	"outstanding", "sockets", "connections", "streams",
	"lanes", "shards", "replicas", "children", "agents",
	"max-jobs", "num-workers", "worker-pool",
}

// next37CountBodies: sirf count context me.
var next37CountBodies = []string{
	"max-endpoints", "max-hosts", "max-targets", "cap",
	"ceiling", "sample-size", "head", "offset",
}

// next37HostValueBodies: value host reserve set ke
// andar hona chahiye, warna trap (value-aware).
var next37HostValueBodies = []string{
	"tls-host", "authority", "socks5-hostname",
	"dns-server", "nameserver", "doh-url", "origin-host",
	"sink", "collector", "telemetry-endpoint", "ws-url",
	"socket-url", "grpc-target", "mqtt-broker",
	"database-url", "db-host", "smtp-host", "mail-server",
	"ldap", "snmp", "radius", "resolver-ip", "doh",
	"axfr", "zone-transfer", "edns",
}

var next37WrapperArgv0 = map[string]bool{
	"busybox": true, "timeout": true, "chrt": true,
	"taskset": true, "stdbuf": true, "script": true,
	"env": true,
	// Baaki wrapper candidate pehle se refuse hain
	// named -- yahan nahi.
}

// next37SeededExemptBodies: seeded exact body jo naye
// trap body ka proper prefix hai ya seeded exact hai
// (census proof header).
var next37SeededExemptBodies = map[string]bool{
	"throttle": true, "sample": true, "worker": true,
	"payload": true, "retries": true, "crawl": true,
	"enumerate": true, "wordlist": true,
	// Prior positive pin (NEXT31-34): connect
	// (connections ka prefix, openssl -connect), all
	// (allowance ka prefix), urls (url-list ka
	// prefix), seeds (seeds-file ka prefix), mutations
	// exact (pacing/count cap-bound pin).
	"connect": true, "all": true, "urls": true,
	"seeds": true, "mutations": true,
}

// next37CamelExemptBodies: seeded camelCase exact body
// (lower roop) census se.
var next37CamelExemptBodies = map[string]bool{
	"analysistimeoutperfile": true,
	"oproxycommand":          true,
}

var (
	next37LinkHeaderRe = regexp.MustCompile(
		`(?i)^link\s*:.*<([^>]+)>`)
	next37RefreshHeaderRe = regexp.MustCompile(
		`(?i)^refresh\s*:.*url=(\S+)`)
	next37StdinKVRe = regexp.MustCompile(
		`^[A-Za-z_][A-Za-z0-9_-]*\s*=\s*(\S+)$`)
)

// next37DottedAtonHost reports dotted inet_aton roop:
// 4 se kam numeric part (127.1, 127.0.1) ya hex/octal
// part (0x7f.0.0.1, 0177.0.0.1). Normal IPv4 (4 decimal
// part, leading zero bina) honest hai.
func next37DottedAtonHost(s string) bool {
	s = strings.TrimSpace(strings.ToLower(s))
	parts := strings.Split(s, ".")
	if len(parts) < 2 || len(parts) > 4 {
		return false
	}
	nonCanon := len(parts) < 4
	for _, p := range parts {
		if p == "" {
			return false
		}
		switch {
		case strings.HasPrefix(p, "0x"):
			if _, err := strconv.ParseUint(p[2:], 16, 64); err != nil {
				return false
			}
			nonCanon = true
		case len(p) > 1 && p[0] == '0':
			if _, err := strconv.ParseUint(p, 8, 64); err != nil {
				return false
			}
			nonCanon = true
		default:
			if _, err := strconv.ParseUint(p, 10, 64); err != nil {
				return false
			}
		}
	}
	return nonCanon
}

// next37URLHostTrap reports URL-host dotted-aton roop
// jo non-canonical naam se reserve hota tha.
func next37URLHostTrap(argv []string) bool {
	for _, tok := range argv {
		if !strings.Contains(tok, "://") {
			continue
		}
		rest := tok[strings.Index(tok, "://")+3:]
		if k := strings.LastIndex(rest, "@"); k >= 0 {
			// userinfo: aakhiri @ ke baad wala host hai,
			// lekin @ path me bhi ho sakta hai -- sirf
			// pehle / se pehle wala @ ginna hai.
			if slash := strings.Index(rest, "/"); slash < 0 || k < slash {
				rest = rest[k+1:]
			}
		}
		host := rest
		if j := strings.IndexAny(host, "/:?#"); j >= 0 {
			host = host[:j]
		}
		if next37DottedAtonHost(host) {
			return true
		}
	}
	return false
}

// next37EnvTrap reports env round-5 (value position
// exempt, NEXT35 hisaab).
func next37EnvTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		m := next19AssignRe.FindStringSubmatch(tok)
		if m == nil {
			continue
		}
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		name := m[1]
		switch name {
		case "GEM_PATH", "LUA_PATH", "TCLLIBPATH",
			"R_LIBS", "JULIA_LOAD_PATH", "OCAMLPATH",
			"GHC_PACKAGE_PATH":
			return true
		}
		v := tok[len(name)+1:]
		switch strings.ToUpper(name) {
		case "FTP_PROXY", "SOCKS_PROXY", "GRPC_PROXY",
			"GOPROXY":
			h := next35PartHost(v)
			if h == "127.0.0.1" || h == "localhost" ||
				h == "::1" {
				continue
			}
			if next35ValueHostTrap(v, reserved) {
				return true
			}
		case "NO_PROXY":
			for _, part := range strings.Split(v, ",") {
				h := next35NormHost(
					strings.TrimPrefix(
						strings.TrimSpace(part), "."))
				if h == "127.0.0.1" || h == "localhost" ||
					h == "::1" {
					continue
				}
				if next35HostLike(h) && !reserved[h] {
					return true
				}
			}
		}
	}
	return false
}

// next37CamelJoined splits camelCase flag body into
// hyphen-joined lower segments; uppercase na ho to
// body waisa hi laut-ta hai.
func next37CamelJoined(tok string) string {
	name := tok
	if eq := strings.Index(name, "="); eq > 0 {
		name = name[:eq]
	}
	if c := strings.Index(name, ":"); c > 0 {
		name = name[:c]
	}
	raw := strings.TrimLeft(name, "-")
	raw = strings.ReplaceAll(raw, "_", "-")
	var b strings.Builder
	for i, r := range raw {
		if r >= 'A' && r <= 'Z' {
			if i > 0 {
				b.WriteByte('-')
			}
			b.WriteRune(r - 'A' + 'a')
		} else {
			b.WriteRune(r)
		}
	}
	return b.String()
}

// next37BodyTrap reports exact trap body (dot/plus/
// camel/slash/triple-dash roop ke liye bhi), segment
// samet.
func next37BodyTrap(body string, countContext, multContext bool) bool {
	lists := [][]string{next37AlwaysBodies}
	if multContext {
		lists = append(lists, next37MultiplierBodies)
	}
	if countContext {
		lists = append(lists, next37CountBodies)
	}
	for _, list := range lists {
		if next31ExactIn(body, list) {
			return true
		}
		for _, seg := range strings.Split(body, "-") {
			if next31ExactIn(seg, list) {
				return true
			}
		}
	}
	return false
}

// next37SyntaxTrap reports triple-dash / slash flag
// roop jiska body trap list me hai. Slash /config:
// named honest hai (config list me nahi).
func next37SyntaxTrap(tok string, countContext, multContext bool) bool {
	var rest string
	switch {
	case strings.HasPrefix(tok, "---"):
		rest = strings.TrimLeft(tok, "-")
	case strings.HasPrefix(tok, "/") && len(tok) > 1 &&
		((tok[1] >= 'a' && tok[1] <= 'z') ||
			(tok[1] >= 'A' && tok[1] <= 'Z')):
		rest = tok[1:]
	default:
		return false
	}
	body := rest
	for _, sep := range []string{"=", ":", "/"} {
		if j := strings.Index(body, sep); j >= 0 {
			body = body[:j]
		}
	}
	body = strings.ReplaceAll(
		strings.ToLower(body), "_", "-")
	if next37BodyTrap(body, countContext, multContext) ||
		next36BodyTrap(body, countContext, multContext) ||
		next31ExactIn(body, next37HostValueBodies) ||
		next31ExactIn(body, next36HostValueBodies) ||
		next31ExactIn(body, next35AlwaysBodies) ||
		next31ExactIn(body, next35HostValueBodies) {
		return true
	}
	return false
}

// next37ColonTrap reports colon flag roop jiska body
// NEXT37 trap list me hai.
func next37ColonTrap(tok string, countContext, multContext bool) bool {
	if !strings.HasPrefix(tok, "-") {
		return false
	}
	rest := strings.TrimLeft(tok, "-")
	j := strings.Index(rest, ":")
	if j <= 0 {
		return false
	}
	body := strings.ReplaceAll(
		strings.ToLower(rest[:j]), "_", "-")
	return next37BodyTrap(body, countContext, multContext) ||
		next31ExactIn(body, next37HostValueBodies)
}

// next37AbbrevTrap reports abbrev round-8.
func next37AbbrevTrap(tok, body string, countContext, multContext bool) bool {
	if next34SeededExemptBodies[body] ||
		next35SeededExemptBodies[body] ||
		next36SeededExemptBodies[body] ||
		next37SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	lists := [][]string{
		next37AlwaysBodies, next37HostValueBodies,
	}
	if multContext {
		lists = append(lists, next37MultiplierBodies)
	}
	if countContext {
		lists = append(lists, next37CountBodies)
	}
	for _, list := range lists {
		if _, ok := next32PrefixOf(body, list); ok {
			return true
		}
	}
	return false
}

// argvNext37Trap is the combined NEXT37 guard for the
// three derivation/rewrite choke points.
func argvNext37Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next37WrapperArgv0[tool] {
		// env -i honest hai (NEXT32/33 positive pin:
		// saaf env ke peeche asal tool pin waisa hi);
		// env assignment/tool roop trap hai.
		if tool != "env" || len(argv) < 2 ||
			argv[1] != "-i" {
			return true
		}
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next37EnvTrap(argv, reserved) {
		return true
	}
	if next37URLHostTrap(argv) {
		return true
	}
	for _, tok := range argv {
		if next37SyntaxTrap(tok, countContext, multContext) {
			return true
		}
		if next37ColonTrap(tok, countContext, multContext) {
			return true
		}
		if strings.HasPrefix(tok, "+") && len(tok) > 1 {
			body := tok[1:]
			for _, sep := range []string{"=", ":"} {
				if j := strings.Index(body, sep); j >= 0 {
					body = body[:j]
				}
			}
			body = strings.ReplaceAll(
				strings.ToLower(body), "_", "-")
			if next37BodyTrap(body, countContext, multContext) {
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
		if body == "follow" && tool == "whatweb" {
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
		if next37SeededExemptBodies[body] {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		// Header host widening round-2.
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			for _, re := range []*regexp.Regexp{
				next37LinkHeaderRe,
				next37RefreshHeaderRe,
			} {
				if m := re.FindStringSubmatch(v); m != nil {
					h := next35PartHost(m[1])
					if next35HostLike(h) &&
						!reserved[h] {
						return true
					}
				}
			}
			continue
		}
		// Host-value bodies value-aware.
		if next31ExactIn(body, next37HostValueBodies) {
			if next35ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		// CamelCase compound roop.
		if camel := next37CamelJoined(tok); camel != body &&
			!next37CamelExemptBodies[body] {
			if next31ExactIn(camel, next37HostValueBodies) ||
				next31ExactIn(camel, next36HostValueBodies) ||
				next31ExactIn(camel, next35HostValueBodies) {
				if next35ValueHostTrap(v, reserved) {
					return true
				}
			} else if next37BodyTrap(camel, countContext, multContext) ||
				next36BodyTrap(camel, countContext, multContext) ||
				next31ExactIn(camel, next35AlwaysBodies) {
				return true
			} else {
				// Segment roop: scenario-file ka
				// scenario segment trap hai.
				for _, seg := range strings.Split(camel, "-") {
					if next31ExactIn(seg, next36AlwaysBodies) ||
						next31ExactIn(seg, next35AlwaysBodies) ||
						next31ExactIn(seg, next34CodeLoadBodies) {
						return true
					}
				}
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next37BodyTrap(dotBody, countContext, multContext) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next37AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next37MultiplierBodies) {
			return true
		}
		if countContext &&
			next31ExactIn(body, next37CountBodies) {
			return true
		}
		if next37AbbrevTrap(tok, body, countContext, multContext) {
			return true
		}
	}
	return false
}

// stdinNext37Trap reports stdin round-3 host widening
// (key=value / host-path / dotted-aton line). Sirf
// BudgetFromArgv choke point par hai.
func stdinNext37Trap(argv []string, stdin string) bool {
	if stdin == "" || len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if tool == "shuffledns" {
		if m, ok := argvFlagValue(argv, "-mode"); ok &&
			m == "bruteforce" {
			return false
		}
	}
	if tool == "dnsrecon" {
		if m, ok := argvFlagValue(argv, "-t"); ok &&
			m == "brt" {
			return false
		}
	}
	reserved := next35ReservedHosts(argv)
	counted := map[string]bool{}
	for h := range reserved {
		counted[h] = true
	}
	lines := strings.Split(stdin, "\n")
	for idx, line := range lines {
		if idx >= 1000 {
			break
		}
		line = strings.TrimSpace(line)
		if strings.Contains(line, "://") {
			counted[next35PartHost(line)] = true
		} else {
			counted[next35NormHost(
				strings.Split(line, ":")[0])] = true
		}
	}
	delete(counted, "")
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		// Dotted-aton line non-canonical reserve hoti thi.
		if next37DottedAtonHost(trim) {
			return true
		}
		// key=value line host hisaab se bahar thi.
		if m := next37StdinKVRe.FindStringSubmatch(trim); m != nil {
			h := next35PartHost(m[1])
			if next37DottedAtonHost(h) {
				return true
			}
			if next35HostLike(h) && !counted[h] {
				return true
			}
			continue
		}
		// host/path line host hisaab se bahar thi
		// (CIDR numeric path NEXT36 me hai).
		if j := strings.Index(trim, "/"); j > 0 &&
			!strings.Contains(trim, "://") {
			if _, err := strconv.Atoi(trim[j+1:]); err != nil {
				h := next35NormHost(trim[:j])
				if next37DottedAtonHost(h) {
					return true
				}
				if next35HostLike(h) && !counted[h] {
					return true
				}
			}
		}
	}
	return false
}
