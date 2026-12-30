package core

// NEXT36 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 41/443 waisa hi (22 tool distinct, census
// argv is lane me extraction se ek-ek dobara: cewl x2
// -d 2 spider-graph f1/f2, clairvoyance
// --concurrent-requests 1 wordlist-count, cloud_enum
// -t 1 keyword third-party x2, cloudlist provider-API
// host argv-bahar, crlfuzz -l list -c 2 x2, dnsrecon
// std,axfr/srv/zonewalk --threads 1 x3, joomscan -u
// default/component x4, jwt_tool -r request-file,
// kxss stdin param-burst x3, lbd hardcoded x3, nextr4y
// scan asset-count x2, nosqli scan x3, s3enum
// wordlist+suffixlist third-party, s3scanner bucket-
// file x2, shortscan --concurrency 2 x3, smuggler -x
// config-mutation, sslyze/testssl full shape x2+x2,
// titus --validate third-party, trufflehog filesystem
// --concurrency=1 file-count verify-secret, urlcrazy
// -n bina -r). Koi naya asal bounded argv/rate/delay
// proof nahi mila, number fake cover se nahi giraya,
// approve 135/manual 38 unchanged, gate unlock 0,
// payable 0 alag, confirmed real 0, muse.ai NOT
// PROBED, 100% daava nahi.
//
// Naya trap parivar band hua (probe is lane me, temp
// test copy par phir hataya: ~290 suffix shape x3
// context + ~340 wrapper argv0 + 28 stdin shape, derive
// hone wale neeche; lab counting sirf 127.0.0.1 is lane
// me, 19 req total: perl interpreter script req land,
// scenario-file ke 2 host req land jabki derivation
// hosts sirf lab, argparse --requests-per-hour 3600 par
// 3 req burst jabki derivation rate=1, rerun loop 3
// req, curl -H X-Forwarded-Host:other par server ko
// header other mila, http_proxy env par curl req lab
// proxy par absolute URI http://other... se land, stdin
// CR-only splitlines 2 req + JSON stdin 2 req jabki
// derivation stdin host miss, curl decimal IP
// 2130706433 aur hex 0x7f000001 dono req land
// (inet_aton roop), extra-host doosra req land; ruby/
// java/powershell/cmd VM par nahi hain aur colon/slash
// flag roop ka lab proof nahi -- woh derivation+parser-
// semantics proof par hain, lab daava nahi):
//
//  1. Wrapper argv0 round-4: java/ruby/perl/
//     powershell/pwsh/cmd/setpriv ke peeche asal tool +
//     invented pin derive hota tha (lab perl upar).
//     Baaki ~330 wrapper candidate pehle se refuse hain
//     named. Seeded census argv0 (135 distinct) me ye 0.
//  2. Request-definition file round: scenario/
//     playbook/pipeline/chain/flow/spec/openapi/
//     swagger/postman/collection/har/request-file/
//     macro aadi har context me (file ke andar ke
//     request/host argv-bahar, lab scenario upar;
//     NEXT35 workflow ke aage). Code-load round-7:
//     template-engine/renderer/formatter/output-
//     plugin/input-plugin/transport/dialer/*-script.
//     Session/cookie/token/key/cert-file credential/
//     trust hai, named honest trap nahi.
//  3. Rate synonym round-7: per-hour/requests-per-
//     hour/*-per-hour suffix/min-gap/send-interval/
//     request-spacing/pace/pacing/velocity/max-
//     bandwidth/new-connections/max-conn har context
//     me (lab per-hour upar). Parallelism round-7
//     sirf bina-rate-pin context me: simultaneous-
//     requests/max-parallel-requests/width/max-width/
//     degree-of-parallelism (rate pin ho to cap har
//     request par honest hai).
//  4. Daemon round-4: every-seconds/repeat-interval/
//     rerun/re-run/forever-retry/keep-running/stay-
//     alive/persistent/long-running/background-mode/
//     daemonize/detached/watch-mode/live/stream/
//     streaming/tail/follow-mode/subscribe/
//     subscription/webhook-server/callback-server/
//     listener/bind/listen-addr/serve-addr har context
//     me (lab rerun upar).
//  5. Host-value widening round-2: redirect-to/
//     redirects-to/forward-to/proxy-to/via/gateway/
//     relay/jump-host/bastion/pivot/tunnel/backup-
//     host/extra-host/additional-host/include-host/
//     egress/host-range bare value reserve bahar
//     (lab extra-host upar). Wahi host value honest
//     hai. --proxy/--socks5/--tor/DNS-resolver/
//     interface NEXT35 named baki/honest waisa hi.
//  6. Header host widening: X-Forwarded-Host/X-Host/
//     X-Original-Host/Forwarded host=/cookie Domain=
//     reserve bahar (lab XFH upar). Wahi host honest.
//  7. Env round-4: HTTP_PROXY/HTTPS_PROXY/ALL_PROXY
//     (chhota roop bhi) value host reserve bahar (lab
//     http_proxy upar; wahi host honest), PYTHONHOME/
//     OPENSSL_MODULES/SHELL/COMSPEC code-load. Value
//     position exempt hai. SSL_CERT_DIR/CA-bundle
//     trust-store named honest hai.
//  8. Negation round-2: disable-delay-limit/skip-
//     rate-limit/without-rate-limit/rate-limit-off/
//     turbo-mode/aggressive-mode/max-aggression.
//  9. List-file round: targets-file/input-list/file-
//     list/batch-file/bulk/bulk-file/mass/from-stdin/
//     stream-input har context me (list ke host argv-
//     bahar). Generic --file/-l/--stdin/--pipe NEXT35
//     named baki/honest waisa hi.
// 10. Count round-2 (sirf count context): max-depth/
//     depth-limit/crawl-depth/link-depth/max-children/
//     children-limit/fanout-limit/max-results/result-
//     count/hit-limit/max-hits/top/top-n/first/batch-
//     size/chunk-size/page-size/window/window-size/
//     bucket-size/queue-length/buffer/buffer-size/
//     max-queue/prefetch/lookahead/expand-depth/
//     *-count multiplier/permutations/max-
//     combinations/cartesian/cross-product/all-ports/
//     full-ports/port-range/cidr/subnet/range/ip-
//     range. Rate/pacing pin ho to honest hai.
// 11. Inet-aton IP roop: positional/URL-host/stdin
//     decimal (2130706433), hex (0x7f000001), octal
//     (017700000001) single-number host derivation
//     host hisaab se bahar tha (lab decimal/hex upar;
//     octal parser-semantics par hai).
// 12. Stdin round-2: CR-only/VT/FF separator, NUL
//     separator, JSON list/object line, markdown/
//     angle/quoted/paren host, wildcard *.host,
//     user@host, CIDR line, BOM/ZWSP-prefix host
//     reserve bahar derive hoti thi (lab CR/JSON
//     upar, baaki derivation+parser-semantics).
//     Wordlist stdin exempt hai, wahi reserved host
//     har roop me honest hai.
// 13. Colon flag roop: --workflow:/path,
//     --plugin:/path, --config:/path, --endpoint:
//     https://other derive hote the (Windows/.NET
//     parser semantics, lab daava nahi). Body
//     NEXT36/NEXT35 trap list me ho tabhi;
//     --output:/path honest, slash roop /config:
//     NEXT34 positive named honest waisa hi.
// 14. Abbrev round-7: naye NEXT36 body ka proper-
//     prefix har lambai par (--scenar/--reru/--per-
//     hou aadi). Seeded exact exemption census se:
//     rate-limit/target/batch/session/scope/file/
//     input/list/max/report/seed/path (naye body ka
//     prefix hain, seeded argv waisa hi). Dot/plus
//     roop naye body par bhi (+scenario,
//     --global.scenario).
//
// Census-safe: candidate token census is lane me (443
// flow, argv0 135 distinct, flag 273 distinct): naye
// exact token seeded argv me 0, wrapper argv0 0,
// colon token 0 -- discovery census test dobara
// PASS proof hai. Gate/approve/manual/scope untouched,
// unlock 0, tightening census par 0. Honest derive
// named: -rl=100 duplicate max rate=5 over-reserve,
// userinfo URL dono host reserve, spaced proxy/doh/
// mirror URL value counted hai.

import (
	"regexp"
	"strconv"
	"strings"
)

// next36AlwaysBodies: har context me trap body.
var next36AlwaysBodies = []string{
	// Request-definition file + code-load round-7.
	"scenario", "scenarios", "playbook", "recipe",
	"pipeline", "pipelines", "chain", "chains",
	"sequence", "steps", "flow", "flows", "job-file",
	"task-file", "manifest", "spec", "spec-file",
	"openapi", "swagger", "postman", "collection",
	"har", "har-file", "request-file", "raw-request",
	"burp-file", "macro", "macros", "template-engine",
	"renderer", "formatter", "output-plugin",
	"input-plugin", "transport", "dialer",
	"resolver-script", "auth-script", "login-script",
	// Rate synonym round-7.
	"per-hour", "requests-per-hour", "min-gap",
	"send-interval", "request-spacing", "pace",
	"pacing", "velocity", "max-bandwidth",
	"new-connections", "max-conn",
	// Daemon round-4.
	"every-seconds", "repeat-interval", "rerun",
	"re-run", "forever-retry", "keep-running",
	"stay-alive", "persistent", "long-running",
	"background-mode", "daemonize", "detached",
	"watch-mode", "live", "stream", "streaming",
	"tail", "follow-mode", "subscribe",
	"subscription", "webhook-server",
	"callback-server", "listener", "bind",
	"listen-addr", "serve-addr",
	// Negation round-2.
	"disable-delay-limit", "skip-rate-limit",
	"without-rate-limit", "rate-limit-off",
	"turbo-mode", "aggressive-mode", "max-aggression",
	// List-file round.
	"targets-file", "input-list", "file-list",
	"batch-file", "bulk", "bulk-file", "mass",
	"from-stdin", "stream-input",
}

// next36ParBodies: parallelism round-7, sirf bina
// rate-pin context me (pacing/count burst jhootha).
var next36ParBodies = []string{
	"simultaneous-requests", "max-parallel-requests",
	"width", "max-width", "degree-of-parallelism",
}

// next36CountBodies: sirf count context me.
var next36CountBodies = []string{
	"max-depth", "depth-limit", "crawl-depth",
	"link-depth", "max-children", "children-limit",
	"fanout-limit", "max-results", "result-count",
	"hit-limit", "max-hits", "top", "top-n", "first",
	"batch-size", "chunk-size", "page-size", "window",
	"window-size", "bucket-size", "queue-length",
	"buffer", "buffer-size", "max-queue", "prefetch",
	"lookahead", "expand-depth", "mutation-count",
	"variant-count", "seed-count", "word-count",
	"combo-count", "combination-count", "permutations",
	"max-combinations", "cartesian", "cross-product",
	"all-ports", "full-ports", "port-range", "cidr",
	"subnet", "range", "ip-range",
}

// next36HostValueBodies: value host reserve set ke
// andar hona chahiye, warna trap (value-aware).
var next36HostValueBodies = []string{
	"redirect-to", "redirects-to", "forward-to",
	"proxy-to", "via", "gateway", "relay", "jump-host",
	"bastion", "pivot", "tunnel", "backup-host",
	"extra-host", "additional-host", "include-host",
	"egress", "host-range",
}

var next36WrapperArgv0 = map[string]bool{
	"java": true, "ruby": true, "perl": true,
	"powershell": true, "pwsh": true, "cmd": true,
	"setpriv": true,
	// Baaki wrapper candidate pehle se refuse hain
	// named -- yahan nahi.
}

// next36SeededExemptBodies: seeded exact body jo naye
// trap body ka proper prefix hai (census proof header).
var next36SeededExemptBodies = map[string]bool{
	"rate-limit": true, "target": true, "batch": true,
	"session": true, "scope": true, "file": true,
	"input": true, "list": true, "seed": true,
	"path": true, "host": true, "output": true,
	"out": true, "proxy": true, "skip": true,
	"repeat": true, "repea": true, "format": true,
	"depth": true, "url": true, "crawl": true,
	"template": true, "subs": true, "sub": true, "pi": true,
	"su": true,
}

var (
	next36XFHostRe = regexp.MustCompile(
		`(?i)^x-(?:forwarded-|original-)?host\s*:\s*(\S+)`)
	next36ForwardedRe = regexp.MustCompile(
		`(?i)^forwarded\s*:.*host=([^;,\s]+)`)
	next36CookieDomainRe = regexp.MustCompile(
		`(?i)domain=([^;,\s]+)`)
	next36HostScanRe = regexp.MustCompile(
		`[a-z0-9][a-z0-9_-]*(?:\.[a-z0-9][a-z0-9_-]*)+`)
)

// next36AtonHost reports inet_aton single-number host
// roop (decimal/hex/octal, value <= 2^32-1).
func next36AtonHost(s string) bool {
	s = strings.TrimSpace(strings.ToLower(s))
	if s == "" {
		return false
	}
	var n uint64
	var err error
	switch {
	case strings.HasPrefix(s, "0x"):
		n, err = strconv.ParseUint(s[2:], 16, 64)
	case len(s) > 1 && s[0] == '0':
		n, err = strconv.ParseUint(s, 8, 64)
	default:
		// Decimal roop: kam se kam 5 ank (port/count
		// number host nahi banta) aur sirf ank.
		if len(s) < 5 {
			return false
		}
		n, err = strconv.ParseUint(s, 10, 64)
	}
	return err == nil && n > 0 && n <= 0xffffffff
}

// next36EnvTrap reports env round-4 (value position
// exempt, NEXT35 hisaab).
func next36EnvTrap(argv []string, reserved map[string]bool) bool {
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
		case "PYTHONHOME", "OPENSSL_MODULES", "SHELL",
			"COMSPEC":
			return true
		}
		switch strings.ToUpper(name) {
		case "HTTP_PROXY", "HTTPS_PROXY", "ALL_PROXY":
			v := tok[len(name)+1:]
			// Loopback proxy operator ka apna hai,
			// NEXT19 positive named benign hai.
			h := next35PartHost(v)
			if h == "127.0.0.1" || h == "localhost" ||
				h == "::1" {
				continue
			}
			if next35ValueHostTrap(v, reserved) {
				return true
			}
		}
	}
	return false
}

// next36PositionalTrap reports inet_aton positional /
// URL-host roop jo host hisaab se bahar tha.
func next36PositionalTrap(argv []string) bool {
	for i, tok := range argv {
		if i == 0 {
			continue
		}
		if strings.Contains(tok, "://") {
			rest := tok[strings.Index(tok, "://")+3:]
			host := rest
			if j := strings.IndexAny(host, "/:?#@"); j >= 0 {
				// userinfo ho to aakhiri @ ke baad wala.
				if k := strings.LastIndex(rest, "@"); k >= 0 {
					host = rest[k+1:]
					if j2 := strings.IndexAny(
						host, "/:?#"); j2 >= 0 {
						host = host[:j2]
					}
				} else {
					host = host[:j]
				}
			}
			if next36AtonHost(host) {
				return true
			}
			continue
		}
		if strings.HasPrefix(tok, "-") ||
			strings.Contains(tok, "=") {
			continue
		}
		if i > 0 && strings.HasPrefix(argv[i-1], "-") &&
			argv[i-1] != "--" {
			continue // flag value hai, positional nahi
		}
		if next36AtonHost(tok) {
			return true
		}
	}
	return false
}

// next36ColonTrap reports colon flag roop jiska
// body trap list me hai.
func next36ColonTrap(tok string, countContext bool) bool {
	body := ""
	if strings.HasPrefix(tok, "--") || strings.HasPrefix(tok, "-") {
		rest := strings.TrimLeft(tok, "-")
		j := strings.Index(rest, ":")
		if j <= 0 {
			return false
		}
		body = rest[:j]
	} else {
		return false
	}
	body = strings.ReplaceAll(
		strings.ToLower(body), "_", "-")
	if next31ExactIn(body, next36AlwaysBodies) ||
		next31ExactIn(body, next36HostValueBodies) ||
		next31ExactIn(body, next35AlwaysBodies) ||
		next31ExactIn(body, next35HostValueBodies) ||
		next31ExactIn(body, next34CodeLoadBodies) ||
		body == "config" || body == "plugin" ||
		body == "endpoint" || body == "url" {
		return true
	}
	if countContext &&
		next31ExactIn(body, next36CountBodies) {
		return true
	}
	return false
}

// next36BodyTrap reports exact trap body dot/plus
// roop ke liye bhi.
func next36BodyTrap(body string, countContext, parContext bool) bool {
	for _, seg := range strings.Split(body, "-") {
		if next31ExactIn(seg, next36AlwaysBodies) {
			return true
		}
		if parContext &&
			next31ExactIn(seg, next36ParBodies) {
			return true
		}
		if countContext &&
			next31ExactIn(seg, next36CountBodies) {
			return true
		}
	}
	if next31ExactIn(body, next36AlwaysBodies) {
		return true
	}
	if parContext && next31ExactIn(body, next36ParBodies) {
		return true
	}
	if countContext &&
		next31ExactIn(body, next36CountBodies) {
		return true
	}
	return false
}

// next36AbbrevTrap reports abbrev round-7.
func next36AbbrevTrap(tok, body string, countContext bool) bool {
	if next34SeededExemptBodies[body] ||
		next35SeededExemptBodies[body] ||
		next36SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	lists := [][]string{
		next36AlwaysBodies, next36HostValueBodies,
	}
	if countContext {
		lists = append(lists, next36CountBodies)
	}
	for _, list := range lists {
		if _, ok := next32PrefixOf(body, list); ok {
			return true
		}
	}
	return false
}

// argvNext36Trap is the combined NEXT36 guard for the
// three derivation/rewrite choke points.
func argvNext36Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next36WrapperArgv0[tool] {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	parContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next36EnvTrap(argv, reserved) {
		return true
	}
	if next36PositionalTrap(argv) {
		return true
	}
	for _, tok := range argv {
		if next36ColonTrap(tok, countContext) {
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
			if next36BodyTrap(body, countContext,
				parContext) {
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
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		// Header host widening round-2.
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			for _, re := range []*regexp.Regexp{
				next36XFHostRe, next36ForwardedRe,
			} {
				if m := re.FindStringSubmatch(v); m != nil {
					h := next35NormHost(
						strings.Split(m[1], ":")[0])
					if next35HostLike(h) &&
						!reserved[h] {
						return true
					}
				}
			}
			continue
		}
		if body == "cookie" || body == "cookies" {
			if m := next36CookieDomainRe.
				FindStringSubmatch(v); m != nil {
				h := next35NormHost(
					strings.TrimPrefix(m[1], "."))
				if next35HostLike(h) && !reserved[h] {
					return true
				}
			}
			continue
		}
		// Host-value bodies value-aware.
		if next31ExactIn(body, next36HostValueBodies) {
			if next35ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next36BodyTrap(dotBody, countContext,
				parContext) {
				return true
			}
			continue
		}
		if strings.HasSuffix(body, "-per-hour") {
			return true
		}
		if next31ExactIn(body, next36AlwaysBodies) {
			return true
		}
		if parContext &&
			next31ExactIn(body, next36ParBodies) {
			return true
		}
		if countContext &&
			next31ExactIn(body, next36CountBodies) {
			return true
		}
		if next36AbbrevTrap(tok, body, countContext) {
			return true
		}
	}
	return false
}

// stdinNext36Trap reports stdin round-2 host widening.
// Sirf BudgetFromArgv choke point par hai.
func stdinNext36Trap(argv []string, stdin string) bool {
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
	// Derivation jo stdin host gin-ti hai woh counted
	// hai (pehli 1000 line, URL/bare host roop).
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
	// Naya roop: separator/JSON/markdown/quote/wildcard/
	// userinfo/CIDR/BOM/ZWSP/aton line me host scan.
	special := strings.ContainsAny(stdin, "\r\x00\x0b\x0c") &&
		!strings.Contains(stdin, "\r\n")
	for _, line := range lines {
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		isSpecial := special ||
			strings.HasPrefix(trim, "[") ||
			strings.HasPrefix(trim, "{") ||
			strings.HasPrefix(trim, "\"") ||
			strings.HasPrefix(trim, "'") ||
			strings.HasPrefix(trim, "(") ||
			strings.HasPrefix(trim, "<") ||
			strings.HasPrefix(trim, "*.") ||
			strings.HasPrefix(trim, "\ufeff") ||
			strings.HasPrefix(trim, "\u200b") ||
			strings.Contains(trim, "](") ||
			strings.Contains(trim, "@") &&
				!strings.Contains(trim, "://") ||
			next36AtonHost(trim)
		if !isSpecial {
			// CIDR line: host/ank roop.
			if j := strings.Index(trim, "/"); j > 0 {
				if _, err := strconv.Atoi(
					trim[j+1:]); err == nil &&
					next35HostLike(
						next35NormHost(trim[:j])) {
					isSpecial = true
				}
			}
		}
		if !isSpecial {
			continue
		}
		if next36AtonHost(trim) {
			return true
		}
		for _, cand := range next36HostScanRe.
			FindAllString(strings.ToLower(trim), -1) {
			h := next35NormHost(
				strings.ReplaceAll(cand, "_", "-"))
			// File-naam roop host nahi hai.
			isFile := false
			for _, ext := range []string{
				".py", ".txt", ".json", ".yaml",
				".yml", ".xml", ".csv", ".log",
				".out", ".html", ".js", ".sh",
				".md", ".har",
			} {
				if strings.HasSuffix(h, ext) {
					isFile = true
				}
			}
			if isFile {
				continue
			}
			if next35HostLike(h) && !counted[h] {
				return true
			}
		}
	}
	return false
}
