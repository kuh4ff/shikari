package core

// NEXT35 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 40/443 waisa hi (21 tool, census argv is lane
// me extraction se ek-ek dobara: cewl -d 2 spider-graph,
// clairvoyance --concurrent-requests 1 wordlist-count,
// cloud_enum -t 1 keyword third-party x2, cloudlist
// provider-API host argv-bahar, crlfuzz -l list -c 2 x2,
// dnsrecon std,axfr/srv/zonewalk --threads 1 x3,
// joomscan -u default/component x4, jwt_tool -r request-
// file, kxss stdin param-burst x3, lbd hardcoded x3,
// nextr4y scan asset-count x2, nosqli scan x3, s3enum
// wordlist+suffixlist third-party, s3scanner bucket-file
// x2, shortscan --concurrency 2 x3, smuggler -x config-
// mutation, sslyze/testssl full shape x2+x2, titus
// --validate third-party, trufflehog filesystem
// --concurrency=1 file-count, urlcrazy -n bina -r). Koi
// naya asal bounded argv/rate/delay proof nahi mila,
// number fake cover se nahi giraya, payable 0 alag,
// confirmed real 0, muse.ai NOT PROBED.
//
// Naya trap parivar band hua (probe is lane me, temp test
// copy par phir hataya: 274+50 shape, derive hone wale
// neeche; lab counting sirf 127.0.0.1/localhost is lane
// me: curl -H 'Host: other' par server ko Host other
// mila, argparse --endpoint=http://127.0.0.1:port/eq req
// land jabki derivation hosts sirf lab, xargs ke peeche
// curl req land, watch -n1 par 3 req land, curl -L
// --location-trusted --proto-redir par /redir + /other
// dono req, stdin saari line padhne wala lab tool 3 lab
// + 1 localhost req land jabki derivation stdin 1000
// line par kaat-ti hai, Node WHATWG URL http:\\host\path
// ko http://host/path normalize karta hai; curl backslash
// URL rc=3 reject karta hai aur VM resolver localhost.
// trailing-dot/underscore/IPv6 lab proof nahi de paya --
// woh teen derivation+parser-semantics proof par hain,
// lab daava nahi):
//
//  1. Wrapper argv0 round-3: xargs/parallel/watch/
//     systemd-run/nsenter/unshare/bwrap/firejail/
//     proxychains/proxychains4/chroot/runuser/wine/mono/
//     dotnet/bun/deno ke peeche asal tool + invented pin
//     derive hota tha (lab xargs/watch upar).
//     gosu/tini/docker/ssh/make/npm aadi pehle se refuse
//     hain named. Seeded census argv0 me ye 0.
//  2. Eq-URL host miss: --endpoint=https://other /
//     --url=https://other / --webhook=https://other
//     derivation hosts me aata hi nahi tha (addURL poora
//     token parse karta hai, host-value trap URL value
//     ko counted maan-ti thi -- spaced roop counted hai,
//     eq roop nahi tha; lab argparse upar). Host-flag eq
//     roop (--target=/--host=/-d=) derivation gin-ti hai,
//     honest hai. Assignment roop FOO_URL=/ENDPOINT=
//     https://other bhi waisa hi miss tha.
//  3. Host-form round: positional/host-value trailing-
//     dot (other.example.test.) aur underscore host
//     (other_host.example.test) hostnameRe se bach
//     jaate the; IPv6 URL/positional/host-value
//     (https://[::1]/, [::1]) lease host gate me
//     reserve hi nahi hota tha, lab host ke saath
//     derive ho jaata tha. Backslash URL roop
//     (scheme:\\host\path, \\host UNC) derivation host
//     hisaab se bahar tha (Node lab upar).
//  4. Vhost/host-header: -H 'Host: other' /
//     --header=Host:other / --vhost/--upstream/--sni/
//     --servername/--origin bare value reserve set ke
//     bahar derive hota tha (lab Host header upar).
//     Wahi host value honest hai (seeded openssl
//     -servername lab.example.test census waisa hi).
//  5. Endpoint-value widening: --webhook/--callback-
//     url/--alert-url/--notify-url/--report-to/
//     --upload-to/--interactsh-url bare host value
//     reserve bahar; --oast/--interactsh/--collaborator/
//     --dnslog/--canary boolean third-party interaction
//     host argv-bahar kholta hai. Spaced URL value
//     reserve hoti hai honest hai, -no-interactsh ulta
//     hai honest hai.
//  6. Redirect round-2: --redirect/--redirect-limit/
//     --follow/--location-trusted/--proto-redir har
//     context me (lab location-trusted upar). Seeded
//     curl --max-redirs bina -L hai, exempt named hai
//     (-L/bundle pehle se refuse hai).
//  7. Workflow/request-definition: --workflow/
//     --workflows har context me (file ke andar ke
//     request/host argv-bahar hain); count context me
//     --rule/--rules/--matcher/--extractor/--breadth/
//     --branching/--max-links/--link-limit/--spider-
//     depth aur parallelism --threads/--concurrency/
//     --workers/--worker value>1 (nominal count par
//     burst, rate=1 reservation jhoothi). Rate/pacing
//     pin ho to cap/delay har request par honest hai.
//  8. Daemon round-3: --heartbeat/--refresh har
//     context me. --keepalive connection-reuse hai,
//     lease count/host nahi, named honest hai.
//  9. Env round-3: JDK_JAVA_OPTIONS, *_OPTS suffix
//     (JAVA_OPTS/MAVEN_OPTS/GRADLE_OPTS/SBT_OPTS/
//     CATALINA_OPTS aadi javaagent/opts injection),
//     GIT_SSH_COMMAND/SSH_ASKPASS/GIT_ASKPASS/EDITOR/
//     VISUAL/PAGER/BROWSER/LESSOPEN code-load,
//     OPENSSL_ENGINES, RES_OPTIONS/HOSTALIASES/
//     LOCALDOMAIN resolver-search widening. Value
//     position exempt hai. SSLKEYLOGFILE/GLIBC_TUNABLES/
//     PYTHONINSPECT named honest hain.
// 10. Stdin round: 1000 line ke baad ki host line
//     derivation chup-chaap kaat deti thi (lab upar
//     saari line req land), comma/semicolon/pipe/
//     space/tab host-list line, scheme-relative
//     //other/path, IPv6 aur underscore host stdin line
//     reserve bahar derive hoti thi. Wordlist stdin
//     (shuffledns brute/dnsrecon brt) exempt hai,
//     single host/URL line counted hai honest hai,
//     beyond-cap wahi reserved host honest hai.
// 11. Abbrev round-6: naye NEXT35 body ka proper-
//     prefix har lambai par (--workfl/--redire/--heartb/
//     --webho aadi argparse/Perl roop). Seeded exact
//     exemption: --report (report-to ka prefix) aur
//     --max (max-links ka prefix) census se, baaki
//     NEXT34 seeded set waisa hi. Dot/plus roop naye
//     body par bhi (+workflow, --global.workflow).
//
// Census-safe: candidate token census is lane me (443
// flow argv extraction, 273 distinct flag token, argv0
// 135 distinct): naye token seeded argv me sirf
// --max-redirs x3 (exempt upar) aur -servername x3
// same-host value roop me hain, wrapper argv0 0,
// backslash token 0, Host: token 0 -- discovery census
// test dobara PASS proof hai. Gate/approve/manual/
// scope untouched, unlock 0, tightening census par 0.

import (
	"net"
	"net/url"
	"regexp"
	"strings"
)

// next35AlwaysBodies: har context me trap body.
var next35AlwaysBodies = []string{
	"workflow", "workflows", "redirect",
	"redirect-limit", "follow", "location-trusted",
	"proto-redir", "heartbeat", "refresh", "oast",
	"interactsh", "collaborator", "dnslog", "canary",
}

// next35CountBodies: sirf count context me.
var next35CountBodies = []string{
	"rule", "rules", "matcher", "extractor", "breadth",
	"branching", "max-links", "link-limit",
	"spider-depth",
}

// next35CountParBodies: count context parallelism,
// value>1 par hi trap (value 1 nominal ke andar hai).
var next35CountParBodies = []string{
	"threads", "concurrency", "workers", "worker",
}

// next35HostValueBodies: value host reserve set ke
// andar hona chahiye, warna trap (value-aware).
var next35HostValueBodies = []string{
	"vhost", "upstream", "sni", "servername",
	"server-name", "origin", "backend", "webhook",
	"callback-url", "alert-url", "notify-url",
	"report-to", "upload-to", "interactsh-url",
}

var next35WrapperArgv0 = map[string]bool{
	"xargs": true, "parallel": true, "watch": true,
	"systemd-run": true, "nsenter": true,
	"unshare": true, "bwrap": true, "firejail": true,
	"proxychains": true, "proxychains4": true,
	"chroot": true, "runuser": true, "wine": true,
	"mono": true, "dotnet": true, "bun": true,
	"deno": true,
	// gosu/tini/docker/ssh/make/npm/torsocks/strace
	// aadi pehle se refuse hain named -- yahan nahi.
}

// next35SeededExemptBodies: seeded exact body jo naye
// trap body ka proper prefix hai (census proof header).
var next35SeededExemptBodies = map[string]bool{
	"report": true, "max": true,
}

var next35HostHeaderRe = regexp.MustCompile(`(?i)^host\s*:\s*(\S+)`)

// next35NormHost normalizes a host candidate for
// reserve comparison (trailing dot kata hua).
func next35NormHost(h string) string {
	return strings.TrimSuffix(strings.ToLower(
		strings.TrimSpace(h)), ".")
}

// next35ReservedHosts: derivation asal me jo host
// gin-ti hai wahi set -- eq-URL flag/assignment token
// derivation host hisaab me aata hi nahi (family 2),
// woh reserve set ko pollute nahi karega.
func next35ReservedHosts(argv []string) map[string]bool {
	reserved := map[string]bool{}
	for i, tok := range argv {
		if strings.Contains(tok, "://") {
			eq := strings.Index(tok, "=")
			if eq < 0 || eq > strings.Index(tok, "://") {
				if u, err := url.Parse(tok); err == nil {
					reserved[next35NormHost(
						u.Hostname())] = true
				}
			}
		}
		name, val := tok, ""
		if eq := strings.Index(tok, "="); eq > 0 {
			name, val = tok[:eq], tok[eq+1:]
		}
		if hostFlagNames[name] {
			if val == "" && i+1 < len(argv) {
				val = argv[i+1]
			}
			if strings.Contains(val, "://") {
				if u, err := url.Parse(val); err == nil {
					reserved[next35NormHost(
						u.Hostname())] = true
				}
			} else {
				for _, h := range strings.Split(val, ",") {
					reserved[next35NormHost(
						next34HostPart(h))] = true
				}
			}
		}
	}
	// Derivation ke baaki host source bhi reserve me
	// hain: openssl -connect value, nmap aakhiri arg,
	// sslscan/whois/dig/ncat bare host (BudgetFromArgv
	// hisaab) -- same-host value false trap nahi hoga
	// (seeded openssl -servername lab census proof).
	tool := ""
	if len(argv) > 0 {
		tool = ToolNameFromArgv0(argv[0])
	}
	for i, tok := range argv {
		if tok == "-connect" && i+1 < len(argv) {
			reserved[next35NormHost(
				next34HostPart(argv[i+1]))] = true
		}
	}
	if tool == "nmap" && len(argv) > 1 {
		reserved[next35NormHost(next34HostPart(
			argv[len(argv)-1]))] = true
	}
	switch tool {
	case "sslscan", "whois", "dig", "ncat":
		for _, tok := range argv[1:] {
			if !strings.HasPrefix(tok, "-") &&
				!strings.HasPrefix(tok, "+") &&
				!strings.HasPrefix(tok, "@") {
				reserved[next35NormHost(
					next34HostPart(tok))] = true
			}
		}
	}
	delete(reserved, "")
	return reserved
}

// next35HostLike reports whether a normalized candidate
// is host-shaped (trailing-dot/underscore roop samet).
func next35HostLike(h string) bool {
	if h == "" {
		return false
	}
	if ip := net.ParseIP(strings.Trim(h, "[]")); ip != nil {
		return true
	}
	return hostnameRe.MatchString(
		strings.ReplaceAll(h, "_", "-"))
}

// next35PartHost extracts host from a value part
// (URL/scheme-relative/bare, userinfo/port/path kata).
func next35PartHost(part string) string {
	part = strings.TrimSpace(part)
	if strings.Contains(part, "://") {
		if u, err := url.Parse(part); err == nil {
			return next35NormHost(u.Hostname())
		}
		return ""
	}
	if ip := net.ParseIP(part); ip != nil {
		return next35NormHost(part)
	}
	if strings.HasPrefix(part, "[") {
		if j := strings.Index(part, "]"); j > 0 {
			return next35NormHost(part[1:j])
		}
	}
	part = strings.TrimPrefix(part, "//")
	return next35NormHost(next34HostPart(part))
}

// next35ValueHostTrap reports flag/assignment value
// host jo reserve set me nahi hai.
func next35ValueHostTrap(v string, reserved map[string]bool) bool {
	if v == "" {
		return false
	}
	for _, part := range strings.FieldsFunc(v, func(r rune) bool {
		return r == ',' || r == ';' || r == '|'
	}) {
		h := next35PartHost(part)
		if next35HostLike(h) && !reserved[h] {
			return true
		}
	}
	return false
}

// next35EnvTrap reports env round-3 + assignment-URL
// widening (value position exempt, NEXT34 hisaab).
func next35EnvTrap(argv []string, reserved map[string]bool) bool {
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
		case "JDK_JAVA_OPTIONS", "GIT_SSH_COMMAND",
			"SSH_ASKPASS", "GIT_ASKPASS", "EDITOR",
			"VISUAL", "PAGER", "BROWSER", "LESSOPEN",
			"OPENSSL_ENGINES", "RES_OPTIONS",
			"HOSTALIASES", "LOCALDOMAIN":
			return true
		}
		if strings.HasSuffix(name, "_OPTS") {
			return true
		}
		upper := strings.ToUpper(name)
		for _, kw := range []string{
			"URL", "HOST", "ENDPOINT", "TARGET",
			"WEBHOOK", "CALLBACK", "OAST",
			"COLLABORATOR", "DNSLOG",
		} {
			if strings.Contains(upper, kw) {
				v := tok[len(name)+1:]
				if next35ValueHostTrap(v, reserved) {
					return true
				}
			}
		}
	}
	return false
}

// next35PositionalHostTrap reports positional host-form
// round (trailing-dot/underscore/IPv6/backslash).
func next35PositionalHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i == 0 {
			continue
		}
		// Backslash URL / UNC roop har position me.
		if strings.Contains(tok, `:\\`) ||
			strings.Contains(tok, `:/\`) ||
			strings.HasPrefix(tok, `\\`) {
			return true
		}
		// IPv6 URL host lease gate me reserve nahi hota.
		if strings.Contains(tok, "://[") {
			return true
		}
		if len(reserved) == 0 ||
			strings.HasPrefix(tok, "-") ||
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
			h := next35PartHost(part)
			// Sirf naya host-form yahan hai; plain
			// bare host NEXT34 hisaab ka hai.
			plain := next34HostPart(part)
			if next35HostLike(h) && !reserved[h] &&
				(h != plain ||
					strings.Contains(part, "_") ||
					strings.Contains(part, "[")) {
				return true
			}
		}
	}
	return false
}

// next35BodyTrap reports exact trap body dot/plus
// roop ke liye bhi.
func next35BodyTrap(body string, countContext bool) bool {
	// Dot/plus segment roop: --global.workflow segment
	// workflow hai.
	for _, seg := range strings.Split(body, "-") {
		if next31ExactIn(seg, next35AlwaysBodies) {
			return true
		}
		if countContext &&
			(next31ExactIn(seg, next35CountBodies) ||
				next31ExactIn(seg, next35CountParBodies)) {
			return true
		}
	}
	if next31ExactIn(body, next35AlwaysBodies) {
		return true
	}
	if countContext &&
		(next31ExactIn(body, next35CountBodies) ||
			next31ExactIn(body, next35CountParBodies)) {
		return true
	}
	return false
}

// next35AbbrevTrap reports abbrev round-6: naye body
// ka proper-prefix har lambai par.
func next35AbbrevTrap(tok, body string, countContext bool) bool {
	if next34SeededExemptBodies[body] ||
		next35SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false // single-dash 1-akshar short flag
	}
	lists := [][]string{
		next35AlwaysBodies, next35HostValueBodies,
	}
	if countContext {
		lists = append(lists, next35CountBodies)
	}
	for _, list := range lists {
		if _, ok := next32PrefixOf(body, list); ok {
			return true
		}
	}
	return false
}

// argvNext35Trap is the combined NEXT35 guard for the
// three derivation/rewrite choke points.
func argvNext35Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next35WrapperArgv0[tool] {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	reserved := next35ReservedHosts(argv)
	if next35EnvTrap(argv, reserved) {
		return true
	}
	if next35PositionalHostTrap(argv, reserved) {
		return true
	}
	for _, tok := range argv {
		if strings.HasPrefix(tok, "+") && len(tok) > 1 {
			body := tok[1:]
			for _, sep := range []string{"=", ":"} {
				if j := strings.Index(body, sep); j >= 0 {
					body = body[:j]
				}
			}
			body = strings.ReplaceAll(
				strings.ToLower(body), "_", "-")
			if next35BodyTrap(body, countContext) {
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
		// Count parallelism synonym-exempt naam par bhi
		// hai (--threads exempt list me hai, count
		// context me burst phir bhi jhootha hai).
		if countContext &&
			next31ExactIn(body, next35CountParBodies) {
			if n, ok := next29CountValue(
				argv, i, flagVal); !ok || n > 1 {
				return true
			}
		}
		if next18ExactRead[name] ||
			next19SynonymExempt[name] {
			continue
		}
		if name == "--wait" && tool == "whatweb" {
			continue
		}
		if body == "follow" && tool == "whatweb" {
			// whatweb --follow seeded pacing shape hai
			// (NEXT30 positive control), generic follow
			// redirect trap waisa hi hai.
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
		// Host header vhost widening.
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if m := next35HostHeaderRe.FindStringSubmatch(v); m != nil {
				h := next35NormHost(
					strings.Split(m[1], ":")[0])
				if next35HostLike(h) && !reserved[h] {
					return true
				}
			}
			continue
		}
		// Eq-URL host miss: value exact URL/scheme-
		// relative hai aur flag host-flag nahi hai
		// (host-flag eq derivation gin-ti hai).
		if flagVal != "" && !hostFlagNames[name] &&
			(strings.Contains(flagVal, "://") ||
				strings.HasPrefix(flagVal, "//")) {
			if next35ValueHostTrap(flagVal, reserved) {
				return true
			}
		}
		// Host-value bodies value-aware (NEXT33 host
		// bodies par trailing-dot/underscore roop bhi).
		if next31ExactIn(body, next35HostValueBodies) ||
			next31ExactIn(body, next33HostBodies) ||
			body == "endpoints" {
			if next35ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next35BodyTrap(dotBody, countContext) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next35AlwaysBodies) {
			return true
		}
		if countContext &&
			next31ExactIn(body, next35CountBodies) {
			return true
		}
		if countContext &&
			next31ExactIn(body, next35CountParBodies) {
			if n, ok := next29CountValue(
				argv, i, flagVal); !ok || n > 1 {
				return true
			}
			continue
		}
		if next35AbbrevTrap(tok, body, countContext) {
			return true
		}
	}
	return false
}

// stdinNext35Trap reports stdin host widening jo
// derivation stdin hisaab se bach jaata tha. Sirf
// BudgetFromArgv choke point par hai (stdin wahi hai).
func stdinNext35Trap(argv []string, stdin string) bool {
	if stdin == "" || len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	// Wordlist stdin label hain, host nahi (BudgetFromArgv
	// hisaab mirror).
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
	lines := strings.Split(stdin, "\n")
	for idx, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.FieldsFunc(line, func(r rune) bool {
			return r == ',' || r == ';' || r == '|' ||
				r == ' ' || r == '\t'
		})
		// Derivation pehli 1000 line hi padhti hai;
		// uske baad ki host line reserve bahar hai.
		beyondCap := idx >= 1000
		if len(parts) <= 1 && !beyondCap {
			// Single line counted hai, sirf naya
			// host-form (scheme-relative/IPv6/
			// underscore) miss hota tha.
			h := next35PartHost(line)
			if next35HostLike(h) && !reserved[h] &&
				(strings.HasPrefix(line, "//") ||
					strings.Contains(line, "[") ||
					strings.Contains(line, "_") ||
					net.ParseIP(h) != nil &&
						strings.Contains(h, ":")) {
				return true
			}
			continue
		}
		// List line: derivation URL line par sirf pehla
		// host gin-ti hai, bare list par koi nahi.
		counted := map[string]bool{}
		for h := range reserved {
			counted[h] = true
		}
		if !beyondCap && len(parts) > 0 &&
			strings.Contains(parts[0], "://") {
			counted[next35PartHost(parts[0])] = true
		}
		for _, part := range parts {
			h := next35PartHost(part)
			if next35HostLike(h) && !counted[h] {
				return true
			}
		}
	}
	return false
}
