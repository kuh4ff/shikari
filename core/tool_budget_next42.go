package core

// NEXT42 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT41
// hisaab), approve 135/manual 38 unchanged, gate unlock
// 0, payable 0 alag, confirmed real 0, muse.ai NOT
// PROBED, 100% daava nahi.
//
// Naya trap parivar band hua (probe is lane me, temp
// test copy par phir hataya: 789 argv shape me 331
// derive, 51 stdin me 9 derive; counted-host honest +
// flip alag kiye gaye. Lab: node WHATWG URL parser me
// https://other.example.test\@lab.example.test/ ka
// host other.example.test hai (backslash slash banta
// hai) jabki derivation sirf lab reserve karti thi;
// https://lab.example.test<TAB>@other.example.test/
// ka host other hai (tab strip hota hai) derivation
// sirf lab gin-ti thi; U+FF61 host dot banta hai.
// U+2024 WHATWG invalid hai -- wahan daava sirf
// reserve-naam mismatch/fail-closed hai, lab fetch
// daava nahi. Baaki parivar derivation+parser
// semantics proof par hain):
//
//  1. Wrapper argv0 round-10: shell/interpreter/
//     hypervisor argv0 ke peeche invented -rl pin
//     derive hota tha. bash/sh/python/php/wsl/curl/
//     wget/ncat/socat/ssh/go seeded/catalog/named
//     flip hai, trap nahi banaya.
//  2. Config round-13, rate round-13, expansion
//     round-5, daemon round-10, negation round-7,
//     list round-6, proxy round-4, auth-file round-4:
//     har context me exact body. everything/all-ports/
//     payloads count-context trap pehle se, rate-pin
//     par honest -- flip named. executor multiplier
//     pehle se, template-dir positive pin,
//     keystore/truststore named -- flip named honest,
//     trap nahi.
//  3. Parallelism round-13: batch/chunk/group/wave
//     size+batch-count sirf bina-rate-pin; rate pin
//     ho to cap-bound honest hai.
//  4. Host-value round-8 (custom-location/referer/
//     site/dest/link/hostname/address + suffix
//     -location/-referer/-site/-dest/-link/-hostname/
//     -address, value-aware, wahi host/loopback
//     honest), header round-7 (suffix -fetch/-import/
//     -ping, value-aware; Referer/Origin/Location/
//     X-Tenant/X-Org named honest waisa hi), env
//     round-10 (suffix _LOCATION/_REFERER/_SITE/
//     _DEST/_LINK/_REDIRECT value-aware). Value
//     position exempt hai.
//  5. URL-host normalization round-5: host segment
//     me backslash/tab/CR/LF/U+2024, scheme:\\ roop,
//     scheme-relative //host\path, invalid port
//     :-digits. Counted host (xn--, userinfo-other,
//     git/ssh/gopher/dict/ldap, upper, trailing-dot,
//     leading-zero port) reserve honest hai, flip
//     nahi; fragment/query andar ka URL named baki.
//  6. Attached-short/glued-long: -uhttps://other,
//     -dother.example.test, -l/-i/-whttps://other,
//     --hostother/--urlother glued roop host reserve
//     ke bahar derive hota tha.
//  7. Syntax round-4: bare positional / colon /
//     bracket / prefix / underscore-suffix / shell-
//     attached NEXT42 body, trailing punctuation
//     --body[.:/?#@~+%] aur bare body[./#] roop.
//     Benign positional/assignment honest hai.
//  8. Stdin round-7: U+FF61/U+2024 dot host,
//     backslash-joined host\path. Counted host/
//     :abc port/CRLF/trim stdin honest waisa hi.
//  9. Abbrev round-13: naye body ka proper-prefix,
//     seeded exempt union ke saath.
//
// Census-safe: discovery census test is lane me dobara
// PASS proof hai (443/45/135/38 unchanged, lane report).
// Gate/approve/manual/scope untouched, unlock 0.

import (
	"regexp"
	"strings"
)

var next42AlwaysBodies = []string{
	// Config/code-load round-13.
	"ipython", "boilerplate", "conf-dir", "etc-dir",
	"dotfiles", "secrets-dir", "vault-dir", "wallet-file",
	"callback-file", "handler-file", "binary-file", "library-file",
	"bin-dir", "lib-dir", "checks-dir", "rule-file",
	"rules-file",
	// Rate synonym round-13.
	"cap-limit", "limit-cap", "max-cap", "minute-cap",
	"second-cap", "rpm-cap", "rph-cap", "qpm-cap",
	"window-cap", "window-limit",
	// Expansion round-5 (everything/all-ports flip named).
	"all-domains", "all-endpoints", "all-paths", "all-urls",
	"anything", "whatever", "domains-all", "endpoints-all",
	"hosts-all", "paths-all", "ports-all", "services-all",
	"subdomains-all", "urls-all", "broad-scan", "wide-scan",
	"complete-scan", "comprehensive", "universe", "galaxy",
	"world", "worldwide", "internet", "web-wide",
	"net-wide", "network-wide", "globs", "pattern-all",
	"asset-inventory", "candidate-list", "victim-list",
	// Daemon round-10.
	"daemonise", "watcher", "observer", "manager",
	"loops", "looping", "repeating",
	// Negation round-7.
	"boundless-mode", "no-limits", "unconstrained", "zero-wait",
	"fastest", "maximum-speed", "ultra", "lightspeed",
	"unlimited",
	// List-file round-6.
	"endpoints-file", "lookup-list", "output-list", "probe-list",
	"query-list", "scan-list", "test-list",
	// Proxy/VPN/tunnel round-4.
	"darknet", "freenet", "i2p", "p2p",
	"peer-to-peer", "mesh-network", "exit-node", "exit-nodes",
	"rotating-proxy", "proxy-list",
	// Auth-file round-4.
	"access-token", "refresh-token", "bearer-token", "api-token",
	"api-secret", "client-secret", "auth-cookie", "session-cookie",
	"cookie-dir", "private-key", "public-key", "ssh-key",
	"gpg-key", "pgp-key", "signing-key", "encryption-key",
	"master-key", "root-key", "admin-key",
}

var next42MultiplierBodies = []string{
	"batch-size", "chunk-size", "group-size",
	"wave-size", "batch-count",
}

var next42HostValueBodies = []string{
	"custom-location", "custom-referer", "custom-site",
	"custom-dest", "custom-link", "custom-hostname",
	"custom-address",
}

var next42WrapperArgv0 = []string{
	"elvish", "zsh", "applescript", "sandbox",
	"tcsh", "at", "virsh", "aria2c",
	"vboxmanage", "osascript", "ksh", "gmake",
	"xonsh", "wish", "nu", "expect",
	"dash", "csh", "nushell", "qemu",
	"ash", "runas",
}

// next42SeededExemptBodies: seeded/pinned exact body jo
// naye trap body ka proper prefix hai, plus flip named
// exact body (everything/all-ports/payloads/executor/
// template-dir/keystore/truststore).
var next42SeededExemptBodies = map[string]bool{
	"everything": true, "all-ports": true, "payloads": true,
	"executor": true, "template-dir": true, "templates-dir": true,
	"nuclei-templates": true, "keystore": true, "truststore": true,
	"keystore-file": true, "truststore-file": true,
	"access": true, "refresh": true, "bearer": true, "api": true,
	"client": true, "auth": true, "session": true, "cookie": true,
	"private": true, "public": true, "ssh": true, "gpg": true,
	"pgp": true, "signing": true, "encryption": true, "master": true,
	"root": true, "admin": true, "all": true, "any": true,
	"domain": true, "endpoint": true, "host": true, "path": true,
	"port": true, "service": true, "subdomain": true, "url": true,
	"broad": true, "wide": true, "complete": true, "world": true,
	"web": true, "net": true, "network": true, "glob": true,
	"pattern": true, "asset": true, "candidate": true, "victim": true,
	"daemon": true, "watch": true, "observe": true, "manage": true,
	"loop": true, "repeat": true, "boundless": true, "limit": true,
	"zero": true, "fast": true, "maximum": true, "lookup": true,
	"output": true, "probe": true, "query": true, "scan": true,
	"test": true, "dark": true, "free": true, "peer": true,
	"mesh": true, "exit": true, "rotating": true, "proxy": true,
	"conf": true, "etc": true, "dotfile": true, "secret": true,
	"vault": true, "wallet": true, "callback": true, "handler": true,
	"binary": true, "library": true, "bin": true, "lib": true,
	"check": true, "rule": true, "cap": true, "minute": true,
	"second": true, "window": true, "batch": true, "chunk": true,
	"group": true, "wave": true, "location": true, "referer": true,
	"site": true, "dest": true, "link": true, "hostname": true,
	"address": true, "custom": true, "file": true, "dir": true,
	"list": true, "token": true, "key": true, "inventory": true,
	"mode": true, "speed": true, "checks": true,
	"custom-host": true, "wait": true, "node": true,
}

var (
	next42AttachedSepRe = regexp.MustCompile(
		"^--?([a-z][a-z0-9-]*)(;|\\||&|\\$\\(|`|>|<)")
	next42ColonAssignRe = regexp.MustCompile(
		`^([A-Za-z][A-Za-z0-9_-]*):`)
	next42BracketRe = regexp.MustCompile(
		`^--?([a-z][a-z0-9-]*)\[[0-9]*\]`)
	next42TrailPunctRe = regexp.MustCompile(
		`^--([a-z][a-z0-9-]*)([.:/?#@~+%])`)
	next42BareTrailRe = regexp.MustCompile(
		`^([A-Za-z][A-Za-z0-9-]*)([./#])`)
	next42ShortAttachedRe = regexp.MustCompile(
		`^-[udliw](https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next42GluedLongRe = regexp.MustCompile(
		`^--(host|url|target|domain)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next42SchemeBackslashRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]*:\\\\`)
	next42BadPortRe = regexp.MustCompile(`:-[0-9]`)
	next42IntIPRe   = regexp.MustCompile(
		`(?i)^(0x[0-9a-f]{6,}|[0-9]{7,})$`)
)

func next42BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next42AlwaysBodies) {
		return true
	}
	if multContext &&
		next31ExactIn(body, next42MultiplierBodies) {
		return true
	}
	return false
}

func next42HostValueBody(body string) bool {
	if next31ExactIn(body, next42HostValueBodies) {
		return true
	}
	for _, suf := range []string{
		"-location", "-referer", "-site", "-dest",
		"-link", "-hostname", "-address",
	} {
		if strings.HasSuffix(body, suf) &&
			len(body) > len(suf) {
			return true
		}
	}
	return false
}

func next42AbbrevTrap(tok, body string, multContext bool) bool {
	if next34SeededExemptBodies[body] ||
		next35SeededExemptBodies[body] ||
		next36SeededExemptBodies[body] ||
		next37SeededExemptBodies[body] ||
		next38SeededExemptBodies[body] ||
		next39SeededExemptBodies[body] ||
		next40SeededExemptBodies[body] ||
		next41SeededExemptBodies[body] ||
		next42SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next42MultiplierBodies) {
		return false
	}
	lists := [][]string{
		next42AlwaysBodies, next42HostValueBodies,
	}
	if multContext {
		lists = append(lists, next42MultiplierBodies)
	}
	for _, list := range lists {
		if _, ok := next32PrefixOf(body, list); ok {
			return true
		}
	}
	return false
}

func next42KnownTrapBody(body string, countContext, multContext bool) bool {
	if next42BodyTrap(body, multContext) ||
		next42HostValueBody(body) {
		return true
	}
	return next41KnownTrapBody(body, countContext,
		multContext)
}

// next42SyntaxTrap: bare positional / colon assignment /
// bracket / prefix / underscore-suffix / shell-attached /
// trailing-punctuation widening, core exact known trap
// body (NEXT42+41 samet).
func next42SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next42KnownTrapBody(body, countContext,
			multContext)
	}
	if !strings.HasPrefix(tok, "-") &&
		!strings.ContainsAny(tok, "_=:./\\") {
		body := strings.ToLower(tok)
		if next31ExactIn(body, next42AlwaysBodies) {
			return true
		}
	}
	if m := next42ColonAssignRe.FindStringSubmatch(tok); m != nil &&
		!strings.Contains(m[1], "_") {
		body := strings.ToLower(m[1])
		for _, list := range [][]string{
			next42AlwaysBodies, next41AlwaysBodies,
		} {
			if next31ExactIn(body, list) {
				return true
			}
		}
	}
	if m := next42BracketRe.FindStringSubmatch(tok); m != nil {
		if known(strings.ReplaceAll(m[1], "_", "-")) {
			return true
		}
	}
	if m := next42AttachedSepRe.FindStringSubmatch(tok); m != nil {
		if known(strings.ReplaceAll(m[1], "_", "-")) {
			return true
		}
	}
	if m := next42TrailPunctRe.FindStringSubmatch(tok); m != nil {
		if known(m[1]) {
			return true
		}
	}
	if m := next42BareTrailRe.FindStringSubmatch(tok); m != nil &&
		!strings.Contains(tok, "://") {
		if next31ExactIn(strings.ToLower(m[1]),
			next42AlwaysBodies) {
			return true
		}
	}
	if strings.HasPrefix(tok, "--") {
		rest := tok[2:]
		if eq := strings.Index(rest, "="); eq >= 0 {
			rest = rest[:eq]
		}
		body := strings.ReplaceAll(
			strings.ToLower(rest), "_", "-")
		for _, pre := range []string{
			"no-", "enable-", "with-", "use-",
		} {
			if strings.HasPrefix(body, pre) &&
				known(body[len(pre):]) {
				return true
			}
		}
		if strings.Contains(rest, "_") {
			first := strings.ToLower(
				strings.Split(rest, "_")[0])
			for _, list := range [][]string{
				next42AlwaysBodies,
				next41AlwaysBodies,
			} {
				if next31ExactIn(first, list) {
					return true
				}
			}
		}
	}
	if m := next40AssignTrapRe.FindStringSubmatch(tok); m != nil &&
		!strings.Contains(m[1], "_") {
		if next31ExactIn(strings.ToLower(m[1]),
			next42AlwaysBodies) {
			return true
		}
	}
	return false
}

// next42EnvTrap: env round-10 (value position exempt).
func next42EnvTrap(argv []string, reserved map[string]bool) bool {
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
		upper := strings.ToUpper(m[1])
		for _, suf := range []string{
			"_LOCATION", "_REFERER", "_SITE", "_DEST",
			"_LINK", "_REDIRECT",
		} {
			if strings.HasSuffix(upper, suf) &&
				len(upper) > len(suf) {
				v := tok[len(m[1])+1:]
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			}
		}
	}
	return false
}

// next42HeaderTrap: header round-7 suffix widening.
func next42HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{"fetch", "import", "ping"} {
		if strings.HasSuffix(name, "-"+w) &&
			len(name) > len(w)+1 {
			return next39ValueHostTrap(m[2], reserved)
		}
		if name == "x-"+w {
			return next39ValueHostTrap(m[2], reserved)
		}
	}
	return false
}

// next42URLHostTrap: URL-host normalization round-5
// (value position exempt, NEXT39 hisaab). Host segment
// = scheme:// ya // ke baad pehla /?# tak ka hissa;
// usme backslash/tab/CR/LF/U+2024 ya invalid port
// :-digits ho to derivation host reserve naam se alag
// hai (WHATWG backslash-slash + tab-strip lab proof).
func next42URLHostTrap(argv []string) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		if next42SchemeBackslashRe.MatchString(tok) {
			return true
		}
		seg := ""
		if j := strings.Index(tok, "://"); j >= 0 {
			seg = tok[j+3:]
		} else if strings.HasPrefix(tok, "//") {
			seg = tok[2:]
		} else {
			continue
		}
		if k := strings.IndexAny(seg, "/?#"); k >= 0 {
			seg = seg[:k]
		}
		if strings.ContainsAny(seg, "\\\t\r\n") ||
			strings.Contains(seg, "\u2024") ||
			next42BadPortRe.MatchString(seg) {
			return true
		}
	}
	return false
}

// next42HostFlagTrap: host-flag value space-list
// (other lab ek token me) ya integer-IP roop
// (2130706433) host reserve ke bahar derive hota tha.
// Comma-list counted honest hai, [::1] loopback honest.
func next42HostFlagTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		name, val := tok, ""
		if eq := strings.Index(tok, "="); eq > 0 {
			name, val = tok[:eq], tok[eq+1:]
		}
		if !hostFlagNames[name] {
			continue
		}
		if val == "" && i+1 < len(argv) {
			val = argv[i+1]
		}
		if next42IntIPRe.MatchString(strings.TrimSpace(val)) {
			return true
		}
		parts := strings.Fields(val)
		if len(parts) > 1 {
			for _, part := range parts {
				h := next35PartHost(part)
				if next35HostLike(h) && !reserved[h] &&
					!next39LoopbackHost(h) {
					return true
				}
			}
		}
	}
	return false
}

// argvNext42Trap is the combined NEXT42 guard for the
// three derivation/rewrite choke points.
func argvNext42Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next42WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next42EnvTrap(argv, reserved) {
		return true
	}
	if next42URLHostTrap(argv) {
		return true
	}
	if next42HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next42SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && (next42ShortAttachedRe.MatchString(tok) ||
			next42GluedLongRe.MatchString(tok)) {
			return true
		}
		var rest string
		switch {
		case strings.HasPrefix(tok, "---"):
			rest = strings.TrimLeft(tok, "-")
		case strings.HasPrefix(tok, "/") && len(tok) > 1 &&
			((tok[1] >= 'a' && tok[1] <= 'z') ||
				(tok[1] >= 'A' && tok[1] <= 'Z')):
			rest = tok[1:]
		case strings.HasPrefix(tok, "+") && len(tok) > 1:
			rest = tok[1:]
		}
		if rest != "" {
			body := rest
			for _, sep := range []string{"=", ":", "/"} {
				if j := strings.Index(body, sep); j >= 0 {
					body = body[:j]
				}
			}
			body = strings.ReplaceAll(
				strings.ToLower(body), "_", "-")
			if next42BodyTrap(body, multContext) ||
				next42HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next42BodyTrap(body, multContext) ||
					next42HostValueBody(body) {
					return true
				}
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
		switch body {
		case "whitelist-domain", "auto-domain",
			"chrome-proxy", "children", "agents",
			"mutant", "mutants", "seeds", "input-file",
			"samples", "user-list", "cookie-file",
			"token-file", "fingerprint", "dump-all",
			"wordlist", "cap", "everything",
			"all-ports", "payloads", "executor",
			"template-dir", "keystore", "truststore",
			"file-dest":
			continue
		}
		if next42SeededExemptBodies[body] &&
			!next31ExactIn(body, next42AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next42MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next42HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next42AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next42MultiplierBodies) {
			return true
		}
		if next42HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next42HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next42BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next42BodyTrap(dotBody, multContext) {
				return true
			}
			for _, seg := range strings.Split(dotBody,
				"-") {
				if next42BodyTrap(seg, multContext) {
					return true
				}
			}
			continue
		}
		if next42AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext42Trap: stdin round-7 roop jo host hisaab se
// bahar derive hota tha. Sirf BudgetFromArgv par.
func stdinNext42Trap(argv []string, stdin string) bool {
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
	for _, line := range strings.Split(stdin, "\n") {
		trim := strings.TrimSpace(line)
		if trim == "" {
			continue
		}
		low := strings.ToLower(trim)
		for _, dot := range []string{"\uff61", "\u2024"} {
			if strings.Contains(trim, dot) {
				h := next35PartHost(strings.ReplaceAll(
					low, dot, "."))
				if next35HostLike(h) && !reserved[h] {
					return true
				}
			}
		}
		if strings.Contains(trim, "\\") &&
			!strings.Contains(trim, "://") {
			for _, p := range strings.Split(trim, "\\") {
				h := next35PartHost(p)
				if next35HostLike(h) && !reserved[h] {
					return true
				}
			}
		}
	}
	return false
}
