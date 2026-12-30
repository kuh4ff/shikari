package core

// NEXT45 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT44
// hisaab), approve 135/manual 38 unchanged, gate unlock
// 0, payable 0 alag, confirmed real 0, muse.ai NOT
// PROBED, 100% daava nahi.
//
// Naya trap parivar band hua (probe is lane me, temp
// test copy par phir hataya: pehla probe 240 argv/stdin
// shape me 163 derive / 77 already-refuse, dusra probe
// 53 shape; pehle se band shape -- scenario-file/
// blueprint-dir/burst-cap/overseer-mode/warp-mode/
// archives-file/phantom-proxy/keyring-file, foo-org/
// vendor/partner/client/customer/namespace/cluster/
// region/zone/replica/standby/failover/mirror
// host-value, ftp/ws/wss bina-slash, percent/underscore
// host URL, --site/--endpoint/--server/--address/
// --origin glued, host-flag underscore/percent/
// fragment/query, --enable/--with-all-assets syntax,
// fullwidth-slash/percent/underscore stdin -- repeat
// nahi kiye, already-band named. Counted-form named
// honest/baki, trap nahi: --host OTHER.EXAMPLE.TEST,
// other.example.test. trailing-dot, other:0443,
// 127.1, other:99999, other:0, https://other:0/, https://other./,
// https://lab@other userinfo (host counted hai).
// Daava derivation+parser-differential fail-closed
// hai, lab fetch daava nahi):
//
//  1. Wrapper argv0 round-13: build/package-manager
//     argv0 ke peeche invented -rl pin derive hota
//     tha. bash/sh/python/php/wsl/curl seeded flip
//     waisa hi.
//  2. Config round-16, rate round-16, expansion
//     round-8, daemon round-13, negation round-10,
//     list round-9, proxy round-7, auth-file
//     round-7: har context me exact body.
//  3. Parallelism round-16: slab/tile/panel/cell/
//     node size+count sirf bina-rate-pin; rate pin
//     ho to honest.
//  4. Host-value round-11 (suffix -organization/
//     -company/-enterprise/-corporation/-firm/
//     -agency/-cell/-shard/-primary/-secondary/
//     -shadow/-canary/-preview/-sandbox,
//     value-aware), header round-10 (suffix -org/
//     -organization/-company/-enterprise/
//     -corporation/-firm/-agency/-namespace/
//     -region/-zone/-cell/-shard/-primary/
//     -secondary/-shadow/-canary/-preview/
//     -sandbox, value-aware), env round-13 (suffix
//     _ORGANIZATION/_COMPANY/_ENTERPRISE/
//     _CORPORATION/_FIRM/_AGENCY/_CELL/_SHARD/
//     _PRIMARY/_SECONDARY/_SHADOW/_CANARY/
//     _PREVIEW, value-aware). Wahi host/loopback
//     honest, value position exempt.
//  5. URL-host normalization round-8: unicode slash
//     prefix (U+FF0F/U+2215/U+29F5/U+FF3C joda),
//     fullwidth scheme letters, space-before-colon
//     scheme, bina-slash scheme (ldap/ldaps/kafka/
//     nats/grpc/sftp/ssh/git/jdbc/cassandra/bolt)
//     host roop. Wahi host/
//     loopback honest.
//  6. Glued-long round-4: --page/--service/--node/
//     --route/--location/--cluster/--region glued
//     host roop.
//  7. Host-flag round-4: fullwidth-letter host,
//     U+200D/U+2060/U+00AD host (value-aware, wahi
//     host honest).
//  8. Syntax round-7: via/using/through/anti/non
//     prefix + known body, known body + -config/
//     -settings/-options/-params suffix, leading
//     punct &|;<>,?( + known body, uppercase/
//     underscore/triple-dash/colon NEXT45 body,
//     -- separator ke baad trap body. Benign
//     positional honest.
//  9. Stdin round-10: bina-slash scheme line,
//     unicode-slash line, fullwidth-scheme line,
//     space-scheme line (value-aware, wahi host
//     stdin honest).
// 10. Abbrev round-16: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev,
//     seeded exempt union ke saath.
//
// Census-safe: discovery census test is lane me dobara
// PASS proof hai (443/45/135/38 unchanged, lane report).
// Gate/approve/manual/scope untouched, unlock 0.

import (
	"regexp"
	"strings"
)

var next45AlwaysBodies = []string{
	"runbook-file", "campaign-file", "mission-file", "charter-file",
	"flood-cap", "velocity-window", "surge-window", "all-documents",
	"all-images", "all-videos", "all-archives", "all-backups",
	"all-snapshots", "all-articles", "all-posts", "all-comments",
	"all-messages", "comprehensive-scan", "autopilot-mode", "never-sleep",
	"always-awake", "wake-lock", "self-driving-mode", "plaid-mode",
	"beast-mode", "monster-mode", "demon-mode", "documents-file",
	"images-file", "videos-file", "articles-file", "posts-file",
	"comments-file", "messages-file", "emails-file", "hop-chain",
	"circuit-routing", "anonymity-network", "stealth-routing", "ghost-routing",
	"secret-dir", "keychain-file",
}

var next45MultiplierBodies = []string{
	"slab-size", "tile-size", "panel-size", "cell-size",
	"cell-count", "node-count",
}

var next45HostValueSuffixes = []string{
	"organization", "company", "enterprise", "corporation",
	"firm", "agency", "cell", "shard",
	"primary", "secondary", "shadow", "canary",
	"preview", "sandbox",
}

var next45WrapperArgv0 = []string{
	"mill", "bloop", "nuget", "bundler",
	"rake", "thor", "spack", "pixi",
	"brew", "scoop", "choco", "winget",
	"please",
}

var next45SeededExemptBodies = map[string]bool{
	"admin-account": true, "agency": true, "ai-base": true,
	"ai-provider": true, "all": true, "all-ports": true,
	"always": true, "anonymity": true, "archives": true,
	"articles": true, "autopilot": true, "awake": true,
	"backups": true, "beast": true, "campaign": true,
	"canary": true, "cap": true, "cell": true,
	"chain": true, "charter": true, "checks": true,
	"circuit": true, "client": true, "cluster": true,
	"comments": true, "company": true, "comprehensive": true,
	"corporation": true, "count": true, "custom": true,
	"custom-host": true, "customer": true, "demon": true,
	"dir": true, "documents": true, "emails": true,
	"enterprise": true, "every": true, "everything": true,
	"executor": true, "failover": true, "file": true,
	"file-dest": true, "firm": true, "flood": true,
	"ghost": true, "hop": true, "images": true,
	"interface": true, "keychain": true, "keystore": true,
	"list": true, "lock": true, "messages": true,
	"mirror": true, "mission": true, "mode": true,
	"monster": true, "namespace": true, "network": true,
	"never": true, "node": true, "org": true,
	"organization": true, "own-account": true, "panel": true,
	"partner": true, "payloads": true, "plaid": true,
	"pool": true, "posts": true, "preview": true,
	"primary": true, "region": true, "replica": true,
	"routing": true, "runbook": true, "sandbox": true,
	"scan": true, "secondary": true, "secret": true,
	"self": true, "self-driving": true, "shadow": true,
	"shard": true, "size": true, "slab": true,
	"sleep": true, "snapshots": true, "speed": true,
	"standby": true, "stealth": true, "surge": true,
	"template-dir": true, "tile": true, "token": true,
	"truststore": true, "velocity": true, "vendor": true,
	"videos": true, "wake": true, "window": true,
	"zone": true,
}

var (
	next45GluedLongRe = regexp.MustCompile(
		`^--(page|service|node|route|location|cluster|region)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next45SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(ldap|ldaps|kafka|nats|grpc|sftp|ssh|git|jdbc|cassandra|bolt):([^/\\].*)?$`)
	next45SpaceSchemeRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]* ://(.*)$`)
	next45LeadPunctRe = regexp.MustCompile(
		`^[&|;<>,?\(]([A-Za-z][A-Za-z0-9-]*)$`)
)

func next45BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next45AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next45MultiplierBodies)
}

func next45HostValueBody(body string) bool {
	for _, suf := range next45HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next45KnownTrapBody(body string, countContext, multContext bool) bool {
	if next45BodyTrap(body, multContext) ||
		next45HostValueBody(body) {
		return true
	}
	return next44KnownTrapBody(body, countContext,
		multContext)
}

func next45AbbrevTrap(tok, body string, multContext bool) bool {
	if next34SeededExemptBodies[body] ||
		next35SeededExemptBodies[body] ||
		next36SeededExemptBodies[body] ||
		next37SeededExemptBodies[body] ||
		next38SeededExemptBodies[body] ||
		next39SeededExemptBodies[body] ||
		next40SeededExemptBodies[body] ||
		next41SeededExemptBodies[body] ||
		next42SeededExemptBodies[body] ||
		next43SeededExemptBodies[body] ||
		next44SeededExemptBodies[body] ||
		next45SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next45MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"organization", "company",
				"enterprise", "corporation",
				"agency", "primary", "secondary",
				"shadow", "canary", "preview",
				"sandbox", "namespace",
			} {
				if rest != w &&
					strings.HasPrefix(w, rest) &&
					len(rest) >= 2 {
					return true
				}
			}
		}
	}
	// Suffix abbrev: --foo-organizatio roop.
	if j := strings.LastIndex(body, "-"); j > 0 {
		tail := body[j+1:]
		if len(tail) >= 3 {
			for _, suf := range next45HostValueSuffixes {
				if tail != suf &&
					strings.HasPrefix(suf, tail) {
					return true
				}
			}
		}
	}
	lists := [][]string{
		next45AlwaysBodies, next44AlwaysBodies,
	}
	if multContext {
		lists = append(lists, next45MultiplierBodies)
	}
	for _, list := range lists {
		if _, ok := next32PrefixOf(body, list); ok {
			return true
		}
	}
	return false
}

func next45SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next45KnownTrapBody(body, countContext,
			multContext)
	}
	if m := next45LeadPunctRe.FindStringSubmatch(tok); m != nil {
		if known(strings.ToLower(m[1])) {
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
			"via-", "using-", "through-",
			"anti-", "non-",
		} {
			if strings.HasPrefix(body, pre) &&
				known(body[len(pre):]) {
				return true
			}
		}
		for _, suf := range []string{
			"-config", "-settings", "-options",
			"-params",
		} {
			if strings.HasSuffix(body, suf) &&
				known(body[:len(body)-len(suf)]) {
				return true
			}
		}
		if rest != strings.ToLower(rest) &&
			next31ExactIn(body, next45AlwaysBodies) {
			return true
		}
		if strings.Contains(rest, "_") &&
			next31ExactIn(body, next45AlwaysBodies) {
			return true
		}
	}
	return false
}

func next45EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_ORGANIZATION", "_COMPANY", "_ENTERPRISE", "_CORPORATION",
			"_FIRM", "_AGENCY", "_CELL", "_SHARD",
			"_PRIMARY", "_SECONDARY", "_SHADOW", "_CANARY",
			"_PREVIEW",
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

func next45HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"org", "organization", "company", "enterprise",
		"corporation", "firm", "agency", "namespace",
		"region", "zone", "cell", "shard",
		"primary", "secondary", "shadow", "canary",
		"preview", "sandbox",
	} {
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

// next45URLShapeRest: URL normalization round-8 shape
// pehchano, host hissa lautao (value-aware caller).
func next45URLShapeRest(tok string) (string, bool) {
	for _, pre := range []string{
		"\uff0f\uff0f", "\u2215\u2215",
		"\u29f5\u29f5", "\uff3c\uff3c",
	} {
		if strings.HasPrefix(tok, pre) {
			return tok[len(pre):], true
		}
	}
	if m := next45SpaceSchemeRe.FindStringSubmatch(tok); m != nil {
		return m[1], true
	}
	if j := strings.Index(tok, "://"); j > 0 {
		scheme := tok[:j]
		for _, r := range scheme {
			if r >= '\uff21' && r <= '\uff5a' {
				return tok[j+3:], true
			}
		}
	}
	if next45SchemeNoSlashRe.MatchString(tok) {
		if j := strings.Index(tok, ":"); j >= 0 {
			return tok[j+1:], true
		}
	}
	return "", false
}

func next45URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		rest, shape := next45URLShapeRest(tok)
		if !shape {
			continue
		}
		h := next35PartHost(rest)
		if next35HostLike(h) && !reserved[h] &&
			!next39LoopbackHost(h) {
			return true
		}
		if h == "" {
			return true
		}
	}
	return false
}

func next45HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
		v := strings.TrimSpace(val)
		// Fullwidth-letter / invisible-joiner host:
		// normalize karke value-aware check.
		norm := strings.Map(func(r rune) rune {
			switch {
			case r == '\u200d' || r == '\u2060' ||
				r == '\u00ad':
				return -1
			case r >= '\uff10' && r <= '\uff19':
				return '0' + (r - '\uff10')
			case r >= '\uff21' && r <= '\uff3a':
				return 'a' + (r - '\uff21')
			case r >= '\uff41' && r <= '\uff5a':
				return 'a' + (r - '\uff41')
			}
			return r
		}, v)
		if norm != v {
			h := next35PartHost(norm)
			if next35HostLike(h) && !reserved[h] &&
				!next39LoopbackHost(h) {
				return true
			}
		}
		// host:0 port roop (value-aware).
		if strings.HasSuffix(v, ":0") {
			h := next35PartHost(
				strings.TrimSuffix(v, ":0"))
			if next35HostLike(h) && !reserved[h] &&
				!next39LoopbackHost(h) {
				return true
			}
		}
	}
	return false
}

// argvNext45Trap is the combined NEXT45 guard for the
// three derivation/rewrite choke points.
func argvNext45Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next45WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next45EnvTrap(argv, reserved) {
		return true
	}
	if next45URLHostTrap(argv, reserved) {
		return true
	}
	if next45HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next45SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next45GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next45KnownTrapBody(body, countContext,
				multContext) {
				return true
			}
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
			if next45BodyTrap(body, multContext) ||
				next45HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next45BodyTrap(body, multContext) ||
					next45HostValueBody(body) {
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
			"file-dest", "own-account", "ai-provider",
			"ai-base", "admin-account":
			continue
		}
		if next45SeededExemptBodies[body] &&
			!next31ExactIn(body, next45AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next45MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next45HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next45AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next45MultiplierBodies) {
			return true
		}
		if next45HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next45HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next45BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next45BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next45AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext45Trap: stdin round-10 roop (value-aware,
// wahi host stdin honest). Sirf BudgetFromArgv par.
func stdinNext45Trap(argv []string, stdin string) bool {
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
		rest, shape := next45URLShapeRest(trim)
		if !shape {
			continue
		}
		h := next35PartHost(rest)
		if next35HostLike(h) && !reserved[h] &&
			!next39LoopbackHost(h) {
			return true
		}
		if h == "" {
			return true
		}
	}
	return false
}
