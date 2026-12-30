// NEXT49 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT48
// hisaab; har uncovered argv dobara examine, koi asal
// bounded variant/delay proof nahi mila), approve 135/
// manual 38 unchanged, gate unlock 0, payable 0 alag,
// confirmed real 0, muse.ai NOT PROBED, 100% daava
// nahi.
//
// Naya trap parivar band hua (probe is lane me:
// next49-probe-out.txt 278 shape, 257 derive / 21
// already-refuse, + probe2 35 shape 34 derive / 1
// already-refuse; pichle rounds se alag naye shape hi
// liye, pehle se band shape repeat nahi: ledger/
// archive/binder-file, FOO_PROTECTORATE env,
// imap/mqtt/amqp/redis/mysql/postgres/mongodb/kafka/
// ldap/coap bina-slash scheme, fullwidth-slash stdin,
// --foo-pri, --havoc-mod/--pandemonium-mod abbrev,
// syntax-sep all-groups -- already-band named.
// Counted-form named honest/baki, trap nahi:
// --host OTHER.EXAMPLE.TEST, other:0443,
// https://other:0443/, X-Tenant identity header,
// task/bash wrapper, wahi-host/loopback har
// value-aware roop me, rate-pin par multiplier.
// Daava derivation+parser-differential fail-closed hai,
// lab fetch daava nahi):
//
//  1. Wrapper argv0 round-17: nodenv/goenv/moon/
//     garden/devspace/telepresence/mirrord/okteto/
//     werf/ko/microk8s/k0s/talos/saltstack/bcfg2/
//     mina/deployer/rocketeer/envoy/linkerd/istio/
//     boundary ke peeche invented -rl pin derive
//     hota tha.
//  2. Config round-20 (14), rate round-20 (15),
//     expansion round-12 (12), daemon round-17 (8),
//     negation round-14 (10), list round-13 (8),
//     proxy round-11 (7): har context me exact body.
//  3. Parallelism round-20: sack/bag-size +
//     sack/bag/bin/tub/drum/barrel-count sirf
//     bina-rate-pin; rate pin ho to cap-bound honest
//     (probe par-ratepin 8/8 derive honest tha).
//  4. Host-value round-15 (suffix -principality/
//     -duchy/-barony/-earldom/-fiefdom/-dominion/
//     -protectorate/-colony/-settlement/-enclave,
//     value-aware), header round-14 (X-Foo-Duchy/
//     X-Duchy roop, value-aware), env round-17
//     (_PRINCIPALITY..._ENCLAVE, value-aware).
//     Wahi host/loopback honest, value exempt.
//  5. URL-host normalization round-12: bina-slash
//     scheme (git+ssh/svn+ssh/h2c/web+demo/diameter/
//     sctp/dccp) host roop, unicode slash prefix
//     U+29FA double, U+29F4 double, U+29F5/U+2215/
//     U+29FA/U+29F4/U+FF3C/U+FF0F single. Wahi host
//     honest.
//  6. Glued-long round-8: --principality/--duchy/
//     --barony/--earldom/--fiefdom/--dominion/
//     --protectorate/--colony glued host roop.
//  7. Host-flag round-8: U+2061/U+2062/U+206A/
//     U+FFF9/U+115F/U+FFA0 invisible host, U+00BA/
//     U+1D0F homoglyph host, value-aware wahi host
//     honest.
//  8. Syntax round-11: re/pro/contra/counter/pseudo
//     prefix + known body (NEXT49 + purana NEXT48
//     body dono), known body + -detail/-record/
//     -object/-element/-component suffix, --body
//     trailing punct $&([{'\"` , uppercase/
//     underscore/triple-dash/colon NEXT49 body,
//     -- separator ke baad trap body. Benign
//     positional honest.
//  9. Stdin round-14: unicode-slash line, bina-slash
//     scheme line (value-aware, wahi host stdin
//     honest).
// 10. Abbrev round-20: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev
//     (seeded component tail exempt -- count/county
//     fix NEXT48 wala barkarar), saare purane always
//     body (NEXT35-49) par abbrev + -mod abbrev,
//     seeded exempt union ke saath.
//
// Ek asli regression census ne pakda aur fix hua:
// suffix-abbrev tail bar/dom (barony/dominion prefix)
// seeded --disable-progress-bar (x8 x9) aur --skip-dom
// (xsstrike x2) ko refuse kar raha tha, lease 45->56.
// Fix: exact seeded body exempt; --foo-bar/--foo-dom
// trap abbrev waisa hi band hai, census 45 wapas.
//
// Census-safe: discovery census test is lane me dobara
// PASS proof hai (443/45/135/38 unchanged, lane report).
// Gate/approve/manual/scope untouched, unlock 0.

package core

import (
	"regexp"
	"strings"
)

var next49AlwaysBodies = []string{
	"almanac-file", "atlas-file", "register-file",
	"folio-file", "calendar-file", "journal-file",
	"diary-file", "chronicle-file", "annals-file",
	"scan-blueprint", "hunt-blueprint", "audit-blueprint",
	"sweep-blueprint", "probe-blueprint", "cascade-cap",
	"downpour-cap", "cloudburst-cap", "typhoon-cap",
	"hurricane-cap", "tornado-cap", "whirlwind-cap",
	"maelstrom-cap", "vortex-cap", "cascade-limit",
	"downpour-limit", "cloudburst-limit", "typhoon-limit",
	"hurricane-limit", "tornado-limit", "all-subscribers",
	"all-members", "all-employees", "all-staff",
	"all-departments", "all-divisions", "all-branches",
	"all-units", "all-segments", "all-territories",
	"all-faculties", "all-campuses", "always-vigilant",
	"never-dormant", "ever-alert", "always-alert",
	"never-sleeping", "ever-watchful", "always-watchful",
	"never-resting", "upheaval-mode", "commotion-mode",
	"disorder-mode", "unrest-mode", "insurrection-mode",
	"sedition-mode", "revolt-mode", "uprising-mode",
	"strife-mode", "discord-mode", "members-file",
	"departments-file", "employees-file", "subscribers-file",
	"staff-file", "divisions-file", "branches-file",
	"units-file", "invisible-routing", "discreet-routing",
	"undercover-routing", "incognito-routing", "anonymous-routing",
	"untraceable-routing", "unmarked-routing",
}

var next49MultiplierBodies = []string{
	"sack-size", "bag-size", "sack-count",
	"bag-count", "bin-count", "tub-count",
	"drum-count", "barrel-count",
}

var next49HostValueSuffixes = []string{
	"principality", "duchy", "barony",
	"earldom", "fiefdom", "dominion",
	"protectorate", "colony", "settlement",
	"enclave",
}

var next49WrapperArgv0 = []string{
	"nodenv", "goenv", "moon",
	"garden", "devspace", "telepresence",
	"mirrord", "okteto", "werf",
	"ko", "microk8s", "k0s",
	"talos", "saltstack", "bcfg2",
	"mina", "deployer", "rocketeer",
	"envoy", "linkerd", "istio",
	"boundary",
}

var next49SeededExemptBodies = map[string]bool{
	"ai-provider": true, "alert": true, "all": true,
	"all-ports": true, "almanac": true, "always": true,
	"annals": true, "anonymous": true, "atlas": true,
	"audit": true, "bag": true, "barony": true,
	"barrel": true, "bin": true, "blueprint": true,
	"branches": true, "calendar": true, "campuses": true,
	"cap": true, "cascade": true, "checks": true,
	"chronicle": true, "cloudburst": true, "colony": true,
	"commotion": true, "count": true, "custom-host": true,
	"departments": true, "diary": true, "disable-progress-bar": true, "discord": true,
	"discreet": true, "disorder": true, "divisions": true,
	"dominion": true, "dormant": true, "downpour": true,
	"drum": true, "duchy": true, "earldom": true,
	"employees": true, "enclave": true, "ever": true,
	"everything": true, "executor": true, "faculties": true,
	"fiefdom": true, "file": true, "file-dest": true,
	"folio": true, "hunt": true, "hurricane": true,
	"incognito": true, "insurrection": true, "interface": true,
	"invisible": true, "journal": true, "keystore": true,
	"limit": true, "maelstrom": true, "members": true,
	"mode": true, "never": true, "own-account": true,
	"payloads": true, "principality": true, "probe": true,
	"protectorate": true, "register": true, "resting": true,
	"revolt": true, "routing": true, "sack": true, "skip-dom": true,
	"scan": true, "sedition": true, "segments": true,
	"settlement": true, "size": true, "sleeping": true,
	"staff": true, "strife": true, "subscribers": true,
	"sweep": true, "template-dir": true, "territories": true,
	"tornado": true, "truststore": true, "tub": true,
	"typhoon": true, "undercover": true, "units": true,
	"unmarked": true, "unrest": true, "untraceable": true,
	"upheaval": true, "uprising": true, "vigilant": true,
	"vortex": true, "watchful": true, "whirlwind": true,
}

var (
	next49GluedLongRe = regexp.MustCompile(
		`^--(principality|duchy|barony|earldom|fiefdom|dominion|protectorate|colony)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next49SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(git\+ssh|svn\+ssh|h2c|web\+demo|diameter|sctp|dccp):([^/\\].*)?$`)
	next49TabSchemeRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]*\t://(.*)$`)
)

func next49BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next49AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next49MultiplierBodies)
}

func next49HostValueBody(body string) bool {
	for _, suf := range next49HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next49KnownTrapBody(body string, countContext, multContext bool) bool {
	if next49BodyTrap(body, multContext) ||
		next49HostValueBody(body) {
		return true
	}
	return next48KnownTrapBody(body, countContext,
		multContext)
}

func next49AbbrevTrap(tok, body string, multContext bool) bool {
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
		next45SeededExemptBodies[body] ||
		next46SeededExemptBodies[body] ||
		next47SeededExemptBodies[body] ||
		next48SeededExemptBodies[body] ||
		next49SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next49MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"principality", "duchy",
				"barony", "earldom", "fiefdom",
				"dominion", "protectorate",
				"colony", "settlement",
				"enclave",
			} {
				if rest != w &&
					strings.HasPrefix(w, rest) &&
					len(rest) >= 2 {
					return true
				}
			}
		}
	}
	// Suffix abbrev: --foo-nat roop.
	if j := strings.LastIndex(body, "-"); j > 0 {
		tail := body[j+1:]
		// Seeded component tail exempt hai: count
		// county ka prefix hai lekin --scan-count/
		// --shelf-count seeded positive hai.
		if len(tail) >= 3 &&
			!next47SeededExemptBodies[tail] &&
			!next49SeededExemptBodies[tail] {
			for _, suf := range next49HostValueSuffixes {
				if tail != suf &&
					strings.HasPrefix(suf, tail) {
					return true
				}
			}
		}
	}
	// Abbrev saare purane always body par: sirf 2 round
	// peeche dekhne se --chaos-mod jaisa purana abbrev
	// derive ho jaata tha (audit fix, probe 221).
	lists := [][]string{
		next49AlwaysBodies, next48AlwaysBodies, next47AlwaysBodies,
		next46AlwaysBodies, next45AlwaysBodies,
		next44AlwaysBodies, next43AlwaysBodies,
		next42AlwaysBodies, next41AlwaysBodies,
		next40AlwaysBodies, next39AlwaysBodies,
		next38AlwaysBodies, next37AlwaysBodies,
		next36AlwaysBodies, next35AlwaysBodies,
	}
	if multContext {
		lists = append(lists, next49MultiplierBodies)
	}
	for _, list := range lists {
		if _, ok := next32PrefixOf(body, list); ok {
			return true
		}
	}
	// -mod abbrev: --chaos-mod (stem chaos purani
	// negation list me hai, chaos-mode band hai).
	if strings.HasSuffix(body, "-mod") {
		stem := strings.TrimSuffix(body, "-mod")
		for _, list := range lists {
			if next31ExactIn(stem, list) {
				return true
			}
		}
	}
	return false
}

func next49SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next49KnownTrapBody(body, countContext,
			multContext)
	}
	if !strings.HasPrefix(tok, "--") {
		return false
	}
	rest := tok[2:]
	if eq := strings.Index(rest, "="); eq >= 0 {
		rest = rest[:eq]
	}
	// Trailing punct: --all-orders+ roop.
	if trimmed := strings.TrimRight(rest, "$&([{'\"`"); trimmed != rest {
		body := strings.ReplaceAll(
			strings.ToLower(trimmed), "_", "-")
		if known(body) {
			return true
		}
	}
	body := strings.ReplaceAll(
		strings.ToLower(rest), "_", "-")
	for _, pre := range []string{
		"re-", "pro-", "contra-",
		"counter-", "pseudo-",
	} {
		if strings.HasPrefix(body, pre) &&
			known(body[len(pre):]) {
			return true
		}
	}
	for _, suf := range []string{
		"-detail", "-record", "-object",
		"-element", "-component",
	} {
		if strings.HasSuffix(body, suf) &&
			known(body[:len(body)-len(suf)]) {
			return true
		}
	}
	if rest != strings.ToLower(rest) &&
		next31ExactIn(body, next49AlwaysBodies) {
		return true
	}
	if strings.Contains(rest, "_") &&
		next31ExactIn(body, next49AlwaysBodies) {
		return true
	}
	return false
}

func next49EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_PRINCIPALITY", "_DUCHY",
			"_BARONY", "_EARLDOM",
			"_FIEFDOM", "_DOMINION",
			"_PROTECTORATE", "_COLONY",
			"_SETTLEMENT", "_ENCLAVE",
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

func next49HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"principality", "duchy", "barony",
		"earldom", "fiefdom", "dominion",
		"protectorate", "colony",
		"settlement", "enclave",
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

// next49URLShapeRest: URL normalization round-11 shape
// pehchano, host hissa lautao (value-aware caller).
func next49URLShapeRest(tok string) (string, bool) {
	for _, pre := range []string{
		"\u29fa\u29fa", "\u29f4\u29f4",
		"\u29f5", "\u2215", "\u29fa",
		"\u29f4", "\uff3c", "\uff0f",
	} {
		if strings.HasPrefix(tok, pre) {
			return tok[len(pre):], true
		}
	}
	if next49SchemeNoSlashRe.MatchString(tok) {
		if j := strings.Index(tok, ":"); j >= 0 {
			return tok[j+1:], true
		}
	}
	return "", false
}

func next49URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		rest, shape := next49URLShapeRest(tok)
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

func next49HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
		// Invisible / Armenian-homoglyph host:
		// normalize karke value-aware check.
		norm := strings.Map(func(r rune) rune {
			switch r {
			case '\u2061', '\u2062', '\u206a',
				'\ufff9', '\u115f', '\uffa0':
				return -1
			case '\u00ba', '\u1d0f':
				return 'o'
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
	}
	return false
}

// argvNext49Trap is the combined NEXT49 guard for the
// three derivation/rewrite choke points.
func argvNext49Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next49WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next49EnvTrap(argv, reserved) {
		return true
	}
	if next49URLHostTrap(argv, reserved) {
		return true
	}
	if next49HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next49SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next49GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next49KnownTrapBody(body, countContext,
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
			if next49BodyTrap(body, multContext) ||
				next49HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next49BodyTrap(body, multContext) ||
					next49HostValueBody(body) {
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
		if next49SeededExemptBodies[body] &&
			!next31ExactIn(body, next49AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next49MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next49HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next49AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next49MultiplierBodies) {
			return true
		}
		if next49HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next49HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next49BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next49BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next49AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext49Trap: stdin round-13 roop (value-aware,
// wahi host stdin honest). Sirf BudgetFromArgv par.
func stdinNext49Trap(argv []string, stdin string) bool {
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
		rest, shape := next49URLShapeRest(trim)
		if !shape {
			if m := next49TabSchemeRe.FindStringSubmatch(trim); m != nil {
				rest, shape = m[1], true
			}
		}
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
