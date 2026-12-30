// NEXT48 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT47
// hisaab; har uncovered argv dobara examine, koi asal
// bounded variant/delay proof nahi mila), approve 135/
// manual 38 unchanged, gate unlock 0, payable 0 alag,
// confirmed real 0, muse.ai NOT PROBED, 100% daava
// nahi.
//
// Naya trap parivar band hua (probe is lane me:
// next48-probe-out.txt 241 shape, 227 derive / 14
// already-refuse, + probe2 18 shape 17 derive / 1
// already-refuse; pichle rounds se alag naye shape hi
// liye, pehle se band shape repeat nahi: zig wrapper,
// cookbook/notebook-file, burst-cap, chaos/mayhem/
// frenzy/rampage/berserk-mode, bundle-count, sip/rtsp
// bina-slash, burst-ca/foo-can abbrev -- already-band
// named. Counted-form named honest/baki, trap nahi:
// --host OTHER.EXAMPLE.TEST, other:0443,
// https://other:0443/, X-Tenant identity header,
// task/bash wrapper, wahi-host/loopback har
// value-aware roop me, rate-pin par multiplier.
// Daava derivation+parser-differential fail-closed hai,
// lab fetch daava nahi):
//
//  1. Wrapper argv0 round-16: corepack/flox/premake/
//     qmake/bunx/npx/coursier/dune/rustup/xmake/gn/
//     bazelisk/tup/bmake/nmake/paket/waypoint/buildr/
//     fpm/autotools/libtool ke peeche invented -rl
//     pin derive hota tha.
//  2. Config round-19 (14), rate round-19 (15),
//     expansion round-11 (12), daemon round-16 (6),
//     negation round-13 (10), list round-12 (6),
//     proxy round-10 (7): har context me exact body.
//  3. Parallelism round-19: box/case-size +
//     crate/box/pack/case/carton-count sirf
//     bina-rate-pin; rate pin ho to cap-bound honest
//     (probe par-ratepin 7/7 derive honest tha).
//  4. Host-value round-14 (suffix -nation/-country/
//     -county/-borough/-township/-village/-hamlet/
//     -parish/-canton/-prefecture, value-aware),
//     header round-13 (X-Foo-Nation/X-Nation roop,
//     value-aware), env round-16 (_NATION...
//     _PREFECTURE, value-aware). Wahi host/loopback
//     honest, value position exempt.
//  5. URL-host normalization round-11: bina-slash
//     scheme (nntp/irc/xmpp/stun/turn/svn/afs/pop3)
//     host roop, unicode slash prefix U+2216 double,
//     U+29FB/U+2216/U+29F7/U+29F6 single. Wahi host
//     honest.
//  6. Glued-long round-7: --nation/--country/
//     --county/--borough/--township/--canton/
//     --prefecture/--village glued host roop.
//  7. Host-flag round-7: U+17B4/U+17B5/U+2800
//     invisible host, Armenian homoglyph host
//     (U+0585), value-aware wahi host honest.
//  8. Syntax round-10: sub/co/bi/tri/demi prefix +
//     known body, known body + -field/-entry/-value/
//     -key/-item suffix, --body trailing punct
//     +<>|\\, uppercase/underscore/triple-dash/colon
//     NEXT48 body, -- separator ke baad trap body.
//     Benign positional honest.
//  9. Stdin round-13: unicode-slash line, bina-slash
//     scheme line (value-aware, wahi host stdin
//     honest).
// 10. Abbrev round-19: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev,
//     seeded exempt union ke saath.
//
// Census-safe: discovery census test is lane me dobara
// PASS proof hai (443/45/135/38 unchanged, lane report).
// Gate/approve/manual/scope untouched, unlock 0.

package core

import (
	"regexp"
	"strings"
)

var next48AlwaysBodies = []string{
	"handbook-file", "manual-file", "guidebook-file",
	"schematic-file", "diagram-file", "scrapbook-file",
	"workbook-file", "textbook-file", "logbook-file",
	"work-plan", "job-plan", "run-plan",
	"task-plan", "ops-plan", "wave-cap",
	"tide-cap", "storm-cap", "rain-cap",
	"hail-cap", "blizzard-cap", "monsoon-cap",
	"gust-cap", "squall-cap", "tempest-cap",
	"cyclone-cap", "surge-limit", "wave-limit",
	"tide-limit", "storm-limit", "all-keys",
	"all-groups", "all-teams", "all-roles",
	"all-permissions", "all-policies", "all-organizations",
	"all-companies", "all-vendors", "all-partners",
	"all-projects", "all-workspaces", "wakeful-mode",
	"ever-awake", "never-idle", "ever-active",
	"always-ready", "ever-ready", "havoc-mode", "havoc2-mode",
	"anarchy-mode", "riot-mode", "mutiny-mode",
	"rebellion-mode", "uproar-mode", "turmoil-mode",
	"bedlam-mode", "pandemonium-mode", "groups-file",
	"teams-file", "roles-file", "vendors-file",
	"partners-file", "projects-file", "covert-routing",
	"hidden-routing", "silent-routing", "veiled-routing",
	"cloaked-routing", "masked-routing", "obscured-routing",
}

var next48MultiplierBodies = []string{
	"box-size", "case-size", "crate-count",
	"box-count", "pack-count", "case-count",
	"carton-count",
}

var next48HostValueSuffixes = []string{
	"nation", "country", "county",
	"borough", "township", "village",
	"hamlet", "parish", "canton",
	"prefecture",
}

var next48WrapperArgv0 = []string{
	"corepack", "flox", "premake",
	"qmake", "bunx", "npx",
	"coursier", "dune", "rustup",
	"xmake", "gn", "bazelisk",
	"tup", "bmake", "nmake",
	"paket", "waypoint", "buildr",
	"fpm", "autotools", "libtool",
}

var next48SeededExemptBodies = map[string]bool{
	"active": true, "ai-provider": true, "all": true,
	"all-ports": true, "always": true, "anarchy": true,
	"awake": true, "bedlam": true, "blizzard": true,
	"borough": true, "box": true, "canton": true,
	"cap": true, "carton": true, "case": true,
	"checks": true, "cloaked": true, "companies": true,
	"count": true, "country": true, "county": true,
	"covert": true, "crate": true, "custom-host": true,
	"cyclone": true, "diagram": true, "ever": true,
	"everything": true, "executor": true, "file": true,
	"file-dest": true, "groups": true, "guidebook": true,
	"gust": true, "hail": true, "hamlet": true,
	"handbook": true, "havoc": true, "hidden": true,
	"idle": true, "interface": true, "job": true,
	"keys": true, "keystore": true, "limit": true,
	"logbook": true, "manual": true, "masked": true,
	"mode": true, "monsoon": true, "mutiny": true,
	"nation": true, "never": true, "obscured": true,
	"ops": true, "organizations": true, "own-account": true,
	"pack": true, "pandemonium": true, "parish": true,
	"partners": true, "payloads": true, "permissions": true,
	"plan": true, "policies": true, "prefecture": true,
	"projects": true, "rain": true, "ready": true,
	"rebellion": true, "riot": true, "roles": true,
	"routing": true, "run": true, "schematic": true,
	"scrapbook": true, "silent": true, "size": true,
	"squall": true, "storm": true, "surge": true,
	"task": true, "teams": true, "tempest": true,
	"template-dir": true, "textbook": true, "tide": true,
	"township": true, "truststore": true, "turmoil": true,
	"uproar": true, "veiled": true, "vendors": true,
	"village": true, "wakeful": true, "wave": true,
	"work": true, "workbook": true, "workspaces": true,
}

var (
	next48GluedLongRe = regexp.MustCompile(
		`^--(nation|country|county|borough|township|canton|prefecture|village)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next48SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(nntp|irc|xmpp|stun|turn|svn|afs|pop3):([^/\\].*)?$`)
	next48TabSchemeRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]*\t://(.*)$`)
)

func next48BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next48AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next48MultiplierBodies)
}

func next48HostValueBody(body string) bool {
	for _, suf := range next48HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next48KnownTrapBody(body string, countContext, multContext bool) bool {
	if next48BodyTrap(body, multContext) ||
		next48HostValueBody(body) {
		return true
	}
	return next47KnownTrapBody(body, countContext,
		multContext)
}

func next48AbbrevTrap(tok, body string, multContext bool) bool {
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
		next48SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next48MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"nation", "country", "county",
				"borough", "township",
				"village", "hamlet", "parish",
				"canton", "prefecture",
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
			!next48SeededExemptBodies[tail] {
			for _, suf := range next48HostValueSuffixes {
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
		next48AlwaysBodies, next47AlwaysBodies,
		next46AlwaysBodies, next45AlwaysBodies,
		next44AlwaysBodies, next43AlwaysBodies,
		next42AlwaysBodies, next41AlwaysBodies,
		next40AlwaysBodies, next39AlwaysBodies,
		next38AlwaysBodies, next37AlwaysBodies,
		next36AlwaysBodies, next35AlwaysBodies,
	}
	if multContext {
		lists = append(lists, next48MultiplierBodies)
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

func next48SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next48KnownTrapBody(body, countContext,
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
	if trimmed := strings.TrimRight(rest, "+<>|\\"); trimmed != rest {
		body := strings.ReplaceAll(
			strings.ToLower(trimmed), "_", "-")
		if known(body) {
			return true
		}
	}
	body := strings.ReplaceAll(
		strings.ToLower(rest), "_", "-")
	for _, pre := range []string{
		"sub-", "co-", "bi-", "tri-",
		"demi-",
	} {
		if strings.HasPrefix(body, pre) &&
			known(body[len(pre):]) {
			return true
		}
	}
	for _, suf := range []string{
		"-field", "-entry", "-value",
		"-key", "-item",
	} {
		if strings.HasSuffix(body, suf) &&
			known(body[:len(body)-len(suf)]) {
			return true
		}
	}
	if rest != strings.ToLower(rest) &&
		next31ExactIn(body, next48AlwaysBodies) {
		return true
	}
	if strings.Contains(rest, "_") &&
		next31ExactIn(body, next48AlwaysBodies) {
		return true
	}
	return false
}

func next48EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_NATION", "_COUNTRY", "_COUNTY",
			"_BOROUGH", "_TOWNSHIP",
			"_VILLAGE", "_HAMLET", "_PARISH",
			"_CANTON", "_PREFECTURE",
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

func next48HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"nation", "country", "county",
		"borough", "township", "village",
		"hamlet", "parish", "canton",
		"prefecture",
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

// next48URLShapeRest: URL normalization round-11 shape
// pehchano, host hissa lautao (value-aware caller).
func next48URLShapeRest(tok string) (string, bool) {
	for _, pre := range []string{
		"\u2216\u2216", "\u29fb",
		"\u2216", "\u29f7", "\u29f6",
	} {
		if strings.HasPrefix(tok, pre) {
			return tok[len(pre):], true
		}
	}
	if next48SchemeNoSlashRe.MatchString(tok) {
		if j := strings.Index(tok, ":"); j >= 0 {
			return tok[j+1:], true
		}
	}
	return "", false
}

func next48URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		rest, shape := next48URLShapeRest(tok)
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

func next48HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
			case '\u17b4', '\u17b5', '\u2800':
				return -1
			case '\u0585':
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

// argvNext48Trap is the combined NEXT48 guard for the
// three derivation/rewrite choke points.
func argvNext48Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next48WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next48EnvTrap(argv, reserved) {
		return true
	}
	if next48URLHostTrap(argv, reserved) {
		return true
	}
	if next48HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next48SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next48GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next48KnownTrapBody(body, countContext,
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
			if next48BodyTrap(body, multContext) ||
				next48HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next48BodyTrap(body, multContext) ||
					next48HostValueBody(body) {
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
		if next48SeededExemptBodies[body] &&
			!next31ExactIn(body, next48AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next48MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next48HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next48AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next48MultiplierBodies) {
			return true
		}
		if next48HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next48HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next48BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next48BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next48AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext48Trap: stdin round-13 roop (value-aware,
// wahi host stdin honest). Sirf BudgetFromArgv par.
func stdinNext48Trap(argv []string, stdin string) bool {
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
		rest, shape := next48URLShapeRest(trim)
		if !shape {
			if m := next48TabSchemeRe.FindStringSubmatch(trim); m != nil {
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
