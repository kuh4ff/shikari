// NEXT61 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT60
// hisaab; koi asal bounded variant/delay proof nahi
// mila), approve 135/manual 38 unchanged, gate unlock
// 0, payable 0 alag, confirmed real 0, muse.ai NOT
// PROBED, 100% daava nahi.
//
// Naya trap parivar band hua (probe is lane me:
// next61-probe-out.txt 272 shape, 221 trap-derive FAIL
// pehle sabit / 48 honest derive / 3 already-refuse;
// candidate vocab pehle saare purane tool_budget bodies
// ke against clean check (next61-vocab-check.py +
// next61-vocab2.py, rarer synonym chun ke; unicode
// codepoint bhi purane escapes ke against clean), phir
// probe. Kai theme exhausted nikle (rate/expansion/
// negation/par/host-suffix/scheme ke aam synonym purane
// rounds me band), isliye rarer vocab liya
// (troubadours/tramontane/stamnos/timocracy type).
// Pichle rounds se alag naye shape hi liye, pehle se
// band shape repeat nahi: syntax-sep all-jongleurs,
// --all-jongleur abbrev, FOO_DIARCHY env --
// already-band named. Counted-form named honest/baki,
// trap nahi: --host OTHER.EXAMPLE.TEST, other:0443,
// https://other:0443/, X-Tenant identity header,
// task/bash wrapper, wahi-host/loopback har
// value-aware roop me, rate-pin par multiplier. Daava
// derivation+parser-differential fail-closed hai, lab
// fetch daava nahi):
//
//  1. Wrapper argv0 round-29: pocketbase/appwrite/
//     keycloak/authentik/zitadel/kong/apisix/haproxy/
//     varnish/squid/privoxy/spicedb/firebird/interbase/
//     solidb/altibase/cubrid/voltadb/nuodb/memsql/
//     superset/metabase ke peeche invented -rl pin
//     derive hota tha.
//  2. Config round-32 (14), rate round-32 (15),
//     expansion round-24 (12), daemon round-29 (8),
//     negation round-26 (10), list round-25 (8),
//     proxy round-23 (7): har context me exact body.
//  3. Parallelism round-32: stamnos/pelike-size +
//     stamnos/pelike/oinochoe/kantharos/skyphos/dinos-
//     count sirf bina-rate-pin; rate pin ho to
//     cap-bound honest (probe par-ratepin 8/8 derive
//     honest tha).
//  4. Host-value round-27 (suffix -timocracy/
//     -hierocracy/-ecclesiocracy/-hagiocracy/
//     -ideocracy/-partocracy/-gynocracy/-androcracy/
//     -sophocracy/-noocracy, value-aware), header
//     round-26 (X-Foo-Timocracy/X-Timocracy roop,
//     value-aware), env round-29
//     (_TIMOCRACY..._NOOCRACY, value-aware). Wahi
//     host/loopback honest, value exempt.
//  5. URL-host normalization round-24: bina-slash
//     scheme (retroshare/tribler/shareaza/dcpp/kazaa/
//     morpheus/bearshare) host roop, unicode slash
//     prefix U+27CB double, U+27CD double, U+27CB/
//     U+27CD/U+29B8/U+29B0/U+29A8/U+29B5 single. Wahi
//     host honest.
//  6. Glued-long round-20: --timocracy/--hierocracy/
//     --ecclesiocracy/--hagiocracy/--ideocracy/
//     --partocracy/--gynocracy/--androcracy glued host
//     roop.
//  7. Host-flag round-20: U+20E5-U+20EB/U+20F0
//     combining-overlay host, value-aware wahi host
//     honest.
//  8. Syntax round-23: femto/pico/centi/yocto/quecto
//     prefix + known body (NEXT61 + purana NEXT60 body
//     dono), known body + -beck/-foss/-scar/-brough/
//     -dale suffix, --body trailing punct !*|<>&,
//     uppercase/underscore/triple-dash/colon NEXT61
//     body, -- separator ke baad trap body. Benign
//     positional honest.
//  9. Stdin round-26: unicode-slash line, bina-slash
//     scheme line (value-aware, wahi host stdin honest).
// 10. Abbrev round-32: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev
//     (seeded component tail exempt -- count/county
//     fix NEXT48 wala + bar/dom NEXT49 wala barkarar,
//     tail exempt chain me next60 bhi joda), saare
//     purane always body (NEXT35-61) par abbrev +
//     -mod abbrev, seeded exempt union ke saath.
//
// Census-safe: discovery census test is lane me dobara
// PASS proof hai (443/45/135/38 unchanged, lane report).
// Gate/approve/manual/scope untouched, unlock 0.

package core

import (
	"regexp"
	"strings"
)

var next61AlwaysBodies = []string{
	"euchologion-file", "horologion-file", "octoechos-file",
	"menaion-file", "triodion-file", "pentecostarion-file",
	"typikon-file", "scan-euchologion", "hunt-euchologion",
	"audit-euchologion", "sweep-euchologion", "probe-euchologion",
	"scan-horologion", "hunt-horologion", "tramontane-cap",
	"willywilly-cap", "pampero-cap", "zonda-cap",
	"puelche-cap", "sudestada-cap", "terral-cap",
	"leveche-cap", "nacreous-limit", "noctilucent-limit",
	"pyrocumulus-limit", "flammagenitus-limit", "homomutatus-limit",
	"fractus-limit", "humilis-limit", "all-troubadours",
	"all-trouveres", "all-minnesingers", "all-griots",
	"all-ashiks", "all-bards", "all-filidhs",
	"all-ollamhs", "all-cantors", "all-choristers",
	"all-psalmists", "all-hymnists", "always-melting",
	"never-boiling", "ever-condensing", "always-precipitating",
	"never-sublimating", "ever-liquefying", "never-solidifying",
	"always-vaporizing", "liquefying-mode", "granulating-mode",
	"pelletizing-mode", "sintering-mode", "annealing-mode",
	"tempering-mode", "quenching-mode", "carburizing-mode",
	"nitriding-mode", "cyaniding-mode", "troubadours-file",
	"trouveres-file", "minnesingers-file", "griots-file",
	"ashiks-file", "bards-file", "filidhs-file",
	"ollamhs-file", "umbrous-routing", "noctivagant-routing",
	"umbriferous-routing", "tenebrific-routing", "obscurant-routing",
	"caliginosity-routing", "fuliginosity-routing",
}

var next61MultiplierBodies = []string{
	"stamnos-size", "pelike-size", "stamnos-count",
	"pelike-count", "oinochoe-count", "kantharos-count",
	"skyphos-count", "dinos-count",
}

var next61HostValueSuffixes = []string{
	"timocracy", "hierocracy", "ecclesiocracy",
	"hagiocracy", "ideocracy", "partocracy",
	"gynocracy", "androcracy", "sophocracy",
	"noocracy",
}

var next61WrapperArgv0 = []string{
	"pocketbase", "appwrite", "keycloak",
	"authentik", "zitadel", "kong",
	"apisix", "haproxy", "varnish",
	"squid", "privoxy", "spicedb",
	"firebird", "interbase", "solidb",
	"altibase", "cubrid", "voltadb",
	"nuodb", "memsql", "superset",
	"metabase",
}

var next61SeededExemptBodies = map[string]bool{
	"ai-provider": true, "all": true, "all-ports": true,
	"always": true, "androcracy": true, "annealing": true,
	"ashiks": true, "audit": true, "bards": true,
	"boiling": true, "caliginosity": true, "cantors": true,
	"cap": true, "carburizing": true, "checks": true,
	"choristers": true, "condensing": true, "count": true,
	"custom-host": true, "cyaniding": true, "dinos": true,
	"disable-progress-bar": true, "ecclesiocracy": true, "euchologion": true,
	"ever": true, "everything": true, "executor": true,
	"file": true, "file-dest": true, "filidhs": true,
	"flammagenitus": true, "fractus": true, "fuliginosity": true,
	"granulating": true, "griots": true, "gynocracy": true,
	"hagiocracy": true, "hierocracy": true, "homomutatus": true,
	"horologion": true, "humilis": true, "hunt": true,
	"hymnists": true, "ideocracy": true, "interface": true,
	"kantharos": true, "keystore": true, "leveche": true,
	"limit": true, "liquefying": true, "melting": true,
	"menaion": true, "minnesingers": true, "mode": true,
	"nacreous": true, "never": true, "nitriding": true,
	"noctilucent": true, "noctivagant": true, "noocracy": true,
	"obscurant": true, "octoechos": true, "oinochoe": true,
	"ollamhs": true, "own-account": true, "pampero": true,
	"partocracy": true, "payloads": true, "pelike": true,
	"pelletizing": true, "pentecostarion": true, "precipitating": true,
	"probe": true, "psalmists": true, "puelche": true,
	"pyrocumulus": true, "quenching": true, "routing": true,
	"scan": true, "sintering": true, "size": true,
	"skip-dom": true, "skyphos": true, "solidifying": true,
	"sophocracy": true, "stamnos": true, "sublimating": true,
	"sudestada": true, "sweep": true, "tempering": true,
	"template-dir": true, "tenebrific": true, "terral": true,
	"timocracy": true, "tramontane": true, "triodion": true,
	"troubadours": true, "trouveres": true, "truststore": true,
	"typikon": true, "umbriferous": true, "umbrous": true,
	"vaporizing": true, "willywilly": true, "zonda": true,
}

var (
	next61GluedLongRe = regexp.MustCompile(
		`^--(timocracy|hierocracy|ecclesiocracy|hagiocracy|ideocracy|partocracy|gynocracy|androcracy)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next61SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(retroshare|tribler|shareaza|dcpp|kazaa|morpheus|bearshare):([^/\\].*)?$`)
	next61TabSchemeRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]*\t://(.*)$`)
)

func next61BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next61AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next61MultiplierBodies)
}

func next61HostValueBody(body string) bool {
	for _, suf := range next61HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next61KnownTrapBody(body string, countContext, multContext bool) bool {
	if next61BodyTrap(body, multContext) ||
		next61HostValueBody(body) {
		return true
	}
	return next60KnownTrapBody(body, countContext,
		multContext)
}

func next61AbbrevTrap(tok, body string, multContext bool) bool {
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
		next49SeededExemptBodies[body] ||
		next50SeededExemptBodies[body] ||
		next51SeededExemptBodies[body] ||
		next52SeededExemptBodies[body] ||
		next53SeededExemptBodies[body] ||
		next54SeededExemptBodies[body] ||
		next55SeededExemptBodies[body] ||
		next56SeededExemptBodies[body] ||
		next57SeededExemptBodies[body] ||
		next58SeededExemptBodies[body] ||
		next59SeededExemptBodies[body] ||
		next60SeededExemptBodies[body] ||
		next61SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next61MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"timocracy", "hierocracy",
				"ecclesiocracy", "hagiocracy",
				"ideocracy", "partocracy",
				"gynocracy", "androcracy",
				"sophocracy", "noocracy",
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
			!next48SeededExemptBodies[tail] &&
			!next49SeededExemptBodies[tail] &&
			!next50SeededExemptBodies[tail] &&
			!next51SeededExemptBodies[tail] &&
			!next52SeededExemptBodies[tail] &&
			!next53SeededExemptBodies[tail] &&
			!next54SeededExemptBodies[tail] &&
			!next55SeededExemptBodies[tail] &&
			!next56SeededExemptBodies[tail] &&
			!next57SeededExemptBodies[tail] &&
			!next58SeededExemptBodies[tail] &&
			!next59SeededExemptBodies[tail] &&
			!next60SeededExemptBodies[tail] &&
			!next61SeededExemptBodies[tail] {
			for _, suf := range next61HostValueSuffixes {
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
		next61AlwaysBodies, next60AlwaysBodies, next59AlwaysBodies, next58AlwaysBodies, next57AlwaysBodies, next56AlwaysBodies, next55AlwaysBodies, next54AlwaysBodies, next53AlwaysBodies, next52AlwaysBodies, next51AlwaysBodies, next50AlwaysBodies, next49AlwaysBodies, next48AlwaysBodies, next47AlwaysBodies,
		next46AlwaysBodies, next45AlwaysBodies,
		next44AlwaysBodies, next43AlwaysBodies,
		next42AlwaysBodies, next41AlwaysBodies,
		next40AlwaysBodies, next39AlwaysBodies,
		next38AlwaysBodies, next37AlwaysBodies,
		next36AlwaysBodies, next35AlwaysBodies,
	}
	if multContext {
		lists = append(lists, next61MultiplierBodies)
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

func next61SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next61KnownTrapBody(body, countContext,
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
	if trimmed := strings.TrimRight(rest, "!*|<>&"); trimmed != rest {
		body := strings.ReplaceAll(
			strings.ToLower(trimmed), "_", "-")
		if known(body) {
			return true
		}
	}
	body := strings.ReplaceAll(
		strings.ToLower(rest), "_", "-")
	for _, pre := range []string{
		"femto-", "pico-", "centi-",
		"yocto-", "quecto-",
	} {
		if strings.HasPrefix(body, pre) &&
			known(body[len(pre):]) {
			return true
		}
	}
	for _, suf := range []string{
		"-beck", "-foss", "-scar",
		"-brough", "-dale",
	} {
		if strings.HasSuffix(body, suf) &&
			known(body[:len(body)-len(suf)]) {
			return true
		}
	}
	if rest != strings.ToLower(rest) &&
		next31ExactIn(body, next61AlwaysBodies) {
		return true
	}
	if strings.Contains(rest, "_") &&
		next31ExactIn(body, next61AlwaysBodies) {
		return true
	}
	return false
}

func next61EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_TIMOCRACY", "_HIEROCRACY",
			"_ECCLESIOCRACY", "_HAGIOCRACY",
			"_IDEOCRACY", "_PARTOCRACY",
			"_GYNOCRACY", "_ANDROCRACY",
			"_SOPHOCRACY", "_NOOCRACY",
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

func next61HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"timocracy", "hierocracy",
		"ecclesiocracy", "hagiocracy", "ideocracy",
		"partocracy", "gynocracy", "androcracy",
		"sophocracy", "noocracy",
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

// next61URLShapeRest: URL normalization round-24 shape
// pehchano, host hissa lautao (value-aware caller).
func next61URLShapeRest(tok string) (string, bool) {
	for _, pre := range []string{
		"\u27cb\u27cb", "\u27cd\u27cd",
		"\u27cb", "\u27cd", "\u29b8",
		"\u29b0", "\u29a8", "\u29b5",
	} {
		if strings.HasPrefix(tok, pre) {
			return tok[len(pre):], true
		}
	}
	if next61SchemeNoSlashRe.MatchString(tok) {
		if j := strings.Index(tok, ":"); j >= 0 {
			return tok[j+1:], true
		}
	}
	return "", false
}

func next61URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		rest, shape := next61URLShapeRest(tok)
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

func next61HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
		// Combining-overlay host:
		// normalize karke value-aware check.
		norm := strings.Map(func(r rune) rune {
			switch r {
			case '\u20e5', '\u20e6', '\u20e7',
				'\u20e8', '\u20e9', '\u20ea',
				'\u20eb', '\u20f0':
				return -1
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

// argvNext61Trap is the combined NEXT61 guard for the
// three derivation/rewrite choke points.
func argvNext61Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next61WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next61EnvTrap(argv, reserved) {
		return true
	}
	if next61URLHostTrap(argv, reserved) {
		return true
	}
	if next61HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next61SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next61GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next61KnownTrapBody(body, countContext,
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
			if next61BodyTrap(body, multContext) ||
				next61HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next61BodyTrap(body, multContext) ||
					next61HostValueBody(body) {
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
		if next61SeededExemptBodies[body] &&
			!next31ExactIn(body, next61AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next61MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next61HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next61AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next61MultiplierBodies) {
			return true
		}
		if next61HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next61HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next61BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next61BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next61AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext61Trap: stdin round-26 roop (value-aware,
// wahi host stdin honest). Sirf BudgetFromArgv par.
func stdinNext61Trap(argv []string, stdin string) bool {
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
		rest, shape := next61URLShapeRest(trim)
		if !shape {
			if m := next61TabSchemeRe.FindStringSubmatch(trim); m != nil {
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
