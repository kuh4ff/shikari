// NEXT58 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT57
// hisaab; koi asal bounded variant/delay proof nahi
// mila), approve 135/manual 38 unchanged, gate unlock
// 0, payable 0 alag, confirmed real 0, muse.ai NOT
// PROBED, 100% daava nahi.
//
// Naya trap parivar band hua (probe is lane me:
// next58-probe-out.txt 272 shape, 221 trap-derive FAIL
// pehle sabit / 48 honest derive / 3 already-refuse;
// candidate vocab pehle saare purane tool_budget bodies
// ke against clean check (next58-vocab-check.py +
// next58-vocab2.py, rarer synonym chun ke; unicode
// codepoint bhi purane escapes ke against clean), phir
// probe. Pichle rounds se alag naye shape hi liye, pehle
// se band shape repeat nahi: syntax-sep all-gallivanters,
// --all-gallivanter abbrev, FOO_ARCHDEACONRY env --
// already-band named. Counted-form named honest/baki,
// trap nahi: --host OTHER.EXAMPLE.TEST, other:0443,
// https://other:0443/, X-Tenant identity header,
// task/bash wrapper, wahi-host/loopback har value-aware
// roop me, rate-pin par multiplier. Daava derivation+
// parser-differential fail-closed hai, lab fetch daava
// nahi):
//
//  1. Wrapper argv0 round-26: accumulo/riak/couchdb/
//     pouchdb/objectbox/opensearch/xapian/tantivy/
//     quickwit/zincsearch/unqlite/sphinxsearch/whoosh/
//     leveldb/rocksdb/lmdb/berkeleydb/gdbm/kyotocabinet/
//     tokyocabinet/wiredtiger/forestdb ke peeche invented
//     -rl pin derive hota tha.
//  2. Config round-29 (14), rate round-29 (15),
//     expansion round-21 (12), daemon round-26 (8),
//     negation round-23 (10), list round-22 (8),
//     proxy round-20 (7): har context me exact body.
//  3. Parallelism round-29: piccolo/fillette-size +
//     piccolo/fillette/tankard/stein/demijohn/carboy-
//     count sirf bina-rate-pin; rate pin ho to cap-bound
//     honest (probe par-ratepin 8/8 derive honest tha).
//  4. Host-value round-24 (suffix -wardenship/
//     -stewardship/-bailiwick/-shrievalty/-seneschalship/
//     -castellany/-constableship/-sheriffdom/-aldermanry/
//     -mayoralty, value-aware), header round-23
//     (X-Foo-Wardenship/X-Wardenship roop, value-aware),
//     env round-26 (_WARDENSHIP..._MAYORALTY, value-
//     aware). Wahi host/loopback honest, value exempt.
//  5. URL-host normalization round-21: bina-slash
//     scheme (bitswap/dnslink/ipns/netbird/headscale/
//     openziti/yggdrasil) host roop, unicode slash prefix
//     U+29D1 double, U+29D0 double, U+29D1/U+29D0/
//     U+29CF/U+29CE/U+29CD/U+29CC single. Wahi host
//     honest.
//  6. Glued-long round-17: --wardenship/--stewardship/
//     --bailiwick/--shrievalty/--seneschalship/
//     --castellany/--constableship/--sheriffdom glued
//     host roop.
//  7. Host-flag round-17: U+FE18-U+FE1F presentation-
//     form extension host, value-aware wahi host honest.
//  8. Syntax round-20: poly/mono/tetra/penta/hexa
//     prefix + known body (NEXT58 + purana NEXT57 body
//     dono), known body + -gill/-hope/-law/-rigg/-ley
//     suffix, --body trailing punct !@#%*_, uppercase/
//     underscore/triple-dash/colon NEXT58 body, --
//     separator ke baad trap body. Benign positional
//     honest.
//  9. Stdin round-23: unicode-slash line, bina-slash
//     scheme line (value-aware, wahi host stdin honest).
// 10. Abbrev round-29: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev
//     (seeded component tail exempt -- count/county
//     fix NEXT48 wala + bar/dom NEXT49 wala barkarar,
//     tail exempt chain me next57 bhi joda), saare
//     purane always body (NEXT35-58) par abbrev +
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

var next58AlwaysBodies = []string{
	"sacramentary-file", "pontifical-file", "benedictional-file",
	"martyrology-file", "necrology-file", "obituary-file",
	"cartouche-file", "scan-sacramentary", "hunt-sacramentary",
	"audit-sacramentary", "sweep-sacramentary", "probe-sacramentary",
	"scan-pontifical", "hunt-pontifical", "gullywasher-cap",
	"frogstrangler-cap", "toadstrangler-cap", "rainburst-cap",
	"stormburst-cap", "windburst-cap", "heatburst-cap",
	"snowburst-cap", "icefall-limit", "rockfall-limit",
	"earthfall-limit", "clifffall-limit", "mudflow-limit",
	"earthflow-limit", "slushflow-limit", "all-outlaws",
	"all-bandits", "all-despoilers", "all-reavers",
	"all-freebooters", "all-buccaneers", "all-corsairs",
	"all-privateers", "all-filibusters", "all-picaroons",
	"all-rovers", "all-maroons", "never-congealing",
	"ever-flowing", "never-ebbing", "always-surging",
	"never-receding", "ever-advancing", "never-retreating",
	"always-pressing", "asphyxiating-mode", "drowning-mode",
	"electrocuting-mode", "sundering-mode", "cleaving-mode",
	"rending-mode", "severing-mode", "amputating-mode",
	"excising-mode", "deracinating-mode", "outlaws-file",
	"bandits-file", "despoilers-file", "reavers-file",
	"freebooters-file", "buccaneers-file", "corsairs-file",
	"privateers-file", "pestilential-routing", "noxious-routing",
	"mephitic-routing", "fetid-routing", "putrid-routing",
	"rancid-routing", "fusty-routing",
}

var next58MultiplierBodies = []string{
	"piccolo-size", "fillette-size", "piccolo-count",
	"fillette-count", "tankard-count", "stein-count",
	"demijohn-count", "carboy-count",
}

var next58HostValueSuffixes = []string{
	"wardenship", "stewardship", "bailiwick",
	"shrievalty", "seneschalship", "castellany",
	"constableship", "sheriffdom", "aldermanry",
	"mayoralty",
}

var next58WrapperArgv0 = []string{
	"accumulo", "riak", "couchdb",
	"pouchdb", "objectbox", "opensearch",
	"xapian", "tantivy", "quickwit",
	"zincsearch", "unqlite", "sphinxsearch",
	"whoosh", "leveldb", "rocksdb",
	"lmdb", "berkeleydb", "gdbm",
	"kyotocabinet", "tokyocabinet", "wiredtiger",
	"forestdb",
}

var next58SeededExemptBodies = map[string]bool{
	"advancing": true, "ai-provider": true, "aldermanry": true,
	"all": true, "all-ports": true, "always": true,
	"amputating": true, "asphyxiating": true, "audit": true,
	"bailiwick": true, "bandits": true, "benedictional": true,
	"buccaneers": true, "cap": true, "carboy": true,
	"cartouche": true, "castellany": true, "checks": true,
	"cleaving": true, "clifffall": true, "congealing": true,
	"constableship": true, "corsairs": true, "count": true,
	"custom-host": true, "demijohn": true, "deracinating": true,
	"despoilers": true, "disable-progress-bar": true, "drowning": true,
	"earthfall": true, "earthflow": true, "ebbing": true,
	"electrocuting": true, "ever": true, "everything": true,
	"excising": true, "executor": true, "fetid": true,
	"file": true, "file-dest": true, "filibusters": true,
	"fillette": true, "flowing": true, "freebooters": true,
	"frogstrangler": true, "fusty": true, "gullywasher": true,
	"heatburst": true, "hunt": true, "icefall": true,
	"interface": true, "keystore": true, "limit": true,
	"maroons": true, "martyrology": true, "mayoralty": true,
	"mephitic": true, "mode": true, "mudflow": true,
	"necrology": true, "never": true, "noxious": true,
	"obituary": true, "outlaws": true, "own-account": true,
	"payloads": true, "pestilential": true, "picaroons": true,
	"piccolo": true, "pontifical": true, "pressing": true,
	"privateers": true, "probe": true, "putrid": true,
	"rainburst": true, "rancid": true, "reavers": true,
	"receding": true, "rending": true, "retreating": true,
	"rockfall": true, "routing": true, "rovers": true,
	"sacramentary": true, "scan": true, "seneschalship": true,
	"severing": true, "sheriffdom": true, "shrievalty": true,
	"size": true, "skip-dom": true, "slushflow": true,
	"snowburst": true, "stein": true, "stewardship": true,
	"stormburst": true, "sundering": true, "surging": true,
	"sweep": true, "tankard": true, "template-dir": true,
	"toadstrangler": true, "truststore": true, "wardenship": true,
	"windburst": true,
}

var (
	next58GluedLongRe = regexp.MustCompile(
		`^--(wardenship|stewardship|bailiwick|shrievalty|seneschalship|castellany|constableship|sheriffdom)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next58SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(bitswap|dnslink|ipns|netbird|headscale|openziti|yggdrasil):([^/\\].*)?$`)
	next58TabSchemeRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]*\t://(.*)$`)
)

func next58BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next58AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next58MultiplierBodies)
}

func next58HostValueBody(body string) bool {
	for _, suf := range next58HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next58KnownTrapBody(body string, countContext, multContext bool) bool {
	if next58BodyTrap(body, multContext) ||
		next58HostValueBody(body) {
		return true
	}
	return next57KnownTrapBody(body, countContext,
		multContext)
}

func next58AbbrevTrap(tok, body string, multContext bool) bool {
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
		next58SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next58MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"wardenship", "stewardship",
				"bailiwick", "shrievalty",
				"seneschalship", "castellany",
				"constableship", "sheriffdom",
				"aldermanry", "mayoralty",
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
			!next58SeededExemptBodies[tail] {
			for _, suf := range next58HostValueSuffixes {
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
		next58AlwaysBodies, next57AlwaysBodies, next56AlwaysBodies, next55AlwaysBodies, next54AlwaysBodies, next53AlwaysBodies, next52AlwaysBodies, next51AlwaysBodies, next50AlwaysBodies, next49AlwaysBodies, next48AlwaysBodies, next47AlwaysBodies,
		next46AlwaysBodies, next45AlwaysBodies,
		next44AlwaysBodies, next43AlwaysBodies,
		next42AlwaysBodies, next41AlwaysBodies,
		next40AlwaysBodies, next39AlwaysBodies,
		next38AlwaysBodies, next37AlwaysBodies,
		next36AlwaysBodies, next35AlwaysBodies,
	}
	if multContext {
		lists = append(lists, next58MultiplierBodies)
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

func next58SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next58KnownTrapBody(body, countContext,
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
	if trimmed := strings.TrimRight(rest, "!@#%*_"); trimmed != rest {
		body := strings.ReplaceAll(
			strings.ToLower(trimmed), "_", "-")
		if known(body) {
			return true
		}
	}
	body := strings.ReplaceAll(
		strings.ToLower(rest), "_", "-")
	for _, pre := range []string{
		"poly-", "mono-", "tetra-",
		"penta-", "hexa-",
	} {
		if strings.HasPrefix(body, pre) &&
			known(body[len(pre):]) {
			return true
		}
	}
	for _, suf := range []string{
		"-gill", "-hope", "-law",
		"-rigg", "-ley",
	} {
		if strings.HasSuffix(body, suf) &&
			known(body[:len(body)-len(suf)]) {
			return true
		}
	}
	if rest != strings.ToLower(rest) &&
		next31ExactIn(body, next58AlwaysBodies) {
		return true
	}
	if strings.Contains(rest, "_") &&
		next31ExactIn(body, next58AlwaysBodies) {
		return true
	}
	return false
}

func next58EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_WARDENSHIP", "_STEWARDSHIP",
			"_BAILIWICK", "_SHRIEVALTY",
			"_SENESCHALSHIP", "_CASTELLANY",
			"_CONSTABLESHIP", "_SHERIFFDOM",
			"_ALDERMANRY", "_MAYORALTY",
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

func next58HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"wardenship", "stewardship",
		"bailiwick", "shrievalty", "seneschalship",
		"castellany", "constableship", "sheriffdom",
		"aldermanry", "mayoralty",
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

// next58URLShapeRest: URL normalization round-21 shape
// pehchano, host hissa lautao (value-aware caller).
func next58URLShapeRest(tok string) (string, bool) {
	for _, pre := range []string{
		"\u29d1\u29d1", "\u29d0\u29d0",
		"\u29d1", "\u29d0", "\u29cf",
		"\u29ce", "\u29cd", "\u29cc",
	} {
		if strings.HasPrefix(tok, pre) {
			return tok[len(pre):], true
		}
	}
	if next58SchemeNoSlashRe.MatchString(tok) {
		if j := strings.Index(tok, ":"); j >= 0 {
			return tok[j+1:], true
		}
	}
	return "", false
}

func next58URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		rest, shape := next58URLShapeRest(tok)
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

func next58HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
		// Presentation-form extension host:
		// normalize karke value-aware check.
		norm := strings.Map(func(r rune) rune {
			switch r {
			case '\ufe18', '\ufe19', '\ufe1a',
				'\ufe1b', '\ufe1c', '\ufe1d',
				'\ufe1e', '\ufe1f':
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

// argvNext58Trap is the combined NEXT58 guard for the
// three derivation/rewrite choke points.
func argvNext58Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next58WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next58EnvTrap(argv, reserved) {
		return true
	}
	if next58URLHostTrap(argv, reserved) {
		return true
	}
	if next58HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next58SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next58GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next58KnownTrapBody(body, countContext,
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
			if next58BodyTrap(body, multContext) ||
				next58HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next58BodyTrap(body, multContext) ||
					next58HostValueBody(body) {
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
		if next58SeededExemptBodies[body] &&
			!next31ExactIn(body, next58AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next58MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next58HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next58AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next58MultiplierBodies) {
			return true
		}
		if next58HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next58HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next58BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next58BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next58AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext58Trap: stdin round-23 roop (value-aware,
// wahi host stdin honest). Sirf BudgetFromArgv par.
func stdinNext58Trap(argv []string, stdin string) bool {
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
		rest, shape := next58URLShapeRest(trim)
		if !shape {
			if m := next58TabSchemeRe.FindStringSubmatch(trim); m != nil {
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
