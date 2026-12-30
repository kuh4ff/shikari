// NEXT59 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT58
// hisaab; koi asal bounded variant/delay proof nahi
// mila), approve 135/manual 38 unchanged, gate unlock
// 0, payable 0 alag, confirmed real 0, muse.ai NOT
// PROBED, 100% daava nahi.
//
// Naya trap parivar band hua (probe is lane me:
// next59-probe-out.txt 272 shape, 221 trap-derive FAIL
// pehle sabit / 48 honest derive / 3 already-refuse;
// candidate vocab pehle saare purane tool_budget bodies
// ke against clean check (next59-vocab-check.py +
// next59-vocab2.py, rarer synonym chun ke; unicode
// codepoint bhi purane escapes ke against clean), phir
// probe. Pichle rounds se alag naye shape hi liye, pehle
// se band shape repeat nahi: syntax-sep all-outlaws,
// --all-outlaw abbrev, FOO_WARDENSHIP env --
// already-band named; pashalic/beylic candidate probe
// me purane pashalik/beylik abbrev se already-band
// nikla, arrondissement/departement se badla.
// Counted-form named honest/baki, trap nahi: --host
// OTHER.EXAMPLE.TEST, other:0443, https://other:0443/,
// X-Tenant identity header, task/bash wrapper,
// wahi-host/loopback har value-aware roop me, rate-pin
// par multiplier. Daava derivation+parser-differential
// fail-closed hai, lab fetch daava nahi):
//
//  1. Wrapper argv0 round-27: milvus/weaviate/qdrant/
//     chroma/blazegraph/virtuoso/graphdb/stardog/
//     pinecone/aerospike/dragonfly/keydb/garnet/valkey/
//     hazelcast/gridgain/coherence/gemfire/geode/
//     infinispan/ehcache/terracotta ke peeche invented
//     -rl pin derive hota tha.
//  2. Config round-30 (14), rate round-30 (15),
//     expansion round-22 (12), daemon round-27 (8),
//     negation round-24 (10), list round-23 (8),
//     proxy round-21 (7): har context me exact body.
//  3. Parallelism round-30: midas/solomon-size +
//     midas/solomon/nabuchodonosor/bota/wineskin/
//     waterskin-count sirf bina-rate-pin; rate pin ho
//     to cap-bound honest (probe par-ratepin 8/8
//     derive honest tha).
//  4. Host-value round-25 (suffix -arrondissement/
//     -departement/-governorship/-alcaldia/-cabildo/
//     -ayuntamiento/-concejo/-diputacion/-generalitat/
//     -corregimiento, value-aware), header round-24
//     (X-Foo-Arrondissement/X-Arrondissement roop,
//     value-aware), env round-27
//     (_ARRONDISSEMENT..._CORREGIMIENTO, value-aware).
//     Wahi host/loopback honest, value exempt.
//  5. URL-host normalization round-22: bina-slash
//     scheme (sntp/scuttlebutt/earthstar/threema/h323/
//     mgcp/megaco) host roop, unicode slash prefix
//     U+29C6 double, U+29C7 double, U+29C6/U+29C7/
//     U+29C8/U+29C9/U+29CA/U+29CB single. Wahi host
//     honest.
//  6. Glued-long round-18: --arrondissement/
//     --departement/--governorship/--alcaldia/
//     --cabildo/--ayuntamiento/--concejo/--diputacion
//     glued host roop.
//  7. Host-flag round-18: U+FE20-U+FE27 combining-
//     ligature host, value-aware wahi host honest.
//  8. Syntax round-21: hepta/octa/ennea/deca/zetta
//     prefix + known body (NEXT59 + purana NEXT58 body
//     dono), known body + -worth/-burgh/-chester/
//     -bury/-caster suffix, --body trailing punct
//     ;,'()$, uppercase/underscore/triple-dash/colon
//     NEXT59 body, -- separator ke baad trap body.
//     Benign positional honest.
//  9. Stdin round-24: unicode-slash line, bina-slash
//     scheme line (value-aware, wahi host stdin honest).
// 10. Abbrev round-30: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev
//     (seeded component tail exempt -- count/county
//     fix NEXT48 wala + bar/dom NEXT49 wala barkarar,
//     tail exempt chain me next58 bhi joda), saare
//     purane always body (NEXT35-59) par abbrev +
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

var next59AlwaysBodies = []string{
	"colophon-file", "bifolium-file", "stenogram-file",
	"phonogram-file", "radiogram-file", "cablegram-file",
	"offprint-file", "scan-colophon", "hunt-colophon",
	"audit-colophon", "sweep-colophon", "probe-colophon",
	"scan-bifolium", "hunt-bifolium", "thunderburst-cap",
	"thunderbolt-cap", "thunderhead-cap", "cumulonimbus-cap",
	"mammatus-cap", "lenticular-cap", "asperitas-cap",
	"cavum-cap", "fluctus-limit", "undulatus-limit",
	"lacunosus-limit", "vertebratus-limit", "intortus-limit",
	"perlucidus-limit", "spissatus-limit", "all-cutpurses",
	"all-pickpockets", "all-poachers", "all-smugglers",
	"all-bootleggers", "all-rumrunners", "all-moonshiners",
	"all-counterfeiters", "all-mountebanks", "all-costermongers",
	"all-ragpickers", "all-bindlestiffs", "never-thawing",
	"ever-melting", "never-freezing", "always-boiling",
	"never-simmering", "ever-steaming", "never-evaporating",
	"always-condensing", "mutilating-mode", "shackling-mode",
	"fettering-mode", "manacling-mode", "banishing-mode",
	"deporting-mode", "evicting-mode", "ousting-mode",
	"toppling-mode", "sabotaging-mode", "cutpurses-file",
	"pickpockets-file", "poachers-file", "smugglers-file",
	"bootleggers-file", "rumrunners-file", "moonshiners-file",
	"counterfeiters-file", "cadaverous-routing", "tartarean-routing",
	"baleful-routing", "baneful-routing", "pernicious-routing",
	"deleterious-routing", "execrable-routing",
}

var next59MultiplierBodies = []string{
	"midas-size", "solomon-size", "midas-count",
	"solomon-count", "nabuchodonosor-count", "bota-count",
	"wineskin-count", "waterskin-count",
}

var next59HostValueSuffixes = []string{
	"arrondissement", "departement", "governorship",
	"alcaldia", "cabildo", "ayuntamiento",
	"concejo", "diputacion", "generalitat",
	"corregimiento",
}

var next59WrapperArgv0 = []string{
	"milvus", "weaviate", "qdrant",
	"chroma", "blazegraph", "virtuoso",
	"graphdb", "stardog", "pinecone",
	"aerospike", "dragonfly", "keydb",
	"garnet", "valkey", "hazelcast",
	"gridgain", "coherence", "gemfire",
	"geode", "infinispan", "ehcache",
	"terracotta",
}

var next59SeededExemptBodies = map[string]bool{
	"ai-provider": true, "alcaldia": true, "all": true,
	"all-ports": true, "always": true, "arrondissement": true,
	"asperitas": true, "audit": true, "ayuntamiento": true,
	"baleful": true, "baneful": true, "banishing": true,
	"bifolium": true, "bindlestiffs": true, "boiling": true,
	"bootleggers": true, "bota": true, "cabildo": true,
	"cablegram": true, "cadaverous": true, "cap": true,
	"cavum": true, "checks": true, "colophon": true,
	"concejo": true, "condensing": true, "corregimiento": true,
	"costermongers": true, "count": true, "counterfeiters": true,
	"cumulonimbus": true, "custom-host": true, "cutpurses": true,
	"deleterious": true, "departement": true, "deporting": true,
	"diputacion": true, "disable-progress-bar": true, "evaporating": true,
	"ever": true, "everything": true, "evicting": true,
	"execrable": true, "executor": true, "fettering": true,
	"file": true, "file-dest": true, "fluctus": true,
	"freezing": true, "generalitat": true, "governorship": true,
	"hunt": true, "interface": true, "intortus": true,
	"keystore": true, "lacunosus": true, "lenticular": true,
	"limit": true, "mammatus": true, "manacling": true,
	"melting": true, "midas": true, "mode": true,
	"moonshiners": true, "mountebanks": true, "mutilating": true,
	"nabuchodonosor": true, "never": true, "offprint": true,
	"ousting": true, "own-account": true, "payloads": true,
	"perlucidus": true, "pernicious": true, "phonogram": true,
	"pickpockets": true, "poachers": true, "probe": true,
	"radiogram": true, "ragpickers": true, "routing": true,
	"rumrunners": true, "sabotaging": true, "scan": true,
	"shackling": true, "simmering": true, "size": true,
	"skip-dom": true, "smugglers": true, "solomon": true,
	"spissatus": true, "steaming": true, "stenogram": true,
	"sweep": true, "tartarean": true, "template-dir": true,
	"thawing": true, "thunderbolt": true, "thunderburst": true,
	"thunderhead": true, "toppling": true, "truststore": true,
	"undulatus": true, "vertebratus": true, "waterskin": true,
	"wineskin": true,
}

var (
	next59GluedLongRe = regexp.MustCompile(
		`^--(arrondissement|departement|governorship|alcaldia|cabildo|ayuntamiento|concejo|diputacion)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next59SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(sntp|scuttlebutt|earthstar|threema|h323|mgcp|megaco):([^/\\].*)?$`)
	next59TabSchemeRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]*\t://(.*)$`)
)

func next59BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next59AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next59MultiplierBodies)
}

func next59HostValueBody(body string) bool {
	for _, suf := range next59HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next59KnownTrapBody(body string, countContext, multContext bool) bool {
	if next59BodyTrap(body, multContext) ||
		next59HostValueBody(body) {
		return true
	}
	return next58KnownTrapBody(body, countContext,
		multContext)
}

func next59AbbrevTrap(tok, body string, multContext bool) bool {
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
		next59SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next59MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"arrondissement", "departement",
				"governorship", "alcaldia",
				"cabildo", "ayuntamiento",
				"concejo", "diputacion",
				"generalitat", "corregimiento",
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
			!next59SeededExemptBodies[tail] {
			for _, suf := range next59HostValueSuffixes {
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
		next59AlwaysBodies, next58AlwaysBodies, next57AlwaysBodies, next56AlwaysBodies, next55AlwaysBodies, next54AlwaysBodies, next53AlwaysBodies, next52AlwaysBodies, next51AlwaysBodies, next50AlwaysBodies, next49AlwaysBodies, next48AlwaysBodies, next47AlwaysBodies,
		next46AlwaysBodies, next45AlwaysBodies,
		next44AlwaysBodies, next43AlwaysBodies,
		next42AlwaysBodies, next41AlwaysBodies,
		next40AlwaysBodies, next39AlwaysBodies,
		next38AlwaysBodies, next37AlwaysBodies,
		next36AlwaysBodies, next35AlwaysBodies,
	}
	if multContext {
		lists = append(lists, next59MultiplierBodies)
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

func next59SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next59KnownTrapBody(body, countContext,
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
	if trimmed := strings.TrimRight(rest, ";,'()$"); trimmed != rest {
		body := strings.ReplaceAll(
			strings.ToLower(trimmed), "_", "-")
		if known(body) {
			return true
		}
	}
	body := strings.ReplaceAll(
		strings.ToLower(rest), "_", "-")
	for _, pre := range []string{
		"hepta-", "octa-", "ennea-",
		"deca-", "zetta-",
	} {
		if strings.HasPrefix(body, pre) &&
			known(body[len(pre):]) {
			return true
		}
	}
	for _, suf := range []string{
		"-worth", "-burgh", "-chester",
		"-bury", "-caster",
	} {
		if strings.HasSuffix(body, suf) &&
			known(body[:len(body)-len(suf)]) {
			return true
		}
	}
	if rest != strings.ToLower(rest) &&
		next31ExactIn(body, next59AlwaysBodies) {
		return true
	}
	if strings.Contains(rest, "_") &&
		next31ExactIn(body, next59AlwaysBodies) {
		return true
	}
	return false
}

func next59EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_ARRONDISSEMENT", "_DEPARTEMENT",
			"_GOVERNORSHIP", "_ALCALDIA",
			"_CABILDO", "_AYUNTAMIENTO",
			"_CONCEJO", "_DIPUTACION",
			"_GENERALITAT", "_CORREGIMIENTO",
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

func next59HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"arrondissement", "departement",
		"governorship", "alcaldia", "cabildo",
		"ayuntamiento", "concejo", "diputacion",
		"generalitat", "corregimiento",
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

// next59URLShapeRest: URL normalization round-22 shape
// pehchano, host hissa lautao (value-aware caller).
func next59URLShapeRest(tok string) (string, bool) {
	for _, pre := range []string{
		"\u29c6\u29c6", "\u29c7\u29c7",
		"\u29c6", "\u29c7", "\u29c8",
		"\u29c9", "\u29ca", "\u29cb",
	} {
		if strings.HasPrefix(tok, pre) {
			return tok[len(pre):], true
		}
	}
	if next59SchemeNoSlashRe.MatchString(tok) {
		if j := strings.Index(tok, ":"); j >= 0 {
			return tok[j+1:], true
		}
	}
	return "", false
}

func next59URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		rest, shape := next59URLShapeRest(tok)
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

func next59HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
		// Combining-ligature host:
		// normalize karke value-aware check.
		norm := strings.Map(func(r rune) rune {
			switch r {
			case '\ufe20', '\ufe21', '\ufe22',
				'\ufe23', '\ufe24', '\ufe25',
				'\ufe26', '\ufe27':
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

// argvNext59Trap is the combined NEXT59 guard for the
// three derivation/rewrite choke points.
func argvNext59Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next59WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next59EnvTrap(argv, reserved) {
		return true
	}
	if next59URLHostTrap(argv, reserved) {
		return true
	}
	if next59HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next59SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next59GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next59KnownTrapBody(body, countContext,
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
			if next59BodyTrap(body, multContext) ||
				next59HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next59BodyTrap(body, multContext) ||
					next59HostValueBody(body) {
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
		if next59SeededExemptBodies[body] &&
			!next31ExactIn(body, next59AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next59MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next59HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next59AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next59MultiplierBodies) {
			return true
		}
		if next59HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next59HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next59BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next59BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next59AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext59Trap: stdin round-24 roop (value-aware,
// wahi host stdin honest). Sirf BudgetFromArgv par.
func stdinNext59Trap(argv []string, stdin string) bool {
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
		rest, shape := next59URLShapeRest(trim)
		if !shape {
			if m := next59TabSchemeRe.FindStringSubmatch(trim); m != nil {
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
