// NEXT56 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT55
// hisaab; koi asal bounded variant/delay proof nahi
// mila), approve 135/manual 38 unchanged, gate unlock
// 0, payable 0 alag, confirmed real 0, muse.ai NOT
// PROBED, 100% daava nahi.
//
// Naya trap parivar band hua (probe is lane me:
// next56-probe-out.txt 272 shape, 221 trap-derive FAIL
// pehle sabit / 48 honest derive / 3 already-refuse;
// candidate vocab pehle saare purane tool_budget bodies
// ke against clean check (next56-vocab-check.py +
// next56-vocab2.py), phir probe. Pichle rounds se alag
// naye shape hi liye, pehle se band shape repeat nahi:
// syntax-sep all-footpads, --all-footpad abbrev,
// FOO_KRAI env -- already-band named. Counted-form
// named honest/baki, trap nahi: --host
// OTHER.EXAMPLE.TEST, other:0443, https://other:0443/,
// X-Tenant identity header, task/bash wrapper, wahi-
// host/loopback har value-aware roop me, rate-pin par
// multiplier. Daava derivation+parser-differential
// fail-closed hai, lab fetch daava nahi):
//
//  1. Wrapper argv0 round-24: clickhouse/duckdb/
//     cockroachdb/scylladb/dynamodb/firestore/supabase/
//     planetscale/turso/surrealdb/edgedb/arangodb/
//     orientdb/neo4j/tigergraph/dgraph/janusgraph/vespa/
//     typesense/algolia/meilisearch/manticore ke peeche
//     invented -rl pin derive hota tha.
//  2. Config round-27 (14), rate round-27 (15),
//     expansion round-19 (12), daemon round-24 (8),
//     negation round-21 (10), list round-20 (8),
//     proxy round-18 (7): har context me exact body.
//  3. Parallelism round-27: magnum/jeroboam-size +
//     magnum/jeroboam/rehoboam/methuselah/salmanazar/
//     balthazar-count sirf bina-rate-pin; rate pin ho
//     to cap-bound honest (probe par-ratepin 8/8
//     derive honest tha).
//  4. Host-value round-22 (suffix -atabegate/-imamate/
//     -khedivate/-deyate/-sharifate/-patriarchate/
//     -metropolitanate/-archdiocese/-diocese/-deanery,
//     value-aware), header round-21 (X-Foo-Atabegate/
//     X-Atabegate roop, value-aware), env round-24
//     (_ATABEGATE..._DEANERY, value-aware). Wahi host/
//     loopback honest, value exempt.
//  5. URL-host normalization round-19: bina-slash
//     scheme (nostr/activitypub/atproto/mastodon/
//     lemmy/peertube/pixelfed) host roop, unicode
//     slash prefix U+29DD double, U+29DC double,
//     U+29DD/U+29DC/U+29DB/U+29DA/U+29D9/U+29D8
//     single. Wahi host honest.
//  6. Glued-long round-15: --atabegate/--imamate/
//     --khedivate/--deyate/--sharifate/--patriarchate/
//     --metropolitanate/--archdiocese glued host roop.
//  7. Host-flag round-15: U+FE08-U+FE0E variation-
//     selector + U+180F Mongolian-FVS host, value-
//     aware wahi host honest.
//  8. Syntax round-18: circum/juxta/citra/intro/extro
//     prefix + known body (NEXT56 + purana NEXT55 body
//     dono), known body + -fell/-moor/-heath/-wold/
//     -thwaite suffix, --body trailing punct ;,.|(),
//     uppercase/underscore/triple-dash/colon NEXT56
//     body, -- separator ke baad trap body. Benign
//     positional honest.
//  9. Stdin round-21: unicode-slash line, bina-slash
//     scheme line (value-aware, wahi host stdin
//     honest).
// 10. Abbrev round-27: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev
//     (seeded component tail exempt -- count/county
//     fix NEXT48 wala + bar/dom NEXT49 wala barkarar,
//     tail exempt chain me next55 bhi joda), saare
//     purane always body (NEXT35-56) par abbrev +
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

var next56AlwaysBodies = []string{
	"palimpsest-file", "quarto-file", "octavo-file",
	"duodecimo-file", "incunabulum-file", "typescript-file",
	"preprint-file", "scan-palimpsest", "hunt-palimpsest",
	"audit-palimpsest", "sweep-palimpsest", "probe-palimpsest",
	"scan-quarto", "hunt-quarto", "lahar-cap",
	"tidalwave-cap", "roguewave-cap", "stormsurge-cap",
	"kingtide-cap", "springtide-cap", "neaptide-cap",
	"gale-cap", "lahar-limit", "tidalwave-limit",
	"roguewave-limit", "stormsurge-limit", "kingtide-limit",
	"springtide-limit", "neaptide-limit", "all-claimants",
	"all-petitioners", "all-supplicants", "all-mendicants",
	"all-beggars", "all-paupers", "all-vagrants",
	"all-hobos", "all-ramblers", "all-strollers",
	"all-saunterers", "all-promenaders", "never-ceasing",
	"ever-churning", "never-pausing", "always-whirring",
	"never-halting", "always-spinning", "ever-rotating",
	"never-stopping", "thrashing-mode", "walloping-mode",
	"atomizing-mode", "vaporizing-mode", "incinerating-mode",
	"cremating-mode", "eviscerating-mode", "disemboweling-mode",
	"decapitating-mode", "guillotining-mode", "claimants-file",
	"petitioners-file", "supplicants-file", "mendicants-file",
	"beggars-file", "paupers-file", "vagrants-file",
	"hobos-file", "benighted-routing", "darkling-routing",
	"sombrous-routing", "lugubrious-routing", "funereal-routing",
	"sepulchral-routing", "lightless-routing",
}

var next56MultiplierBodies = []string{
	"magnum-size", "jeroboam-size", "magnum-count",
	"jeroboam-count", "rehoboam-count", "methuselah-count",
	"salmanazar-count", "balthazar-count",
}

var next56HostValueSuffixes = []string{
	"atabegate", "imamate", "khedivate",
	"deyate", "sharifate", "patriarchate",
	"metropolitanate", "archdiocese", "diocese",
	"deanery",
}

var next56WrapperArgv0 = []string{
	"clickhouse", "duckdb", "cockroachdb",
	"scylladb", "dynamodb", "firestore",
	"supabase", "planetscale", "turso",
	"surrealdb", "edgedb", "arangodb",
	"orientdb", "neo4j", "tigergraph",
	"dgraph", "janusgraph", "vespa",
	"typesense", "algolia", "meilisearch",
	"manticore",
}

var next56SeededExemptBodies = map[string]bool{
	"ai-provider": true, "all": true, "all-ports": true,
	"always": true, "archdiocese": true, "atabegate": true,
	"atomizing": true, "audit": true, "balthazar": true,
	"beggars": true, "benighted": true, "cap": true,
	"ceasing": true, "checks": true, "churning": true,
	"claimants": true, "count": true, "cremating": true,
	"custom-host": true, "darkling": true, "deanery": true,
	"decapitating": true, "deyate": true, "diocese": true,
	"disable-progress-bar": true, "disemboweling": true, "duodecimo": true,
	"ever": true, "everything": true, "eviscerating": true,
	"executor": true, "file": true, "file-dest": true,
	"funereal": true, "gale": true, "guillotining": true,
	"halting": true, "hobos": true, "hunt": true,
	"imamate": true, "incinerating": true, "incunabulum": true,
	"interface": true, "jeroboam": true, "keystore": true,
	"khedivate": true, "kingtide": true, "lahar": true,
	"lightless": true, "limit": true, "lugubrious": true,
	"magnum": true, "mendicants": true, "methuselah": true,
	"metropolitanate": true, "mode": true, "neaptide": true,
	"never": true, "octavo": true, "own-account": true,
	"palimpsest": true, "patriarchate": true, "paupers": true,
	"pausing": true, "payloads": true, "petitioners": true,
	"preprint": true, "probe": true, "promenaders": true,
	"quarto": true, "ramblers": true, "rehoboam": true,
	"roguewave": true, "rotating": true, "routing": true,
	"salmanazar": true, "saunterers": true, "scan": true,
	"sepulchral": true, "sharifate": true, "size": true,
	"skip-dom": true, "sombrous": true, "spinning": true,
	"springtide": true, "stopping": true, "stormsurge": true,
	"strollers": true, "supplicants": true, "sweep": true,
	"template-dir": true, "thrashing": true, "tidalwave": true,
	"truststore": true, "typescript": true, "vagrants": true,
	"vaporizing": true, "walloping": true, "whirring": true,
}

var (
	next56GluedLongRe = regexp.MustCompile(
		`^--(atabegate|imamate|khedivate|deyate|sharifate|patriarchate|metropolitanate|archdiocese)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next56SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(nostr|activitypub|atproto|mastodon|lemmy|peertube|pixelfed):([^/\\].*)?$`)
	next56TabSchemeRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]*\t://(.*)$`)
)

func next56BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next56AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next56MultiplierBodies)
}

func next56HostValueBody(body string) bool {
	for _, suf := range next56HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next56KnownTrapBody(body string, countContext, multContext bool) bool {
	if next56BodyTrap(body, multContext) ||
		next56HostValueBody(body) {
		return true
	}
	return next55KnownTrapBody(body, countContext,
		multContext)
}

func next56AbbrevTrap(tok, body string, multContext bool) bool {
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
		next56SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next56MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"atabegate", "imamate",
				"khedivate", "deyate",
				"sharifate", "patriarchate",
				"metropolitanate", "archdiocese",
				"diocese", "deanery",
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
			!next56SeededExemptBodies[tail] {
			for _, suf := range next56HostValueSuffixes {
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
		next56AlwaysBodies, next55AlwaysBodies, next54AlwaysBodies, next53AlwaysBodies, next52AlwaysBodies, next51AlwaysBodies, next50AlwaysBodies, next49AlwaysBodies, next48AlwaysBodies, next47AlwaysBodies,
		next46AlwaysBodies, next45AlwaysBodies,
		next44AlwaysBodies, next43AlwaysBodies,
		next42AlwaysBodies, next41AlwaysBodies,
		next40AlwaysBodies, next39AlwaysBodies,
		next38AlwaysBodies, next37AlwaysBodies,
		next36AlwaysBodies, next35AlwaysBodies,
	}
	if multContext {
		lists = append(lists, next56MultiplierBodies)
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

func next56SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next56KnownTrapBody(body, countContext,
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
	if trimmed := strings.TrimRight(rest, ";,.|()"); trimmed != rest {
		body := strings.ReplaceAll(
			strings.ToLower(trimmed), "_", "-")
		if known(body) {
			return true
		}
	}
	body := strings.ReplaceAll(
		strings.ToLower(rest), "_", "-")
	for _, pre := range []string{
		"circum-", "juxta-", "citra-",
		"intro-", "extro-",
	} {
		if strings.HasPrefix(body, pre) &&
			known(body[len(pre):]) {
			return true
		}
	}
	for _, suf := range []string{
		"-fell", "-moor", "-heath",
		"-wold", "-thwaite",
	} {
		if strings.HasSuffix(body, suf) &&
			known(body[:len(body)-len(suf)]) {
			return true
		}
	}
	if rest != strings.ToLower(rest) &&
		next31ExactIn(body, next56AlwaysBodies) {
		return true
	}
	if strings.Contains(rest, "_") &&
		next31ExactIn(body, next56AlwaysBodies) {
		return true
	}
	return false
}

func next56EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_ATABEGATE", "_IMAMATE",
			"_KHEDIVATE", "_DEYATE",
			"_SHARIFATE", "_PATRIARCHATE",
			"_METROPOLITANATE", "_ARCHDIOCESE",
			"_DIOCESE", "_DEANERY",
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

func next56HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"atabegate", "imamate",
		"khedivate", "deyate", "sharifate",
		"patriarchate", "metropolitanate", "archdiocese",
		"diocese", "deanery",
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

// next56URLShapeRest: URL normalization round-19 shape
// pehchano, host hissa lautao (value-aware caller).
func next56URLShapeRest(tok string) (string, bool) {
	for _, pre := range []string{
		"\u29dd\u29dd", "\u29dc\u29dc",
		"\u29dd", "\u29dc", "\u29db",
		"\u29da", "\u29d9", "\u29d8",
	} {
		if strings.HasPrefix(tok, pre) {
			return tok[len(pre):], true
		}
	}
	if next56SchemeNoSlashRe.MatchString(tok) {
		if j := strings.Index(tok, ":"); j >= 0 {
			return tok[j+1:], true
		}
	}
	return "", false
}

func next56URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		rest, shape := next56URLShapeRest(tok)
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

func next56HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
		// Variation-selector / Mongolian-FVS host:
		// normalize karke value-aware check.
		norm := strings.Map(func(r rune) rune {
			switch r {
			case '\ufe08', '\ufe09', '\ufe0a',
				'\ufe0b', '\ufe0c', '\ufe0d',
				'\ufe0e', '\u180f':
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

// argvNext56Trap is the combined NEXT56 guard for the
// three derivation/rewrite choke points.
func argvNext56Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next56WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next56EnvTrap(argv, reserved) {
		return true
	}
	if next56URLHostTrap(argv, reserved) {
		return true
	}
	if next56HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next56SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next56GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next56KnownTrapBody(body, countContext,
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
			if next56BodyTrap(body, multContext) ||
				next56HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next56BodyTrap(body, multContext) ||
					next56HostValueBody(body) {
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
		if next56SeededExemptBodies[body] &&
			!next31ExactIn(body, next56AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next56MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next56HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next56AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next56MultiplierBodies) {
			return true
		}
		if next56HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next56HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next56BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next56BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next56AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext56Trap: stdin round-21 roop (value-aware,
// wahi host stdin honest). Sirf BudgetFromArgv par.
func stdinNext56Trap(argv []string, stdin string) bool {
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
		rest, shape := next56URLShapeRest(trim)
		if !shape {
			if m := next56TabSchemeRe.FindStringSubmatch(trim); m != nil {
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
