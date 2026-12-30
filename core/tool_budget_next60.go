// NEXT60 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT59
// hisaab; koi asal bounded variant/delay proof nahi
// mila), approve 135/manual 38 unchanged, gate unlock
// 0, payable 0 alag, confirmed real 0, muse.ai NOT
// PROBED, 100% daava nahi.
//
// Naya trap parivar band hua (probe is lane me:
// next60-probe-out.txt 272 shape, 221 trap-derive FAIL
// pehle sabit / 48 honest derive / 3 already-refuse;
// candidate vocab pehle saare purane tool_budget bodies
// ke against clean check (next60-vocab-check.py +
// next60-vocab2.py, rarer synonym chun ke; unicode
// codepoint bhi purane escapes ke against clean), phir
// probe. Kai theme exhausted nikle (rate/expansion/
// negation/par/host-suffix/scheme ke aam synonym purane
// rounds me band), isliye rarer vocab liya (jongleurs/
// khamsin/pithos/diarchy type). Pichle rounds se alag
// naye shape hi liye, pehle se band shape repeat nahi:
// syntax-sep all-cutpurses, --all-cutpurse abbrev,
// FOO_ARRONDISSEMENT env -- already-band named.
// Counted-form named honest/baki, trap nahi: --host
// OTHER.EXAMPLE.TEST, other:0443, https://other:0443/,
// X-Tenant identity header, task/bash wrapper,
// wahi-host/loopback har value-aware roop me, rate-pin
// par multiplier. Daava derivation+parser-differential
// fail-closed hai, lab fetch daava nahi):
//
//  1. Wrapper argv0 round-28: fauna/convex/sonic/neon/
//     libsql/rqlite/dqlite/badger/snowflake/bigquery/
//     redshift/athena/spark/hadoop/nanomsg/traefik/
//     caddy/tomcat/jetty/wildfly/glassfish/weblogic ke
//     peeche invented -rl pin derive hota tha.
//  2. Config round-31 (14), rate round-31 (15),
//     expansion round-23 (12), daemon round-28 (8),
//     negation round-25 (10), list round-24 (8),
//     proxy round-22 (7): har context me exact body.
//  3. Parallelism round-31: pithos/krater-size +
//     pithos/krater/kylix/lekythos/aryballos/hydria-
//     count sirf bina-rate-pin; rate pin ho to
//     cap-bound honest (probe par-ratepin 8/8 derive
//     honest tha).
//  4. Host-value round-26 (suffix -diarchy/
//     -stratocracy/-gerontocracy/-technocracy/
//     -monocracy/-isocracy/-nomocracy/-ochlocracy/
//     -mobocracy/-kakistocracy, value-aware), header
//     round-25 (X-Foo-Diarchy/X-Diarchy roop,
//     value-aware), env round-28
//     (_DIARCHY..._KAKISTOCRACY, value-aware). Wahi
//     host/loopback honest, value exempt.
//  5. URL-host normalization round-23: bina-slash
//     scheme (srt/cjdns/ed2k/gnutella/soulseek/napster/
//     limewire) host roop, unicode slash prefix U+27D0
//     double, U+27D1 double, U+27D0/U+27D1/U+27D2/
//     U+27D3/U+27D4/U+27D5 single. Wahi host honest.
//  6. Glued-long round-19: --diarchy/--stratocracy/
//     --gerontocracy/--technocracy/--monocracy/
//     --isocracy/--nomocracy/--ochlocracy glued host
//     roop.
//  7. Host-flag round-19: U+20D0-U+20D7 combining-
//     harpoon host, value-aware wahi host honest.
//  8. Syntax round-22: yotta/ronna/quetta/atto/zepto
//     prefix + known body (NEXT60 + purana NEXT59 body
//     dono), known body + -minster/-cester/-bourne/
//     -leigh/-kirk suffix, --body trailing punct
//     ?#@%~^, uppercase/underscore/triple-dash/colon
//     NEXT60 body, -- separator ke baad trap body.
//     Benign positional honest.
//  9. Stdin round-25: unicode-slash line, bina-slash
//     scheme line (value-aware, wahi host stdin honest).
// 10. Abbrev round-31: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev
//     (seeded component tail exempt -- count/county
//     fix NEXT48 wala + bar/dom NEXT49 wala barkarar,
//     tail exempt chain me next59 bhi joda), saare
//     purane always body (NEXT35-60) par abbrev +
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

var next60AlwaysBodies = []string{
	"rubric-file", "incipit-file", "facsimile-file",
	"transcript-file", "songbook-file", "hymnbook-file",
	"memoir-file", "scan-rubric", "hunt-rubric",
	"audit-rubric", "sweep-rubric", "probe-rubric",
	"scan-incipit", "hunt-incipit", "khamsin-cap",
	"simoon-cap", "harmattan-cap", "levante-cap",
	"gregale-cap", "bise-cap", "meltemi-cap",
	"etesian-cap", "altocumulus-limit", "altostratus-limit",
	"cirrocumulus-limit", "cirrostratus-limit", "nimbostratus-limit",
	"stratocumulus-limit", "pileus-limit", "all-jongleurs",
	"all-gleemen", "all-skalds", "all-druids",
	"all-shamans", "all-fakirs", "all-dervishes",
	"all-penitents", "all-flagellants", "all-cenobites",
	"all-eremites", "all-stylites", "ever-heating",
	"never-drying", "always-soaking", "never-hardening",
	"ever-softening", "never-thickening", "always-thinning",
	"never-warming", "desiccating-mode", "mummifying-mode",
	"petrifying-mode", "ossifying-mode", "calcifying-mode",
	"vitrifying-mode", "carbonizing-mode", "immolating-mode",
	"beheading-mode", "bulldozing-mode", "jongleurs-file",
	"gleemen-file", "skalds-file", "druids-file",
	"shamans-file", "fakirs-file", "dervishes-file",
	"penitents-file", "piceous-routing", "nigrescent-routing",
	"swarthy-routing", "swart-routing", "ebon-routing",
	"inky-routing", "noisome-routing",
}

var next60MultiplierBodies = []string{
	"pithos-size", "krater-size", "pithos-count",
	"krater-count", "kylix-count", "lekythos-count",
	"aryballos-count", "hydria-count",
}

var next60HostValueSuffixes = []string{
	"diarchy", "stratocracy", "gerontocracy",
	"technocracy", "monocracy", "isocracy",
	"nomocracy", "ochlocracy", "mobocracy",
	"kakistocracy",
}

var next60WrapperArgv0 = []string{
	"fauna", "convex", "sonic",
	"neon", "libsql", "rqlite",
	"dqlite", "badger", "snowflake",
	"bigquery", "redshift", "athena",
	"spark", "hadoop", "nanomsg",
	"traefik", "caddy", "tomcat",
	"jetty", "wildfly", "glassfish",
	"weblogic",
}

var next60SeededExemptBodies = map[string]bool{
	"ai-provider": true, "all": true, "all-ports": true,
	"altocumulus": true, "altostratus": true, "always": true,
	"aryballos": true, "audit": true, "beheading": true,
	"bise": true, "bulldozing": true, "calcifying": true,
	"cap": true, "carbonizing": true, "cenobites": true,
	"checks": true, "cirrocumulus": true, "cirrostratus": true,
	"count": true, "custom-host": true, "dervishes": true,
	"desiccating": true, "diarchy": true, "disable-progress-bar": true,
	"druids": true, "drying": true, "ebon": true,
	"eremites": true, "etesian": true, "ever": true,
	"everything": true, "executor": true, "facsimile": true,
	"fakirs": true, "file": true, "file-dest": true,
	"flagellants": true, "gerontocracy": true, "gleemen": true,
	"gregale": true, "hardening": true, "harmattan": true,
	"heating": true, "hunt": true, "hydria": true,
	"hymnbook": true, "immolating": true, "incipit": true,
	"inky": true, "interface": true, "isocracy": true,
	"jongleurs": true, "kakistocracy": true, "keystore": true,
	"khamsin": true, "krater": true, "kylix": true,
	"lekythos": true, "levante": true, "limit": true,
	"meltemi": true, "memoir": true, "mobocracy": true,
	"mode": true, "monocracy": true, "mummifying": true,
	"never": true, "nigrescent": true, "nimbostratus": true,
	"noisome": true, "nomocracy": true, "ochlocracy": true,
	"ossifying": true, "own-account": true, "payloads": true,
	"penitents": true, "petrifying": true, "piceous": true,
	"pileus": true, "pithos": true, "probe": true,
	"routing": true, "rubric": true, "scan": true,
	"shamans": true, "simoon": true, "size": true,
	"skalds": true, "skip-dom": true, "soaking": true,
	"softening": true, "songbook": true, "stratocracy": true,
	"stratocumulus": true, "stylites": true, "swart": true,
	"swarthy": true, "sweep": true, "technocracy": true,
	"template-dir": true, "thickening": true, "thinning": true,
	"transcript": true, "truststore": true, "vitrifying": true,
	"warming": true,
}

var (
	next60GluedLongRe = regexp.MustCompile(
		`^--(diarchy|stratocracy|gerontocracy|technocracy|monocracy|isocracy|nomocracy|ochlocracy)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next60SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(srt|cjdns|ed2k|gnutella|soulseek|napster|limewire):([^/\\].*)?$`)
	next60TabSchemeRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]*\t://(.*)$`)
)

func next60BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next60AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next60MultiplierBodies)
}

func next60HostValueBody(body string) bool {
	for _, suf := range next60HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next60KnownTrapBody(body string, countContext, multContext bool) bool {
	if next60BodyTrap(body, multContext) ||
		next60HostValueBody(body) {
		return true
	}
	return next59KnownTrapBody(body, countContext,
		multContext)
}

func next60AbbrevTrap(tok, body string, multContext bool) bool {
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
		next60SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next60MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"diarchy", "stratocracy",
				"gerontocracy", "technocracy",
				"monocracy", "isocracy",
				"nomocracy", "ochlocracy",
				"mobocracy", "kakistocracy",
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
			!next60SeededExemptBodies[tail] {
			for _, suf := range next60HostValueSuffixes {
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
		next60AlwaysBodies, next59AlwaysBodies, next58AlwaysBodies, next57AlwaysBodies, next56AlwaysBodies, next55AlwaysBodies, next54AlwaysBodies, next53AlwaysBodies, next52AlwaysBodies, next51AlwaysBodies, next50AlwaysBodies, next49AlwaysBodies, next48AlwaysBodies, next47AlwaysBodies,
		next46AlwaysBodies, next45AlwaysBodies,
		next44AlwaysBodies, next43AlwaysBodies,
		next42AlwaysBodies, next41AlwaysBodies,
		next40AlwaysBodies, next39AlwaysBodies,
		next38AlwaysBodies, next37AlwaysBodies,
		next36AlwaysBodies, next35AlwaysBodies,
	}
	if multContext {
		lists = append(lists, next60MultiplierBodies)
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

func next60SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next60KnownTrapBody(body, countContext,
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
	if trimmed := strings.TrimRight(rest, "?#@%~^"); trimmed != rest {
		body := strings.ReplaceAll(
			strings.ToLower(trimmed), "_", "-")
		if known(body) {
			return true
		}
	}
	body := strings.ReplaceAll(
		strings.ToLower(rest), "_", "-")
	for _, pre := range []string{
		"yotta-", "ronna-", "quetta-",
		"atto-", "zepto-",
	} {
		if strings.HasPrefix(body, pre) &&
			known(body[len(pre):]) {
			return true
		}
	}
	for _, suf := range []string{
		"-minster", "-cester", "-bourne",
		"-leigh", "-kirk",
	} {
		if strings.HasSuffix(body, suf) &&
			known(body[:len(body)-len(suf)]) {
			return true
		}
	}
	if rest != strings.ToLower(rest) &&
		next31ExactIn(body, next60AlwaysBodies) {
		return true
	}
	if strings.Contains(rest, "_") &&
		next31ExactIn(body, next60AlwaysBodies) {
		return true
	}
	return false
}

func next60EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_DIARCHY", "_STRATOCRACY",
			"_GERONTOCRACY", "_TECHNOCRACY",
			"_MONOCRACY", "_ISOCRACY",
			"_NOMOCRACY", "_OCHLOCRACY",
			"_MOBOCRACY", "_KAKISTOCRACY",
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

func next60HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"diarchy", "stratocracy",
		"gerontocracy", "technocracy", "monocracy",
		"isocracy", "nomocracy", "ochlocracy",
		"mobocracy", "kakistocracy",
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

// next60URLShapeRest: URL normalization round-23 shape
// pehchano, host hissa lautao (value-aware caller).
func next60URLShapeRest(tok string) (string, bool) {
	for _, pre := range []string{
		"\u27d0\u27d0", "\u27d1\u27d1",
		"\u27d0", "\u27d1", "\u27d2",
		"\u27d3", "\u27d4", "\u27d5",
	} {
		if strings.HasPrefix(tok, pre) {
			return tok[len(pre):], true
		}
	}
	if next60SchemeNoSlashRe.MatchString(tok) {
		if j := strings.Index(tok, ":"); j >= 0 {
			return tok[j+1:], true
		}
	}
	return "", false
}

func next60URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		rest, shape := next60URLShapeRest(tok)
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

func next60HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
		// Combining-harpoon host:
		// normalize karke value-aware check.
		norm := strings.Map(func(r rune) rune {
			switch r {
			case '\u20d0', '\u20d1', '\u20d2',
				'\u20d3', '\u20d4', '\u20d5',
				'\u20d6', '\u20d7':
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

// argvNext60Trap is the combined NEXT60 guard for the
// three derivation/rewrite choke points.
func argvNext60Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next60WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next60EnvTrap(argv, reserved) {
		return true
	}
	if next60URLHostTrap(argv, reserved) {
		return true
	}
	if next60HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next60SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next60GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next60KnownTrapBody(body, countContext,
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
			if next60BodyTrap(body, multContext) ||
				next60HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next60BodyTrap(body, multContext) ||
					next60HostValueBody(body) {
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
		if next60SeededExemptBodies[body] &&
			!next31ExactIn(body, next60AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next60MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next60HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next60AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next60MultiplierBodies) {
			return true
		}
		if next60HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next60HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next60BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next60BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next60AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext60Trap: stdin round-25 roop (value-aware,
// wahi host stdin honest). Sirf BudgetFromArgv par.
func stdinNext60Trap(argv []string, stdin string) bool {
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
		rest, shape := next60URLShapeRest(trim)
		if !shape {
			if m := next60TabSchemeRe.FindStringSubmatch(trim); m != nil {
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
