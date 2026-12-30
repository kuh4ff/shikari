// NEXT57 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT56
// hisaab; koi asal bounded variant/delay proof nahi
// mila), approve 135/manual 38 unchanged, gate unlock
// 0, payable 0 alag, confirmed real 0, muse.ai NOT
// PROBED, 100% daava nahi.
//
// Naya trap parivar band hua (probe is lane me:
// next57-probe-out.txt 272 shape, 221 trap-derive FAIL
// pehle sabit / 48 honest derive / 3 already-refuse;
// candidate vocab pehle saare purane tool_budget bodies
// ke against clean check (next57-vocab-check.py +
// next57-vocab2.py), phir probe. Pichle rounds se alag
// naye shape hi liye, pehle se band shape repeat nahi:
// syntax-sep all-claimants, --all-claimant abbrev,
// FOO_ATABEGATE env -- already-band named; chhote abbrev
// prefix --custom-arc/--every-pre/--foo-arc/--foo-cou
// bhi purane suffix-abbrev se pehle se band nikle, isliye
// lambay unique prefix archde/preb/counts liye. Counted-
// form named honest/baki, trap nahi: --host
// OTHER.EXAMPLE.TEST, other:0443, https://other:0443/,
// X-Tenant identity header, task/bash wrapper, wahi-
// host/loopback har value-aware roop me, rate-pin par
// multiplier. Daava derivation+parser-differential
// fail-closed hai, lab fetch daava nahi):
//
//  1. Wrapper argv0 round-25: yugabytedb/vitess/tidb/
//     singlestore/ferretdb/questdb/influxdb/timescale/
//     materialize/risingwave/druid/pinot/kudu/impala/
//     presto/trino/starrocks/doris/greenplum/spanner/
//     bigtable/hbase ke peeche invented -rl pin derive
//     hota tha.
//  2. Config round-28 (14), rate round-28 (15),
//     expansion round-20 (12), daemon round-25 (8),
//     negation round-22 (10), list round-21 (8),
//     proxy round-19 (7): har context me exact body.
//  3. Parallelism round-28: nebuchadnezzar/melchior-
//     size + nebuchadnezzar/melchior/primat/melchizedek/
//     sovereign/clavelin-count sirf bina-rate-pin; rate
//     pin ho to cap-bound honest (probe par-ratepin 8/8
//     derive honest tha).
//  4. Host-value round-23 (suffix -archdeaconry/
//     -prebend/-canonry/-benefice/-vicarage/-parsonage/
//     -curacy/-chaplaincy/-burgraviate/-countship,
//     value-aware), header round-22 (X-Foo-Archdeaconry/
//     X-Archdeaconry roop, value-aware), env round-25
//     (_ARCHDEACONRY..._COUNTSHIP, value-aware). Wahi
//     host/loopback honest, value exempt.
//  5. URL-host normalization round-20: bina-slash
//     scheme (veilid/hypercore/orbitdb/willow/iroh/
//     libp2p/gossipsub) host roop, unicode slash prefix
//     U+29D7 double, U+29D6 double, U+29D7/U+29D6/
//     U+29D5/U+29D4/U+29D3/U+29D2 single. Wahi host
//     honest.
//  6. Glued-long round-16: --archdeaconry/--prebend/
//     --canonry/--benefice/--vicarage/--parsonage/
//     --curacy/--chaplaincy glued host roop.
//  7. Host-flag round-16: U+FE10-U+FE17 vertical
//     presentation-form host, value-aware wahi host
//     honest.
//  8. Syntax round-19: hemi/praeter/cis/ambi/holo
//     prefix + known body (NEXT57 + purana NEXT56 body
//     dono), known body + -combe/-holt/-hurst/-shaw/
//     -dene suffix, --body trailing punct <>~^{},
//     uppercase/underscore/triple-dash/colon NEXT57
//     body, -- separator ke baad trap body. Benign
//     positional honest.
//  9. Stdin round-22: unicode-slash line, bina-slash
//     scheme line (value-aware, wahi host stdin
//     honest).
// 10. Abbrev round-28: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev
//     (seeded component tail exempt -- count/county
//     fix NEXT48 wala + bar/dom NEXT49 wala barkarar,
//     tail exempt chain me next56 bhi joda), saare
//     purane always body (NEXT35-57) par abbrev +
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

var next57AlwaysBodies = []string{
	"cartulary-file", "breviary-file", "lectionary-file",
	"antiphonary-file", "psalter-file", "missal-file",
	"gradual-file", "scan-cartulary", "hunt-cartulary",
	"audit-cartulary", "sweep-cartulary", "probe-cartulary",
	"scan-breviary", "hunt-breviary", "mudslide-cap",
	"rockslide-cap", "snowslide-cap", "debrisflow-cap",
	"flashflood-cap", "freshet-cap", "spate-cap",
	"inundation-cap", "mudslide-limit", "rockslide-limit",
	"snowslide-limit", "debrisflow-limit", "flashflood-limit",
	"freshet-limit", "spate-limit", "all-gallivanters",
	"all-globetrotters", "all-jetsetters", "all-backpackers",
	"all-hitchhikers", "all-runaways", "all-deserters",
	"all-mutineers", "all-itinerants", "all-peripatetics",
	"all-absconders", "all-escapees", "never-languishing",
	"ever-simmering", "never-cooling", "always-seething",
	"never-settling", "ever-rippling", "never-stagnating",
	"always-circulating", "dismembering-mode", "quartering-mode",
	"flaying-mode", "skinning-mode", "scalping-mode",
	"impaling-mode", "crucifying-mode", "garroting-mode",
	"strangling-mode", "suffocating-mode", "gallivanters-file",
	"globetrotters-file", "jetsetters-file", "backpackers-file",
	"hitchhikers-file", "runaways-file", "deserters-file",
	"mutineers-file", "atramentous-routing", "fuliginous-routing",
	"nebulous-routing", "brumous-routing", "vaporous-routing",
	"exhalatory-routing", "miasmic-routing",
}

var next57MultiplierBodies = []string{
	"nebuchadnezzar-size", "melchior-size", "nebuchadnezzar-count",
	"melchior-count", "primat-count", "melchizedek-count",
	"sovereign-count", "clavelin-count",
}

var next57HostValueSuffixes = []string{
	"archdeaconry", "prebend", "canonry",
	"benefice", "vicarage", "parsonage",
	"curacy", "chaplaincy", "burgraviate",
	"countship",
}

var next57WrapperArgv0 = []string{
	"yugabytedb", "vitess", "tidb",
	"singlestore", "ferretdb", "questdb",
	"influxdb", "timescale", "materialize",
	"risingwave", "druid", "pinot",
	"kudu", "impala", "presto",
	"trino", "starrocks", "doris",
	"greenplum", "spanner", "bigtable",
	"hbase",
}

var next57SeededExemptBodies = map[string]bool{
	"absconders": true, "ai-provider": true, "all": true,
	"all-ports": true, "always": true, "antiphonary": true,
	"archdeaconry": true, "atramentous": true, "audit": true,
	"backpackers": true, "benefice": true, "breviary": true,
	"brumous": true, "burgraviate": true, "canonry": true,
	"cap": true, "cartulary": true, "chaplaincy": true,
	"checks": true, "circulating": true, "clavelin": true,
	"cooling": true, "count": true, "countship": true,
	"crucifying": true, "curacy": true, "custom-host": true,
	"debrisflow": true, "deserters": true, "disable-progress-bar": true,
	"dismembering": true, "escapees": true, "ever": true,
	"everything": true, "executor": true, "exhalatory": true,
	"file": true, "file-dest": true, "flashflood": true,
	"flaying": true, "freshet": true, "fuliginous": true,
	"gallivanters": true, "garroting": true, "globetrotters": true,
	"gradual": true, "hitchhikers": true, "hunt": true,
	"impaling": true, "interface": true, "inundation": true,
	"itinerants": true, "jetsetters": true, "keystore": true,
	"languishing": true, "lectionary": true, "limit": true,
	"melchior": true, "melchizedek": true, "miasmic": true,
	"missal": true, "mode": true, "mudslide": true,
	"mutineers": true, "nebuchadnezzar": true, "nebulous": true,
	"never": true, "own-account": true, "parsonage": true,
	"payloads": true, "peripatetics": true, "prebend": true,
	"primat": true, "probe": true, "psalter": true,
	"quartering": true, "rippling": true, "rockslide": true,
	"routing": true, "runaways": true, "scalping": true,
	"scan": true, "seething": true, "settling": true,
	"simmering": true, "size": true, "skinning": true,
	"skip-dom": true, "snowslide": true, "sovereign": true,
	"spate": true, "stagnating": true, "strangling": true,
	"suffocating": true, "sweep": true, "template-dir": true,
	"truststore": true, "vaporous": true, "vicarage": true,
}

var (
	next57GluedLongRe = regexp.MustCompile(
		`^--(archdeaconry|prebend|canonry|benefice|vicarage|parsonage|curacy|chaplaincy)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next57SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(veilid|hypercore|orbitdb|willow|iroh|libp2p|gossipsub):([^/\\].*)?$`)
	next57TabSchemeRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]*\t://(.*)$`)
)

func next57BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next57AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next57MultiplierBodies)
}

func next57HostValueBody(body string) bool {
	for _, suf := range next57HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next57KnownTrapBody(body string, countContext, multContext bool) bool {
	if next57BodyTrap(body, multContext) ||
		next57HostValueBody(body) {
		return true
	}
	return next56KnownTrapBody(body, countContext,
		multContext)
}

func next57AbbrevTrap(tok, body string, multContext bool) bool {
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
		next57SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next57MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"archdeaconry", "prebend",
				"canonry", "benefice",
				"vicarage", "parsonage",
				"curacy", "chaplaincy",
				"burgraviate", "countship",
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
			!next57SeededExemptBodies[tail] {
			for _, suf := range next57HostValueSuffixes {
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
		next57AlwaysBodies, next56AlwaysBodies, next55AlwaysBodies, next54AlwaysBodies, next53AlwaysBodies, next52AlwaysBodies, next51AlwaysBodies, next50AlwaysBodies, next49AlwaysBodies, next48AlwaysBodies, next47AlwaysBodies,
		next46AlwaysBodies, next45AlwaysBodies,
		next44AlwaysBodies, next43AlwaysBodies,
		next42AlwaysBodies, next41AlwaysBodies,
		next40AlwaysBodies, next39AlwaysBodies,
		next38AlwaysBodies, next37AlwaysBodies,
		next36AlwaysBodies, next35AlwaysBodies,
	}
	if multContext {
		lists = append(lists, next57MultiplierBodies)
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

func next57SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next57KnownTrapBody(body, countContext,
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
	if trimmed := strings.TrimRight(rest, "<>~^{}"); trimmed != rest {
		body := strings.ReplaceAll(
			strings.ToLower(trimmed), "_", "-")
		if known(body) {
			return true
		}
	}
	body := strings.ReplaceAll(
		strings.ToLower(rest), "_", "-")
	for _, pre := range []string{
		"hemi-", "praeter-", "cis-",
		"ambi-", "holo-",
	} {
		if strings.HasPrefix(body, pre) &&
			known(body[len(pre):]) {
			return true
		}
	}
	for _, suf := range []string{
		"-combe", "-holt", "-hurst",
		"-shaw", "-dene",
	} {
		if strings.HasSuffix(body, suf) &&
			known(body[:len(body)-len(suf)]) {
			return true
		}
	}
	if rest != strings.ToLower(rest) &&
		next31ExactIn(body, next57AlwaysBodies) {
		return true
	}
	if strings.Contains(rest, "_") &&
		next31ExactIn(body, next57AlwaysBodies) {
		return true
	}
	return false
}

func next57EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_ARCHDEACONRY", "_PREBEND",
			"_CANONRY", "_BENEFICE",
			"_VICARAGE", "_PARSONAGE",
			"_CURACY", "_CHAPLAINCY",
			"_BURGRAVIATE", "_COUNTSHIP",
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

func next57HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"archdeaconry", "prebend",
		"canonry", "benefice", "vicarage",
		"parsonage", "curacy", "chaplaincy",
		"burgraviate", "countship",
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

// next57URLShapeRest: URL normalization round-20 shape
// pehchano, host hissa lautao (value-aware caller).
func next57URLShapeRest(tok string) (string, bool) {
	for _, pre := range []string{
		"\u29d7\u29d7", "\u29d6\u29d6",
		"\u29d7", "\u29d6", "\u29d5",
		"\u29d4", "\u29d3", "\u29d2",
	} {
		if strings.HasPrefix(tok, pre) {
			return tok[len(pre):], true
		}
	}
	if next57SchemeNoSlashRe.MatchString(tok) {
		if j := strings.Index(tok, ":"); j >= 0 {
			return tok[j+1:], true
		}
	}
	return "", false
}

func next57URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		rest, shape := next57URLShapeRest(tok)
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

func next57HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
		// Vertical presentation-form host:
		// normalize karke value-aware check.
		norm := strings.Map(func(r rune) rune {
			switch r {
			case '\ufe10', '\ufe11', '\ufe12',
				'\ufe13', '\ufe14', '\ufe15',
				'\ufe16', '\ufe17':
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

// argvNext57Trap is the combined NEXT57 guard for the
// three derivation/rewrite choke points.
func argvNext57Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next57WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next57EnvTrap(argv, reserved) {
		return true
	}
	if next57URLHostTrap(argv, reserved) {
		return true
	}
	if next57HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next57SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next57GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next57KnownTrapBody(body, countContext,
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
			if next57BodyTrap(body, multContext) ||
				next57HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next57BodyTrap(body, multContext) ||
					next57HostValueBody(body) {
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
		if next57SeededExemptBodies[body] &&
			!next31ExactIn(body, next57AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next57MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next57HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next57AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next57MultiplierBodies) {
			return true
		}
		if next57HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next57HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next57BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next57BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next57AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext57Trap: stdin round-22 roop (value-aware,
// wahi host stdin honest). Sirf BudgetFromArgv par.
func stdinNext57Trap(argv []string, stdin string) bool {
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
		rest, shape := next57URLShapeRest(trim)
		if !shape {
			if m := next57TabSchemeRe.FindStringSubmatch(trim); m != nil {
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
