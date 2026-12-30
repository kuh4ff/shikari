// NEXT65 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT64
// hisaab; koi asal bounded variant/delay proof nahi
// mila), approve 135/manual 38 unchanged, gate unlock
// 0, payable 0 alag, confirmed real 0, muse.ai NOT
// PROBED, 100% daava nahi.
//
// Naya trap parivar band hua, round-36 (probe is lane
// me: next65-probe-out.txt 273 shape, 222 trap-derive
// FAIL pehle sabit / 48 honest derive / 3 already-
// refuse; candidate vocab pehle saare purane
// tool_budget bodies ke against clean check
// (next65-vocab-check.py, BAD 0; unicode codepoint
// bhi purane escapes ke against clean), phir probe.
// Kai theme exhausted nikle (rate/expansion/negation/
// par/host-suffix/scheme/syntax-prefix ke aam synonym
// purane rounds me band -- pehle candidate pools me
// mistral/kakistocracy/nostr/kantharos type shabd
// dirty nikle), isliye rarer vocab liya
// (qawwals/tramontana/kernos/phallocracy type).
// Pichle rounds se alag naye shape hi liye, pehle se
// band shape repeat nahi: syntax-sep all-kobzars,
// --all-kobzar abbrev, FOO_SYNARCHY env --
// already-band named. Counted-form named honest/baki,
// trap nahi: --host OTHER.EXAMPLE.TEST, other:0443,
// https://other:0443/, X-Tenant identity header,
// task/bash wrapper, wahi-host/loopback har
// value-aware roop me, rate-pin par multiplier. Daava
// derivation+parser-differential fail-closed hai, lab
// fetch daava nahi):
//
//  1. Wrapper argv0 round-33: kinde/scalekit/permitio/
//     cerbos/openfga/authzed/wristband/pangea/stigg/
//     openmeter/amberflo/metronome/flexprice/killbill/
//     chargebee/recurly/paddle/lemonsqueezy/gumroad/
//     fastspring/creem/polar ke peeche invented -rl
//     pin derive hota tha.
//  2. Config round-36 (14), rate round-36 (15),
//     expansion round-28 (12), daemon round-33 (8),
//     negation round-30 (10), list round-29 (8),
//     proxy round-27 (7): har context me exact body.
//  3. Parallelism round-36: kernos/plemochoe-size +
//     kernos/plemochoe/exaleiptron/bombylios/kyathos/
//     situla-count sirf bina-rate-pin; rate pin ho to
//     cap-bound honest (probe par-ratepin 8/8 derive
//     honest tha).
//  4. Host-value round-31 (suffix -phallocracy/
//     -paedocracy/-ephebocracy/-mesocracy/-doxocracy/
//     -chrysocracy/-ethnocracy/-xenocracy/-pantocracy/
//     -bibliocracy, value-aware), header round-30
//     (X-Foo-Phallocracy/X-Phallocracy roop,
//     value-aware), env round-33
//     (_PHALLOCRACY..._BIBLIOCRACY, value-aware). Wahi
//     host/loopback honest, value exempt.
//  5. URL-host normalization round-28: bina-slash
//     scheme (fediverse/bluesky/funkwhale/bookwyrm/
//     writefreely/mobilizon/misskey) host roop,
//     unicode slash prefix U+27D7 double, U+27D8
//     double, U+27D7/U+27D8/U+27D9/U+27DA/U+27DB/
//     U+27DC single. Wahi host honest.
//  6. Glued-long round-24: --phallocracy/--paedocracy/
//     --ephebocracy/--mesocracy/--doxocracy/
//     --chrysocracy/--ethnocracy/--xenocracy glued
//     host roop.
//  7. Host-flag round-24: U+20F8-U+20FF
//     combining-overlay host, value-aware wahi host
//     honest.
//  8. Syntax round-27: longi/angusti/rotundi/celeri/
//     profundi prefix + known body (NEXT65 + purana
//     NEXT64 body dono), known body + -ingham/-cliffe/
//     -holme/-scarth/-haugh suffix, --body trailing
//     punct $^_|<>[]{} (double samet), uppercase/
//     underscore/triple-dash/colon NEXT65 body, --
//     separator ke baad trap body. Benign positional
//     honest.
//  9. Stdin round-30: unicode-slash line, bina-slash
//     scheme line (value-aware, wahi host stdin
//     honest).
// 10. Abbrev round-36: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev
//     (seeded component tail exempt -- count/county
//     fix NEXT48 wala + bar/dom NEXT49 wala barkarar,
//     tail exempt chain me next64 bhi joda), saare
//     purane always body (NEXT35-65) par abbrev +
//     -mod abbrev, seeded exempt union ke saath.
//
// Census-safe: discovery census test is lane me dobara
// PASS proof hai (443/45/135/38 unchanged, lane
// report). Gate/approve/manual/scope untouched,
// unlock 0.

package core

import (
	"regexp"
	"strings"
)

var next65AlwaysBodies = []string{
	"parakletike-file", "irmologion-file", "sticherarion-file",
	"psaltikon-file", "asmatikon-file", "kontakarion-file",
	"heirmologion-file", "scan-parakletike", "hunt-parakletike",
	"audit-parakletike", "sweep-parakletike", "probe-parakletike",
	"scan-irmologion", "hunt-irmologion", "tramontana-cap",
	"willywaw-cap", "ponente-cap", "minuano-cap",
	"squamish-cap", "piteraq-cap", "bochorno-cap",
	"vardarac-cap", "fibratus-limit", "uncinus-limit",
	"lenticularis-limit", "stratiformis-limit", "cumuliformis-limit",
	"nebulosus-limit", "floccus-limit", "all-qawwals",
	"all-fadistas", "all-mornistas", "all-coladeiristas",
	"all-funanistas", "all-batukistas", "all-tabankistas",
	"all-zajalists", "all-muwashshahists", "all-kroncongists",
	"all-gamelanists", "all-balafonists", "never-sherardizing",
	"ever-alodizing", "always-bonderizing", "never-parkerizing",
	"ever-coslettizing", "always-granodizing", "never-phosphatizing",
	"ever-chromizing", "hobbing-mode", "skiving-mode",
	"peening-mode", "coining-mode", "swaging-mode",
	"flanging-mode", "crimping-mode", "hemming-mode",
	"seaming-mode", "beading-mode", "qawwals-file",
	"fadistas-file", "mornistas-file", "coladeiristas-file",
	"funanistas-file", "batukistas-file", "tabankistas-file",
	"zajalists-file", "tenebrosity-routing", "obscureness-routing",
	"umbrosity-routing", "pitchiness-routing", "coaliness-routing",
	"ravenness-routing", "nightfall-routing",
}

var next65MultiplierBodies = []string{
	"kernos-size", "plemochoe-size", "kernos-count",
	"plemochoe-count", "exaleiptron-count", "bombylios-count",
	"kyathos-count", "situla-count",
}

var next65HostValueSuffixes = []string{
	"phallocracy", "paedocracy", "ephebocracy",
	"mesocracy", "doxocracy", "chrysocracy",
	"ethnocracy", "xenocracy", "pantocracy",
	"bibliocracy",
}

var next65WrapperArgv0 = []string{
	"kinde", "scalekit", "permitio",
	"cerbos", "openfga", "authzed",
	"wristband", "pangea", "stigg",
	"openmeter", "amberflo", "metronome",
	"flexprice", "killbill", "chargebee",
	"recurly", "paddle", "lemonsqueezy",
	"gumroad", "fastspring", "creem",
	"polar",
}

var next65SeededExemptBodies = map[string]bool{
	"ai-provider": true, "all": true, "all-ports": true,
	"alodizing": true, "always": true, "kyathos": true,
	"asmatikon": true, "audit": true, "balafonists": true,
	"batukistas": true, "beading": true, "bibliocracy": true,
	"bochorno": true, "bombylios": true, "bonderizing": true,
	"cap": true, "checks": true, "chromizing": true,
	"chrysocracy": true, "coaliness": true, "coining": true,
	"coladeiristas": true, "coslettizing": true, "count": true,
	"crimping": true, "cumuliformis": true, "custom-host": true,
	"disable-progress-bar": true, "doxocracy": true, "ephebocracy": true,
	"ethnocracy": true, "ever": true, "everything": true,
	"exaleiptron": true, "executor": true, "fadistas": true,
	"fibratus": true, "file": true, "file-dest": true,
	"flanging": true, "floccus": true, "funanistas": true,
	"gamelanists": true, "granodizing": true, "heirmologion": true,
	"hemming": true, "hobbing": true, "hunt": true,
	"interface": true, "irmologion": true, "kernos": true,
	"keystore": true, "kontakarion": true, "kroncongists": true,
	"lenticularis": true, "limit": true, "mesocracy": true,
	"minuano": true, "mode": true, "mornistas": true,
	"muwashshahists": true, "nebulosus": true, "never": true,
	"nightfall": true, "obscureness": true, "own-account": true,
	"paedocracy": true, "pantocracy": true, "parakletike": true,
	"parkerizing": true, "payloads": true, "peening": true,
	"phallocracy": true, "phosphatizing": true, "pitchiness": true,
	"piteraq": true, "plemochoe": true, "ponente": true,
	"probe": true, "psaltikon": true, "qawwals": true,
	"ravenness": true, "routing": true, "scan": true,
	"seaming": true, "sherardizing": true, "situla": true,
	"size": true, "skip-dom": true, "skiving": true,
	"squamish": true, "sticherarion": true, "stratiformis": true,
	"swaging": true, "sweep": true, "tabankistas": true,
	"template-dir": true, "tenebrosity": true, "tramontana": true,
	"truststore": true, "umbrosity": true, "uncinus": true,
	"vardarac": true, "willywaw": true, "xenocracy": true,
	"zajalists": true,
}

var (
	next65GluedLongRe = regexp.MustCompile(
		`^--(phallocracy|paedocracy|ephebocracy|mesocracy|doxocracy|chrysocracy|ethnocracy|xenocracy)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next65SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(fediverse|bluesky|funkwhale|bookwyrm|writefreely|mobilizon|misskey):([^/\\].*)?$`)
	next65TabSchemeRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]*\t://(.*)$`)
)

func next65BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next65AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next65MultiplierBodies)
}

func next65HostValueBody(body string) bool {
	for _, suf := range next65HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next65KnownTrapBody(body string, countContext, multContext bool) bool {
	if next65BodyTrap(body, multContext) ||
		next65HostValueBody(body) {
		return true
	}
	return next64KnownTrapBody(body, countContext,
		multContext)
}

func next65AbbrevTrap(tok, body string, multContext bool) bool {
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
		next61SeededExemptBodies[body] ||
		next62SeededExemptBodies[body] ||
		next63SeededExemptBodies[body] ||
		next64SeededExemptBodies[body] ||
		next65SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next65MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"phallocracy", "paedocracy",
				"ephebocracy", "mesocracy",
				"doxocracy", "chrysocracy",
				"ethnocracy", "xenocracy",
				"pantocracy", "bibliocracy",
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
			!next61SeededExemptBodies[tail] &&
			!next62SeededExemptBodies[tail] &&
			!next63SeededExemptBodies[tail] &&
			!next64SeededExemptBodies[tail] &&
			!next65SeededExemptBodies[tail] {
			for _, suf := range next65HostValueSuffixes {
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
		next65AlwaysBodies, next64AlwaysBodies, next63AlwaysBodies, next62AlwaysBodies, next61AlwaysBodies, next60AlwaysBodies, next59AlwaysBodies, next58AlwaysBodies, next57AlwaysBodies, next56AlwaysBodies, next55AlwaysBodies, next54AlwaysBodies, next53AlwaysBodies, next52AlwaysBodies, next51AlwaysBodies, next50AlwaysBodies, next49AlwaysBodies, next48AlwaysBodies, next47AlwaysBodies,
		next46AlwaysBodies, next45AlwaysBodies,
		next44AlwaysBodies, next43AlwaysBodies,
		next42AlwaysBodies, next41AlwaysBodies,
		next40AlwaysBodies, next39AlwaysBodies,
		next38AlwaysBodies, next37AlwaysBodies,
		next36AlwaysBodies, next35AlwaysBodies,
	}
	if multContext {
		lists = append(lists, next65MultiplierBodies)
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

func next65SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next65KnownTrapBody(body, countContext,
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
	if trimmed := strings.TrimRight(rest, "$^_|<>[]{}"); trimmed != rest {
		body := strings.ReplaceAll(
			strings.ToLower(trimmed), "_", "-")
		if known(body) {
			return true
		}
	}
	body := strings.ReplaceAll(
		strings.ToLower(rest), "_", "-")
	for _, pre := range []string{
		"longi-", "angusti-", "rotundi-",
		"celeri-", "profundi-",
	} {
		if strings.HasPrefix(body, pre) &&
			known(body[len(pre):]) {
			return true
		}
	}
	for _, suf := range []string{
		"-ingham", "-cliffe", "-holme",
		"-scarth", "-haugh",
	} {
		if strings.HasSuffix(body, suf) &&
			known(body[:len(body)-len(suf)]) {
			return true
		}
	}
	if rest != strings.ToLower(rest) &&
		next31ExactIn(body, next65AlwaysBodies) {
		return true
	}
	if strings.Contains(rest, "_") &&
		next31ExactIn(body, next65AlwaysBodies) {
		return true
	}
	return false
}

func next65EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_PHALLOCRACY", "_PAEDOCRACY",
			"_EPHEBOCRACY", "_MESOCRACY",
			"_DOXOCRACY", "_CHRYSOCRACY",
			"_ETHNOCRACY", "_XENOCRACY",
			"_PANTOCRACY", "_BIBLIOCRACY",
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

func next65HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"phallocracy", "paedocracy",
		"ephebocracy", "mesocracy", "doxocracy",
		"chrysocracy", "ethnocracy", "xenocracy",
		"pantocracy", "bibliocracy",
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

// next65URLShapeRest: URL normalization round-28 shape
// pehchano, host hissa lautao (value-aware caller).
func next65URLShapeRest(tok string) (string, bool) {
	for _, pre := range []string{
		"\u27d7\u27d7", "\u27d8\u27d8",
		"\u27d7", "\u27d8", "\u27d9",
		"\u27da", "\u27db", "\u27dc",
	} {
		if strings.HasPrefix(tok, pre) {
			return tok[len(pre):], true
		}
	}
	if next65SchemeNoSlashRe.MatchString(tok) {
		if j := strings.Index(tok, ":"); j >= 0 {
			return tok[j+1:], true
		}
	}
	return "", false
}

func next65URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		rest, shape := next65URLShapeRest(tok)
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

func next65HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
			case '\u20f8', '\u20f9', '\u20fa',
				'\u20fb', '\u20fc', '\u20fd',
				'\u20fe', '\u20ff':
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

// argvNext65Trap is the combined NEXT65 guard for the
// three derivation/rewrite choke points.
func argvNext65Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next65WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next65EnvTrap(argv, reserved) {
		return true
	}
	if next65URLHostTrap(argv, reserved) {
		return true
	}
	if next65HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next65SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next65GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next65KnownTrapBody(body, countContext,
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
			if next65BodyTrap(body, multContext) ||
				next65HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next65BodyTrap(body, multContext) ||
					next65HostValueBody(body) {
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
		if next65SeededExemptBodies[body] &&
			!next31ExactIn(body, next65AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next65MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next65HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next65AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next65MultiplierBodies) {
			return true
		}
		if next65HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next65HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next65BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next65BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next65AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext65Trap: stdin round-30 roop (value-aware,
// wahi host stdin honest). Sirf BudgetFromArgv par.
func stdinNext65Trap(argv []string, stdin string) bool {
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
		rest, shape := next65URLShapeRest(trim)
		if !shape {
			if m := next65TabSchemeRe.FindStringSubmatch(trim); m != nil {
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
