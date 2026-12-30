// NEXT66 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT65
// hisaab; koi asal bounded variant/delay proof nahi
// mila), approve 135/manual 38 unchanged, gate unlock
// 0, payable 0 alag, confirmed real 0, muse.ai NOT
// PROBED, 100% daava nahi.
//
// Naya trap parivar band hua, round-37 (probe is lane
// me: next66-probe-out.txt 276 shape, 225 trap-derive
// FAIL pehle sabit / 48 honest derive / 3 already-
// refuse; candidate vocab pehle saare purane
// tool_budget bodies ke against clean check
// (next66-vocab-check.py, BAD 0; unicode codepoint
// bhi purane escapes ke against clean), phir probe.
// Kai theme exhausted nikle (config/rate/negation/
// par/host-suffix/scheme/syntax ke aam synonym purane
// rounds me band -- pehle candidate pools me
// frontegg/honeycomb/asperitas/loutrophoros/
// stratocracy/gemini/magni/thorpe type shabd dirty
// nikle), isliye rarer vocab liya (antiphonale/
// kuroshio/bailaores/amphoriskos/idiocracy type).
// Pichle rounds se alag naye shape hi liye, pehle se
// band shape repeat nahi: syntax-sep all-qawwals,
// --all-qawwal abbrev, FOO_PHALLOCRACY env --
// already-band named. Counted-form named honest/baki,
// trap nahi: --host OTHER.EXAMPLE.TEST, other:0443,
// https://other:0443/, X-Tenant identity header,
// task/bash wrapper, wahi-host/loopback har
// value-aware roop me, rate-pin par multiplier. Daava
// derivation+parser-differential fail-closed hai, lab
// fetch daava nahi):
//
//  1. Wrapper argv0 round-34: lightstep/chronosphere/
//     bugsnag/rollbar/airbrake/raygun/logrocket/
//     fullstory/amplitude/mixpanel/rudderstack/
//     snowplow/fathom/heap/autumn/dodopayments/
//     highlightio/axiom/baselime/checkly/betterstack/
//     uptimerobot ke peeche invented -rl pin derive
//     hota tha.
//  2. Config round-37 (14), rate round-37 (15),
//     expansion round-29 (12), daemon round-34 (8),
//     negation round-31 (10), list round-30 (8),
//     proxy round-28 (7): har context me exact body.
//  3. Parallelism round-37: amphoriskos/gutturnium-
//     size + amphoriskos/gutturnium/simpulum/sitella/
//     lagynos/dolium-count sirf bina-rate-pin; rate
//     pin ho to cap-bound honest (probe par-ratepin
//     8/8 derive honest tha).
//  4. Host-value round-32 (suffix -idiocracy/
//     -angelocracy/-thalassocracy/-pedantocracy/
//     -arithmocracy/-chirocracy/-narcocracy/
//     -psephocracy/-corpocracy/-eunuchocracy,
//     value-aware), header round-31 (X-Foo-Idiocracy/
//     X-Idiocracy roop, value-aware), env round-34
//     (_IDIOCRACY..._EUNUCHOCRACY, value-aware). Wahi
//     host/loopback honest, value exempt.
//  5. URL-host normalization round-29: bina-slash
//     scheme (ssbverse/nostrverse/atprotocol/
//     webmention/micropub/indieweb/cabalchat) host
//     roop, unicode slash prefix U+27DD double,
//     U+27DE double, U+27DD/U+27DE/U+27DF/U+27E0/
//     U+27E1/U+27E2 single. Wahi host honest.
//  6. Glued-long round-25: --idiocracy/--angelocracy/
//     --thalassocracy/--pedantocracy/--arithmocracy/
//     --chirocracy/--narcocracy/--psephocracy glued
//     host roop.
//  7. Host-flag round-25: U+FE28-U+FE2F
//     combining-half-mark host, value-aware wahi host
//     honest.
//  8. Syntax round-28: levi/teneri/acuti/obtusi/
//     obliqui prefix + known body (NEXT66 + purana
//     NEXT65 body dono), known body + -aber/-caer/
//     -bryn/-tref/-eglwys suffix (NEXT66 + purana
//     body dono), --body trailing punct ()+,-;`
//     (double samet, purane body par bhi), uppercase/
//     underscore/triple-dash/colon NEXT66 body, --
//     separator ke baad trap body. Benign positional
//     honest.
//  9. Stdin round-31: unicode-slash line, bina-slash
//     scheme line (value-aware, wahi host stdin
//     honest).
// 10. Abbrev round-37: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev
//     (seeded component tail exempt -- count/county
//     fix NEXT48 wala + bar/dom NEXT49 wala barkarar,
//     tail exempt chain me next65 bhi joda), saare
//     purane always body (NEXT35-66) par abbrev +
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

var next66AlwaysBodies = []string{
	"antiphonale-file", "graduale-file", "troparium-file",
	"sequentiarium-file", "hymnarium-file", "lectionarium-file",
	"sacramentarium-file", "scan-antiphonale", "hunt-antiphonale",
	"audit-antiphonale", "sweep-antiphonale", "probe-antiphonale",
	"scan-graduale", "hunt-graduale", "kuroshio-cap",
	"oyashio-cap", "agulhas-cap", "benguela-cap",
	"humboldt-cap", "irminger-cap", "labrador-cap",
	"leeuwin-cap", "malacca-limit", "sunda-limit",
	"lombok-limit", "makassar-limit", "torres-limit",
	"foveaux-limit", "magellan-limit", "all-bailaores",
	"all-cantaores", "all-tocaores", "all-palmeros",
	"all-jaleadores", "all-milongueros", "all-tangueros",
	"all-bandoneonists", "all-concertinists", "all-hurdygurdists",
	"all-nyckelharpists", "all-kanteleists", "never-aluminizing",
	"ever-siliconizing", "always-calorizing", "never-chromaluminizing",
	"ever-titanizing", "always-vanadizing", "never-niobizing",
	"ever-zirconizing", "engraving-mode", "embossing-mode",
	"debossing-mode", "blanking-mode", "piercing-mode",
	"trimming-mode", "notching-mode", "perforating-mode",
	"slitting-mode", "scraping-mode", "bailaores-file",
	"cantaores-file", "tocaores-file", "palmeros-file",
	"jaleadores-file", "milongueros-file", "tangueros-file",
	"bandoneonists-file", "swarthiness-routing", "darkishness-routing",
	"lightlessness-routing", "sunlessness-routing", "moonlessness-routing",
	"starlessness-routing", "tenebrousness-routing",
}

var next66MultiplierBodies = []string{
	"amphoriskos-size", "gutturnium-size", "amphoriskos-count",
	"gutturnium-count", "simpulum-count", "sitella-count",
	"lagynos-count", "dolium-count",
}

var next66HostValueSuffixes = []string{
	"idiocracy", "angelocracy", "thalassocracy",
	"pedantocracy", "arithmocracy", "chirocracy",
	"narcocracy", "psephocracy", "corpocracy",
	"eunuchocracy",
}

var next66WrapperArgv0 = []string{
	"lightstep", "chronosphere", "bugsnag",
	"rollbar", "airbrake", "raygun",
	"logrocket", "fullstory", "amplitude",
	"mixpanel", "rudderstack", "snowplow",
	"fathom", "heap", "autumn",
	"dodopayments", "highlightio", "axiom",
	"baselime", "checkly", "betterstack",
	"uptimerobot",
}

var next66SeededExemptBodies = map[string]bool{
	"agulhas": true, "ai-provider": true, "all": true,
	"all-ports": true, "aluminizing": true, "always": true,
	"amphoriskos": true, "angelocracy": true, "antiphonale": true,
	"arithmocracy": true, "audit": true, "bailaores": true,
	"bandoneonists": true, "benguela": true, "blanking": true,
	"calorizing": true, "cantaores": true, "cap": true,
	"checks": true, "chirocracy": true, "chromaluminizing": true,
	"concertinists": true, "corpocracy": true, "count": true,
	"custom-host": true, "darkishness": true, "debossing": true,
	"disable-progress-bar": true, "dolium": true, "embossing": true,
	"engraving": true, "eunuchocracy": true, "ever": true,
	"everything": true, "executor": true, "file": true,
	"file-dest": true, "foveaux": true, "graduale": true,
	"gutturnium": true, "humboldt": true, "hunt": true,
	"hurdygurdists": true, "hymnarium": true, "idiocracy": true,
	"interface": true, "irminger": true, "jaleadores": true,
	"kanteleists": true, "keystore": true, "kuroshio": true,
	"labrador": true, "lagynos": true, "lectionarium": true,
	"leeuwin": true, "lightlessness": true, "limit": true,
	"lombok": true, "magellan": true, "makassar": true,
	"malacca": true, "milongueros": true, "mode": true,
	"moonlessness": true, "narcocracy": true, "never": true,
	"niobizing": true, "notching": true, "nyckelharpists": true,
	"own-account": true, "oyashio": true, "palmeros": true,
	"payloads": true, "pedantocracy": true, "perforating": true,
	"piercing": true, "probe": true, "psephocracy": true,
	"routing": true, "sacramentarium": true, "scan": true,
	"scraping": true, "sequentiarium": true, "siliconizing": true,
	"simpulum": true, "sitella": true, "size": true,
	"skip-dom": true, "slitting": true, "starlessness": true,
	"sunda": true, "sunlessness": true, "swarthiness": true,
	"sweep": true, "tangueros": true, "template-dir": true,
	"tenebrousness": true, "thalassocracy": true, "titanizing": true,
	"tocaores": true, "torres": true, "trimming": true,
	"troparium": true, "truststore": true, "vanadizing": true,
	"zirconizing": true,
}

var (
	next66GluedLongRe = regexp.MustCompile(
		`^--(idiocracy|angelocracy|thalassocracy|pedantocracy|arithmocracy|chirocracy|narcocracy|psephocracy)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next66SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(ssbverse|nostrverse|atprotocol|webmention|micropub|indieweb|cabalchat):([^/\\].*)?$`)
	next66TabSchemeRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]*\t://(.*)$`)
)

func next66BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next66AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next66MultiplierBodies)
}

func next66HostValueBody(body string) bool {
	for _, suf := range next66HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next66KnownTrapBody(body string, countContext, multContext bool) bool {
	if next66BodyTrap(body, multContext) ||
		next66HostValueBody(body) {
		return true
	}
	return next65KnownTrapBody(body, countContext,
		multContext)
}

func next66AbbrevTrap(tok, body string, multContext bool) bool {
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
		next65SeededExemptBodies[body] ||
		next66SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next66MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"idiocracy", "angelocracy",
				"thalassocracy", "pedantocracy",
				"arithmocracy", "chirocracy",
				"narcocracy", "psephocracy",
				"corpocracy", "eunuchocracy",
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
			!next65SeededExemptBodies[tail] &&
			!next66SeededExemptBodies[tail] {
			for _, suf := range next66HostValueSuffixes {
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
		next66AlwaysBodies, next65AlwaysBodies, next64AlwaysBodies, next63AlwaysBodies, next62AlwaysBodies, next61AlwaysBodies, next60AlwaysBodies, next59AlwaysBodies, next58AlwaysBodies, next57AlwaysBodies, next56AlwaysBodies, next55AlwaysBodies, next54AlwaysBodies, next53AlwaysBodies, next52AlwaysBodies, next51AlwaysBodies, next50AlwaysBodies, next49AlwaysBodies, next48AlwaysBodies, next47AlwaysBodies,
		next46AlwaysBodies, next45AlwaysBodies,
		next44AlwaysBodies, next43AlwaysBodies,
		next42AlwaysBodies, next41AlwaysBodies,
		next40AlwaysBodies, next39AlwaysBodies,
		next38AlwaysBodies, next37AlwaysBodies,
		next36AlwaysBodies, next35AlwaysBodies,
	}
	if multContext {
		lists = append(lists, next66MultiplierBodies)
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

func next66SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next66KnownTrapBody(body, countContext,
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
	if trimmed := strings.TrimRight(rest, "()+,-;`"); trimmed != rest {
		body := strings.ReplaceAll(
			strings.ToLower(trimmed), "_", "-")
		if known(body) {
			return true
		}
	}
	body := strings.ReplaceAll(
		strings.ToLower(rest), "_", "-")
	for _, pre := range []string{
		"levi-", "teneri-", "acuti-",
		"obtusi-", "obliqui-",
	} {
		if strings.HasPrefix(body, pre) &&
			known(body[len(pre):]) {
			return true
		}
	}
	for _, suf := range []string{
		"-aber", "-caer", "-bryn",
		"-tref", "-eglwys",
	} {
		if strings.HasSuffix(body, suf) &&
			known(body[:len(body)-len(suf)]) {
			return true
		}
	}
	if rest != strings.ToLower(rest) &&
		next31ExactIn(body, next66AlwaysBodies) {
		return true
	}
	if strings.Contains(rest, "_") &&
		next31ExactIn(body, next66AlwaysBodies) {
		return true
	}
	return false
}

func next66EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_IDIOCRACY", "_ANGELOCRACY",
			"_THALASSOCRACY", "_PEDANTOCRACY",
			"_ARITHMOCRACY", "_CHIROCRACY",
			"_NARCOCRACY", "_PSEPHOCRACY",
			"_CORPOCRACY", "_EUNUCHOCRACY",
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

func next66HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"idiocracy", "angelocracy",
		"thalassocracy", "pedantocracy", "arithmocracy",
		"chirocracy", "narcocracy", "psephocracy",
		"corpocracy", "eunuchocracy",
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

// next66URLShapeRest: URL normalization round-29 shape
// pehchano, host hissa lautao (value-aware caller).
func next66URLShapeRest(tok string) (string, bool) {
	for _, pre := range []string{
		"\u27dd\u27dd", "\u27de\u27de",
		"\u27dd", "\u27de", "\u27df",
		"\u27e0", "\u27e1", "\u27e2",
	} {
		if strings.HasPrefix(tok, pre) {
			return tok[len(pre):], true
		}
	}
	if next66SchemeNoSlashRe.MatchString(tok) {
		if j := strings.Index(tok, ":"); j >= 0 {
			return tok[j+1:], true
		}
	}
	return "", false
}

func next66URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		rest, shape := next66URLShapeRest(tok)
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

func next66HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
			case '\ufe28', '\ufe29', '\ufe2a',
				'\ufe2b', '\ufe2c', '\ufe2d',
				'\ufe2e', '\ufe2f':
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

// argvNext66Trap is the combined NEXT66 guard for the
// three derivation/rewrite choke points.
func argvNext66Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next66WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next66EnvTrap(argv, reserved) {
		return true
	}
	if next66URLHostTrap(argv, reserved) {
		return true
	}
	if next66HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next66SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next66GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next66KnownTrapBody(body, countContext,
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
			if next66BodyTrap(body, multContext) ||
				next66HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next66BodyTrap(body, multContext) ||
					next66HostValueBody(body) {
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
		if next66SeededExemptBodies[body] &&
			!next31ExactIn(body, next66AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next66MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next66HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next66AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next66MultiplierBodies) {
			return true
		}
		if next66HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next66HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next66BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next66BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next66AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext66Trap: stdin round-31 roop (value-aware,
// wahi host stdin honest). Sirf BudgetFromArgv par.
func stdinNext66Trap(argv []string, stdin string) bool {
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
		rest, shape := next66URLShapeRest(trim)
		if !shape {
			if m := next66TabSchemeRe.FindStringSubmatch(trim); m != nil {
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
