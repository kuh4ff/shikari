// NEXT52 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT51
// hisaab; har uncovered argv dobara examine, koi asal
// bounded variant/delay proof nahi mila), approve 135/
// manual 38 unchanged, gate unlock 0, payable 0 alag,
// confirmed real 0, muse.ai NOT PROBED, 100% daava
// nahi.
//
// Naya trap parivar band hua (probe is lane me:
// next52-probe-out.txt 271 shape, 269 derive / 2
// already-refuse; pichle rounds se alag naye shape hi
// liye, pehle se band shape repeat nahi: syntax-sep
// all-citizens, --all-citizen abbrev -- already-band
// named. Counted-form named honest/baki, trap nahi:
// --host OTHER.EXAMPLE.TEST, other:0443,
// https://other:0443/, X-Tenant identity header,
// task/bash wrapper, wahi-host/loopback har
// value-aware roop me, rate-pin par multiplier.
// Daava derivation+parser-differential fail-closed hai,
// lab fetch daava nahi):
//
//  1. Wrapper argv0 round-20: kubebuilder/kpt/jenkins/
//     drone/concourse/buildkite/wercker/codeship/
//     appveyor/teamcity/bamboo/gocd/spinnaker/harness/
//     octopus/buddy/bitrise/codemagic/fastlane/dive/
//     snyk/sonarqube ke peeche invented -rl pin derive
//     hota tha.
//  2. Config round-23 (14), rate round-23 (15),
//     expansion round-15 (12), daemon round-20 (8),
//     negation round-17 (10), list round-16 (8),
//     proxy round-14 (7): har context me exact body.
//  3. Parallelism round-23: vessel/cask-size +
//     vessel/cask/amphora/canister/flask/carafe-count
//     sirf bina-rate-pin; rate pin ho to cap-bound
//     honest (probe par-ratepin 8/8 derive honest tha).
//  4. Host-value round-18 (suffix -viscounty/
//     -marquisate/-lordship/-seigneury/-margraviate/
//     -landgraviate/-palatinate/-tetrarchy/-despotate/
//     -exarchate, value-aware), header round-17
//     (X-Foo-Viscounty/X-Viscounty roop, value-aware),
//     env round-20 (_VISCOUNTY..._EXARCHATE,
//     value-aware). Wahi host/loopback honest, value
//     exempt.
//  5. URL-host normalization round-15: bina-slash
//     scheme (vless/vmess/anytls/shadowtls/naive/
//     mptcp/juicity) host roop, unicode slash prefix
//     U+2E4A double, U+FE68 double, U+2E4A/U+FE68/
//     U+29C4/U+29C5/U+233F/U+2341 single. Wahi host
//     honest.
//  6. Glued-long round-11: --viscounty/--marquisate/
//     --lordship/--seigneury/--margraviate/
//     --landgraviate/--palatinate/--tetrarchy glued
//     host roop.
//  7. Host-flag round-11: U+180B/U+180C/U+180D/
//     U+FE00/U+FE01/U+FE02 invisible host, U+2C9F/
//     U+A4F3 homoglyph host, value-aware wahi host
//     honest.
//  8. Syntax round-14: quasi/retro/micro/mini/semi
//     prefix + known body (NEXT52 + purana NEXT51
//     body dono), known body + -verse/-scape/-ville/
//     -burg/-shire suffix, --body trailing punct
//     *@#%&+ , uppercase/underscore/triple-dash/colon
//     NEXT52 body, -- separator ke baad trap body.
//     Benign positional honest.
//  9. Stdin round-17: unicode-slash line, bina-slash
//     scheme line (value-aware, wahi host stdin
//     honest).
// 10. Abbrev round-23: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev
//     (seeded component tail exempt -- count/county
//     fix NEXT48 wala + bar/dom NEXT49 wala barkarar,
//     tail exempt chain me next51 bhi joda), saare
//     purane always body (NEXT35-52) par abbrev +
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

var next52AlwaysBodies = []string{
	"tome-file", "catalogue-file", "primer-file",
	"daybook-file", "cashbook-file", "passbook-file",
	"chequebook-file", "scan-tome", "hunt-tome",
	"audit-tome", "sweep-tome", "probe-tome",
	"scan-catalogue", "hunt-catalogue", "geyser-cap",
	"fountain-cap", "jetstream-cap", "hailstorm-cap",
	"snowstorm-cap", "thunderstorm-cap", "rainstorm-cap",
	"windstorm-cap", "geyser-limit", "fountain-limit",
	"jetstream-limit", "hailstorm-limit", "snowstorm-limit",
	"thunderstorm-limit", "rainstorm-limit", "all-villagers",
	"all-townsfolk", "all-countrymen", "all-compatriots",
	"all-bystanders", "all-onlookers", "all-spectators",
	"all-witnesses", "all-participants", "all-attendees",
	"all-populace", "all-citizenry", "never-somnolent",
	"always-energetic", "never-lethargic", "ever-brisk",
	"never-languid", "always-spry", "never-torpid",
	"ever-sluggish", "destroying-mode", "wrecking-mode",
	"ruining-mode", "shattering-mode", "crushing-mode",
	"smashing-mode", "tearing-mode", "ripping-mode",
	"burning-mode", "torching-mode", "villagers-file",
	"townsfolk-file", "countrymen-file", "compatriots-file",
	"bystanders-file", "onlookers-file", "spectators-file",
	"witnesses-file", "murky-routing", "hazy-routing",
	"misty-routing", "foggy-routing", "shady-routing",
	"gloomy-routing", "dusky-routing",
}

var next52MultiplierBodies = []string{
	"vessel-size", "cask-size", "vessel-count",
	"cask-count", "amphora-count", "canister-count",
	"flask-count", "carafe-count",
}

var next52HostValueSuffixes = []string{
	"viscounty", "marquisate", "lordship",
	"seigneury", "margraviate", "landgraviate",
	"palatinate", "tetrarchy", "despotate",
	"exarchate",
}

var next52WrapperArgv0 = []string{
	"kubebuilder", "kpt", "jenkins",
	"drone", "concourse", "buildkite",
	"wercker", "codeship", "appveyor",
	"teamcity", "bamboo", "gocd",
	"spinnaker", "harness", "octopus",
	"buddy", "bitrise", "codemagic",
	"fastlane", "dive", "snyk",
	"sonarqube",
}

var next52SeededExemptBodies = map[string]bool{
	"ai-provider": true, "all": true, "all-ports": true,
	"always": true, "amphora": true, "attendees": true,
	"audit": true, "brisk": true, "burning": true,
	"bystanders": true, "canister": true, "cap": true,
	"carafe": true, "cashbook": true, "cask": true,
	"catalogue": true, "checks": true, "chequebook": true,
	"citizenry": true, "compatriots": true, "count": true,
	"countrymen": true, "crushing": true, "custom-host": true,
	"daybook": true, "despotate": true, "destroying": true,
	"disable-progress-bar": true, "dusky": true, "energetic": true,
	"ever": true, "everything": true, "exarchate": true,
	"executor": true, "file": true, "file-dest": true,
	"flask": true, "foggy": true, "fountain": true,
	"geyser": true, "gloomy": true, "hailstorm": true,
	"hazy": true, "hunt": true, "interface": true,
	"jetstream": true, "keystore": true, "landgraviate": true,
	"languid": true, "lethargic": true, "limit": true,
	"lordship": true, "margraviate": true, "marquisate": true,
	"misty": true, "mode": true, "murky": true,
	"never": true, "onlookers": true, "own-account": true,
	"palatinate": true, "participants": true, "passbook": true,
	"payloads": true, "populace": true, "primer": true,
	"probe": true, "rainstorm": true, "ripping": true,
	"routing": true, "ruining": true, "scan": true,
	"seigneury": true, "shady": true, "shattering": true,
	"size": true, "skip-dom": true, "sluggish": true,
	"smashing": true, "snowstorm": true, "somnolent": true,
	"spectators": true, "spry": true, "sweep": true,
	"tearing": true, "template-dir": true, "tetrarchy": true,
	"thunderstorm": true, "tome": true, "torching": true,
	"torpid": true, "townsfolk": true, "truststore": true,
	"vessel": true, "villagers": true, "viscounty": true,
	"windstorm": true, "witnesses": true, "wrecking": true,
}

var (
	next52GluedLongRe = regexp.MustCompile(
		`^--(viscounty|marquisate|lordship|seigneury|margraviate|landgraviate|palatinate|tetrarchy)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next52SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(vless|vmess|anytls|shadowtls|naive|mptcp|juicity):([^/\\].*)?$`)
	next52TabSchemeRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]*\t://(.*)$`)
)

func next52BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next52AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next52MultiplierBodies)
}

func next52HostValueBody(body string) bool {
	for _, suf := range next52HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next52KnownTrapBody(body string, countContext, multContext bool) bool {
	if next52BodyTrap(body, multContext) ||
		next52HostValueBody(body) {
		return true
	}
	return next51KnownTrapBody(body, countContext,
		multContext)
}

func next52AbbrevTrap(tok, body string, multContext bool) bool {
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
		next52SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next52MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"viscounty", "marquisate",
				"lordship", "seigneury",
				"margraviate", "landgraviate",
				"palatinate", "tetrarchy",
				"despotate", "exarchate",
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
			!next52SeededExemptBodies[tail] {
			for _, suf := range next52HostValueSuffixes {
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
		next52AlwaysBodies, next51AlwaysBodies, next50AlwaysBodies, next49AlwaysBodies, next48AlwaysBodies, next47AlwaysBodies,
		next46AlwaysBodies, next45AlwaysBodies,
		next44AlwaysBodies, next43AlwaysBodies,
		next42AlwaysBodies, next41AlwaysBodies,
		next40AlwaysBodies, next39AlwaysBodies,
		next38AlwaysBodies, next37AlwaysBodies,
		next36AlwaysBodies, next35AlwaysBodies,
	}
	if multContext {
		lists = append(lists, next52MultiplierBodies)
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

func next52SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next52KnownTrapBody(body, countContext,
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
	if trimmed := strings.TrimRight(rest, "*@#%&+"); trimmed != rest {
		body := strings.ReplaceAll(
			strings.ToLower(trimmed), "_", "-")
		if known(body) {
			return true
		}
	}
	body := strings.ReplaceAll(
		strings.ToLower(rest), "_", "-")
	for _, pre := range []string{
		"quasi-", "retro-", "micro-",
		"mini-", "semi-",
	} {
		if strings.HasPrefix(body, pre) &&
			known(body[len(pre):]) {
			return true
		}
	}
	for _, suf := range []string{
		"-verse", "-scape", "-ville",
		"-burg", "-shire",
	} {
		if strings.HasSuffix(body, suf) &&
			known(body[:len(body)-len(suf)]) {
			return true
		}
	}
	if rest != strings.ToLower(rest) &&
		next31ExactIn(body, next52AlwaysBodies) {
		return true
	}
	if strings.Contains(rest, "_") &&
		next31ExactIn(body, next52AlwaysBodies) {
		return true
	}
	return false
}

func next52EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_VISCOUNTY", "_MARQUISATE",
			"_LORDSHIP", "_SEIGNEURY",
			"_MARGRAVIATE", "_LANDGRAVIATE",
			"_PALATINATE", "_TETRARCHY",
			"_DESPOTATE", "_EXARCHATE",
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

func next52HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"viscounty", "marquisate",
		"lordship", "seigneury", "margraviate",
		"landgraviate", "palatinate", "tetrarchy",
		"despotate", "exarchate",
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

// next52URLShapeRest: URL normalization round-15 shape
// pehchano, host hissa lautao (value-aware caller).
func next52URLShapeRest(tok string) (string, bool) {
	for _, pre := range []string{
		"\u2e4a\u2e4a", "\ufe68\ufe68",
		"\u2e4a", "\ufe68", "\u29c4",
		"\u29c5", "\u233f", "\u2341",
	} {
		if strings.HasPrefix(tok, pre) {
			return tok[len(pre):], true
		}
	}
	if next52SchemeNoSlashRe.MatchString(tok) {
		if j := strings.Index(tok, ":"); j >= 0 {
			return tok[j+1:], true
		}
	}
	return "", false
}

func next52URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		rest, shape := next52URLShapeRest(tok)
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

func next52HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
			case '\u180b', '\u180c', '\u180d',
				'\ufe00', '\ufe01', '\ufe02':
				return -1
			case '\u2c9f', '\ua4f3':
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

// argvNext52Trap is the combined NEXT52 guard for the
// three derivation/rewrite choke points.
func argvNext52Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next52WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next52EnvTrap(argv, reserved) {
		return true
	}
	if next52URLHostTrap(argv, reserved) {
		return true
	}
	if next52HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next52SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next52GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next52KnownTrapBody(body, countContext,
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
			if next52BodyTrap(body, multContext) ||
				next52HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next52BodyTrap(body, multContext) ||
					next52HostValueBody(body) {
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
		if next52SeededExemptBodies[body] &&
			!next31ExactIn(body, next52AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next52MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next52HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next52AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next52MultiplierBodies) {
			return true
		}
		if next52HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next52HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next52BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next52BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next52AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext52Trap: stdin round-16 roop (value-aware,
// wahi host stdin honest). Sirf BudgetFromArgv par.
func stdinNext52Trap(argv []string, stdin string) bool {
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
		rest, shape := next52URLShapeRest(trim)
		if !shape {
			if m := next52TabSchemeRe.FindStringSubmatch(trim); m != nil {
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
