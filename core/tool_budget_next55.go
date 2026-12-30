// NEXT55 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT54
// hisaab; koi asal bounded variant/delay proof nahi
// mila), approve 135/manual 38 unchanged, gate unlock
// 0, payable 0 alag, confirmed real 0, muse.ai NOT
// PROBED, 100% daava nahi.
//
// Naya trap parivar band hua (probe is lane me:
// next55-probe-out.txt 272 shape, 221 trap-derive FAIL
// pehle sabit / 48 honest derive / 3 already-refuse;
// candidate vocab pehle saare purane tool_budget bodies
// ke against clean check (next55-vocab-check.py +
// next55-vocab2.py), phir probe. Pichle rounds se alag
// naye shape hi liye, pehle se band shape repeat nahi:
// syntax-sep all-strangers, --all-stranger abbrev,
// FOO_QUEENDOM env -- already-band named. Counted-form
// named honest/baki, trap nahi: --host
// OTHER.EXAMPLE.TEST, other:0443, https://other:0443/,
// X-Tenant identity header, task/bash wrapper, wahi-
// host/loopback har value-aware roop me, rate-pin par
// multiplier. Daava derivation+parser-differential
// fail-closed hai, lab fetch daava nahi):
//
//  1. Wrapper argv0 round-23: ossec/auditd/sysdig/
//     tracee/pixie/parca/pyroscope/grafana/prometheus/
//     mimir/thanos/cortex/honeycomb/datadog/newrelic/
//     splunk/kibana/logstash/fluentd/alloy/beyla/
//     otelcol ke peeche invented -rl pin derive hota
//     tha.
//  2. Config round-26 (14), rate round-26 (15),
//     expansion round-18 (12), daemon round-23 (8),
//     negation round-20 (10), list round-19 (8),
//     proxy round-17 (7): har context me exact body.
//  3. Parallelism round-26: rundlet/tierce-size +
//     rundlet/tierce/puncheon/growler/howler/crowler-
//     count sirf bina-rate-pin; rate pin ho to
//     cap-bound honest (probe par-ratepin 8/8 derive
//     honest tha).
//  4. Host-value round-21 (suffix -krai/-okrug/-uyezd/
//     -volost/-guberniya/-sanjak/-vilayet/-eyalet/
//     -pashalik/-beylik, value-aware), header round-20
//     (X-Foo-Krai/X-Krai roop, value-aware), env
//     round-23 (_KRAI..._BEYLIK, value-aware). Wahi
//     host/loopback honest, value exempt.
//  5. URL-host normalization round-18: bina-slash
//     scheme (ricochet/simplex/gemini/spartan/matrix/
//     reticulum/meshtastic) host roop, unicode slash
//     prefix U+29E3 double, U+29E2 double,
//     U+29E3/U+29E2/U+29E1/U+29E0/U+29DF/U+29DE
//     single. Wahi host honest.
//  6. Glued-long round-14: --krai/--okrug/--uyezd/
//     --volost/--guberniya/--sanjak/--vilayet/--eyalet
//     glued host roop.
//  7. Host-flag round-14: U+FFF6-U+FFF8 invisible +
//     U+FE03-U+FE07 variation-selector host, value-
//     aware wahi host honest.
//  8. Syntax round-17: eu/syn/mis/mal/bene prefix +
//     known body (NEXT55 + purana NEXT54 body dono),
//     known body + -garth/-croft/-shieling/-bothy/
//     -clachan suffix, --body trailing punct *&#%@$,
//     uppercase/underscore/triple-dash/colon NEXT55
//     body, -- separator ke baad trap body. Benign
//     positional honest.
//  9. Stdin round-20: unicode-slash line, bina-slash
//     scheme line (value-aware, wahi host stdin
//     honest).
// 10. Abbrev round-26: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev
//     (seeded component tail exempt -- count/county
//     fix NEXT48 wala + bar/dom NEXT49 wala barkarar,
//     tail exempt chain me next54 bhi joda), saare
//     purane always body (NEXT35-55) par abbrev +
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

var next55AlwaysBodies = []string{
	"endnote-file", "sidenote-file", "marginalia-file",
	"scholia-file", "gloss-file", "commentary-file",
	"exegesis-file", "scan-endnote", "hunt-endnote",
	"audit-endnote", "sweep-endnote", "probe-endnote",
	"scan-sidenote", "hunt-sidenote", "macroburst-cap",
	"microburst-cap", "downburst-cap", "updraft-cap",
	"downdraft-cap", "backdraft-cap", "emberstorm-cap",
	"ashfall-cap", "macroburst-limit", "microburst-limit",
	"downburst-limit", "updraft-limit", "downdraft-limit",
	"backdraft-limit", "emberstorm-limit", "all-footpads",
	"all-highwaymen", "all-brigands", "all-marauders",
	"all-plunderers", "all-looters", "all-pillagers",
	"all-raiders", "all-invaders", "all-conquerors",
	"all-usurpers", "all-pretenders", "always-humming",
	"ever-buzzing", "never-quiet", "always-restless",
	"ever-moving", "never-still", "ever-throbbing",
	"never-tiring", "mincing-mode", "dicing-mode",
	"chopping-mode", "hacking-mode", "slashing-mode",
	"gouging-mode", "mauling-mode", "battering-mode",
	"pummeling-mode", "clobbering-mode", "footpads-file",
	"highwaymen-file", "brigands-file", "marauders-file",
	"plunderers-file", "looters-file", "pillagers-file",
	"raiders-file", "vespertine-routing", "matutinal-routing",
	"auroral-routing", "umbral-routing", "penumbral-routing",
	"eclipsed-routing", "occulted-routing",
}

var next55MultiplierBodies = []string{
	"rundlet-size", "tierce-size", "rundlet-count",
	"tierce-count", "puncheon-count", "growler-count",
	"howler-count", "crowler-count",
}

var next55HostValueSuffixes = []string{
	"krai", "okrug", "uyezd",
	"volost", "guberniya", "sanjak",
	"vilayet", "eyalet", "pashalik",
	"beylik",
}

var next55WrapperArgv0 = []string{
	"ossec", "auditd", "sysdig",
	"tracee", "pixie", "parca",
	"pyroscope", "grafana", "prometheus",
	"mimir", "thanos", "cortex",
	"honeycomb", "datadog", "newrelic",
	"splunk", "kibana", "logstash",
	"fluentd", "alloy", "beyla",
	"otelcol",
}

var next55SeededExemptBodies = map[string]bool{
	"ai-provider": true, "all": true, "all-ports": true,
	"always": true, "ashfall": true, "audit": true,
	"auroral": true, "backdraft": true, "battering": true,
	"beylik": true, "brigands": true, "buzzing": true,
	"cap": true, "checks": true, "chopping": true,
	"clobbering": true, "commentary": true, "conquerors": true,
	"count": true, "crowler": true, "custom-host": true,
	"dicing": true, "disable-progress-bar": true, "downburst": true,
	"downdraft": true, "eclipsed": true, "emberstorm": true,
	"endnote": true, "ever": true, "everything": true,
	"executor": true, "exegesis": true, "eyalet": true,
	"file": true, "file-dest": true, "footpads": true,
	"gloss": true, "gouging": true, "growler": true,
	"guberniya": true, "hacking": true, "highwaymen": true,
	"howler": true, "humming": true, "hunt": true,
	"interface": true, "invaders": true, "keystore": true,
	"krai": true, "limit": true, "looters": true,
	"macroburst": true, "marauders": true, "marginalia": true,
	"matutinal": true, "mauling": true, "microburst": true,
	"mincing": true, "mode": true, "moving": true,
	"never": true, "occulted": true, "okrug": true,
	"own-account": true, "pashalik": true, "payloads": true,
	"penumbral": true, "pillagers": true, "plunderers": true,
	"pretenders": true, "probe": true, "pummeling": true,
	"puncheon": true, "quiet": true, "raiders": true,
	"restless": true, "routing": true, "rundlet": true,
	"sanjak": true, "scan": true, "scholia": true,
	"sidenote": true, "size": true, "skip-dom": true,
	"slashing": true, "still": true, "sweep": true,
	"template-dir": true, "throbbing": true, "tierce": true,
	"tiring": true, "truststore": true, "umbral": true,
	"updraft": true, "usurpers": true, "uyezd": true,
	"vespertine": true, "vilayet": true, "volost": true,
}

var (
	next55GluedLongRe = regexp.MustCompile(
		`^--(krai|okrug|uyezd|volost|guberniya|sanjak|vilayet|eyalet)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next55SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(ricochet|simplex|gemini|spartan|matrix|reticulum|meshtastic):([^/\\].*)?$`)
	next55TabSchemeRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]*\t://(.*)$`)
)

func next55BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next55AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next55MultiplierBodies)
}

func next55HostValueBody(body string) bool {
	for _, suf := range next55HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next55KnownTrapBody(body string, countContext, multContext bool) bool {
	if next55BodyTrap(body, multContext) ||
		next55HostValueBody(body) {
		return true
	}
	return next54KnownTrapBody(body, countContext,
		multContext)
}

func next55AbbrevTrap(tok, body string, multContext bool) bool {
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
		next55SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next55MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"krai", "okrug",
				"uyezd", "volost",
				"guberniya", "sanjak",
				"vilayet", "eyalet",
				"pashalik", "beylik",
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
			!next55SeededExemptBodies[tail] {
			for _, suf := range next55HostValueSuffixes {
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
		next55AlwaysBodies, next54AlwaysBodies, next53AlwaysBodies, next52AlwaysBodies, next51AlwaysBodies, next50AlwaysBodies, next49AlwaysBodies, next48AlwaysBodies, next47AlwaysBodies,
		next46AlwaysBodies, next45AlwaysBodies,
		next44AlwaysBodies, next43AlwaysBodies,
		next42AlwaysBodies, next41AlwaysBodies,
		next40AlwaysBodies, next39AlwaysBodies,
		next38AlwaysBodies, next37AlwaysBodies,
		next36AlwaysBodies, next35AlwaysBodies,
	}
	if multContext {
		lists = append(lists, next55MultiplierBodies)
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

func next55SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next55KnownTrapBody(body, countContext,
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
	if trimmed := strings.TrimRight(rest, "*&#%@$"); trimmed != rest {
		body := strings.ReplaceAll(
			strings.ToLower(trimmed), "_", "-")
		if known(body) {
			return true
		}
	}
	body := strings.ReplaceAll(
		strings.ToLower(rest), "_", "-")
	for _, pre := range []string{
		"eu-", "syn-", "mis-",
		"mal-", "bene-",
	} {
		if strings.HasPrefix(body, pre) &&
			known(body[len(pre):]) {
			return true
		}
	}
	for _, suf := range []string{
		"-garth", "-croft", "-shieling",
		"-bothy", "-clachan",
	} {
		if strings.HasSuffix(body, suf) &&
			known(body[:len(body)-len(suf)]) {
			return true
		}
	}
	if rest != strings.ToLower(rest) &&
		next31ExactIn(body, next55AlwaysBodies) {
		return true
	}
	if strings.Contains(rest, "_") &&
		next31ExactIn(body, next55AlwaysBodies) {
		return true
	}
	return false
}

func next55EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_KRAI", "_OKRUG",
			"_UYEZD", "_VOLOST",
			"_GUBERNIYA", "_SANJAK",
			"_VILAYET", "_EYALET",
			"_PASHALIK", "_BEYLIK",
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

func next55HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"krai", "okrug",
		"uyezd", "volost", "guberniya",
		"sanjak", "vilayet", "eyalet",
		"pashalik", "beylik",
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

// next55URLShapeRest: URL normalization round-18 shape
// pehchano, host hissa lautao (value-aware caller).
func next55URLShapeRest(tok string) (string, bool) {
	for _, pre := range []string{
		"\u29e3\u29e3", "\u29e2\u29e2",
		"\u29e3", "\u29e2", "\u29e1",
		"\u29e0", "\u29df", "\u29de",
	} {
		if strings.HasPrefix(tok, pre) {
			return tok[len(pre):], true
		}
	}
	if next55SchemeNoSlashRe.MatchString(tok) {
		if j := strings.Index(tok, ":"); j >= 0 {
			return tok[j+1:], true
		}
	}
	return "", false
}

func next55URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		rest, shape := next55URLShapeRest(tok)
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

func next55HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
		// Invisible / variation-selector host:
		// normalize karke value-aware check.
		norm := strings.Map(func(r rune) rune {
			switch r {
			case '\ufff6', '\ufff7', '\ufff8',
				'\ufe03', '\ufe04', '\ufe05',
				'\ufe06', '\ufe07':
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

// argvNext55Trap is the combined NEXT55 guard for the
// three derivation/rewrite choke points.
func argvNext55Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next55WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next55EnvTrap(argv, reserved) {
		return true
	}
	if next55URLHostTrap(argv, reserved) {
		return true
	}
	if next55HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next55SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next55GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next55KnownTrapBody(body, countContext,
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
			if next55BodyTrap(body, multContext) ||
				next55HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next55BodyTrap(body, multContext) ||
					next55HostValueBody(body) {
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
		if next55SeededExemptBodies[body] &&
			!next31ExactIn(body, next55AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next55MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next55HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next55AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next55MultiplierBodies) {
			return true
		}
		if next55HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next55HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next55BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next55BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next55AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext55Trap: stdin round-20 roop (value-aware,
// wahi host stdin honest). Sirf BudgetFromArgv par.
func stdinNext55Trap(argv []string, stdin string) bool {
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
		rest, shape := next55URLShapeRest(trim)
		if !shape {
			if m := next55TabSchemeRe.FindStringSubmatch(trim); m != nil {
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
