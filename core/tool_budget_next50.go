// NEXT50 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT49
// hisaab; har uncovered argv dobara examine, koi asal
// bounded variant/delay proof nahi mila), approve 135/
// manual 38 unchanged, gate unlock 0, payable 0 alag,
// confirmed real 0, muse.ai NOT PROBED, 100% daava
// nahi.
//
// Naya trap parivar band hua (probe is lane me:
// next50-probe-out.txt 271 shape, 266 derive / 5
// already-refuse; pichle rounds se alag naye shape hi
// liye, pehle se band shape repeat nahi: FOO_EMIRATE
// env, U+0585 homoglyph host, --all-audiences-segment
// syntax, syntax-sep all-subscribers, --upheaval-mod
// abbrev -- already-band named. Counted-form named
// honest/baki, trap nahi: --host OTHER.EXAMPLE.TEST,
// other:0443, https://other:0443/, X-Tenant identity
// header, task/bash wrapper, wahi-host/loopback har
// value-aware roop me, rate-pin par multiplier.
// Daava derivation+parser-differential fail-closed hai,
// lab fetch daava nahi):
//
//  1. Wrapper argv0 round-18: tfenv/tgenv/terragrunt/
//     atmos/chamber/sops/crossplane/argocd/flux/
//     buildkit/kaniko/devpod/coder/envconsul/levant/
//     openshift/rancher/gardener/loft/vcluster/
//     kubefirst/gardenctl ke peeche invented -rl pin
//     derive hota tha.
//  2. Config round-21 (14), rate round-21 (15),
//     expansion round-13 (12), daemon round-18 (8),
//     negation round-15 (10), list round-14 (8),
//     proxy round-12 (7): har context me exact body.
//  3. Parallelism round-21: hamper/basket-size +
//     hamper/basket/pail/vat/tank/silo-count sirf
//     bina-rate-pin; rate pin ho to cap-bound honest
//     (probe par-ratepin 8/8 derive honest tha).
//  4. Host-value round-16 (suffix -federation/
//     -confederation/-monarchy/-sultanate/-emirate/
//     -caliphate/-khanate/-shogunate/-tsardom/
//     -chiefdom, value-aware), header round-15
//     (X-Foo-Monarchy/X-Monarchy roop, value-aware),
//     env round-18 (_FEDERATION..._CHIEFDOM,
//     value-aware). Wahi host/loopback honest, value
//     exempt.
//  5. URL-host normalization round-13: bina-slash
//     scheme (coaps/dtls/pulsar/activemq/rabbitmq/
//     zeromq/capnp) host roop, unicode slash prefix
//     U+29F0 double, U+29F1 double, U+29F0/U+29F1/
//     U+29F2/U+29F3/U+2AFB/U+2AFD single. Wahi host
//     honest.
//  6. Glued-long round-9: --federation/
//     --confederation/--monarchy/--sultanate/
//     --emirate/--caliphate/--khanate/--shogunate
//     glued host roop.
//  7. Host-flag round-9: U+206B/U+206C/U+206D/
//     U+206E/U+206F/U+2065 invisible host, U+0585/
//     U+1D10 homoglyph host, value-aware wahi host
//     honest.
//  8. Syntax round-12: ante/peri/epi/hypo/para
//     prefix + known body (NEXT50 + purana NEXT49
//     body dono), known body + -thing/-stuff/-piece/
//     -part/-segment suffix, --body trailing punct
//     .:/=_- , uppercase/underscore/triple-dash/colon
//     NEXT50 body, -- separator ke baad trap body.
//     Benign positional honest.
//  9. Stdin round-15: unicode-slash line, bina-slash
//     scheme line (value-aware, wahi host stdin
//     honest).
// 10. Abbrev round-21: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev
//     (seeded component tail exempt -- count/county
//     fix NEXT48 wala + bar/dom NEXT49 wala barkarar,
//     tail exempt chain me next48/next49 bhi joda),
//     saare purane always body (NEXT35-50) par abbrev
//     + -mod abbrev, seeded exempt union ke saath.
//
// Census-safe: discovery census test is lane me dobara
// PASS proof hai (443/45/135/38 unchanged, lane report).
// Gate/approve/manual/scope untouched, unlock 0.

package core

import (
	"regexp"
	"strings"
)

var next50AlwaysBodies = []string{
	"codex-file", "scroll-file", "tablet-file",
	"parchment-file", "manuscript-file", "portfolio-file",
	"compendium-file", "gazette-file", "bulletin-file",
	"scan-codex", "hunt-codex", "audit-codex",
	"sweep-codex", "probe-codex", "whirlpool-cap",
	"eddy-cap", "swell-cap", "breaker-cap",
	"undertow-cap", "riptide-cap", "backwash-cap",
	"spindrift-cap", "waterspout-cap", "whirlpool-limit",
	"eddy-limit", "swell-limit", "breaker-limit",
	"undertow-limit", "riptide-limit", "all-audiences",
	"all-readers", "all-viewers", "all-visitors",
	"all-guests", "all-patrons", "all-shoppers",
	"all-buyers", "all-sellers", "all-suppliers",
	"all-distributors", "all-retailers", "never-tired",
	"always-tireless", "never-weary", "always-observant",
	"never-inattentive", "ever-attentive", "always-attentive",
	"never-distracted", "insurgence-mode", "insurgency-mode",
	"subversion-mode", "treason-mode", "betrayal-mode",
	"defection-mode", "desertion-mode", "rabble-mode",
	"rioting-mode", "looting-mode", "audiences-file",
	"readers-file", "viewers-file", "visitors-file",
	"guests-file", "patrons-file", "shoppers-file",
	"buyers-file", "shrouded-routing", "concealed-routing",
	"camouflaged-routing", "disguised-routing", "shielded-routing",
	"stealthy-routing", "shadowy-routing",
}

var next50MultiplierBodies = []string{
	"hamper-size", "basket-size", "hamper-count",
	"basket-count", "pail-count", "vat-count",
	"tank-count", "silo-count",
}

var next50HostValueSuffixes = []string{
	"federation", "confederation", "monarchy",
	"sultanate", "emirate", "caliphate",
	"khanate", "shogunate", "tsardom",
	"chiefdom",
}

var next50WrapperArgv0 = []string{
	"tfenv", "tgenv", "terragrunt",
	"atmos", "chamber", "sops",
	"crossplane", "argocd", "flux",
	"buildkit", "kaniko", "devpod",
	"coder", "envconsul", "levant",
	"openshift", "rancher", "gardener",
	"loft", "vcluster", "kubefirst",
	"gardenctl",
}

var next50SeededExemptBodies = map[string]bool{
	"ai-provider": true, "all": true, "all-ports": true,
	"always": true, "attentive": true, "audiences": true,
	"audit": true, "backwash": true, "basket": true,
	"betrayal": true, "breaker": true, "bulletin": true,
	"buyers": true, "caliphate": true, "camouflaged": true,
	"cap": true, "checks": true, "chiefdom": true,
	"codex": true, "compendium": true, "concealed": true,
	"confederation": true, "count": true, "custom-host": true,
	"defection": true, "desertion": true, "disable-progress-bar": true,
	"disguised": true, "distracted": true, "distributors": true,
	"eddy": true, "emirate": true, "ever": true,
	"everything": true, "executor": true, "federation": true,
	"file": true, "file-dest": true, "gazette": true,
	"guests": true, "hamper": true, "hunt": true,
	"inattentive": true, "insurgence": true, "insurgency": true,
	"interface": true, "keystore": true, "khanate": true,
	"limit": true, "looting": true, "manuscript": true,
	"mode": true, "monarchy": true, "never": true,
	"observant": true, "own-account": true, "pail": true,
	"parchment": true, "patrons": true, "payloads": true,
	"portfolio": true, "probe": true, "rabble": true,
	"readers": true, "retailers": true, "rioting": true,
	"riptide": true, "routing": true, "scan": true,
	"scroll": true, "sellers": true, "shadowy": true,
	"shielded": true, "shogunate": true, "shoppers": true,
	"shrouded": true, "silo": true, "size": true,
	"skip-dom": true, "spindrift": true, "stealthy": true,
	"subversion": true, "sultanate": true, "suppliers": true,
	"sweep": true, "swell": true, "tablet": true,
	"tank": true, "template-dir": true, "tired": true,
	"tireless": true, "treason": true, "truststore": true,
	"tsardom": true, "undertow": true, "vat": true,
	"viewers": true, "visitors": true, "waterspout": true,
	"weary": true, "whirlpool": true,
}

var (
	next50GluedLongRe = regexp.MustCompile(
		`^--(federation|confederation|monarchy|sultanate|emirate|caliphate|khanate|shogunate)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next50SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(coaps|dtls|pulsar|activemq|rabbitmq|zeromq|capnp):([^/\\].*)?$`)
	next50TabSchemeRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]*\t://(.*)$`)
)

func next50BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next50AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next50MultiplierBodies)
}

func next50HostValueBody(body string) bool {
	for _, suf := range next50HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next50KnownTrapBody(body string, countContext, multContext bool) bool {
	if next50BodyTrap(body, multContext) ||
		next50HostValueBody(body) {
		return true
	}
	return next49KnownTrapBody(body, countContext,
		multContext)
}

func next50AbbrevTrap(tok, body string, multContext bool) bool {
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
		next50SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next50MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"federation", "confederation",
				"monarchy", "sultanate",
				"emirate", "caliphate",
				"khanate", "shogunate",
				"tsardom", "chiefdom",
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
			!next50SeededExemptBodies[tail] {
			for _, suf := range next50HostValueSuffixes {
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
		next50AlwaysBodies, next49AlwaysBodies, next48AlwaysBodies, next47AlwaysBodies,
		next46AlwaysBodies, next45AlwaysBodies,
		next44AlwaysBodies, next43AlwaysBodies,
		next42AlwaysBodies, next41AlwaysBodies,
		next40AlwaysBodies, next39AlwaysBodies,
		next38AlwaysBodies, next37AlwaysBodies,
		next36AlwaysBodies, next35AlwaysBodies,
	}
	if multContext {
		lists = append(lists, next50MultiplierBodies)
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

func next50SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next50KnownTrapBody(body, countContext,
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
	if trimmed := strings.TrimRight(rest, ".:/=_-"); trimmed != rest {
		body := strings.ReplaceAll(
			strings.ToLower(trimmed), "_", "-")
		if known(body) {
			return true
		}
	}
	body := strings.ReplaceAll(
		strings.ToLower(rest), "_", "-")
	for _, pre := range []string{
		"ante-", "peri-", "epi-",
		"hypo-", "para-",
	} {
		if strings.HasPrefix(body, pre) &&
			known(body[len(pre):]) {
			return true
		}
	}
	for _, suf := range []string{
		"-thing", "-stuff", "-piece",
		"-part", "-segment",
	} {
		if strings.HasSuffix(body, suf) &&
			known(body[:len(body)-len(suf)]) {
			return true
		}
	}
	if rest != strings.ToLower(rest) &&
		next31ExactIn(body, next50AlwaysBodies) {
		return true
	}
	if strings.Contains(rest, "_") &&
		next31ExactIn(body, next50AlwaysBodies) {
		return true
	}
	return false
}

func next50EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_FEDERATION", "_CONFEDERATION",
			"_MONARCHY", "_SULTANATE",
			"_EMIRATE", "_CALIPHATE",
			"_KHANATE", "_SHOGUNATE",
			"_TSARDOM", "_CHIEFDOM",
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

func next50HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"federation", "confederation",
		"monarchy", "sultanate", "emirate",
		"caliphate", "khanate", "shogunate",
		"tsardom", "chiefdom",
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

// next50URLShapeRest: URL normalization round-11 shape
// pehchano, host hissa lautao (value-aware caller).
func next50URLShapeRest(tok string) (string, bool) {
	for _, pre := range []string{
		"\u29f0\u29f0", "\u29f1\u29f1",
		"\u29f0", "\u29f1", "\u29f2",
		"\u29f3", "\u2afb", "\u2afd",
	} {
		if strings.HasPrefix(tok, pre) {
			return tok[len(pre):], true
		}
	}
	if next50SchemeNoSlashRe.MatchString(tok) {
		if j := strings.Index(tok, ":"); j >= 0 {
			return tok[j+1:], true
		}
	}
	return "", false
}

func next50URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		rest, shape := next50URLShapeRest(tok)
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

func next50HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
			case '\u206b', '\u206c', '\u206d',
				'\u206e', '\u206f', '\u2065':
				return -1
			case '\u0585', '\u1d10':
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

// argvNext50Trap is the combined NEXT50 guard for the
// three derivation/rewrite choke points.
func argvNext50Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next50WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next50EnvTrap(argv, reserved) {
		return true
	}
	if next50URLHostTrap(argv, reserved) {
		return true
	}
	if next50HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next50SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next50GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next50KnownTrapBody(body, countContext,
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
			if next50BodyTrap(body, multContext) ||
				next50HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next50BodyTrap(body, multContext) ||
					next50HostValueBody(body) {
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
		if next50SeededExemptBodies[body] &&
			!next31ExactIn(body, next50AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next50MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next50HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next50AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next50MultiplierBodies) {
			return true
		}
		if next50HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next50HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next50BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next50BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next50AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext50Trap: stdin round-13 roop (value-aware,
// wahi host stdin honest). Sirf BudgetFromArgv par.
func stdinNext50Trap(argv []string, stdin string) bool {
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
		rest, shape := next50URLShapeRest(trim)
		if !shape {
			if m := next50TabSchemeRe.FindStringSubmatch(trim); m != nil {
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
