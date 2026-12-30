// NEXT53 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT52
// hisaab; har uncovered argv dobara examine, koi asal
// bounded variant/delay proof nahi mila), approve 135/
// manual 38 unchanged, gate unlock 0, payable 0 alag,
// confirmed real 0, muse.ai NOT PROBED, 100% daava
// nahi.
//
// Naya trap parivar band hua (probe is lane me:
// next53-probe-out.txt 271 shape, 269 derive / 2
// already-refuse; candidate vocab pehle saare purane
// tool_budget bodies ke against clean check -- 120/120
// body/token clean, phir probe. Pichle rounds se alag
// naye shape hi liye, pehle se band shape repeat nahi:
// syntax-sep all-villagers, --all-villager abbrev --
// already-band named. Counted-form named honest/baki,
// trap nahi: --host OTHER.EXAMPLE.TEST, other:0443,
// https://other:0443/, X-Tenant identity header,
// task/bash wrapper, wahi-host/loopback har
// value-aware roop me, rate-pin par multiplier.
// Daava derivation+parser-differential fail-closed hai,
// lab fetch daava nahi):
//
//  1. Wrapper argv0 round-21: semgrep/codeql/kics/
//     hadolint/shellcheck/yamllint/tflint/kubeval/
//     kubeconform/conftest/waggle/kubespray/kops/
//     eksctl/gkeadm/azd/moonrepo/turborepo/lerna/
//     changesets/semantic-release/goreleaser ke peeche
//     invented -rl pin derive hota tha.
//  2. Config round-24 (14), rate round-24 (15),
//     expansion round-16 (12), daemon round-21 (8),
//     negation round-18 (10), list round-17 (8),
//     proxy round-15 (7): har context me exact body.
//  3. Parallelism round-24: keg/jug-size +
//     keg/jug/crock/pitcher/decanter/flagon-count
//     sirf bina-rate-pin; rate pin ho to cap-bound
//     honest (probe par-ratepin 8/8 derive honest tha).
//  4. Host-value round-19 (suffix -governate/-satrapy/
//     -eparchy/-viceroyalty/-residency/-intendancy/
//     -commissariat/-superintendency/-starosty/-banate,
//     value-aware), header round-18 (X-Foo-Governate/
//     X-Governate roop, value-aware), env round-21
//     (_GOVERNATE..._BANATE, value-aware). Wahi host/
//     loopback honest, value exempt.
//  5. URL-host normalization round-16: bina-slash
//     scheme (ikev2/softether/ocserv/strongswan/
//     libreswan/openswan/nebula) host roop, unicode
//     slash prefix U+29EF double, U+29EE double,
//     U+29EF/U+29EE/U+29ED/U+29EC/U+29EB/U+29EA
//     single. Wahi host honest.
//  6. Glued-long round-12: --governate/--satrapy/
//     --eparchy/--viceroyalty/--residency/
//     --intendancy/--commissariat/--superintendency
//     glued host roop.
//  7. Host-flag round-12: U+1160/U+3164/U+FFFA/
//     U+202A/U+202B/U+202C invisible host, U+2092/
//     U+25CB homoglyph host, value-aware wahi host
//     honest.
//  8. Syntax round-15: paleo/meso/xeno/hetero/homo
//     prefix + known body (NEXT53 + purana NEXT52
//     body dono), known body + -wick/-thorpe/-ton/
//     -ford/-mouth suffix, --body trailing punct
//     ()[]{} , uppercase/underscore/triple-dash/colon
//     NEXT53 body, -- separator ke baad trap body.
//     Benign positional honest.
//  9. Stdin round-18: unicode-slash line, bina-slash
//     scheme line (value-aware, wahi host stdin
//     honest).
// 10. Abbrev round-24: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev
//     (seeded component tail exempt -- count/county
//     fix NEXT48 wala + bar/dom NEXT49 wala barkarar,
//     tail exempt chain me next52 bhi joda), saare
//     purane always body (NEXT35-53) par abbrev +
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

var next53AlwaysBodies = []string{
	"circular-file", "memorandum-file", "anthology-file",
	"miscellany-file", "sketchbook-file", "blotter-file",
	"commonplace-file", "scan-circular", "hunt-circular",
	"audit-circular", "sweep-circular", "probe-circular",
	"scan-memorandum", "hunt-memorandum", "sandstorm-cap",
	"duststorm-cap", "firestorm-cap", "comber-cap",
	"seiche-cap", "brainstorm-cap", "shower-cap",
	"thunderclap-cap", "sandstorm-limit", "duststorm-limit",
	"firestorm-limit", "comber-limit", "seiche-limit",
	"brainstorm-limit", "shower-limit", "all-pilgrims",
	"all-lodgers", "all-boarders", "all-roomers",
	"all-sojourners", "all-wayfarers", "all-nomads",
	"all-wanderers", "all-roamers", "all-drifters",
	"all-vagabonds", "all-tramps", "never-napping",
	"always-lively", "never-snoozing", "ever-fidgety",
	"never-dreaming", "always-jittery", "never-restful",
	"ever-twitchy", "eradicating-mode", "pulverizing-mode",
	"razing-mode", "flattening-mode", "leveling-mode",
	"uprooting-mode", "extirpating-mode", "effacing-mode",
	"expunging-mode", "squashing-mode", "pilgrims-file",
	"lodgers-file", "boarders-file", "roomers-file",
	"sojourners-file", "wayfarers-file", "nomads-file",
	"wanderers-file", "dim-routing", "clouded-routing",
	"smoky-routing", "sooty-routing", "opaque-routing",
	"translucent-routing", "dimmer-routing",
}

var next53MultiplierBodies = []string{
	"keg-size", "jug-size", "keg-count",
	"jug-count", "crock-count", "pitcher-count",
	"decanter-count", "flagon-count",
}

var next53HostValueSuffixes = []string{
	"governate", "satrapy", "eparchy",
	"viceroyalty", "residency", "intendancy",
	"commissariat", "superintendency", "starosty",
	"banate",
}

var next53WrapperArgv0 = []string{
	"semgrep", "codeql", "kics",
	"hadolint", "shellcheck", "yamllint",
	"tflint", "kubeval", "kubeconform",
	"conftest", "waggle", "kubespray",
	"kops", "eksctl", "gkeadm",
	"azd", "moonrepo", "turborepo",
	"lerna", "changesets", "semantic-release",
	"goreleaser",
}

var next53SeededExemptBodies = map[string]bool{
	"ai-provider": true, "all": true, "all-ports": true,
	"always": true, "anthology": true, "audit": true,
	"banate": true, "blotter": true, "boarders": true,
	"brainstorm": true, "cap": true, "checks": true,
	"circular": true, "clouded": true, "comber": true,
	"commissariat": true, "commonplace": true, "count": true,
	"crock": true, "custom-host": true, "decanter": true,
	"dim": true, "dimmer": true, "disable-progress-bar": true,
	"dreaming": true, "drifters": true, "duststorm": true,
	"effacing": true, "eparchy": true, "eradicating": true,
	"ever": true, "everything": true, "executor": true,
	"expunging": true, "extirpating": true, "fidgety": true,
	"file": true, "file-dest": true, "firestorm": true,
	"flagon": true, "flattening": true, "governate": true,
	"hunt": true, "intendancy": true, "interface": true,
	"jittery": true, "jug": true, "keg": true,
	"keystore": true, "leveling": true, "limit": true,
	"lively": true, "lodgers": true, "memorandum": true,
	"miscellany": true, "mode": true, "napping": true,
	"never": true, "nomads": true, "opaque": true,
	"own-account": true, "payloads": true, "pilgrims": true,
	"pitcher": true, "probe": true, "pulverizing": true,
	"razing": true, "residency": true, "restful": true,
	"roamers": true, "roomers": true, "routing": true,
	"sandstorm": true, "satrapy": true, "scan": true,
	"seiche": true, "shower": true, "size": true,
	"sketchbook": true, "skip-dom": true, "smoky": true,
	"snoozing": true, "sojourners": true, "sooty": true,
	"squashing": true, "starosty": true, "superintendency": true,
	"sweep": true, "template-dir": true, "thunderclap": true,
	"tramps": true, "translucent": true, "truststore": true,
	"twitchy": true, "uprooting": true, "vagabonds": true,
	"viceroyalty": true, "wanderers": true, "wayfarers": true,
}

var (
	next53GluedLongRe = regexp.MustCompile(
		`^--(governate|satrapy|eparchy|viceroyalty|residency|intendancy|commissariat|superintendency)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next53SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(ikev2|softether|ocserv|strongswan|libreswan|openswan|nebula):([^/\\].*)?$`)
	next53TabSchemeRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]*\t://(.*)$`)
)

func next53BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next53AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next53MultiplierBodies)
}

func next53HostValueBody(body string) bool {
	for _, suf := range next53HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next53KnownTrapBody(body string, countContext, multContext bool) bool {
	if next53BodyTrap(body, multContext) ||
		next53HostValueBody(body) {
		return true
	}
	return next52KnownTrapBody(body, countContext,
		multContext)
}

func next53AbbrevTrap(tok, body string, multContext bool) bool {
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
		next53SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next53MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"governate", "satrapy",
				"eparchy", "viceroyalty",
				"residency", "intendancy",
				"commissariat", "superintendency",
				"starosty", "banate",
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
			!next53SeededExemptBodies[tail] {
			for _, suf := range next53HostValueSuffixes {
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
		next53AlwaysBodies, next52AlwaysBodies, next51AlwaysBodies, next50AlwaysBodies, next49AlwaysBodies, next48AlwaysBodies, next47AlwaysBodies,
		next46AlwaysBodies, next45AlwaysBodies,
		next44AlwaysBodies, next43AlwaysBodies,
		next42AlwaysBodies, next41AlwaysBodies,
		next40AlwaysBodies, next39AlwaysBodies,
		next38AlwaysBodies, next37AlwaysBodies,
		next36AlwaysBodies, next35AlwaysBodies,
	}
	if multContext {
		lists = append(lists, next53MultiplierBodies)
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

func next53SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next53KnownTrapBody(body, countContext,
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
	if trimmed := strings.TrimRight(rest, "()[]{}"); trimmed != rest {
		body := strings.ReplaceAll(
			strings.ToLower(trimmed), "_", "-")
		if known(body) {
			return true
		}
	}
	body := strings.ReplaceAll(
		strings.ToLower(rest), "_", "-")
	for _, pre := range []string{
		"paleo-", "meso-", "xeno-",
		"hetero-", "homo-",
	} {
		if strings.HasPrefix(body, pre) &&
			known(body[len(pre):]) {
			return true
		}
	}
	for _, suf := range []string{
		"-wick", "-thorpe", "-ton",
		"-ford", "-mouth",
	} {
		if strings.HasSuffix(body, suf) &&
			known(body[:len(body)-len(suf)]) {
			return true
		}
	}
	if rest != strings.ToLower(rest) &&
		next31ExactIn(body, next53AlwaysBodies) {
		return true
	}
	if strings.Contains(rest, "_") &&
		next31ExactIn(body, next53AlwaysBodies) {
		return true
	}
	return false
}

func next53EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_GOVERNATE", "_SATRAPY",
			"_EPARCHY", "_VICEROYALTY",
			"_RESIDENCY", "_INTENDANCY",
			"_COMMISSARIAT", "_SUPERINTENDENCY",
			"_STAROSTY", "_BANATE",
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

func next53HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"governate", "satrapy",
		"eparchy", "viceroyalty", "residency",
		"intendancy", "commissariat", "superintendency",
		"starosty", "banate",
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

// next53URLShapeRest: URL normalization round-16 shape
// pehchano, host hissa lautao (value-aware caller).
func next53URLShapeRest(tok string) (string, bool) {
	for _, pre := range []string{
		"\u29ef\u29ef", "\u29ee\u29ee",
		"\u29ef", "\u29ee", "\u29ed",
		"\u29ec", "\u29eb", "\u29ea",
	} {
		if strings.HasPrefix(tok, pre) {
			return tok[len(pre):], true
		}
	}
	if next53SchemeNoSlashRe.MatchString(tok) {
		if j := strings.Index(tok, ":"); j >= 0 {
			return tok[j+1:], true
		}
	}
	return "", false
}

func next53URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		rest, shape := next53URLShapeRest(tok)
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

func next53HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
			case '\u1160', '\u3164', '\ufffa',
				'\u202a', '\u202b', '\u202c':
				return -1
			case '\u2092', '\u25cb':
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

// argvNext53Trap is the combined NEXT53 guard for the
// three derivation/rewrite choke points.
func argvNext53Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next53WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next53EnvTrap(argv, reserved) {
		return true
	}
	if next53URLHostTrap(argv, reserved) {
		return true
	}
	if next53HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next53SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next53GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next53KnownTrapBody(body, countContext,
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
			if next53BodyTrap(body, multContext) ||
				next53HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next53BodyTrap(body, multContext) ||
					next53HostValueBody(body) {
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
		if next53SeededExemptBodies[body] &&
			!next31ExactIn(body, next53AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next53MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next53HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next53AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next53MultiplierBodies) {
			return true
		}
		if next53HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next53HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next53BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next53BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next53AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext53Trap: stdin round-18 roop (value-aware,
// wahi host stdin honest). Sirf BudgetFromArgv par.
func stdinNext53Trap(argv []string, stdin string) bool {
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
		rest, shape := next53URLShapeRest(trim)
		if !shape {
			if m := next53TabSchemeRe.FindStringSubmatch(trim); m != nil {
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
