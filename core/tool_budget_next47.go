// NEXT47 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT46
// hisaab), approve 135/manual 38 unchanged, gate unlock
// 0, payable 0 alag, confirmed real 0, muse.ai NOT
// PROBED, 100% daava nahi.
//
// Naya trap parivar band hua (probe is lane me:
// next47-probe-out.txt 279 shape, 225 derive / 54
// already-refuse; pichle rounds se alag naye shape hi
// liye, pehle se band shape repeat nahi: zig/crystal/
// nim/groovy/kotlin/scala/clojure/erlang/elixir/gleam/
// julia/octave/helm/podman/flatpak/snap wrapper,
// ledger/roster-file config, all-accounts/users/
// customers expansion, relentless-mode, beast/monster/
// demon/vortex/cyclone/hurricane/tsunami-mode,
// accounts/users/customers/profiles/identities-file,
// ghost-routing, ldap/ldaps bina-slash, U+2215/U+29F5/
// U+FF0F unicode-slash, U+2060 host-flag, all-accounts
// separator/abbrev, beast/ghost/accounts abbrev,
// every-pro abbrev, ldap stdin, space-before-colon/
// space-after-colon/BOM stdin -- already-band named.
// Counted-form named honest/baki, trap nahi: --host
// OTHER.EXAMPLE.TEST, other:0443, https://other:0443/,
// X-Tenant identity header, task/bash wrapper, stdin
// leading space/tab https://other (counted host stdin
// jaisa), wahi-host/loopback har value-aware roop me.
// Daava derivation+parser-differential fail-closed hai,
// lab fetch daava nahi):
//
//  1. Wrapper argv0 round-15: dart/flutter/earthly/
//     dagger/tilt/skaffold/apt/dnf/pacman/apk/emerge/
//     uvx/pipenv/virtualenv/tox/nox/hatchling/flit/
//     pdm2 ke peeche invented -rl pin derive hota tha.
//  2. Config round-18 (14), rate round-18 (12),
//     expansion round-10 (9), daemon round-15 (7),
//     negation round-12 (5), list round-11 (3),
//     proxy round-9 (7): har context me exact body.
//  3. Parallelism round-18: rack/shelf/bin/tray/
//     pallet/carton-size + rack/shelf-count sirf
//     bina-rate-pin; rate pin ho to cap-bound honest
//     (probe par-ratepin 8/8 derive honest tha).
//  4. Host-value round-13 (suffix -realm/-province/
//     -district/-territory/-precinct/-locality/
//     -jurisdiction/-empire/-kingdom/-republic,
//     value-aware), header round-12 (X-Foo-Realm/
//     X-Realm roop, value-aware), env round-15
//     (_REALM..._REPUBLIC, value-aware). Wahi host/
//     loopback honest, value position exempt.
//  5. URL-host normalization round-10: bina-slash
//     scheme (kerberos/radius/snmp/tftp/gopher/dict/
//     finger/whois/daytime/chargen) host roop,
//     unicode slash prefix U+29F9/U+2572 double aur
//     U+29F8/U+2044 single. Wahi host honest.
//  6. Glued-long round-6: --organization/--company/
//     --enterprise/--customer/--client/--vendor/
//     --partner/--realm glued host roop.
//  7. Host-flag round-6: U+FE0F/U+034F/U+061C/
//     U+2064 invisible host, Greek homoglyph host
//     (alpha/epsilon/omicron, dono case), value-aware
//     wahi host honest.
//  8. Syntax round-9: neo/meta/omni/pan/extra/over
//     prefix + known body, known body + -option/
//     -setting/-parameter/-property/-attribute suffix,
//     --body trailing punct ~^%@)]}, uppercase/
//     underscore/triple-dash/colon NEXT47 body, --
//     separator ke baad trap body. Benign positional
//     honest.
//  9. Stdin round-12: unicode-slash line (double/
//     single), bina-slash scheme line (value-aware,
//     wahi host stdin honest).
// 10. Abbrev round-18: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev,
//     seeded exempt union ke saath.
//
// Census-safe: discovery census test is lane me dobara
// PASS proof hai (443/45/135/38 unchanged, lane report).
// Gate/approve/manual/scope untouched, unlock 0.

package core

import (
	"regexp"
	"strings"
)

var next47AlwaysBodies = []string{
	"agenda-file", "brief-file", "dossier-file",
	"itinerary-file", "procedure-file", "protocol-file",
	"directive-file", "instruction-file", "guidance-file",
	"work-order", "job-order", "run-sheet",
	"task-sheet", "ops-file", "deluge-cap",
	"deluge-window", "torrent-cap", "torrent-window",
	"avalanche-cap", "stampede-cap", "barrage-cap",
	"salvo-cap", "volley-cap", "onslaught-cap",
	"deluge-limit", "torrent-limit", "all-orders",
	"all-invoices", "all-payments", "all-transactions",
	"all-profiles", "all-identities", "all-credentials",
	"all-passwords", "all-wallets", "vigilant-mode",
	"watchful-mode", "ceaseless-mode", "unceasing-mode",
	"sleepless2-mode", "ever-vigilant", "perpetual-motion",
	"tempest-mode", "inferno-mode", "supernova-mode",
	"earthquake-mode", "volcano-mode", "orders-file",
	"invoices-file", "wallets-file", "specter-routing",
	"wraith-routing", "mist-routing", "fog-routing",
	"smoke-routing", "mirage-routing", "eclipse-routing",
}

var next47MultiplierBodies = []string{
	"rack-size", "shelf-size", "bin-size",
	"tray-size", "pallet-size", "carton-size",
	"rack-count", "shelf-count",
}

var next47HostValueSuffixes = []string{
	"realm", "province", "district",
	"territory", "precinct", "locality",
	"jurisdiction", "empire", "kingdom",
	"republic",
}

var next47WrapperArgv0 = []string{
	"dart", "flutter", "earthly",
	"dagger", "tilt", "skaffold",
	"apt", "dnf", "pacman",
	"apk", "emerge", "uvx",
	"pipenv", "virtualenv", "tox",
	"nox", "hatchling", "flit",
	"pdm2",
}

var next47SeededExemptBodies = map[string]bool{
	"agenda": true, "ai-provider": true, "all": true,
	"all-ports": true, "avalanche": true, "barrage": true,
	"bin": true, "brief": true, "cap": true,
	"carton": true, "ceaseless": true, "checks": true,
	"count": true, "credentials": true, "custom-host": true,
	"deluge": true, "directive": true, "district": true,
	"dossier": true, "earthquake": true, "eclipse": true,
	"empire": true, "ever": true, "everything": true,
	"executor": true, "file": true, "file-dest": true,
	"fog": true, "guidance": true, "identities": true,
	"inferno": true, "instruction": true, "interface": true,
	"invoices": true, "itinerary": true, "job": true,
	"jurisdiction": true, "keystore": true, "kingdom": true,
	"limit": true, "locality": true, "mirage": true,
	"mist": true, "mode": true, "motion": true,
	"onslaught": true, "ops": true, "order": true,
	"orders": true, "own-account": true, "pallet": true,
	"passwords": true, "payloads": true, "payments": true,
	"perpetual": true, "precinct": true, "procedure": true,
	"profiles": true, "protocol": true, "province": true,
	"rack": true, "realm": true, "republic": true,
	"routing": true, "run": true, "salvo": true,
	"sheet": true, "shelf": true, "size": true,
	"sleepless2": true, "smoke": true, "specter": true,
	"stampede": true, "supernova": true, "task": true,
	"tempest": true, "template-dir": true, "territory": true,
	"torrent": true, "transactions": true, "tray": true,
	"truststore": true, "unceasing": true, "vigilant": true,
	"volcano": true, "volley": true, "wallets": true,
	"watchful": true, "window": true, "work": true,
	"wraith": true,
}

var (
	next47GluedLongRe = regexp.MustCompile(
		`^--(organization|company|enterprise|customer|client|vendor|partner|realm)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next47SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(kerberos|radius|snmp|tftp|gopher|dict|finger|whois|daytime|chargen):([^/\\].*)?$`)
	next47TabSchemeRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]*\t://(.*)$`)
)

func next47BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next47AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next47MultiplierBodies)
}

func next47HostValueBody(body string) bool {
	for _, suf := range next47HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next47KnownTrapBody(body string, countContext, multContext bool) bool {
	if next47BodyTrap(body, multContext) ||
		next47HostValueBody(body) {
		return true
	}
	return next46KnownTrapBody(body, countContext,
		multContext)
}

func next47AbbrevTrap(tok, body string, multContext bool) bool {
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
		next47SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next47MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"realm", "province", "district",
				"territory", "precinct",
				"locality", "jurisdiction",
				"empire", "kingdom", "republic",
			} {
				if rest != w &&
					strings.HasPrefix(w, rest) &&
					len(rest) >= 2 {
					return true
				}
			}
		}
	}
	// Suffix abbrev: --foo-rea roop.
	if j := strings.LastIndex(body, "-"); j > 0 {
		tail := body[j+1:]
		if len(tail) >= 3 {
			for _, suf := range next47HostValueSuffixes {
				if tail != suf &&
					strings.HasPrefix(suf, tail) {
					return true
				}
			}
		}
	}
	lists := [][]string{
		next47AlwaysBodies, next46AlwaysBodies,
	}
	if multContext {
		lists = append(lists, next47MultiplierBodies)
	}
	for _, list := range lists {
		if _, ok := next32PrefixOf(body, list); ok {
			return true
		}
	}
	return false
}

func next47SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next47KnownTrapBody(body, countContext,
			multContext)
	}
	if !strings.HasPrefix(tok, "--") {
		return false
	}
	rest := tok[2:]
	if eq := strings.Index(rest, "="); eq >= 0 {
		rest = rest[:eq]
	}
	// Trailing punct: --all-documents~ roop.
	if trimmed := strings.TrimRight(rest, "~^%@)]}"); trimmed != rest {
		body := strings.ReplaceAll(
			strings.ToLower(trimmed), "_", "-")
		if known(body) {
			return true
		}
	}
	body := strings.ReplaceAll(
		strings.ToLower(rest), "_", "-")
	for _, pre := range []string{
		"neo-", "meta-", "omni-", "pan-",
		"extra-", "over-",
	} {
		if strings.HasPrefix(body, pre) &&
			known(body[len(pre):]) {
			return true
		}
	}
	for _, suf := range []string{
		"-option", "-setting", "-parameter",
		"-property", "-attribute",
	} {
		if strings.HasSuffix(body, suf) &&
			known(body[:len(body)-len(suf)]) {
			return true
		}
	}
	if rest != strings.ToLower(rest) &&
		next31ExactIn(body, next47AlwaysBodies) {
		return true
	}
	if strings.Contains(rest, "_") &&
		next31ExactIn(body, next47AlwaysBodies) {
		return true
	}
	return false
}

func next47EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_REALM", "_PROVINCE", "_DISTRICT",
			"_TERRITORY", "_PRECINCT",
			"_LOCALITY", "_JURISDICTION",
			"_EMPIRE", "_KINGDOM", "_REPUBLIC",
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

func next47HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"realm", "province", "district",
		"territory", "precinct", "locality",
		"jurisdiction", "empire", "kingdom",
		"republic",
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

// next47URLShapeRest: URL normalization round-10 shape
// pehchano, host hissa lautao (value-aware caller).
func next47URLShapeRest(tok string) (string, bool) {
	for _, pre := range []string{
		"\u29f9\u29f9", "\u2572\u2572",
		"\u29f8", "\u2044",
	} {
		if strings.HasPrefix(tok, pre) {
			return tok[len(pre):], true
		}
	}
	if next47SchemeNoSlashRe.MatchString(tok) {
		if j := strings.Index(tok, ":"); j >= 0 {
			return tok[j+1:], true
		}
	}
	return "", false
}

func next47URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		rest, shape := next47URLShapeRest(tok)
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

func next47HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
		// Invisible / Cyrillic-homoglyph host:
		// normalize karke value-aware check.
		norm := strings.Map(func(r rune) rune {
			switch r {
			case '\ufe0f', '\u034f', '\u061c', '\u2064':
				return -1
			case '\u03b1', '\u0391':
				return 'a'
			case '\u03b5', '\u0395':
				return 'e'
			case '\u03bf', '\u039f':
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

// argvNext47Trap is the combined NEXT47 guard for the
// three derivation/rewrite choke points.
func argvNext47Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next47WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next47EnvTrap(argv, reserved) {
		return true
	}
	if next47URLHostTrap(argv, reserved) {
		return true
	}
	if next47HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next47SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next47GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next47KnownTrapBody(body, countContext,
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
			if next47BodyTrap(body, multContext) ||
				next47HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next47BodyTrap(body, multContext) ||
					next47HostValueBody(body) {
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
		if next47SeededExemptBodies[body] &&
			!next31ExactIn(body, next47AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next47MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next47HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next47AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next47MultiplierBodies) {
			return true
		}
		if next47HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next47HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next47BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next47BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next47AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext47Trap: stdin round-12 roop (value-aware,
// wahi host stdin honest). Sirf BudgetFromArgv par.
func stdinNext47Trap(argv []string, stdin string) bool {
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
		rest, shape := next47URLShapeRest(trim)
		if !shape {
			if m := next47TabSchemeRe.FindStringSubmatch(trim); m != nil {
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
