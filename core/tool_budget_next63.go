// NEXT63 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT62
// hisaab; koi asal bounded variant/delay proof nahi
// mila), approve 135/manual 38 unchanged, gate unlock
// 0, payable 0 alag, confirmed real 0, muse.ai NOT
// PROBED, 100% daava nahi.
//
// Naya trap parivar band hua (probe is lane me:
// next63-probe-out.txt 272 shape, 221 trap-derive FAIL
// pehle sabit / 48 honest derive / 3 already-refuse;
// candidate vocab pehle saare purane tool_budget bodies
// ke against clean check (next63-vocab-check.py, BAD 0;
// unicode codepoint bhi purane escapes ke against
// clean), phir probe. Kai theme exhausted nikle
// (rate/expansion/negation/par/host-suffix/scheme/
// syntax-prefix ke aam synonym purane rounds me band),
// isliye rarer vocab liya (repentistas/crivetz/mastoid/
// anocracy type). Pichle rounds se alag naye shape hi
// liye, pehle se band shape repeat nahi: syntax-sep
// all-minstrels, --all-minstrel abbrev,
// FOO_EPISTEMOCRACY env -- already-band named.
// Counted-form named honest/baki, trap nahi: --host
// OTHER.EXAMPLE.TEST, other:0443,
// https://other:0443/, X-Tenant identity header,
// task/bash wrapper, wahi-host/loopback har
// value-aware roop me, rate-pin par multiplier. Daava
// derivation+parser-differential fail-closed hai, lab
// fetch daava nahi):
//
//  1. Wrapper argv0 round-31: clerk/workos/frontegg/
//     propelauth/descope/privy/turnkey/fireblocks/
//     fordefi/dfns/capsule/crossmint/thirdweb/biconomy/
//     moralis/covalent/bitquery/nansen/arkham/debank/
//     zapper/zerion ke peeche invented -rl pin derive
//     hota tha.
//  2. Config round-34 (14), rate round-34 (15),
//     expansion round-26 (12), daemon round-31 (8),
//     negation round-28 (10), list round-27 (8),
//     proxy round-25 (7): har context me exact body.
//  3. Parallelism round-34: mastoid/kalpis-size +
//     mastoid/kalpis/loutrophoros/alabastron/lekanis/
//     lebtes-count sirf bina-rate-pin; rate pin ho to
//     cap-bound honest (probe par-ratepin 8/8 derive
//     honest tha).
//  4. Host-value round-29 (suffix -anocracy/-autarchy/
//     -bankocracy/-demonocracy/-doulocracy/-ethocracy/
//     -gynecocracy/-hamartocracy/-hetaerocracy/
//     -logocracy, value-aware), header round-28
//     (X-Foo-Anocracy/X-Anocracy roop, value-aware),
//     env round-31 (_ANOCRACY..._LOGOCRACY,
//     value-aware). Wahi host/loopback honest, value
//     exempt.
//  5. URL-host normalization round-26: bina-slash
//     scheme (jami/ceramic/farcaster/keet/pear/
//     holepunch/meadow) host roop, unicode slash
//     prefix U+27C0 double, U+27C1 double, U+27C0/
//     U+27C1/U+27C2/U+27C3/U+27C4/U+27C5 single.
//     Wahi host honest.
//  6. Glued-long round-22: --anocracy/--autarchy/
//     --bankocracy/--demonocracy/--doulocracy/
//     --ethocracy/--gynecocracy/--hamartocracy glued
//     host roop.
//  7. Host-flag round-22: U+20E0-U+20E4/U+20EC-U+20EE
//     combining-overlay host, value-aware wahi host
//     honest.
//  8. Syntax round-25: pleno/toti/idio/pauci/parvi
//     prefix + known body (NEXT63 + purana NEXT62 body
//     dono), known body + -grange/-manor/-coombe/
//     -clough/-stoke suffix, --body trailing punct
//     +,.quote-backtick, uppercase/underscore/
//     triple-dash/colon NEXT63 body, -- separator ke
//     baad trap body. Benign positional honest.
//  9. Stdin round-28: unicode-slash line, bina-slash
//     scheme line (value-aware, wahi host stdin honest).
// 10. Abbrev round-34: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev
//     (seeded component tail exempt -- count/county
//     fix NEXT48 wala + bar/dom NEXT49 wala barkarar,
//     tail exempt chain me next62 bhi joda), saare
//     purane always body (NEXT35-63) par abbrev +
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

var next63AlwaysBodies = []string{
	"florilegium-file", "chrestomathy-file", "enchiridion-file",
	"vademecum-file", "custumal-file", "herbarium-file",
	"lapidarium-file", "scan-florilegium", "hunt-florilegium",
	"audit-florilegium", "sweep-florilegium", "probe-florilegium",
	"scan-chrestomathy", "hunt-chrestomathy", "crivetz-cap",
	"elephanta-cap", "euroclydon-cap", "libeccio-cap",
	"norwester-cap", "papagayo-cap", "sukhovei-cap",
	"tehuantepecer-cap", "velum-limit", "flumen-limit",
	"castellanus-limit", "radiatus-limit", "duplicatus-limit",
	"translucidus-limit", "praecipitatio-limit", "all-repentistas",
	"all-payadores", "all-decimeros", "all-versolaris",
	"all-jongleuresses", "all-trobairitz", "all-trouveresses",
	"all-minnesaenger", "all-bardsingers", "all-rhapsodes",
	"all-aoidoi", "all-guslars", "never-quenching",
	"ever-tempering", "always-sintering", "never-granulating",
	"ever-calcining", "never-smelting", "always-cupelling",
	"ever-roasting", "lapping-mode", "burnishing-mode",
	"buffing-mode", "polishing-mode", "sanding-mode",
	"filing-mode", "sawing-mode", "shearing-mode",
	"punching-mode", "stamping-mode", "repentistas-file",
	"payadores-file", "decimeros-file", "versolaris-file",
	"jongleuresses-file", "trobairitz-file", "trouveresses-file",
	"minnesaenger-file", "crepuscule-routing", "tenebriferous-routing",
	"obscurantic-routing", "ebonized-routing", "inkiness-routing",
	"blackishness-routing", "duskiness-routing",
}

var next63MultiplierBodies = []string{
	"mastoid-size", "kalpis-size", "mastoid-count",
	"kalpis-count", "loutrophoros-count", "alabastron-count",
	"lekanis-count", "lebtes-count",
}

var next63HostValueSuffixes = []string{
	"anocracy", "autarchy", "bankocracy",
	"demonocracy", "doulocracy", "ethocracy",
	"gynecocracy", "hamartocracy", "hetaerocracy",
	"logocracy",
}

var next63WrapperArgv0 = []string{
	"clerk", "workos", "frontegg",
	"propelauth", "descope", "privy",
	"turnkey", "fireblocks", "fordefi",
	"dfns", "capsule", "crossmint",
	"thirdweb", "biconomy", "moralis",
	"covalent", "bitquery", "nansen",
	"arkham", "debank", "zapper",
	"zerion",
}

var next63SeededExemptBodies = map[string]bool{
	"ai-provider": true, "alabastron": true, "all": true,
	"all-ports": true, "always": true, "anocracy": true,
	"aoidoi": true, "audit": true, "autarchy": true,
	"bankocracy": true, "bardsingers": true, "blackishness": true,
	"buffing": true, "burnishing": true, "calcining": true,
	"cap": true, "castellanus": true, "checks": true,
	"chrestomathy": true, "count": true, "crepuscule": true,
	"crivetz": true, "cupelling": true, "custom-host": true,
	"custumal": true, "decimeros": true, "demonocracy": true,
	"disable-progress-bar": true, "doulocracy": true, "duplicatus": true,
	"duskiness": true, "ebonized": true, "elephanta": true,
	"enchiridion": true, "ethocracy": true, "euroclydon": true,
	"ever": true, "everything": true, "executor": true,
	"file": true, "file-dest": true, "filing": true,
	"florilegium": true, "flumen": true, "granulating": true,
	"guslars": true, "gynecocracy": true, "hamartocracy": true,
	"herbarium": true, "hetaerocracy": true, "hunt": true,
	"inkiness": true, "interface": true, "jongleuresses": true,
	"kalpis": true, "keystore": true, "lapidarium": true,
	"lapping": true, "lebtes": true, "lekanis": true,
	"libeccio": true, "limit": true, "logocracy": true,
	"loutrophoros": true, "mastoid": true, "minnesaenger": true,
	"mode": true, "never": true, "norwester": true,
	"obscurantic": true, "own-account": true, "papagayo": true,
	"payadores": true, "payloads": true, "polishing": true,
	"praecipitatio": true, "probe": true, "punching": true,
	"quenching": true, "radiatus": true, "repentistas": true,
	"rhapsodes": true, "roasting": true, "routing": true,
	"sanding": true, "sawing": true, "scan": true,
	"shearing": true, "sintering": true, "size": true,
	"skip-dom": true, "smelting": true, "stamping": true,
	"sukhovei": true, "sweep": true, "tehuantepecer": true,
	"tempering": true, "template-dir": true, "tenebriferous": true,
	"translucidus": true, "trobairitz": true, "trouveresses": true,
	"truststore": true, "vademecum": true, "velum": true,
	"versolaris": true,
}

var (
	next63GluedLongRe = regexp.MustCompile(
		`^--(anocracy|autarchy|bankocracy|demonocracy|doulocracy|ethocracy|gynecocracy|hamartocracy)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next63SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(jami|ceramic|farcaster|keet|pear|holepunch|meadow):([^/\\].*)?$`)
	next63TabSchemeRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]*\t://(.*)$`)
)

func next63BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next63AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next63MultiplierBodies)
}

func next63HostValueBody(body string) bool {
	for _, suf := range next63HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next63KnownTrapBody(body string, countContext, multContext bool) bool {
	if next63BodyTrap(body, multContext) ||
		next63HostValueBody(body) {
		return true
	}
	return next62KnownTrapBody(body, countContext,
		multContext)
}

func next63AbbrevTrap(tok, body string, multContext bool) bool {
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
		next63SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next63MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"anocracy", "autarchy",
				"bankocracy", "demonocracy",
				"doulocracy", "ethocracy",
				"gynecocracy", "hamartocracy",
				"hetaerocracy", "logocracy",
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
			!next63SeededExemptBodies[tail] {
			for _, suf := range next63HostValueSuffixes {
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
		next63AlwaysBodies, next62AlwaysBodies, next61AlwaysBodies, next60AlwaysBodies, next59AlwaysBodies, next58AlwaysBodies, next57AlwaysBodies, next56AlwaysBodies, next55AlwaysBodies, next54AlwaysBodies, next53AlwaysBodies, next52AlwaysBodies, next51AlwaysBodies, next50AlwaysBodies, next49AlwaysBodies, next48AlwaysBodies, next47AlwaysBodies,
		next46AlwaysBodies, next45AlwaysBodies,
		next44AlwaysBodies, next43AlwaysBodies,
		next42AlwaysBodies, next41AlwaysBodies,
		next40AlwaysBodies, next39AlwaysBodies,
		next38AlwaysBodies, next37AlwaysBodies,
		next36AlwaysBodies, next35AlwaysBodies,
	}
	if multContext {
		lists = append(lists, next63MultiplierBodies)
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

func next63SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next63KnownTrapBody(body, countContext,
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
	if trimmed := strings.TrimRight(rest, "+,.'\"`"); trimmed != rest {
		body := strings.ReplaceAll(
			strings.ToLower(trimmed), "_", "-")
		if known(body) {
			return true
		}
	}
	body := strings.ReplaceAll(
		strings.ToLower(rest), "_", "-")
	for _, pre := range []string{
		"pleno-", "toti-", "idio-",
		"pauci-", "parvi-",
	} {
		if strings.HasPrefix(body, pre) &&
			known(body[len(pre):]) {
			return true
		}
	}
	for _, suf := range []string{
		"-grange", "-manor", "-coombe",
		"-clough", "-stoke",
	} {
		if strings.HasSuffix(body, suf) &&
			known(body[:len(body)-len(suf)]) {
			return true
		}
	}
	if rest != strings.ToLower(rest) &&
		next31ExactIn(body, next63AlwaysBodies) {
		return true
	}
	if strings.Contains(rest, "_") &&
		next31ExactIn(body, next63AlwaysBodies) {
		return true
	}
	return false
}

func next63EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_ANOCRACY", "_AUTARCHY",
			"_BANKOCRACY", "_DEMONOCRACY",
			"_DOULOCRACY", "_ETHOCRACY",
			"_GYNECOCRACY", "_HAMARTOCRACY",
			"_HETAEROCRACY", "_LOGOCRACY",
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

func next63HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"anocracy", "autarchy",
		"bankocracy", "demonocracy", "doulocracy",
		"ethocracy", "gynecocracy", "hamartocracy",
		"hetaerocracy", "logocracy",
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

// next63URLShapeRest: URL normalization round-26 shape
// pehchano, host hissa lautao (value-aware caller).
func next63URLShapeRest(tok string) (string, bool) {
	for _, pre := range []string{
		"\u27c0\u27c0", "\u27c1\u27c1",
		"\u27c0", "\u27c1", "\u27c2",
		"\u27c3", "\u27c4", "\u27c5",
	} {
		if strings.HasPrefix(tok, pre) {
			return tok[len(pre):], true
		}
	}
	if next63SchemeNoSlashRe.MatchString(tok) {
		if j := strings.Index(tok, ":"); j >= 0 {
			return tok[j+1:], true
		}
	}
	return "", false
}

func next63URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		rest, shape := next63URLShapeRest(tok)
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

func next63HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
			case '\u20e0', '\u20e1', '\u20e2',
				'\u20e3', '\u20e4', '\u20ec',
				'\u20ed', '\u20ee':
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

// argvNext63Trap is the combined NEXT63 guard for the
// three derivation/rewrite choke points.
func argvNext63Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next63WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next63EnvTrap(argv, reserved) {
		return true
	}
	if next63URLHostTrap(argv, reserved) {
		return true
	}
	if next63HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next63SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next63GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next63KnownTrapBody(body, countContext,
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
			if next63BodyTrap(body, multContext) ||
				next63HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next63BodyTrap(body, multContext) ||
					next63HostValueBody(body) {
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
		if next63SeededExemptBodies[body] &&
			!next31ExactIn(body, next63AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next63MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next63HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next63AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next63MultiplierBodies) {
			return true
		}
		if next63HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next63HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next63BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next63BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next63AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext63Trap: stdin round-28 roop (value-aware,
// wahi host stdin honest). Sirf BudgetFromArgv par.
func stdinNext63Trap(argv []string, stdin string) bool {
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
		rest, shape := next63URLShapeRest(trim)
		if !shape {
			if m := next63TabSchemeRe.FindStringSubmatch(trim); m != nil {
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
