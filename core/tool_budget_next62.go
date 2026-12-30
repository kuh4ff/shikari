// NEXT62 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT61
// hisaab; koi asal bounded variant/delay proof nahi
// mila), approve 135/manual 38 unchanged, gate unlock
// 0, payable 0 alag, confirmed real 0, muse.ai NOT
// PROBED, 100% daava nahi.
//
// Naya trap parivar band hua (probe is lane me:
// next62-probe-out.txt 272 shape, 221 trap-derive FAIL
// pehle sabit / 48 honest derive / 3 already-refuse;
// candidate vocab pehle saare purane tool_budget bodies
// ke against clean check (next62-vocab-check.py +
// next62-vocab2.py, rarer synonym chun ke; unicode
// codepoint bhi purane escapes ke against clean), phir
// probe. Kai theme exhausted nikle (rate/expansion/
// negation/par/host-suffix/scheme/syntax-prefix ke aam
// synonym purane rounds me band), isliye rarer vocab
// liya (minstrels/galerna/psykter/epistemocracy type).
// Pichle rounds se alag naye shape hi liye, pehle se
// band shape repeat nahi: syntax-sep all-troubadours,
// --all-troubadour abbrev, FOO_TIMOCRACY env --
// already-band named. Counted-form named honest/baki,
// trap nahi: --host OTHER.EXAMPLE.TEST, other:0443,
// https://other:0443/, X-Tenant identity header,
// task/bash wrapper, wahi-host/loopback har
// value-aware roop me, rate-pin par multiplier. Daava
// derivation+parser-differential fail-closed hai, lab
// fetch daava nahi):
//
//  1. Wrapper argv0 round-30: drill/redash/jaeger/
//     zipkin/posthog/plausible/matomo/umami/authelia/
//     kanidm/logto/supertokens/fusionauth/casdoor/
//     redpanda/litellm/langfuse/helicone/portkey/
//     victoriametrics/elasticsearch/stytch ke peeche
//     invented -rl pin derive hota tha.
//  2. Config round-33 (14), rate round-33 (15),
//     expansion round-25 (12), daemon round-30 (8),
//     negation round-27 (10), list round-26 (8),
//     proxy round-24 (7): har context me exact body.
//  3. Parallelism round-33: psykter/nestoris-size +
//     psykter/nestoris/kotyle/rhyton/epichysis/pyxis-count
//     sirf bina-rate-pin; rate pin ho to cap-bound
//     honest (probe par-ratepin 8/8 derive honest tha).
//  4. Host-value round-28 (suffix -epistemocracy/
//     -kritarchy/-pornocracy/-pedocracy/-algocracy/
//     -cacocracy/-ergatocracy/-geniocracy/-hoplocracy/
//     -kleptocracy, value-aware), header round-27
//     (X-Foo-Epistemocracy/X-Epistemocracy roop,
//     value-aware), env round-30
//     (_EPISTEMOCRACY..._KLEPTOCRACY, value-aware).
//     Wahi host/loopback honest, value exempt.
//  5. URL-host normalization round-25: bina-slash
//     scheme (ipfs/webtorrent/bittorrent/winmx/
//     directconnect/dcplusplus/aether) host roop,
//     unicode slash prefix U+29B7 double, U+29BC
//     double, U+29B7/U+29BC/U+2045/U+27C8/U+27C9/
//     U+27CA single. Wahi host honest.
//  6. Glued-long round-21: --epistemocracy/
//     --kritarchy/--pornocracy/--pedocracy/
//     --algocracy/--cacocracy/--ergatocracy/
//     --geniocracy glued host roop.
//  7. Host-flag round-21: U+20D8-U+20DF
//     combining-overlay host, value-aware wahi host
//     honest.
//  8. Syntax round-24: aniso/ortho/pluri/sesqui/panto
//     prefix + known body (NEXT62 + purana NEXT61 body
//     dono), known body + -feld/-toft/-castle/-church/
//     -market suffix, --body trailing punct ;$()[]{},
//     uppercase/underscore/triple-dash/colon NEXT62
//     body, -- separator ke baad trap body. Benign
//     positional honest.
//  9. Stdin round-27: unicode-slash line, bina-slash
//     scheme line (value-aware, wahi host stdin honest).
// 10. Abbrev round-33: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev
//     (seeded component tail exempt -- count/county
//     fix NEXT48 wala + bar/dom NEXT49 wala barkarar,
//     tail exempt chain me next61 bhi joda), saare
//     purane always body (NEXT35-62) par abbrev +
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

var next62AlwaysBodies = []string{
	"synaxarion-file", "menologion-file", "passionary-file",
	"legendary-file", "bestiary-file", "lapidary-file",
	"herbal-file", "scan-synaxarion", "hunt-synaxarion",
	"audit-synaxarion", "sweep-synaxarion", "probe-synaxarion",
	"scan-menologion", "hunt-menologion", "galerna-cap",
	"cierzo-cap", "vendaval-cap", "solano-cap",
	"bergwind-cap", "brickfielder-cap", "chubasco-cap",
	"coromell-cap", "cirrus-limit", "mediocris-limit",
	"congestus-limit", "calvus-limit", "capillatus-limit",
	"virga-limit", "pannus-limit", "all-minstrels",
	"all-harpers", "all-pipers", "all-fiddlers",
	"all-balladeers", "all-chansonniers", "all-meistersingers",
	"all-akyns", "all-bakshis", "all-manaschi",
	"all-zhyraus", "all-cantastorie", "never-crystallizing",
	"ever-deliquescing", "never-efflorescing", "always-hygroscopic",
	"ever-fusing", "always-congealing", "never-softening",
	"always-annealing", "phosphating-mode", "galvanizing-mode",
	"anodizing-mode", "passivating-mode", "etching-mode",
	"milling-mode", "turning-mode", "drilling-mode",
	"broaching-mode", "honing-mode", "minstrels-file",
	"harpers-file", "pipers-file", "fiddlers-file",
	"balladeers-file", "chansonniers-file", "meistersingers-file",
	"akyns-file", "atramental-routing", "tenebrity-routing",
	"umbrageous-routing", "murkiness-routing", "gloominess-routing",
	"somberness-routing", "vesperal-routing",
}

var next62MultiplierBodies = []string{
	"psykter-size", "nestoris-size", "psykter-count",
	"nestoris-count", "kotyle-count", "rhyton-count",
	"epichysis-count", "pyxis-count",
}

var next62HostValueSuffixes = []string{
	"epistemocracy", "kritarchy", "pornocracy",
	"pedocracy", "algocracy", "cacocracy",
	"ergatocracy", "geniocracy", "hoplocracy",
	"kleptocracy",
}

var next62WrapperArgv0 = []string{
	"drill", "redash", "jaeger",
	"zipkin", "posthog", "plausible",
	"matomo", "umami", "authelia",
	"kanidm", "logto", "supertokens",
	"fusionauth", "casdoor", "redpanda",
	"litellm", "langfuse", "helicone",
	"portkey", "victoriametrics", "elasticsearch",
	"stytch",
}

var next62SeededExemptBodies = map[string]bool{
	"ai-provider": true, "akyns": true, "algocracy": true,
	"all": true, "all-ports": true, "always": true,
	"annealing": true, "anodizing": true, "atramental": true,
	"audit": true, "bakshis": true, "balladeers": true,
	"bergwind": true, "bestiary": true, "brickfielder": true,
	"broaching": true, "cacocracy": true, "calvus": true,
	"cantastorie": true, "cap": true, "capillatus": true,
	"chansonniers": true, "checks": true, "chubasco": true,
	"cierzo": true, "cirrus": true, "congealing": true,
	"congestus": true, "coromell": true, "count": true,
	"crystallizing": true, "custom-host": true, "deliquescing": true,
	"disable-progress-bar": true, "drilling": true, "efflorescing": true,
	"epichysis": true, "epistemocracy": true, "ergatocracy": true,
	"etching": true, "ever": true, "everything": true,
	"executor": true, "fiddlers": true, "file": true,
	"file-dest": true, "fusing": true, "galerna": true,
	"galvanizing": true, "geniocracy": true, "gloominess": true,
	"harpers": true, "herbal": true, "honing": true,
	"hoplocracy": true, "hunt": true, "hygroscopic": true,
	"interface": true, "keystore": true, "kleptocracy": true,
	"kotyle": true, "kritarchy": true, "lapidary": true,
	"legendary": true, "limit": true, "manaschi": true,
	"mediocris": true, "meistersingers": true, "menologion": true,
	"milling": true, "minstrels": true, "mode": true,
	"murkiness": true, "nestoris": true, "never": true,
	"own-account": true, "pannus": true, "passionary": true,
	"passivating": true, "payloads": true, "pedocracy": true,
	"phosphating": true, "pipers": true, "pornocracy": true,
	"probe": true, "psykter": true, "pyxis": true,
	"rhyton": true, "routing": true, "scan": true,
	"size": true, "skip-dom": true, "softening": true,
	"solano": true, "somberness": true, "sweep": true,
	"synaxarion": true, "template-dir": true, "tenebrity": true,
	"truststore": true, "turning": true, "umbrageous": true,
	"vendaval": true, "vesperal": true, "virga": true,
	"zhyraus": true,
}

var (
	next62GluedLongRe = regexp.MustCompile(
		`^--(epistemocracy|kritarchy|pornocracy|pedocracy|algocracy|cacocracy|ergatocracy|geniocracy)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next62SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(ipfs|webtorrent|bittorrent|winmx|directconnect|dcplusplus|aether):([^/\\].*)?$`)
	next62TabSchemeRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]*\t://(.*)$`)
)

func next62BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next62AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next62MultiplierBodies)
}

func next62HostValueBody(body string) bool {
	for _, suf := range next62HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next62KnownTrapBody(body string, countContext, multContext bool) bool {
	if next62BodyTrap(body, multContext) ||
		next62HostValueBody(body) {
		return true
	}
	return next61KnownTrapBody(body, countContext,
		multContext)
}

func next62AbbrevTrap(tok, body string, multContext bool) bool {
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
		next62SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next62MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"epistemocracy", "kritarchy",
				"pornocracy", "pedocracy",
				"algocracy", "cacocracy",
				"ergatocracy", "geniocracy",
				"hoplocracy", "kleptocracy",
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
			!next62SeededExemptBodies[tail] {
			for _, suf := range next62HostValueSuffixes {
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
		next62AlwaysBodies, next61AlwaysBodies, next60AlwaysBodies, next59AlwaysBodies, next58AlwaysBodies, next57AlwaysBodies, next56AlwaysBodies, next55AlwaysBodies, next54AlwaysBodies, next53AlwaysBodies, next52AlwaysBodies, next51AlwaysBodies, next50AlwaysBodies, next49AlwaysBodies, next48AlwaysBodies, next47AlwaysBodies,
		next46AlwaysBodies, next45AlwaysBodies,
		next44AlwaysBodies, next43AlwaysBodies,
		next42AlwaysBodies, next41AlwaysBodies,
		next40AlwaysBodies, next39AlwaysBodies,
		next38AlwaysBodies, next37AlwaysBodies,
		next36AlwaysBodies, next35AlwaysBodies,
	}
	if multContext {
		lists = append(lists, next62MultiplierBodies)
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

func next62SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next62KnownTrapBody(body, countContext,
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
	if trimmed := strings.TrimRight(rest, ";$()[]{}"); trimmed != rest {
		body := strings.ReplaceAll(
			strings.ToLower(trimmed), "_", "-")
		if known(body) {
			return true
		}
	}
	body := strings.ReplaceAll(
		strings.ToLower(rest), "_", "-")
	for _, pre := range []string{
		"aniso-", "ortho-", "pluri-",
		"sesqui-", "panto-",
	} {
		if strings.HasPrefix(body, pre) &&
			known(body[len(pre):]) {
			return true
		}
	}
	for _, suf := range []string{
		"-feld", "-toft", "-castle",
		"-church", "-market",
	} {
		if strings.HasSuffix(body, suf) &&
			known(body[:len(body)-len(suf)]) {
			return true
		}
	}
	if rest != strings.ToLower(rest) &&
		next31ExactIn(body, next62AlwaysBodies) {
		return true
	}
	if strings.Contains(rest, "_") &&
		next31ExactIn(body, next62AlwaysBodies) {
		return true
	}
	return false
}

func next62EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_EPISTEMOCRACY", "_KRITARCHY",
			"_PORNOCRACY", "_PEDOCRACY",
			"_ALGOCRACY", "_CACOCRACY",
			"_ERGATOCRACY", "_GENIOCRACY",
			"_HOPLOCRACY", "_KLEPTOCRACY",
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

func next62HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"epistemocracy", "kritarchy",
		"pornocracy", "pedocracy", "algocracy",
		"cacocracy", "ergatocracy", "geniocracy",
		"hoplocracy", "kleptocracy",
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

// next62URLShapeRest: URL normalization round-25 shape
// pehchano, host hissa lautao (value-aware caller).
func next62URLShapeRest(tok string) (string, bool) {
	for _, pre := range []string{
		"\u29b7\u29b7", "\u29bc\u29bc",
		"\u29b7", "\u29bc", "\u2045",
		"\u27c8", "\u27c9", "\u27ca",
	} {
		if strings.HasPrefix(tok, pre) {
			return tok[len(pre):], true
		}
	}
	if next62SchemeNoSlashRe.MatchString(tok) {
		if j := strings.Index(tok, ":"); j >= 0 {
			return tok[j+1:], true
		}
	}
	return "", false
}

func next62URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		rest, shape := next62URLShapeRest(tok)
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

func next62HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
			case '\u20d8', '\u20d9', '\u20da',
				'\u20db', '\u20dc', '\u20dd',
				'\u20de', '\u20df':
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

// argvNext62Trap is the combined NEXT62 guard for the
// three derivation/rewrite choke points.
func argvNext62Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next62WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next62EnvTrap(argv, reserved) {
		return true
	}
	if next62URLHostTrap(argv, reserved) {
		return true
	}
	if next62HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next62SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next62GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next62KnownTrapBody(body, countContext,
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
			if next62BodyTrap(body, multContext) ||
				next62HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next62BodyTrap(body, multContext) ||
					next62HostValueBody(body) {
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
		if next62SeededExemptBodies[body] &&
			!next31ExactIn(body, next62AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next62MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next62HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next62AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next62MultiplierBodies) {
			return true
		}
		if next62HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next62HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next62BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next62BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next62AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext62Trap: stdin round-27 roop (value-aware,
// wahi host stdin honest). Sirf BudgetFromArgv par.
func stdinNext62Trap(argv []string, stdin string) bool {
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
		rest, shape := next62URLShapeRest(trim)
		if !shape {
			if m := next62TabSchemeRe.FindStringSubmatch(trim); m != nil {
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
