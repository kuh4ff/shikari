// NEXT64 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT63
// hisaab; koi asal bounded variant/delay proof nahi
// mila), approve 135/manual 38 unchanged, gate unlock
// 0, payable 0 alag, confirmed real 0, muse.ai NOT
// PROBED, 100% daava nahi.
//
// Naya trap parivar band hua (probe is lane me:
// next64-probe-out.txt 273 shape, 222 trap-derive FAIL
// pehle sabit / 48 honest derive / 3 already-refuse;
// candidate vocab pehle saare purane tool_budget bodies
// ke against clean check (next64-vocab-check.py, BAD 0;
// unicode codepoint bhi purane escapes ke against
// clean), phir probe. Kai theme exhausted nikle
// (rate/expansion/negation/par/host-suffix/scheme/
// syntax-prefix ke aam synonym purane rounds me band),
// isliye rarer vocab liya (kobzars/burja/mastos/
// synarchy type). Pichle rounds se alag naye shape hi
// liye, pehle se band shape repeat nahi: syntax-sep
// all-repentistas, --all-repentista abbrev,
// FOO_ANOCRACY env -- already-band named.
// Counted-form named honest/baki, trap nahi: --host
// OTHER.EXAMPLE.TEST, other:0443,
// https://other:0443/, X-Tenant identity header,
// task/bash wrapper, wahi-host/loopback har
// value-aware roop me, rate-pin par multiplier. Daava
// derivation+parser-differential fail-closed hai, lab
// fetch daava nahi):
//
//  1. Wrapper argv0 round-32: hanko/passage/magiclink/
//     dynamicxyz/rainbowkit/wagmi/viem/hardhat/foundry/
//     brownie/starknet/zksync/arbitrum/optimism/solana/
//     aptos/metamask/walletconnect/coinbase/binance/
//     kraken/trezor ke peeche invented -rl pin derive
//     hota tha.
//  2. Config round-35 (14), rate round-35 (15),
//     expansion round-27 (12), daemon round-32 (8),
//     negation round-29 (10), list round-28 (8),
//     proxy round-26 (7): har context me exact body.
//  3. Parallelism round-35: mastos/kothon-size +
//     mastos/kothon/depas/kados/kalathos/krateriskos-
//     count sirf bina-rate-pin; rate pin ho to
//     cap-bound honest (probe par-ratepin 8/8 derive
//     honest tha).
//  4. Host-value round-30 (suffix -synarchy/-heptarchy/
//     -pantisocracy/-adhocracy/-sociocracy/-holacracy/
//     -physiocracy/-polycracy/-corporatocracy/
//     -mediocracy, value-aware), header round-29
//     (X-Foo-Synarchy/X-Synarchy roop, value-aware),
//     env round-32 (_SYNARCHY..._MEDIOCRACY,
//     value-aware). Wahi host/loopback honest, value
//     exempt.
//  5. URL-host normalization round-27: bina-slash
//     scheme (webfinger/arweave/filecoin/storj/waku/
//     deltachat/onionshare) host roop, unicode slash
//     prefix U+27C6 double, U+27C7 double, U+27C6/
//     U+27C7/U+27CC/U+27CE/U+27CF/U+27D6 single.
//     Wahi host honest.
//  6. Glued-long round-23: --synarchy/--heptarchy/
//     --pantisocracy/--adhocracy/--sociocracy/
//     --holacracy/--physiocracy/--polycracy glued
//     host roop.
//  7. Host-flag round-23: U+20EF/U+20F1-U+20F7
//     combining-overlay host, value-aware wahi host
//     honest.
//  8. Syntax round-26: curvi/flexi/molli/dulci/forti
//     prefix + known body (NEXT64 + purana NEXT63 body
//     dono), known body + -firth/-ghyll/-moss/
//     -sike/-wickham suffix, --body trailing punct
//     !#%&*?@~ (double samet), uppercase/underscore/
//     triple-dash/colon NEXT64 body, -- separator ke
//     baad trap body. Benign positional honest.
//  9. Stdin round-29: unicode-slash line, bina-slash
//     scheme line (value-aware, wahi host stdin honest).
// 10. Abbrev round-35: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev
//     (seeded component tail exempt -- count/county
//     fix NEXT48 wala + bar/dom NEXT49 wala barkarar,
//     tail exempt chain me next63 bhi joda), saare
//     purane always body (NEXT35-64) par abbrev +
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

var next64AlwaysBodies = []string{
	"spicilegium-file", "analecta-file", "collectanea-file",
	"excerpta-file", "adversaria-file", "promptuary-file",
	"portolan-file", "scan-spicilegium", "hunt-spicilegium",
	"audit-spicilegium", "sweep-spicilegium", "probe-spicilegium",
	"scan-analecta", "hunt-analecta", "burja-cap",
	"crachin-cap", "joran-cap", "karaburan-cap",
	"lodos-cap", "maestro-cap", "ostro-cap",
	"reshabar-cap", "opacus-limit", "murus-limit",
	"cauda-limit", "volutus-limit", "homogenitus-limit",
	"silvagenitus-limit", "cataractagenitus-limit", "all-kobzars",
	"all-lirnyks", "all-bandurists", "all-guslyars",
	"all-skomorokhs", "all-spielmanns", "all-menestrels",
	"all-ashughs", "all-aityshs", "all-bakhshis",
	"all-cantadores", "all-trovadores", "never-forging",
	"ever-casting", "always-welding", "never-brazing",
	"ever-soldering", "always-riveting", "never-extruding",
	"ever-rolling", "tapping-mode", "threading-mode",
	"knurling-mode", "chamfering-mode", "deburring-mode",
	"countersinking-mode", "counterboring-mode", "spotfacing-mode",
	"trepanning-mode", "planing-mode", "kobzars-file",
	"lirnyks-file", "bandurists-file", "guslyars-file",
	"skomorokhs-file", "spielmanns-file", "menestrels-file",
	"ashughs-file", "sableness-routing", "jetness-routing",
	"sootiness-routing", "smokiness-routing", "shadowiness-routing",
	"dimness-routing", "blackness-routing",
}

var next64MultiplierBodies = []string{
	"mastos-size", "kothon-size", "mastos-count",
	"kothon-count", "depas-count", "kados-count",
	"kalathos-count", "krateriskos-count",
}

var next64HostValueSuffixes = []string{
	"synarchy", "heptarchy", "pantisocracy",
	"adhocracy", "sociocracy", "holacracy",
	"physiocracy", "polycracy", "corporatocracy",
	"mediocracy",
}

var next64WrapperArgv0 = []string{
	"hanko", "passage", "magiclink",
	"dynamicxyz", "rainbowkit", "wagmi",
	"viem", "hardhat", "foundry",
	"brownie", "starknet", "zksync",
	"arbitrum", "optimism", "solana",
	"aptos", "metamask", "walletconnect",
	"coinbase", "binance", "kraken",
	"trezor",
}

var next64SeededExemptBodies = map[string]bool{
	"adhocracy": true, "adversaria": true, "ai-provider": true,
	"aityshs": true, "all": true, "all-ports": true,
	"always": true, "analecta": true, "ashughs": true,
	"audit": true, "bakhshis": true, "bandurists": true,
	"blackness": true, "brazing": true, "burja": true,
	"cantadores": true, "cap": true, "casting": true,
	"cataractagenitus": true, "cauda": true, "chamfering": true,
	"checks": true, "collectanea": true, "corporatocracy": true,
	"count": true, "counterboring": true, "countersinking": true,
	"crachin": true, "custom-host": true, "deburring": true,
	"depas": true, "dimness": true, "disable-progress-bar": true,
	"ever": true, "everything": true, "excerpta": true,
	"executor": true, "extruding": true, "file": true,
	"file-dest": true, "forging": true, "guslyars": true,
	"heptarchy": true, "holacracy": true, "homogenitus": true,
	"hunt": true, "interface": true, "jetness": true,
	"joran": true, "kados": true, "kalathos": true,
	"karaburan": true, "keystore": true, "knurling": true,
	"kobzars": true, "kothon": true, "krateriskos": true,
	"limit": true, "lirnyks": true, "lodos": true,
	"maestro": true, "mastos": true, "mediocracy": true,
	"menestrels": true, "mode": true, "murus": true,
	"never": true, "opacus": true, "ostro": true,
	"own-account": true, "pantisocracy": true, "payloads": true,
	"physiocracy": true, "planing": true, "polycracy": true,
	"portolan": true, "probe": true, "promptuary": true,
	"reshabar": true, "riveting": true, "rolling": true,
	"routing": true, "sableness": true, "scan": true,
	"shadowiness": true, "silvagenitus": true, "size": true,
	"skip-dom": true, "skomorokhs": true, "smokiness": true,
	"sociocracy": true, "soldering": true, "sootiness": true,
	"spicilegium": true, "spielmanns": true, "spotfacing": true,
	"sweep": true, "synarchy": true, "tapping": true,
	"template-dir": true, "threading": true, "trepanning": true,
	"trovadores": true, "truststore": true, "volutus": true,
	"welding": true,
}

var (
	next64GluedLongRe = regexp.MustCompile(
		`^--(synarchy|heptarchy|pantisocracy|adhocracy|sociocracy|holacracy|physiocracy|polycracy)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next64SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(webfinger|arweave|filecoin|storj|waku|deltachat|onionshare):([^/\\].*)?$`)
	next64TabSchemeRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]*\t://(.*)$`)
)

func next64BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next64AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next64MultiplierBodies)
}

func next64HostValueBody(body string) bool {
	for _, suf := range next64HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next64KnownTrapBody(body string, countContext, multContext bool) bool {
	if next64BodyTrap(body, multContext) ||
		next64HostValueBody(body) {
		return true
	}
	return next63KnownTrapBody(body, countContext,
		multContext)
}

func next64AbbrevTrap(tok, body string, multContext bool) bool {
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
		next64SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next64MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"synarchy", "heptarchy",
				"pantisocracy", "adhocracy",
				"sociocracy", "holacracy",
				"physiocracy", "polycracy",
				"corporatocracy", "mediocracy",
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
			!next64SeededExemptBodies[tail] {
			for _, suf := range next64HostValueSuffixes {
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
		next64AlwaysBodies, next63AlwaysBodies, next62AlwaysBodies, next61AlwaysBodies, next60AlwaysBodies, next59AlwaysBodies, next58AlwaysBodies, next57AlwaysBodies, next56AlwaysBodies, next55AlwaysBodies, next54AlwaysBodies, next53AlwaysBodies, next52AlwaysBodies, next51AlwaysBodies, next50AlwaysBodies, next49AlwaysBodies, next48AlwaysBodies, next47AlwaysBodies,
		next46AlwaysBodies, next45AlwaysBodies,
		next44AlwaysBodies, next43AlwaysBodies,
		next42AlwaysBodies, next41AlwaysBodies,
		next40AlwaysBodies, next39AlwaysBodies,
		next38AlwaysBodies, next37AlwaysBodies,
		next36AlwaysBodies, next35AlwaysBodies,
	}
	if multContext {
		lists = append(lists, next64MultiplierBodies)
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

func next64SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next64KnownTrapBody(body, countContext,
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
	if trimmed := strings.TrimRight(rest, "!#%&*?@~"); trimmed != rest {
		body := strings.ReplaceAll(
			strings.ToLower(trimmed), "_", "-")
		if known(body) {
			return true
		}
	}
	body := strings.ReplaceAll(
		strings.ToLower(rest), "_", "-")
	for _, pre := range []string{
		"curvi-", "flexi-", "molli-",
		"dulci-", "forti-",
	} {
		if strings.HasPrefix(body, pre) &&
			known(body[len(pre):]) {
			return true
		}
	}
	for _, suf := range []string{
		"-firth", "-ghyll", "-moss",
		"-sike", "-wickham",
	} {
		if strings.HasSuffix(body, suf) &&
			known(body[:len(body)-len(suf)]) {
			return true
		}
	}
	if rest != strings.ToLower(rest) &&
		next31ExactIn(body, next64AlwaysBodies) {
		return true
	}
	if strings.Contains(rest, "_") &&
		next31ExactIn(body, next64AlwaysBodies) {
		return true
	}
	return false
}

func next64EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_SYNARCHY", "_HEPTARCHY",
			"_PANTISOCRACY", "_ADHOCRACY",
			"_SOCIOCRACY", "_HOLACRACY",
			"_PHYSIOCRACY", "_POLYCRACY",
			"_CORPORATOCRACY", "_MEDIOCRACY",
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

func next64HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"synarchy", "heptarchy",
		"pantisocracy", "adhocracy", "sociocracy",
		"holacracy", "physiocracy", "polycracy",
		"corporatocracy", "mediocracy",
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

// next64URLShapeRest: URL normalization round-27 shape
// pehchano, host hissa lautao (value-aware caller).
func next64URLShapeRest(tok string) (string, bool) {
	for _, pre := range []string{
		"\u27c6\u27c6", "\u27c7\u27c7",
		"\u27c6", "\u27c7", "\u27cc",
		"\u27ce", "\u27cf", "\u27d6",
	} {
		if strings.HasPrefix(tok, pre) {
			return tok[len(pre):], true
		}
	}
	if next64SchemeNoSlashRe.MatchString(tok) {
		if j := strings.Index(tok, ":"); j >= 0 {
			return tok[j+1:], true
		}
	}
	return "", false
}

func next64URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		rest, shape := next64URLShapeRest(tok)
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

func next64HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
			case '\u20ef', '\u20f1', '\u20f2',
				'\u20f3', '\u20f4', '\u20f5',
				'\u20f6', '\u20f7':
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

// argvNext64Trap is the combined NEXT64 guard for the
// three derivation/rewrite choke points.
func argvNext64Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next64WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next64EnvTrap(argv, reserved) {
		return true
	}
	if next64URLHostTrap(argv, reserved) {
		return true
	}
	if next64HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next64SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next64GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next64KnownTrapBody(body, countContext,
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
			if next64BodyTrap(body, multContext) ||
				next64HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next64BodyTrap(body, multContext) ||
					next64HostValueBody(body) {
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
		if next64SeededExemptBodies[body] &&
			!next31ExactIn(body, next64AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next64MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next64HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next64AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next64MultiplierBodies) {
			return true
		}
		if next64HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next64HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next64BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next64BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next64AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext64Trap: stdin round-29 roop (value-aware,
// wahi host stdin honest). Sirf BudgetFromArgv par.
func stdinNext64Trap(argv []string, stdin string) bool {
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
		rest, shape := next64URLShapeRest(trim)
		if !shape {
			if m := next64TabSchemeRe.FindStringSubmatch(trim); m != nil {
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
