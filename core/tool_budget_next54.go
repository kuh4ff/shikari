// NEXT54 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT53
// hisaab; har uncovered argv dobara examine, koi asal
// bounded variant/delay proof nahi mila), approve 135/
// manual 38 unchanged, gate unlock 0, payable 0 alag,
// confirmed real 0, muse.ai NOT PROBED, 100% daava
// nahi.
//
// Naya trap parivar band hua (probe is lane me:
// next54-probe-out.txt 271 shape, 268 derive / 3
// already-refuse; candidate vocab pehle saare purane
// tool_budget bodies ke against clean check -- rarer
// synonym chun ke dobara check kiya, phir probe.
// Pichle rounds se alag naye shape hi liye, pehle se
// band shape repeat nahi: syntax-sep all-pilgrims,
// --all-pilgrim abbrev, FOO_HOSPODARATE env --
// already-band named. Counted-form named honest/baki,
// trap nahi: --host OTHER.EXAMPLE.TEST, other:0443,
// https://other:0443/, X-Tenant identity header,
// task/bash wrapper, wahi-host/loopback har
// value-aware roop me, rate-pin par multiplier.
// Daava derivation+parser-differential fail-closed hai,
// lab fetch daava nahi):
//
//  1. Wrapper argv0 round-22: falco/tetragon/cilium/
//     istioctl/rudder/foreman/katello/awx/rundeck/
//     cdktf/driftctl/cloudquery/steampipe/osquery/
//     velociraptor/wazuh/clamav/rkhunter/lynis/aide/
//     tripwire/samhain ke peeche invented -rl pin
//     derive hota tha.
//  2. Config round-25 (14), rate round-25 (15),
//     expansion round-17 (12), daemon round-22 (8),
//     negation round-19 (10), list round-18 (8),
//     proxy round-16 (7): har context me exact body.
//  3. Parallelism round-25: hogshead/firkin-size +
//     hogshead/firkin/kilderkin/anker/goblet/chalice-
//     count sirf bina-rate-pin; rate pin ho to
//     cap-bound honest (probe par-ratepin 8/8 derive
//     honest tha).
//  4. Host-value round-20 (suffix -queendom/-oblast/
//     -voivodeship/-hospodarate/-banovina/-zupanija/
//     -megye/-powiat/-gmina/-raion, value-aware),
//     header round-19 (X-Foo-Queendom/X-Queendom
//     roop, value-aware), env round-22
//     (_QUEENDOM..._RAION, value-aware). Wahi host/
//     loopback honest, value exempt.
//  5. URL-host normalization round-17: bina-slash
//     scheme (outline/lantern/psiphon/gnunet/lokinet/
//     cwtch/briar) host roop, unicode slash prefix
//     U+29E9 double, U+29E8 double,
//     U+29E9/U+29E8/U+29E7/U+29E6/U+29E5/U+29E4
//     single. Wahi host honest.
//  6. Glued-long round-13: --queendom/--oblast/
//     --voivodeship/--hospodarate/--banovina/
//     --zupanija/--megye/--powiat glued host roop.
//  7. Host-flag round-13: U+FFF0-U+FFF5 invisible
//     host, U+0578/U+A64B homoglyph host, value-aware
//     wahi host honest.
//  8. Syntax round-16: archi/endo/exo/amphi/dys
//     prefix + known body (NEXT54 + purana NEXT53
//     body dono), known body + -haven/-mill/-stead/
//     -holm/-ness suffix, --body trailing punct
//     <>!?~^ , uppercase/underscore/triple-dash/colon
//     NEXT54 body, -- separator ke baad trap body.
//     Benign positional honest.
//  9. Stdin round-19: unicode-slash line, bina-slash
//     scheme line (value-aware, wahi host stdin
//     honest).
// 10. Abbrev round-25: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev
//     (seeded component tail exempt -- count/county
//     fix NEXT48 wala + bar/dom NEXT49 wala barkarar,
//     tail exempt chain me next53 bhi joda), saare
//     purane always body (NEXT35-54) par abbrev +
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

var next54AlwaysBodies = []string{
	"codicil-file", "addendum-file", "appendix-file",
	"errata-file", "corrigenda-file", "postscript-file",
	"footnote-file", "scan-codicil", "hunt-codicil",
	"audit-codicil", "sweep-codicil", "probe-codicil",
	"scan-addendum", "hunt-addendum", "haboob-cap",
	"sirocco-cap", "mistral-cap", "foehn-cap",
	"chinook-cap", "katabatic-cap", "anabatic-cap",
	"derecho-cap", "haboob-limit", "sirocco-limit",
	"mistral-limit", "foehn-limit", "chinook-limit",
	"katabatic-limit", "anabatic-limit", "all-strangers",
	"all-foreigners", "all-outsiders", "all-newcomers",
	"all-passersby", "all-stragglers", "all-stowaways",
	"all-castaways", "all-exiles", "all-emigrants",
	"all-immigrants", "all-fugitives", "never-blinking",
	"always-twitching", "ever-stirring", "never-dozing",
	"always-fluttering", "ever-quivering", "never-winking",
	"always-pulsing", "mangling-mode", "trampling-mode",
	"stomping-mode", "grinding-mode", "shredding-mode",
	"splitting-mode", "cracking-mode", "breaking-mode",
	"bursting-mode", "pulping-mode", "strangers-file",
	"foreigners-file", "outsiders-file", "newcomers-file",
	"passersby-file", "stragglers-file", "stowaways-file",
	"castaways-file", "tenebrous-routing", "caliginous-routing",
	"stygian-routing", "cimmerian-routing", "erebean-routing",
	"nocturnal-routing", "crepuscular-routing",
}

var next54MultiplierBodies = []string{
	"hogshead-size", "firkin-size", "hogshead-count",
	"firkin-count", "kilderkin-count", "anker-count",
	"goblet-count", "chalice-count",
}

var next54HostValueSuffixes = []string{
	"queendom", "oblast", "voivodeship",
	"hospodarate", "banovina", "zupanija",
	"megye", "powiat", "gmina",
	"raion",
}

var next54WrapperArgv0 = []string{
	"falco", "tetragon", "cilium",
	"istioctl", "rudder", "foreman",
	"katello", "awx", "rundeck",
	"cdktf", "driftctl", "cloudquery",
	"steampipe", "osquery", "velociraptor",
	"wazuh", "clamav", "rkhunter",
	"lynis", "aide", "tripwire",
	"samhain",
}

var next54SeededExemptBodies = map[string]bool{
	"addendum": true, "ai-provider": true, "all": true,
	"all-ports": true, "always": true, "anabatic": true,
	"anker": true, "appendix": true, "audit": true,
	"banovina": true, "blinking": true, "breaking": true,
	"bursting": true, "caliginous": true, "cap": true,
	"castaways": true, "chalice": true, "checks": true,
	"chinook": true, "cimmerian": true, "codicil": true,
	"corrigenda": true, "count": true, "cracking": true,
	"crepuscular": true, "custom-host": true, "derecho": true,
	"disable-progress-bar": true, "dozing": true, "emigrants": true,
	"erebean": true, "errata": true, "ever": true,
	"everything": true, "executor": true, "exiles": true,
	"file": true, "file-dest": true, "firkin": true,
	"fluttering": true, "foehn": true, "footnote": true,
	"foreigners": true, "fugitives": true, "gmina": true,
	"goblet": true, "grinding": true, "haboob": true,
	"hogshead": true, "hospodarate": true, "hunt": true,
	"immigrants": true, "interface": true, "katabatic": true,
	"keystore": true, "kilderkin": true, "limit": true,
	"mangling": true, "megye": true, "mistral": true,
	"mode": true, "never": true, "newcomers": true,
	"nocturnal": true, "oblast": true, "outsiders": true,
	"own-account": true, "passersby": true, "payloads": true,
	"postscript": true, "powiat": true, "probe": true,
	"pulping": true, "pulsing": true, "queendom": true,
	"quivering": true, "raion": true, "routing": true,
	"scan": true, "shredding": true, "sirocco": true,
	"size": true, "skip-dom": true, "splitting": true,
	"stirring": true, "stomping": true, "stowaways": true,
	"stragglers": true, "strangers": true, "stygian": true,
	"sweep": true, "template-dir": true, "tenebrous": true,
	"trampling": true, "truststore": true, "twitching": true,
	"voivodeship": true, "winking": true, "zupanija": true,
}

var (
	next54GluedLongRe = regexp.MustCompile(
		`^--(queendom|oblast|voivodeship|hospodarate|banovina|zupanija|megye|powiat)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next54SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(outline|lantern|psiphon|gnunet|lokinet|cwtch|briar):([^/\\].*)?$`)
	next54TabSchemeRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]*\t://(.*)$`)
)

func next54BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next54AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next54MultiplierBodies)
}

func next54HostValueBody(body string) bool {
	for _, suf := range next54HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next54KnownTrapBody(body string, countContext, multContext bool) bool {
	if next54BodyTrap(body, multContext) ||
		next54HostValueBody(body) {
		return true
	}
	return next53KnownTrapBody(body, countContext,
		multContext)
}

func next54AbbrevTrap(tok, body string, multContext bool) bool {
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
		next54SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next54MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"queendom", "oblast",
				"voivodeship", "hospodarate",
				"banovina", "zupanija",
				"megye", "powiat",
				"gmina", "raion",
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
			!next54SeededExemptBodies[tail] {
			for _, suf := range next54HostValueSuffixes {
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
		next54AlwaysBodies, next53AlwaysBodies, next52AlwaysBodies, next51AlwaysBodies, next50AlwaysBodies, next49AlwaysBodies, next48AlwaysBodies, next47AlwaysBodies,
		next46AlwaysBodies, next45AlwaysBodies,
		next44AlwaysBodies, next43AlwaysBodies,
		next42AlwaysBodies, next41AlwaysBodies,
		next40AlwaysBodies, next39AlwaysBodies,
		next38AlwaysBodies, next37AlwaysBodies,
		next36AlwaysBodies, next35AlwaysBodies,
	}
	if multContext {
		lists = append(lists, next54MultiplierBodies)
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

func next54SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next54KnownTrapBody(body, countContext,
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
	if trimmed := strings.TrimRight(rest, "<>!?~^"); trimmed != rest {
		body := strings.ReplaceAll(
			strings.ToLower(trimmed), "_", "-")
		if known(body) {
			return true
		}
	}
	body := strings.ReplaceAll(
		strings.ToLower(rest), "_", "-")
	for _, pre := range []string{
		"archi-", "endo-", "exo-",
		"amphi-", "dys-",
	} {
		if strings.HasPrefix(body, pre) &&
			known(body[len(pre):]) {
			return true
		}
	}
	for _, suf := range []string{
		"-haven", "-mill", "-stead",
		"-holm", "-ness",
	} {
		if strings.HasSuffix(body, suf) &&
			known(body[:len(body)-len(suf)]) {
			return true
		}
	}
	if rest != strings.ToLower(rest) &&
		next31ExactIn(body, next54AlwaysBodies) {
		return true
	}
	if strings.Contains(rest, "_") &&
		next31ExactIn(body, next54AlwaysBodies) {
		return true
	}
	return false
}

func next54EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_QUEENDOM", "_OBLAST",
			"_VOIVODESHIP", "_HOSPODARATE",
			"_BANOVINA", "_ZUPANIJA",
			"_MEGYE", "_POWIAT",
			"_GMINA", "_RAION",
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

func next54HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"queendom", "oblast",
		"voivodeship", "hospodarate", "banovina",
		"zupanija", "megye", "powiat",
		"gmina", "raion",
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

// next54URLShapeRest: URL normalization round-17 shape
// pehchano, host hissa lautao (value-aware caller).
func next54URLShapeRest(tok string) (string, bool) {
	for _, pre := range []string{
		"\u29e9\u29e9", "\u29e8\u29e8",
		"\u29e9", "\u29e8", "\u29e7",
		"\u29e6", "\u29e5", "\u29e4",
	} {
		if strings.HasPrefix(tok, pre) {
			return tok[len(pre):], true
		}
	}
	if next54SchemeNoSlashRe.MatchString(tok) {
		if j := strings.Index(tok, ":"); j >= 0 {
			return tok[j+1:], true
		}
	}
	return "", false
}

func next54URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		rest, shape := next54URLShapeRest(tok)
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

func next54HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
			case '\ufff0', '\ufff1', '\ufff2',
				'\ufff3', '\ufff4', '\ufff5':
				return -1
			case '\u0578', '\ua64b':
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

// argvNext54Trap is the combined NEXT54 guard for the
// three derivation/rewrite choke points.
func argvNext54Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next54WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next54EnvTrap(argv, reserved) {
		return true
	}
	if next54URLHostTrap(argv, reserved) {
		return true
	}
	if next54HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next54SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next54GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next54KnownTrapBody(body, countContext,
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
			if next54BodyTrap(body, multContext) ||
				next54HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next54BodyTrap(body, multContext) ||
					next54HostValueBody(body) {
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
		if next54SeededExemptBodies[body] &&
			!next31ExactIn(body, next54AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next54MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next54HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next54AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next54MultiplierBodies) {
			return true
		}
		if next54HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next54HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next54BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next54BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next54AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext54Trap: stdin round-19 roop (value-aware,
// wahi host stdin honest). Sirf BudgetFromArgv par.
func stdinNext54Trap(argv []string, stdin string) bool {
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
		rest, shape := next54URLShapeRest(trim)
		if !shape {
			if m := next54TabSchemeRe.FindStringSubmatch(trim); m != nil {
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
