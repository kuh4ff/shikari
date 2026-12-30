// NEXT51 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT50
// hisaab; har uncovered argv dobara examine, koi asal
// bounded variant/delay proof nahi mila), approve 135/
// manual 38 unchanged, gate unlock 0, payable 0 alag,
// confirmed real 0, muse.ai NOT PROBED, 100% daava
// nahi.
//
// Naya trap parivar band hua (probe is lane me:
// next51-probe-out.txt 271 shape, 268 derive / 3
// already-refuse; pichle rounds se alag naye shape hi
// liye, pehle se band shape repeat nahi: syntax-sep
// all-audiences, --never-sleep abbrev, --insurgence-mod
// abbrev -- already-band named. Counted-form named
// honest/baki, trap nahi: --host OTHER.EXAMPLE.TEST,
// other:0443, https://other:0443/, X-Tenant identity
// header, task/bash wrapper, wahi-host/loopback har
// value-aware roop me, rate-pin par multiplier.
// Daava derivation+parser-differential fail-closed hai,
// lab fetch daava nahi):
//
//  1. Wrapper argv0 round-19: porter/helmfile/
//     gomplate/jsonnet/dhall/nickel/bicep/serverless/
//     cue/sam/gcloud/crane/oras/cosign/checkov/tfsec/
//     terrascan/infracost/spacelift/atlantis/teller/
//     doppler ke peeche invented -rl pin derive hota
//     tha.
//  2. Config round-22 (14), rate round-22 (15),
//     expansion round-14 (12), daemon round-19 (8),
//     negation round-16 (10), list round-15 (8),
//     proxy round-13 (7): har context me exact body.
//  3. Parallelism round-22: trough/cistern-size +
//     trough/cistern/reservoir/basin/pond/lagoon-count
//     sirf bina-rate-pin; rate pin ho to cap-bound
//     honest (probe par-ratepin 8/8 derive honest tha).
//  4. Host-value round-17 (suffix -dynasty/-regime/
//     -theocracy/-oligarchy/-aristocracy/-plutocracy/
//     -autocracy/-democracy/-bureaucracy/-meritocracy,
//     value-aware), header round-16 (X-Foo-Dynasty/
//     X-Dynasty roop, value-aware), env round-19
//     (_DYNASTY..._MERITOCRACY, value-aware). Wahi
//     host/loopback honest, value exempt.
//  5. URL-host normalization round-14: bina-slash
//     scheme (stomp/sips/rtmp/webrtc/quic/
//     webtransport/masque) host roop, unicode slash
//     prefix U+29FC double, U+29FD double, U+29FC/
//     U+29FD/U+29FE/U+29FF/U+2AF0/U+2AF1 single.
//     Wahi host honest.
//  6. Glued-long round-10: --dynasty/--regime/
//     --theocracy/--oligarchy/--aristocracy/
//     --plutocracy/--autocracy/--democracy glued
//     host roop.
//  7. Host-flag round-10: U+2066/U+2067/U+2068/
//     U+2069/U+FFFB/U+FFFC invisible host, U+04E9/
//     U+24DE homoglyph host, value-aware wahi host
//     honest.
//  8. Syntax round-13: intra/inter/trans/supra/infra
//     prefix + known body (NEXT51 + purana NEXT50
//     body dono), known body + -lot/-quarter/-sphere/
//     -circle/-ring suffix, --body trailing punct
//     ,;!?~^ , uppercase/underscore/triple-dash/colon
//     NEXT51 body, -- separator ke baad trap body.
//     Benign positional honest.
//  9. Stdin round-16: unicode-slash line, bina-slash
//     scheme line (value-aware, wahi host stdin
//     honest).
// 10. Abbrev round-22: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev
//     (seeded component tail exempt -- count/county
//     fix NEXT48 wala + bar/dom NEXT49 wala barkarar,
//     tail exempt chain me next50 bhi joda), saare
//     purane always body (NEXT35-51) par abbrev +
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

var next51AlwaysBodies = []string{
	"yearbook-file", "gazetteer-file", "rollcall-file",
	"treasury-file", "storehouse-file", "depot-file",
	"warehouse-file", "scan-yearbook", "hunt-yearbook",
	"audit-yearbook", "sweep-yearbook", "probe-yearbook",
	"scan-gazetteer", "hunt-gazetteer", "waterfall-cap",
	"rapids-cap", "streamflow-cap", "outflow-cap",
	"inflow-cap", "landslide-cap", "eruption-cap",
	"wildfire-cap", "waterfall-limit", "rapids-limit",
	"streamflow-limit", "outflow-limit", "inflow-limit",
	"landslide-limit", "eruption-limit", "all-citizens",
	"all-residents", "all-inhabitants", "all-natives",
	"all-commuters", "all-travelers", "all-tourists",
	"all-migrants", "all-refugees", "all-settlers",
	"all-dwellers", "all-occupants", "never-sleepy",
	"always-roused", "never-drowsy", "ever-roused",
	"never-slumbering", "always-nodding", "never-yawning",
	"ever-dozing", "pillaging-mode", "plundering-mode",
	"ransacking-mode", "marauding-mode", "ravaging-mode",
	"devastating-mode", "annihilating-mode", "obliterating-mode",
	"exterminating-mode", "demolishing-mode", "citizens-file",
	"residents-file", "inhabitants-file", "natives-file",
	"commuters-file", "travelers-file", "tourists-file",
	"migrants-file", "secretive-routing", "furtive-routing",
	"surreptitious-routing", "clandestine-routing", "underground-routing",
	"nameless-routing", "faceless-routing",
}

var next51MultiplierBodies = []string{
	"trough-size", "cistern-size", "trough-count",
	"cistern-count", "reservoir-count", "basin-count",
	"pond-count", "lagoon-count",
}

var next51HostValueSuffixes = []string{
	"dynasty", "regime", "theocracy",
	"oligarchy", "aristocracy", "plutocracy",
	"autocracy", "democracy", "bureaucracy",
	"meritocracy",
}

var next51WrapperArgv0 = []string{
	"porter", "helmfile", "gomplate",
	"jsonnet", "dhall", "nickel",
	"bicep", "serverless", "cue",
	"sam", "gcloud", "crane",
	"oras", "cosign", "checkov",
	"tfsec", "terrascan", "infracost",
	"spacelift", "atlantis", "teller",
	"doppler",
}

var next51SeededExemptBodies = map[string]bool{
	"ai-provider": true, "all": true, "all-ports": true,
	"always": true, "annihilating": true, "aristocracy": true,
	"audit": true, "autocracy": true, "basin": true,
	"bureaucracy": true, "cap": true, "checks": true,
	"cistern": true, "citizens": true, "clandestine": true,
	"commuters": true, "count": true, "custom-host": true,
	"democracy": true, "demolishing": true, "depot": true,
	"devastating": true, "disable-progress-bar": true, "dozing": true,
	"drowsy": true, "dwellers": true, "dynasty": true,
	"eruption": true, "ever": true, "everything": true,
	"executor": true, "exterminating": true, "faceless": true,
	"file": true, "file-dest": true, "furtive": true,
	"gazetteer": true, "hunt": true, "inflow": true,
	"inhabitants": true, "interface": true, "keystore": true,
	"lagoon": true, "landslide": true, "limit": true,
	"marauding": true, "meritocracy": true, "migrants": true,
	"mode": true, "nameless": true, "natives": true,
	"never": true, "nodding": true, "obliterating": true,
	"occupants": true, "oligarchy": true, "outflow": true,
	"own-account": true, "payloads": true, "pillaging": true,
	"plundering": true, "plutocracy": true, "pond": true,
	"probe": true, "ransacking": true, "rapids": true,
	"ravaging": true, "refugees": true, "regime": true,
	"reservoir": true, "residents": true, "rollcall": true,
	"roused": true, "routing": true, "scan": true,
	"secretive": true, "settlers": true, "size": true,
	"skip-dom": true, "sleepy": true, "slumbering": true,
	"storehouse": true, "streamflow": true, "surreptitious": true,
	"sweep": true, "template-dir": true, "theocracy": true,
	"tourists": true, "travelers": true, "treasury": true,
	"trough": true, "truststore": true, "underground": true,
	"warehouse": true, "waterfall": true, "wildfire": true,
	"yawning": true, "yearbook": true,
}

var (
	next51GluedLongRe = regexp.MustCompile(
		`^--(dynasty|regime|theocracy|oligarchy|aristocracy|plutocracy|autocracy|democracy)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next51SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(stomp|sips|rtmp|webrtc|quic|webtransport|masque):([^/\\].*)?$`)
	next51TabSchemeRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]*\t://(.*)$`)
)

func next51BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next51AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next51MultiplierBodies)
}

func next51HostValueBody(body string) bool {
	for _, suf := range next51HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next51KnownTrapBody(body string, countContext, multContext bool) bool {
	if next51BodyTrap(body, multContext) ||
		next51HostValueBody(body) {
		return true
	}
	return next50KnownTrapBody(body, countContext,
		multContext)
}

func next51AbbrevTrap(tok, body string, multContext bool) bool {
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
		next51SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next51MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"dynasty", "regime",
				"theocracy", "oligarchy",
				"aristocracy", "plutocracy",
				"autocracy", "democracy",
				"bureaucracy", "meritocracy",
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
			!next51SeededExemptBodies[tail] {
			for _, suf := range next51HostValueSuffixes {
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
		next51AlwaysBodies, next50AlwaysBodies, next49AlwaysBodies, next48AlwaysBodies, next47AlwaysBodies,
		next46AlwaysBodies, next45AlwaysBodies,
		next44AlwaysBodies, next43AlwaysBodies,
		next42AlwaysBodies, next41AlwaysBodies,
		next40AlwaysBodies, next39AlwaysBodies,
		next38AlwaysBodies, next37AlwaysBodies,
		next36AlwaysBodies, next35AlwaysBodies,
	}
	if multContext {
		lists = append(lists, next51MultiplierBodies)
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

func next51SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next51KnownTrapBody(body, countContext,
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
	if trimmed := strings.TrimRight(rest, ",;!?~^"); trimmed != rest {
		body := strings.ReplaceAll(
			strings.ToLower(trimmed), "_", "-")
		if known(body) {
			return true
		}
	}
	body := strings.ReplaceAll(
		strings.ToLower(rest), "_", "-")
	for _, pre := range []string{
		"intra-", "inter-", "trans-",
		"supra-", "infra-",
	} {
		if strings.HasPrefix(body, pre) &&
			known(body[len(pre):]) {
			return true
		}
	}
	for _, suf := range []string{
		"-lot", "-quarter", "-sphere",
		"-circle", "-ring",
	} {
		if strings.HasSuffix(body, suf) &&
			known(body[:len(body)-len(suf)]) {
			return true
		}
	}
	if rest != strings.ToLower(rest) &&
		next31ExactIn(body, next51AlwaysBodies) {
		return true
	}
	if strings.Contains(rest, "_") &&
		next31ExactIn(body, next51AlwaysBodies) {
		return true
	}
	return false
}

func next51EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_DYNASTY", "_REGIME",
			"_THEOCRACY", "_OLIGARCHY",
			"_ARISTOCRACY", "_PLUTOCRACY",
			"_AUTOCRACY", "_DEMOCRACY",
			"_BUREAUCRACY", "_MERITOCRACY",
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

func next51HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"dynasty", "regime",
		"theocracy", "oligarchy", "aristocracy",
		"plutocracy", "autocracy", "democracy",
		"bureaucracy", "meritocracy",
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

// next51URLShapeRest: URL normalization round-14 shape
// pehchano, host hissa lautao (value-aware caller).
func next51URLShapeRest(tok string) (string, bool) {
	for _, pre := range []string{
		"\u29fc\u29fc", "\u29fd\u29fd",
		"\u29fc", "\u29fd", "\u29fe",
		"\u29ff", "\u2af0", "\u2af1",
	} {
		if strings.HasPrefix(tok, pre) {
			return tok[len(pre):], true
		}
	}
	if next51SchemeNoSlashRe.MatchString(tok) {
		if j := strings.Index(tok, ":"); j >= 0 {
			return tok[j+1:], true
		}
	}
	return "", false
}

func next51URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		rest, shape := next51URLShapeRest(tok)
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

func next51HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
			case '\u2066', '\u2067', '\u2068',
				'\u2069', '\ufffb', '\ufffc':
				return -1
			case '\u04e9', '\u24de':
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

// argvNext51Trap is the combined NEXT51 guard for the
// three derivation/rewrite choke points.
func argvNext51Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next51WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next51EnvTrap(argv, reserved) {
		return true
	}
	if next51URLHostTrap(argv, reserved) {
		return true
	}
	if next51HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next51SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next51GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next51KnownTrapBody(body, countContext,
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
			if next51BodyTrap(body, multContext) ||
				next51HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next51BodyTrap(body, multContext) ||
					next51HostValueBody(body) {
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
		if next51SeededExemptBodies[body] &&
			!next31ExactIn(body, next51AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next51MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next51HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next51AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next51MultiplierBodies) {
			return true
		}
		if next51HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next51HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next51BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next51BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next51AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext51Trap: stdin round-16 roop (value-aware,
// wahi host stdin honest). Sirf BudgetFromArgv par.
func stdinNext51Trap(argv []string, stdin string) bool {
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
		rest, shape := next51URLShapeRest(trim)
		if !shape {
			if m := next51TabSchemeRe.FindStringSubmatch(trim); m != nil {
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
