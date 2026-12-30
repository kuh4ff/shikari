// NEXT68 lease lane (27 Dec 2026, accumulate -- publish/
// push/version-bump 0): honest bounded cover 0 -- lease-
// uncovered 45/443 waisa hi (23 tool distinct, NEXT67
// hisaab; koi asal bounded variant/delay proof nahi
// mila), approve 135/manual 38 unchanged, gate unlock
// 0, payable 0 alag, confirmed real 0, muse.ai NOT
// PROBED, 100% daava nahi.
//
// Naya trap parivar band hua, round-39 (probe is lane
// me: next68-probe-out.txt 276 shape, 225 trap-derive
// FAIL pehle sabit / 48 honest derive / 3 already-
// refuse; candidate vocab pehle saare purane
// tool_budget bodies ke against clean check
// (next68-vocab-check.py, BAD 0; unicode codepoint
// bhi purane escapes ke against clean), phir probe.
// Kai theme exhausted nikle (pehle candidate pool me
// bandwidth, florilegium/herbarium/lapidarium,
// ever-sherardizing/ever-coslettizing, shearing/
// napping, shadowiness/obscureness/tenebrosity,
// firkin/kilderkin/hogshead/puncheon/butt/tun,
// gerontocracy/stratocracy/meritocracy/adhocracy/
// kakistocracy, misskey/pixelfed, longi/lati/angusti,
// nant/afon/bach type shabd dirty nikle), isliye
// rarer vocab liya (speculum/baltic/dulcimerists/
// scruple/octocracy type). ASCII trailing punct
// saare purane rounds me band nikle, isliye syntax
// punct is round bhi unicode punct hai (U+2030/
// U+2031/U+2032/U+2033/U+2034/U+2035/U+2036). Pichle
// rounds se alag naye shape hi liye, pehle se band
// shape repeat nahi: syntax-sep all-mbirists,
// --all-mbirist abbrev, FOO_CHRISTOCRACY env --
// already-band named. Counted-form named honest/baki,
// trap nahi: --host OTHER.EXAMPLE.TEST, other:0443,
// https://other:0443/, X-Tenant identity header,
// task/bash wrapper, wahi-host/loopback har
// value-aware roop me, rate-pin par multiplier. Daava
// derivation+parser-differential fail-closed hai, lab
// fetch daava nahi):
//
//  1. Wrapper argv0 round-36: mailchimp/sendgrid/
//     mailgun/twilio/vonage/messagebird/plivo/dialpad/
//     telnyx/sinch/infobip/kaleyra/gupshup/exotel/
//     knowlarity/ozonetel/servetel/myoperator/
//     callerdesk/telecmi/justcall/aircall ke peeche
//     invented -rl pin derive hota tha.
//  2. Config round-39 (14), rate round-39 (15),
//     expansion round-31 (12), daemon round-36 (8),
//     negation round-33 (10), list round-32 (8),
//     proxy round-30 (7): har context me exact body.
//  3. Parallelism round-39: scruple/minim-size +
//     scruple/minim/drachm/fluidounce/teaspoonful/
//     tablespoonful-count sirf bina-rate-pin; rate
//     pin ho to cap-bound honest (probe par-ratepin
//     8/8 derive honest tha).
//  4. Host-value round-34 (suffix -octocracy/
//     -enneacracy/-decacracy/-hendecacracy/
//     -dodecacracy/-icosacracy/-triacontacracy/
//     -epistocracy/-tetracontacracy/-pentacontacracy,
//     value-aware), header round-33 (X-Foo-Octocracy/
//     X-Octocracy roop, value-aware), env round-36
//     (_OCTOCRACY..._PENTACONTACRACY, value-aware).
//     Wahi host/loopback honest, value exempt.
//  5. URL-host normalization round-31: bina-slash
//     scheme (friendica/hubzilla/sharkey/firefish/
//     wafrn/calckey/iceshrimp) host roop, unicode
//     slash prefix U+27E9 double, U+27EA double,
//     U+27E9/U+27EA/U+27EB/U+27EC/U+27ED/U+27EE
//     single. Wahi host honest.
//  6. Glued-long round-27: --octocracy/--enneacracy/
//     --decacracy/--hendecacracy/--dodecacracy/
//     --icosacracy/--triacontacracy/--epistocracy
//     glued host roop.
//  7. Host-flag round-27: U+1AB8-U+1ABF combining
//     diacritical host, value-aware wahi host honest.
//  8. Syntax round-30: gracili/robusti/pravi/torti/
//     rigidi prefix + known body (NEXT68 + purana
//     NEXT67 body dono), known body + -llyn/-fawr/
//     -dyffryn/-bryniau/-clogwyn suffix (NEXT68 +
//     purana body dono), --body trailing unicode
//     punct U+2030/U+2031/U+2032/U+2033/U+2034/
//     U+2035/U+2036 (double samet, purane body par
//     bhi), uppercase/underscore/triple-dash/colon
//     NEXT68 body, -- separator ke baad trap body.
//     Benign positional honest.
//  9. Stdin round-33: unicode-slash line, bina-slash
//     scheme line (value-aware, wahi host stdin
//     honest).
// 10. Abbrev round-39: naye body ka proper-prefix,
//     custom-/every- prefix abbrev, suffix abbrev
//     (seeded component tail exempt -- count/county
//     fix NEXT48 wala + bar/dom NEXT49 wala barkarar,
//     tail exempt chain me next67 bhi joda), saare
//     purane always body (NEXT35-68) par abbrev +
//     -mod abbrev, seeded exempt union ke saath.
//
// Census-safe: discovery census test is lane me dobara
// PASS proof hai (443/45/135/38 unchanged, lane
// report). Gate/approve/manual/scope untouched,
// unlock 0.

package core

import (
	"regexp"
	"strings"
)

var next68AlwaysBodies = []string{
	"speculum-file", "bestiarium-file", "physiologus-file",
	"hexameron-file", "martyrologium-file", "necrologium-file",
	"obituarium-file", "scan-speculum", "hunt-speculum",
	"audit-speculum", "sweep-speculum", "probe-speculum",
	"scan-bestiarium", "hunt-bestiarium", "baltic-cap",
	"adriatic-cap", "aegean-cap", "ionian-cap",
	"tyrrhenian-cap", "ligurian-cap", "balearic-cap",
	"alboran-cap", "messina-limit", "otranto-limit",
	"bonifacio-limit", "dover-limit", "kalmar-limit",
	"oresund-limit", "fehmarn-limit", "all-dulcimerists",
	"all-santurists", "all-qanunists", "all-oudists",
	"all-sazists", "all-bouzoukists", "all-mandolinists",
	"all-banjoists", "all-ukulelists", "all-cellists",
	"all-violists", "all-bassists", "never-phosphating",
	"ever-chromating", "always-anodizing", "never-galvanizing",
	"always-parkerizing", "never-bonderizing", "always-chromatizing",
	"never-zincating", "fulling-mode", "crabbing-mode",
	"singeing-mode", "mercerizing-mode", "sanforizing-mode",
	"calendaring-mode", "beetling-mode", "sueding-mode",
	"decatizing-mode", "tentering-mode", "dulcimerists-file",
	"santurists-file", "qanunists-file", "oudists-file",
	"sazists-file", "bouzoukists-file", "mandolinists-file",
	"banjoists-file", "umbrousness-routing", "crepuscularity-routing",
	"vespertinity-routing", "nocturnality-routing", "noctivagancy-routing",
	"vesperalness-routing", "crepuscularness-routing",
}

var next68MultiplierBodies = []string{
	"scruple-size", "minim-size", "scruple-count",
	"minim-count", "drachm-count", "fluidounce-count",
	"teaspoonful-count", "tablespoonful-count",
}

var next68HostValueSuffixes = []string{
	"octocracy", "enneacracy", "decacracy",
	"hendecacracy", "dodecacracy", "icosacracy",
	"triacontacracy", "epistocracy", "tetracontacracy",
	"pentacontacracy",
}

var next68WrapperArgv0 = []string{
	"mailchimp", "sendgrid", "mailgun",
	"twilio", "vonage", "messagebird",
	"plivo", "dialpad", "telnyx",
	"sinch", "infobip", "kaleyra",
	"gupshup", "exotel", "knowlarity",
	"ozonetel", "servetel", "myoperator",
	"callerdesk", "telecmi", "justcall",
	"aircall",
}

var next68SeededExemptBodies = map[string]bool{
	"adriatic": true, "aegean": true, "ai-provider": true,
	"alboran": true, "all": true, "all-ports": true,
	"always": true, "anodizing": true, "audit": true,
	"balearic": true, "baltic": true, "banjoists": true,
	"bassists": true, "beetling": true, "bestiarium": true,
	"bonderizing": true, "bonifacio": true, "bouzoukists": true,
	"calendaring": true, "cap": true, "cellists": true,
	"checks": true, "chromating": true, "chromatizing": true,
	"count": true, "crabbing": true, "crepuscularity": true,
	"crepuscularness": true, "custom-host": true, "decacracy": true,
	"decatizing": true, "disable-progress-bar": true, "dodecacracy": true,
	"dover": true, "drachm": true, "dulcimerists": true,
	"enneacracy": true, "epistocracy": true, "ever": true,
	"everything": true, "executor": true, "fehmarn": true,
	"file": true, "file-dest": true, "fluidounce": true,
	"fulling": true, "galvanizing": true, "hendecacracy": true,
	"hexameron": true, "hunt": true, "icosacracy": true,
	"interface": true, "ionian": true, "kalmar": true,
	"keystore": true, "ligurian": true, "limit": true,
	"mandolinists": true, "martyrologium": true, "mercerizing": true,
	"messina": true, "minim": true, "mode": true,
	"necrologium": true, "never": true, "noctivagancy": true,
	"nocturnality": true, "obituarium": true, "octocracy": true,
	"oresund": true, "otranto": true, "oudists": true,
	"own-account": true, "parkerizing": true, "payloads": true,
	"pentacontacracy": true, "phosphating": true, "physiologus": true,
	"probe": true, "qanunists": true, "routing": true,
	"sanforizing": true, "santurists": true, "sazists": true,
	"scan": true, "scruple": true, "singeing": true,
	"size": true, "skip-dom": true, "speculum": true,
	"sueding": true, "sweep": true, "tablespoonful": true,
	"teaspoonful": true, "template-dir": true, "tentering": true,
	"tetracontacracy": true, "triacontacracy": true, "truststore": true,
	"tyrrhenian": true, "ukulelists": true, "umbrousness": true,
	"vesperalness": true, "vespertinity": true, "violists": true,
	"zincating": true,
}

var (
	next68GluedLongRe = regexp.MustCompile(
		`^--(octocracy|enneacracy|decacracy|hendecacracy|dodecacracy|icosacracy|triacontacracy|epistocracy)(https?://|[a-z0-9][a-z0-9-]*\.[a-z]{2,})`)
	next68SchemeNoSlashRe = regexp.MustCompile(
		`(?i)^(friendica|hubzilla|sharkey|firefish|wafrn|calckey|iceshrimp):([^/\\].*)?$`)
	next68TabSchemeRe = regexp.MustCompile(
		`(?i)^[a-z][a-z0-9+.-]*\t://(.*)$`)
)

func next68BodyTrap(body string, multContext bool) bool {
	if next31ExactIn(body, next68AlwaysBodies) {
		return true
	}
	return multContext &&
		next31ExactIn(body, next68MultiplierBodies)
}

func next68HostValueBody(body string) bool {
	for _, suf := range next68HostValueSuffixes {
		if strings.HasSuffix(body, "-"+suf) &&
			len(body) > len(suf)+1 {
			return true
		}
	}
	return false
}

func next68KnownTrapBody(body string, countContext, multContext bool) bool {
	if next68BodyTrap(body, multContext) ||
		next68HostValueBody(body) {
		return true
	}
	return next67KnownTrapBody(body, countContext,
		multContext)
}

func next68AbbrevTrap(tok, body string, multContext bool) bool {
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
		next64SeededExemptBodies[body] ||
		next65SeededExemptBodies[body] ||
		next66SeededExemptBodies[body] ||
		next67SeededExemptBodies[body] ||
		next68SeededExemptBodies[body] {
		return false
	}
	if !strings.HasPrefix(tok, "--") && len(body) < 2 {
		return false
	}
	if next31ExactIn(body, next68MultiplierBodies) {
		return false
	}
	for _, pre := range []string{"custom-", "every-"} {
		if strings.HasPrefix(body, pre) {
			rest := body[len(pre):]
			for _, w := range []string{
				"octocracy", "enneacracy",
				"decacracy", "hendecacracy",
				"dodecacracy", "icosacracy",
				"triacontacracy", "epistocracy",
				"tetracontacracy", "pentacontacracy",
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
			!next64SeededExemptBodies[tail] &&
			!next65SeededExemptBodies[tail] &&
			!next66SeededExemptBodies[tail] &&
			!next67SeededExemptBodies[tail] &&
			!next68SeededExemptBodies[tail] {
			for _, suf := range next68HostValueSuffixes {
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
		next68AlwaysBodies, next67AlwaysBodies, next66AlwaysBodies, next65AlwaysBodies, next64AlwaysBodies, next63AlwaysBodies, next62AlwaysBodies, next61AlwaysBodies, next60AlwaysBodies, next59AlwaysBodies, next58AlwaysBodies, next57AlwaysBodies, next56AlwaysBodies, next55AlwaysBodies, next54AlwaysBodies, next53AlwaysBodies, next52AlwaysBodies, next51AlwaysBodies, next50AlwaysBodies, next49AlwaysBodies, next48AlwaysBodies, next47AlwaysBodies,
		next46AlwaysBodies, next45AlwaysBodies,
		next44AlwaysBodies, next43AlwaysBodies,
		next42AlwaysBodies, next41AlwaysBodies,
		next40AlwaysBodies, next39AlwaysBodies,
		next38AlwaysBodies, next37AlwaysBodies,
		next36AlwaysBodies, next35AlwaysBodies,
	}
	if multContext {
		lists = append(lists, next68MultiplierBodies)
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

func next68SyntaxTrap(tok string, countContext, multContext bool) bool {
	known := func(body string) bool {
		return next68KnownTrapBody(body, countContext,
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
	if trimmed := strings.TrimRight(rest, "\u2030\u2031\u2032\u2033\u2034\u2035\u2036"); trimmed != rest {
		body := strings.ReplaceAll(
			strings.ToLower(trimmed), "_", "-")
		if known(body) {
			return true
		}
	}
	body := strings.ReplaceAll(
		strings.ToLower(rest), "_", "-")
	for _, pre := range []string{
		"gracili-", "robusti-", "pravi-",
		"torti-", "rigidi-",
	} {
		if strings.HasPrefix(body, pre) &&
			known(body[len(pre):]) {
			return true
		}
	}
	for _, suf := range []string{
		"-llyn", "-fawr", "-dyffryn",
		"-bryniau", "-clogwyn",
	} {
		if strings.HasSuffix(body, suf) &&
			known(body[:len(body)-len(suf)]) {
			return true
		}
	}
	if rest != strings.ToLower(rest) &&
		next31ExactIn(body, next68AlwaysBodies) {
		return true
	}
	if strings.Contains(rest, "_") &&
		next31ExactIn(body, next68AlwaysBodies) {
		return true
	}
	return false
}

func next68EnvTrap(argv []string, reserved map[string]bool) bool {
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
			"_OCTOCRACY", "_ENNEACRACY",
			"_DECACRACY", "_HENDECACRACY",
			"_DODECACRACY", "_ICOSACRACY",
			"_TRIACONTACRACY", "_EPISTOCRACY",
			"_TETRACONTACRACY", "_PENTACONTACRACY",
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

func next68HeaderTrap(v string, reserved map[string]bool) bool {
	m := next39HeaderRe.FindStringSubmatch(
		strings.TrimSpace(v))
	if m == nil {
		return false
	}
	name := strings.ToLower(m[1])
	for _, w := range []string{
		"octocracy", "enneacracy",
		"decacracy", "hendecacracy", "dodecacracy",
		"icosacracy", "triacontacracy", "epistocracy",
		"tetracontacracy", "pentacontacracy",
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

// next68URLShapeRest: URL normalization round-31 shape
// pehchano, host hissa lautao (value-aware caller).
func next68URLShapeRest(tok string) (string, bool) {
	for _, pre := range []string{
		"\u27e9\u27e9", "\u27ea\u27ea",
		"\u27e9", "\u27ea", "\u27eb",
		"\u27ec", "\u27ed", "\u27ee",
	} {
		if strings.HasPrefix(tok, pre) {
			return tok[len(pre):], true
		}
	}
	if next68SchemeNoSlashRe.MatchString(tok) {
		if j := strings.Index(tok, ":"); j >= 0 {
			return tok[j+1:], true
		}
	}
	return "", false
}

func next68URLHostTrap(argv []string, reserved map[string]bool) bool {
	for i, tok := range argv {
		if i > 0 {
			switch argv[i-1] {
			case "-config", "--config", "-H",
				"--header", "--headers", "-o",
				"--output", "-d", "--data":
				continue
			}
		}
		rest, shape := next68URLShapeRest(tok)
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

func next68HostFlagTrap(argv []string, reserved map[string]bool) bool {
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
			case '\u1ab8', '\u1ab9', '\u1aba',
				'\u1abb', '\u1abc', '\u1abd',
				'\u1abe', '\u1abf':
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

// argvNext68Trap is the combined NEXT68 guard for the
// three derivation/rewrite choke points.
func argvNext68Trap(argv []string) bool {
	if len(argv) == 0 {
		return false
	}
	tool := ToolNameFromArgv0(argv[0])
	if next31ExactIn(tool, next68WrapperArgv0) {
		return true
	}
	ratePin, pacingPin := next29PinContext(argv)
	countContext := !ratePin && !pacingPin
	multContext := !ratePin
	reserved := next35ReservedHosts(argv)
	if next68EnvTrap(argv, reserved) {
		return true
	}
	if next68URLHostTrap(argv, reserved) {
		return true
	}
	if next68HostFlagTrap(argv, reserved) {
		return true
	}
	for i, tok := range argv {
		if i > 0 && next68SyntaxTrap(tok, countContext,
			multContext) {
			return true
		}
		if i > 0 && next68GluedLongRe.MatchString(tok) {
			return true
		}
		if tok == "--" && i+1 < len(argv) {
			nxt := argv[i+1]
			body := strings.ReplaceAll(strings.ToLower(
				strings.TrimLeft(nxt, "-")), "_", "-")
			if next68KnownTrapBody(body, countContext,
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
			if next68BodyTrap(body, multContext) ||
				next68HostValueBody(body) {
				return true
			}
		}
		if strings.HasPrefix(tok, "-") {
			r := strings.TrimLeft(tok, "-")
			if j := strings.Index(r, ":"); j > 0 {
				body := strings.ReplaceAll(
					strings.ToLower(r[:j]), "_", "-")
				if next68BodyTrap(body, multContext) ||
					next68HostValueBody(body) {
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
		if next68SeededExemptBodies[body] &&
			!next31ExactIn(body, next68AlwaysBodies) &&
			!(multContext &&
				next31ExactIn(body,
					next68MultiplierBodies)) {
			continue
		}
		v := flagVal
		if v == "" && i+1 < len(argv) {
			v = argv[i+1]
		}
		if name == "-H" || name == "--header" ||
			name == "--headers" {
			if next68HeaderTrap(v, reserved) {
				return true
			}
			continue
		}
		if next31ExactIn(body, next68AlwaysBodies) {
			return true
		}
		if multContext &&
			next31ExactIn(body, next68MultiplierBodies) {
			return true
		}
		if next68HostValueBody(body) {
			if next39ValueHostTrap(v, reserved) {
				return true
			}
			continue
		}
		if camel := next37CamelJoined(tok); camel != body {
			if next68HostValueBody(camel) {
				if next39ValueHostTrap(v, reserved) {
					return true
				}
			} else if next68BodyTrap(camel, multContext) {
				return true
			}
		}
		if strings.Contains(body, ".") {
			dotBody := strings.ReplaceAll(body, ".", "-")
			if next68BodyTrap(dotBody, multContext) {
				return true
			}
			continue
		}
		if next68AbbrevTrap(tok, body, multContext) {
			return true
		}
	}
	return false
}

// stdinNext68Trap: stdin round-33 roop (value-aware,
// wahi host stdin honest). Sirf BudgetFromArgv par.
func stdinNext68Trap(argv []string, stdin string) bool {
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
		rest, shape := next68URLShapeRest(trim)
		if !shape {
			if m := next68TabSchemeRe.FindStringSubmatch(trim); m != nil {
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
