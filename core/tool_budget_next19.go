package core

// NEXT19 lease lane (26 Dec 2026): honest bounded cover 0
// -- lease-uncovered 40 waisa hi. Naya trap parivar band
// hua: value-parser aur argv-boundary shape.
//
// Probe is lane me (temp test, copy par, phir hataya):
// 399 shape me 264 derive (233 rate=1), round-2 me 69 me
// 52 derive. Distinct fake-derive parivar:
//
//  1. Invalid pin value ignore hoti thi: nuclei -rl 1 ke
//     baad -rl 0 / -5 / NaN / Inf / 1e2 / 100.0 / 0x64 /
//     1_00 / 1,000 / 100-200 / 100ms / overflow / empty /
//     quoted / missing / next-flag -- sab rate=1 derive
//     karte the, kyunki parseRateFlagValue fail hone par
//     occurrence chup-chaap gir jaati thi aur max hisaab
//     pehli pin par rukta tha. Tool parser last-wins hai
//     (NEXT16B lab) aur 0 kai tool par unlimited hai,
//     0x/underscore pflag/Python int leta hai -- bound
//     unproven tha. Waisa hi --threads 0/-5/NaN/1e2/50.0/
//     0x32/1_00/comma/range/overflow/empty/quoted/missing
//     parallelism hisaab se bahar tha (par=1 fake), aur
//     gobuster -t 0/-t-5/-t1e2 attached bhi.
//  2. Pacing NaN/Inf: ParseFloat NaN par f<=0 false hai,
//     isliye --sleep NaN / sqlmap --delay=NaN / whatweb
//     --wait NaN rate=1 derive karte the; Inf aur
//     seconds-overflow (1e308*1000) bhi. Seconds-tool par
//     ms suffix strip hoke *1000 hota tha (sqlmap
//     --delay=10ms rate=1, duration-parser hota to 10ms
//     asal delay thi). Hex-float 0x1p10 aur 1_000 bhi
//     derivation padhti thi, tool parser per-tool hai.
//  3. Synonym pacing/parallelism flag pin ke saath ignore
//     hota tha: --interval/--rps/--qps/--requests-per-
//     second/--request-delay/--min-delay/--wait-time/
//     --cooldown/--backoff/--concurrent-requests/
//     --parallel/--jobs/--max-concurrent aadi 24 naam,
//     case/underscore/single-dash/abbreviation roop samet
//     (--INTERVAL, -interval, --interva, --cool-down).
//     NEXT15/18 me synonym generic trap nahi tha, named
//     tha -- ye lane use band karti hai. Keemat named:
//     benign synonym-naam flag lease kho dega, flow named
//     lease-uncovered rahega (allowlist keemat jaisi).
//     Exact proven seeded naam exempt hain: --delay/
//     --throttle/--rate/--concurrency/-Pause (next18 exact
//     read), wafme0w --max-requests (seeded cap, pipelines
//     proof), whatweb --wait. clairvoyance
//     --concurrent-requests seeded hai lekin flow pehle
//     se lease-uncovered hai, census nahi badalta.
//  4. Config-file/env influence: -config/--config/
//     --config-file/-cfg/--options-file/--flagfile/
//     --env-file/@argfile pin ke saath derive hota tha --
//     config content derivation ko dikhta nahi, woh rate/
//     threads override kar sakta hai, argv-only bound
//     jhootha tha. zaproxy -config exempt hai (lease5
//     derivation keys khud padhti hai, widening refuse
//     karti hai). Env-assignment prefix me pacing-naam
//     (RATE_LIMIT=100 nuclei -rl 1, env THREADS=50 ...)
//     bhi trap hai; benign FOO=1 / HTTPS_PROXY= derive
//     hota hai. -c/-D/--set/--define generic trap nahi
//     (dnsrecon -D dictionary covered shape hai) --
//     named baki.
//  5. Wrapper bypass: exec -a x / setsid -w / flock -n /
//     proxychains4 -q / systemd-run --scope / unshare -n /
//     bwrap --bind / script -c / powershell -c / pwsh
//     -Command / py -3 ke peeche cewl/jwt_tool invented
//     --delay se derive hota tha (unknown wrapper ka pehla
//     option non-wrapper scan band kar deta tha).
//     jwt_tool.py3 script-extension bhi normalize nahi
//     hota tha.
//
// Fix fail-closed, teen hisse (BudgetFromArgv +
// pacingRateFromArgv + RewriteArgvRate teeno jagah):
// invalid pin occurrence refuse, synonym/config/env-naam
// trap refuse, wrapper list + -c string scan badha.
// `--` ke baad ke token positional hain: invalid-value
// guard wahan nahi lagta (NEXT16B parser-sach, positive
// control pin hai); synonym/config widening refusal
// full-scan hai (NEXT16B asymmetry waisi hi).
// No-rate tool par invented rate/pacing flag ka invalid
// value few-shot lease nahi rokta (NEXT15 precedent:
// lease asal shape se aata hai), lekin synonym/config
// trap wahan bhi lagta hai (testssl --parallel precedent
// lease2 refusal list me pehle se hai).
//
// Census-safe: seeded pin value canonical hain (pipelines
// extraction is lane me: -rl 5, --rate-limit 5/s, --delay
// 0.2/400ms, -delay 1s, --threads 1 aadi), synonym/config
// token seeded argv me sirf zaproxy -config (exempt) aur
// clairvoyance --concurrent-requests (pehle se uncovered)
// hai -- discovery census test dobara PASS proof hai.
// Gate/approve/manual/scope untouched, unlock 0.

import (
	"math"
	"regexp"
	"strconv"
	"strings"
)

var (
	next19RateValueRe   = regexp.MustCompile(`^\+?[0-9]+(/s|/m)?$`)
	next19PosIntRe      = regexp.MustCompile(`^\+?[0-9]+$`)
	next19PacingValueRe = regexp.MustCompile(
		`^\+?([0-9]+(\.[0-9]*)?|\.[0-9]+)([eE][+-]?[0-9]+)?(ms)?$`)
	next19DurationValueRe = regexp.MustCompile(
		`^\+?([0-9]+(\.[0-9]*)?|\.[0-9]+)(ms|s|m)$`)
	next19AssignRe = regexp.MustCompile(`^([A-Za-z_][A-Za-z0-9_]*)=`)
)

// next19SynonymBodies are flag bodies whose plain meaning
// is rate/pacing/parallelism but which derivation does
// not read. Exact/flat (separator-removed) match ya
// proper-prefix abbreviation (body >= 4 akshar, argparse
// shape) trap hai.
var next19SynonymBodies = []string{
	"interval", "rps", "qps", "per-second",
	"requests-per-second", "max-requests-per-second",
	"request-delay", "delay-between", "sleep-between",
	"pause-between", "min-delay", "wait-time",
	"cooldown", "backoff", "throttle-ms",
	"rate-per-second", "req-per-sec", "max-rps",
	"concurrent-requests", "parallel", "jobs",
	"pool-size", "max-concurrent", "concurrency-limit",
}

// next19SynonymExempt are exact spellings derivation
// reads or seeded proven caps, never a synonym trap.
var next19SynonymExempt = map[string]bool{
	"--max-requests": true, // wafme0w seeded cap
}

func next19CleanRateValue(v string) bool {
	if !next19RateValueRe.MatchString(v) {
		return false
	}
	_, ok := parseRateFlagValue(v)
	return ok
}

func next19CleanPosInt(v string) bool {
	if !next19PosIntRe.MatchString(v) {
		return false
	}
	n, err := strconv.Atoi(v)
	return err == nil && n > 0
}

// next19CleanPacingValue reports whether a pacing flag
// value is canonical finite positive in the unit the
// derivation claims for that tool/flag.
func next19CleanPacingValue(tool, name, v string) bool {
	if laneLPacingDuration[tool][name] {
		if !next19DurationValueRe.MatchString(v) {
			return false
		}
	} else {
		if !next19PacingValueRe.MatchString(v) {
			return false
		}
		// Seconds-tool par ms suffix unit jhooth hai:
		// strip karke *1000 hota tha.
		if strings.HasSuffix(v, "ms") &&
			(laneLPacingSeconds[tool][name] ||
				(name == "--delay" || name == "-delay") &&
					delaySecondsTools[tool] ||
				name == "-Pause") {
			return false
		}
	}
	ms, ok := pacingDelayMs(tool, name, v)
	return ok && !math.IsNaN(ms) && !math.IsInf(ms, 0)
}

// next19ShortNonParExempt: short flag jiska matlab
// proven parallelism NAHI hai, pacing context me bhi
// invalid-par guard nahi lagega. secretz -t org hai
// (pipelines verification: -t <organization>, -c
// workers, -delay ms; laneL hostFlags me bhi -t hai) --
// census flow secretz.f1 -t lab.example.test -c 3
// -delay 900 isi par khada hai.
var next19ShortNonParExempt = map[string]map[string]bool{
	"secretz": {"-t": true},
}

var next19LongParNames = map[string]bool{
	"--threads": true, "-threads": true,
	"--worker": true, "-worker": true,
	"--workers": true, "-workers": true,
	"--concurrency": true, "-concurrency": true,
	"--max-threads": true, "-max-threads": true,
}

// argvInvalidPinValue reports whether argv carries a
// rate/pacing/parallelism pin occurrence whose value
// derivation cannot honestly read (zero/negative/NaN/
// Inf/scientific-rate/float/hex/underscore/comma/range/
// unit-other/overflow/empty/quoted/missing/next-flag).
// Aisi occurrence ignore karke pehli pin par rukna
// under-reserve jhootha lease tha. `--` ke baad ke
// token positional hain, guard wahan nahi lagta.
func argvInvalidPinValue(argv []string) bool {
	tool := ""
	if len(argv) > 0 {
		tool = ToolNameFromArgv0(argv[0])
	}
	noRate := argvHasNoRateOrPacingTool(argv)
	// Short -t/-c guard sirf pacing context me: dnsrecon
	// -t crt jaisa asal matlab wala shape census me hai,
	// woh parallelism pin hai hi nahi.
	hasPacing := false
	for _, a := range argv {
		if a == "--" {
			break
		}
		name := a
		if eq := strings.Index(a, "="); eq > 0 &&
			strings.HasPrefix(a, "-") {
			name = a[:eq]
		}
		if isPacingFlag(tool, name) {
			hasPacing = true
		}
		if _, _, ok := attachedPacingFlag(tool, name); ok {
			hasPacing = true
		}
	}
	for i, a := range argv {
		if a == "--" {
			break
		}
		name, val, hasVal := a, "", false
		if eq := strings.Index(a, "="); eq > 0 &&
			strings.HasPrefix(a, "-") {
			name, val, hasVal = a[:eq], a[eq+1:], true
		}
		value := func() (string, bool) {
			if hasVal {
				return val, true
			}
			if i+1 < len(argv) {
				return argv[i+1], true
			}
			return "", false
		}
		switch {
		case rateFlagNames[name]:
			if noRate {
				continue
			}
			v, ok := value()
			if !ok || !next19CleanRateValue(v) {
				return true
			}
		case isPacingFlag(tool, name):
			v, ok := value()
			if !ok || !next19CleanPacingValue(tool, name, v) {
				return true
			}
		case next19LongParNames[name]:
			v, ok := value()
			if !ok || !next19CleanPosInt(v) {
				return true
			}
		case name == "-t" || name == "-c" ||
			name == "-W" || name == "-x" || name == "-j":
			if next19ShortNonParExempt[tool][name] {
				continue
			}
			if !laneLParFlags[tool][name] && !hasPacing {
				continue
			}
			if name == "-W" && laneLPacingSeconds[tool][name] {
				continue // hydra -W pacing hai, upar check hua
			}
			if !laneLParFlags[tool][name] &&
				name != "-t" && name != "-c" {
				continue
			}
			v, ok := value()
			if !ok || !next19CleanPosInt(v) {
				return true
			}
		default:
			// Attached pacing (-dNaN/-d0/-d-5 xsstrike):
			// attachedPacingFlag ParseFloat NaN bhi
			// leta tha.
			if an, av, ok := attachedPacingFlag(tool, name); ok {
				if !next19CleanPacingValue(tool, an, av) {
					return true
				}
				continue
			}
			// Attached parallelism tail digit/sign/dot
			// se shuru ho lekin clean positive int na
			// ho (-t0/-t-5/-t1e2/-c0): proven tool ya
			// pacing context me refuse. -t<url> jaisa
			// letter tail yahan nahi aata (covered
			// shape guard alag hai).
			if len(name) > 2 && name[0] == '-' &&
				name[1] != '-' && !hasVal {
				short := name[:2]
				tail := name[2:]
				if (short == "-t" || short == "-c" ||
					short == "-W" || short == "-x" ||
					short == "-j") &&
					(laneLParFlags[tool][short] || hasPacing) &&
					(tail[0] >= '0' && tail[0] <= '9' ||
						tail[0] == '+' || tail[0] == '-' ||
						tail[0] == '.') &&
					!next19CleanPosInt(tail) {
					return true
				}
			}
		}
	}
	return false
}

// argvSynonymConfigTrap reports whether argv carries a
// synonym pacing/parallelism flag, a config-file flag,
// an @argfile token, or a pacing-named env assignment
// in prefix position -- derivation argv pin padhti hai,
// ye shape bound ko argv se bahar le jaate hain.
// Widening refusal full-scan hai (NEXT16B asymmetry).
func argvSynonymConfigTrap(argv []string) bool {
	tool := ""
	if len(argv) > 0 {
		tool = ToolNameFromArgv0(argv[0])
	}
	// Env-assignment prefix: assignment/wrapper token
	// tak scan, asal tool token par ruk jao. zaproxy
	// -config value (scanner.threadPerHost=1) prefix
	// me hai hi nahi, trap nahi banta.
	for i, tok := range argv {
		if m := next19AssignRe.FindStringSubmatch(tok); m != nil {
			upper := strings.ToUpper(m[1])
			for _, kw := range []string{
				"RATE", "THREAD", "DELAY", "SLEEP",
				"THROTTLE", "CONCURRENT", "RPS", "QPS",
				"INTERVAL", "PARALLEL", "WORKER",
			} {
				if strings.Contains(upper, kw) {
					return true
				}
			}
			continue
		}
		if i == 0 && argvWrapperNames[normalizeNoRateToolName(tok)] {
			continue
		}
		if i > 0 && argvWrapperNames[normalizeNoRateToolName(argv[0])] &&
			(strings.HasPrefix(tok, "-") ||
				argvWrapperNames[normalizeNoRateToolName(tok)]) {
			continue
		}
		break
	}
	for _, tok := range argv {
		// @argfile (argparse fromfile): @/path ya
		// @name.txt shape. dig @8.8.8.8 resolver
		// token is shape me nahi aata.
		if strings.HasPrefix(tok, "@") && len(tok) > 1 &&
			(strings.Contains(tok, "/") ||
				strings.HasSuffix(tok, ".txt") ||
				strings.HasSuffix(tok, ".args") ||
				strings.HasSuffix(tok, ".cfg") ||
				strings.HasSuffix(tok, ".ini") ||
				strings.HasSuffix(tok, ".yaml") ||
				strings.HasSuffix(tok, ".yml") ||
				strings.HasSuffix(tok, ".json")) {
			return true
		}
		name := tok
		if eq := strings.Index(tok, "="); eq > 0 &&
			strings.HasPrefix(tok, "-") {
			name = tok[:eq]
		}
		if !strings.HasPrefix(name, "-") || name == "-" ||
			name == "--" || strings.HasPrefix(name, "---") {
			continue
		}
		if next18ExactRead[name] || next19SynonymExempt[name] {
			continue
		}
		if name == "--wait" && tool == "whatweb" {
			continue
		}
		if name == "-config" && tool == "zaproxy" {
			// lease5 derivation -config keys khud
			// padhti hai; --config zaproxy par bhi
			// trap hai (proven shape -config hai).
			continue
		}
		body := strings.ReplaceAll(
			strings.ToLower(strings.TrimLeft(name, "-")),
			"_", "-")
		if body == "config" || body == "configuration" ||
			strings.HasPrefix(body, "config-") ||
			body == "cfg" || body == "options-file" ||
			body == "flagfile" || body == "env-file" {
			return true
		}
		flat := strings.ReplaceAll(body, "-", "")
		for _, syn := range next19SynonymBodies {
			synFlat := strings.ReplaceAll(syn, "-", "")
			if body == syn || flat == synFlat {
				return true
			}
			if len(body) >= 4 && strings.HasPrefix(syn, body) {
				return true
			}
			if len(flat) >= 4 &&
				strings.HasPrefix(synFlat, flat) {
				return true
			}
		}
	}
	return false
}

// argvNext19Trap is the combined NEXT19 guard for the
// three derivation/rewrite choke points.
func argvNext19Trap(argv []string) bool {
	return argvInvalidPinValue(argv) ||
		argvSynonymConfigTrap(argv)
}
