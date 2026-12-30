package core

// Gaps lane (22 Dec 2026): lease-uncovered ka ek hissa asal me
// pacing-bounded argv hai -- rate flag nahi, lekin delay/
// throttle/sleep/Pause flag tool ko cap ke andar rakhta hai,
// aur single-shot argv (curl/http/openssl/whois/dig/ncat ek
// connection) ek lease unit se zyada kabhi nahi le sakta.
// Derivation fail-closed hai: ambiguous concurrency flag
// (-t/-c jiska matlab tool ke liye proven nahi) ho to pacing
// lease derive nahi hota, flow named lease-uncovered rehta
// hai. Delay unit per-tool hai: sqlmap/ghauri/xsser seconds,
// baaki ms -- unit galat samajhna lease ko jhootha banata hai.

import (
	"math"
	"strconv"
	"strings"
)

// delaySecondsTools: --delay value seconds me hai (template
// shapes: sqlmap/ghauri --delay=0.2, xsser --delay=1).
// Lane L (25 Dec 2026): commix --delay bhi seconds hai
// (contracts_batch03 pin + Debian man); pehle ms padha jata
// tha, rate clamp 5 par over-reserve hota tha.
var delaySecondsTools = map[string]bool{
	"sqlmap": true, "ghauri": true, "xsser": true, "commix": true,
}

// laneLPacingSeconds: per-tool pacing flags jinki value
// seconds hai (VM --help / upstream proof 25 Dec 2026):
// cariddi -d (delay between pages), corsy -d (float delay,
// upstream argparse), wfuzz -s (docs: seconds between
// requests), whatweb --wait (SECONDS, VM help), gospider
// -k/--delay (seconds, upstream), hydra -W (wait between
// connections, man), interactsh-client -pi (poll interval
// seconds, VM help).
var laneLPacingSeconds = map[string]map[string]bool{
	"cariddi":           {"-d": true},
	"corsy":             {"-d": true},
	"wfuzz":             {"-s": true},
	"whatweb":           {"--wait": true},
	"gospider":          {"-k": true, "--delay": true},
	"hydra":             {"-W": true},
	"interactsh-client": {"-pi": true, "-poll-interval": true},
	// Successor Lane-2 (25 Dec 2026): XSStrike -d/--delay is
	// seconds between requests, -t threads (upstream wiki/Kali
	// help shape proof); template pins -t 1 -d 1.
	"xsstrike": {"-d": true, "--delay": true},
}

// laneLPacingMs: per-tool pacing flags jinki value ms hai
// (VM --help 25 Dec 2026): x8 -d, page-fetch -d.
var laneLPacingMs = map[string]map[string]bool{
	"x8":         {"-d": true},
	"page-fetch": {"-d": true},
}

// laneLPacingDuration: value Go duration hai (600ms, 1s):
// kr (kiterunner) --delay, tlsx -delay (upstream READMEs).
var laneLPacingDuration = map[string]map[string]bool{
	"kr":   {"--delay": true},
	"tlsx": {"-delay": true},
}

// pacingDelayMs returns the per-request delay one pacing flag
// imposes, in milliseconds. ok=false: flag pacing nahi hai ya
// value parse nahi hoti / zero hai (zero delay = koi cap nahi).
func pacingDelayMs(tool, name, val string) (float64, bool) {
	raw := strings.TrimSpace(val)
	if laneLPacingDuration[tool][name] {
		// Go duration: 600ms / 1s / 2m; bare number invalid
		for _, suf := range []struct {
			s    string
			mult float64
		}{{"ms", 1}, {"s", 1000}, {"m", 60000}} {
			if strings.HasSuffix(raw, suf.s) {
				f, err := strconv.ParseFloat(strings.TrimSuffix(raw, suf.s), 64)
				// NEXT19: NaN par f<=0 false hai --
				// finite check bina NaN/Inf delay
				// rate=1 fake lease deta tha.
				if err != nil || f <= 0 ||
					math.IsNaN(f) || math.IsInf(f, 0) {
					return 0, false
				}
				return f * suf.mult, true
			}
		}
		return 0, false
	}
	v := strings.TrimSpace(strings.TrimSuffix(raw, "ms"))
	f, err := strconv.ParseFloat(v, 64)
	if err != nil || f <= 0 ||
		math.IsNaN(f) || math.IsInf(f, 0) {
		return 0, false
	}
	// NEXT19: seconds-tool par ms suffix strip karke
	// *1000 unit jhooth tha (sqlmap --delay=10ms).
	if strings.HasSuffix(raw, "ms") &&
		(laneLPacingSeconds[tool][name] ||
			(name == "--delay" || name == "-delay") &&
				delaySecondsTools[tool] ||
			name == "-Pause") {
		return 0, false
	}
	if laneLPacingSeconds[tool][name] {
		return f * 1000, true
	}
	if laneLPacingMs[tool][name] {
		return f, true
	}
	switch name {
	case "--delay", "-delay":
		if delaySecondsTools[tool] {
			return f * 1000, true
		}
		return f, true
	case "--throttle", "-throttle", "--sleep", "-sleep":
		// NEXT18: exact single-dash roop bhi wahi ms
		// pacing hai; pehle derivation use ignore
		// karti thi, --sleep 1000 ke baad -sleep 1
		// duplicate pin se bach jata tha (Perl
		// single-dash lab proof, next18 file).
		return f, true
	case "-Pause":
		return f * 1000, true
	}
	return 0, false
}

// notPacingTools: --delay jiska matlab per-request pacing
// NAHI hai. gowitness --delay navigation-ke-baad screenshot
// delay hai (upstream flag reference, lease next2/next3
// me named trap) -- generic --delay rule use pacing padh
// kar fake lease bana deta tha agar argv me --delay aa
// jaye. Screenshot delay kabhi rate nahi.
var notPacingTools = map[string]bool{
	"gowitness": true,
}

func isPacingFlag(tool, name string) bool {
	if notPacingTools[tool] {
		return false
	}
	// NEXT14: jin tools ke paas asal delay/sleep/throttle
	// flag hai hi nahi, un par invented flag naam pacing
	// nahi hai (tool_budget_next14.go evidence).
	if toolHasNoRateOrPacingFlag(tool) {
		return false
	}
	if laneLPacingSeconds[tool][name] || laneLPacingMs[tool][name] ||
		laneLPacingDuration[tool][name] {
		return true
	}
	switch name {
	case "--delay", "-delay", "--throttle", "-throttle",
		"--sleep", "-sleep", "-Pause":
		return true
	}
	return false
}

// attachedPacingFlag splits an attached pacing token
// (-d0.01, -s1, -k1, -W1, -pi5) into flag + value, but
// only where that short flag is a proven laneL pacing
// flag for the tool. NEXT18: duplicate attached pacing
// pin spaced pin ke peeche chhup jata tha. Unproven tool
// par -d domain jaisa aam flag hai, attached roop pacing
// nahi mana jata.
func attachedPacingFlag(tool, name string) (string, string, bool) {
	for _, flag := range []string{"-pi", "-d", "-s", "-k", "-W"} {
		if !strings.HasPrefix(name, flag) ||
			len(name) <= len(flag) {
			continue
		}
		if !(laneLPacingSeconds[tool][flag] ||
			laneLPacingMs[tool][flag] ||
			laneLPacingDuration[tool][flag]) {
			continue
		}
		val := name[len(flag):]
		if _, err := strconv.ParseFloat(
			strings.TrimSuffix(val, "ms"), 64); err != nil {
			return "", "", false
		}
		return flag, val, true
	}
	return "", "", false
}

// laneLParFlags: per-tool concurrency flags jinka matlab
// proven hai (VM --help / upstream, 25 Dec 2026). Multiple
// flags ka product multiplier hai (x8 -c per-url x -W workers,
// gospider -c per-domain x -t sites, kr -x per-host x -j
// hosts). Is list ke bahar numeric -t/-c ambiguous hi rehta
// hai: derivation refused, flow named.
var laneLParFlags = map[string]map[string]bool{
	"gobuster":   {"-t": true},
	"secretz":    {"-c": true},
	"x8":         {"-c": true, "-W": true},
	"page-fetch": {"-c": true},
	"cariddi":    {"-c": true},
	"gospider":   {"-c": true, "-t": true},
	"wfuzz":      {"-t": true},
	"whatweb":    {"-t": true},
	"kr":         {"-x": true, "-j": true},
	"tlsx":       {"-c": true},
	"hydra":      {"-t": true},
	"corsy":      {"-t": true},
	"xsstrike":   {"-t": true},
}

// argvParallelism reads the concurrency multiplier pacing
// derivation needs. Long flags are unambiguous; short flags
// count only where the tool's meaning is proven
// (laneLParFlags). Any other numeric -t/-c is ambiguous:
// ok=false, derivation refused.
func argvParallelism(tool string, argv []string) (int, bool) {
	par := 1
	seen := false
	for i, a := range argv {
		if a == "--" {
			break // NEXT16B: terminator ke baad positional
		}
		name, val, hasVal := a, "", false
		if eq := strings.Index(a, "="); eq > 0 && strings.HasPrefix(a, "-") {
			name, val, hasVal = a[:eq], a[eq+1:], true
		}
		if !hasVal && i+1 < len(argv) {
			val = argv[i+1]
		}
		// NEXT18: attached numeric parallelism
		// (-t50/-c50) proven laneL tool par count
		// hota hai; unproven -t/-c attached bhi
		// ambiguous refuse hai, spaced wala hi
		// hisaab. Pehle -t50 derivation ko dikhta
		// hi nahi tha, par=1 fake lease banta tha.
		if len(name) > 2 && name[0] == '-' && name[1] != '-' &&
			!hasVal {
			// NEXT19: attached tail digit/sign/dot se
			// shuru lekin clean int nahi (-t0/-t-5/
			// -t1e2) proven/ambiguous short par refuse.
			if short := name[:2]; (short == "-t" ||
				short == "-c" || short == "-W" ||
				short == "-x" || short == "-j") &&
				(laneLParFlags[tool][short] ||
					short == "-t" || short == "-c") &&
				(name[2] >= '0' && name[2] <= '9' ||
					name[2] == '+' || name[2] == '-' ||
					name[2] == '.') &&
				!next19CleanPosInt(name[2:]) {
				return 0, false
			}
			if n, err := strconv.Atoi(name[2:]); err == nil &&
				n > 0 {
				short := name[:2]
				switch short {
				case "-t", "-c", "-W", "-x", "-j":
					if !laneLParFlags[tool][short] {
						if short == "-t" || short == "-c" {
							return 0, false
						}
						continue
					}
					if seen {
						// NEXT19: product overflow
						// saturate -- bada par rate
						// clamp 5 par hi rukta hai,
						// negative overflow fake nahi.
						if par > 1000000/n {
							par = 1000000
						} else {
							par *= n
						}
					} else {
						par = n
						seen = true
					}
					continue
				}
			}
		}
		switch name {
		case "--threads", "-threads", "--worker", "-worker",
			"--workers", "-workers",
			"--concurrency", "-concurrency",
			"--max-threads", "-max-threads":
			// NEXT18: -worker/-workers/-max-threads
			// exact single-dash (Go-style) parallelism
			// bhi gin-ta hai; pehle -worker 50 pacing
			// hisaab se bahar tha (webanalyze -worker
			// pin pehle se census me hai).
			// NEXT19: invalid long parallelism value
			// (--threads 0/NaN/1e2/0x32/empty/missing)
			// ignore hoke par=1 fake lease deta tha.
			if !hasVal && i+1 >= len(argv) {
				return 0, false
			}
			if n, err := strconv.Atoi(val); err == nil && n > 0 &&
				next19PosIntRe.MatchString(val) {
				// NEXT16B: duplicate long flag ka max
				// (--threads 50 --threads 1 pehle par=1
				// deta tha); short flag product pehle
				// se conservative hai.
				if !seen || n > par {
					par = n
				}
				seen = true
			} else {
				return 0, false
			}
		case "-t", "-c", "-W", "-x", "-j":
			// NEXT19: pacing context me invalid short
			// parallelism value (-t 0/NaN/1e2/missing)
			// refuse hai; pehle non-numeric continue
			// hoke par=1 fake lease banta tha. Hydra
			// -W pacing hai, parallelism nahi.
			if name == "-W" && laneLPacingSeconds[tool][name] {
				continue
			}
			if next19ShortNonParExempt[tool][name] {
				continue // secretz -t org hai, par nahi
			}
			if !laneLParFlags[tool][name] &&
				name != "-t" && name != "-c" {
				continue
			}
			if !hasVal && i+1 >= len(argv) {
				return 0, false
			}
			n, err := strconv.Atoi(val)
			if err != nil || n <= 0 ||
				!next19PosIntRe.MatchString(val) {
				return 0, false
			}
			if !laneLParFlags[tool][name] {
				// Ambiguous -t/-c numeric bhi refuse
				// hai (gaps lane asal hisaab).
				return 0, false
			}
			if n > 0 {
				if seen {
					if par > 1000000/n {
						par = 1000000
					} else {
						par *= n
					}
				} else {
					par = n
					seen = true
				}
			}
		}
	}
	return par, true
}

// pacingRateFromArgv derives req/sec from pacing flags:
// rate = ceil(parallelism * 1000 / delayMs), clamped 1..5 by
// the caller. NEXT16B: the fastest (smallest) delay wins --
// duplicate pacing flags me tool kaunsi occurrence lega
// per-tool hai, conservative reservation hi sach hai.
func pacingRateFromArgv(tool string, argv []string) (int, bool) {
	// NEXT15: wrapper/alias argv me asal tool no-pacing
	// hai to invented --delay pacing nahi banta, chahe
	// argv[0] python3/wsl hi kyun na ho.
	if argvHasNoRateOrPacingTool(argv) {
		return 0, false
	}
	if argvNext110Trap(argv) {
		// NEXT110: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext109Trap(argv) {
		// NEXT109: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext108Trap(argv) {
		// NEXT108: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext107Trap(argv) {
		// NEXT107: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext106Trap(argv) {
		// NEXT106: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext105Trap(argv) {
		// NEXT105: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext104Trap(argv) {
		// NEXT104: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext103Trap(argv) {
		// NEXT103: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext102Trap(argv) {
		// NEXT102: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext101Trap(argv) {
		// NEXT101: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext100Trap(argv) {
		// NEXT100: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext99Trap(argv) {
		// NEXT99: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext98Trap(argv) {
		// NEXT98: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext97Trap(argv) {
		// NEXT97: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext96Trap(argv) {
		// NEXT96: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext95Trap(argv) {
		// NEXT95: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext94Trap(argv) {
		// NEXT94: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext93Trap(argv) {
		// NEXT93: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext92Trap(argv) {
		// NEXT92: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext91Trap(argv) {
		// NEXT91: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext90Trap(argv) {
		// NEXT90: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext89Trap(argv) {
		// NEXT89: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext88Trap(argv) {
		// NEXT88: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext87Trap(argv) {
		// NEXT87: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext86Trap(argv) {
		// NEXT86: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext85Trap(argv) {
		// NEXT85: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext84Trap(argv) {
		// NEXT84: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext83Trap(argv) {
		// NEXT83: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext82Trap(argv) {
		// NEXT82: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext81Trap(argv) {
		// NEXT81: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext80Trap(argv) {
		// NEXT80: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext79Trap(argv) {
		// NEXT79: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext78Trap(argv) {
		// NEXT78: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext77Trap(argv) {
		// NEXT77: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext76Trap(argv) {
		// NEXT76: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext75Trap(argv) {
		// NEXT75: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext74Trap(argv) {
		// NEXT74: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext73Trap(argv) {
		// NEXT73: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext72Trap(argv) {
		// NEXT72: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext71Trap(argv) {
		// NEXT71: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext70Trap(argv) {
		// NEXT70: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext69Trap(argv) {
		// NEXT69: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext68Trap(argv) {
		// NEXT68: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext67Trap(argv) {
		// NEXT67: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext66Trap(argv) {
		// NEXT66: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext65Trap(argv) {
		// NEXT65: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext64Trap(argv) {
		// NEXT64: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext63Trap(argv) {
		// NEXT63: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext62Trap(argv) {
		// NEXT62: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext61Trap(argv) {
		// NEXT61: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext60Trap(argv) {
		// NEXT60: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext59Trap(argv) {
		// NEXT59: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext58Trap(argv) {
		// NEXT58: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext57Trap(argv) {
		// NEXT57: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext56Trap(argv) {
		// NEXT56: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext55Trap(argv) {
		// NEXT55: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext54Trap(argv) {
		// NEXT54: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext53Trap(argv) {
		// NEXT53: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext52Trap(argv) {
		// NEXT52: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext51Trap(argv) {
		// NEXT51: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext50Trap(argv) {
		// NEXT50: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext49Trap(argv) {
		// NEXT49: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext48Trap(argv) {
		// NEXT48: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext47Trap(argv) {
		// NEXT47: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext46Trap(argv) {
		// NEXT46: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext45Trap(argv) {
		// NEXT45: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext44Trap(argv) {
		// NEXT44: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext43Trap(argv) {
		// NEXT43: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext42Trap(argv) {
		// NEXT42: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext41Trap(argv) {
		// NEXT41: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext40Trap(argv) {
		// NEXT40: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext39Trap(argv) {
		// NEXT39: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext38Trap(argv) {
		// NEXT38: expansion/host-value shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext37Trap(argv) {
		// NEXT37: expansion/multiplier/host-value shape
		// pacing bound jhootha banata hai.
		return 0, false
	}
	if argvNext36Trap(argv) {
		// NEXT36: request-def/daemon/host-value shape
		// pacing bound jhootha banata hai.
		return 0, false
	}
	if argvNext35Trap(argv) {
		// NEXT35: workflow/redirect/daemon/abbrev shape
		// pacing bound jhootha banata hai.
		return 0, false
	}
	if argvNext34Trap(argv) {
		// NEXT34: synonym/pacing-par/abbrev shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext33Trap(argv) {
		// NEXT33: suffix/pacing-par/abbrev shape pacing
		// bound jhootha banata hai.
		return 0, false
	}
	if argvNext32Trap(argv) {
		// NEXT32: abbrev/concurrency-positional shape
		// pacing bound jhootha banata hai.
		return 0, false
	}
	if argvNext31Trap(argv) {
		// NEXT31: synonym-code-load shape pacing bound
		// jhootha banata hai.
		return 0, false
	}
	if argvNext30Trap(argv) {
		// NEXT30: positional round-2 / synonym-config
		// round-3 shape pacing bound jhootha banata hai.
		return 0, false
	}
	if argvNext29Trap(argv) {
		// NEXT29: synonym/config round-2 / positional-
		// pin shape pacing bound jhootha banata hai.
		return 0, false
	}
	if argvNext19Trap(argv) {
		// NEXT19: invalid pin value / synonym / config
		// shape pacing bound jhootha banata hai.
		return 0, false
	}
	if ratePacingAbbrevTrap(argv) {
		// NEXT17: --thr 50 / --del 0.01 abbreviation
		// tool asal flag padhta hai, pacing hisaab
		// use dekhta hi nahi -- refuse.
		return 0, false
	}
	delayMs := 0.0
	for i, a := range argv {
		if a == "--" {
			break // NEXT16B: terminator ke baad pacing positional hai
		}
		name, val, hasVal := a, "", false
		if eq := strings.Index(a, "="); eq > 0 && strings.HasPrefix(a, "-") {
			name, val, hasVal = a[:eq], a[eq+1:], true
		}
		if !isPacingFlag(tool, name) {
			// NEXT18: attached pacing value (-d0.01
			// xsstrike, -s wfuzz, -k gospider, -W
			// hydra, -pi interactsh) proven laneL
			// pacing flag par gin-ta hai; pehle
			// -d 1 ke baad -d0.01 duplicate pin se
			// bach jata tha. Unproven tool par -d
			// domain jaisa aam flag hai, ignore.
			if an, av, aok := attachedPacingFlag(tool, name); aok {
				name, val = an, av
			} else {
				continue
			}
		} else if !hasVal {
			if i+1 >= len(argv) {
				return 0, false
			}
			val = argv[i+1]
		}
		ms, ok := pacingDelayMs(tool, name, val)
		if !ok {
			return 0, false
		}
		// NEXT16B: sabse chhoti delay (sabse tez) --
		// duplicate pacing flag me tool kaunsi lega
		// per-tool hai; badi delay gin-na under-reserve
		// jhootha lease tha (--sleep=1000 --sleep=10).
		if delayMs == 0 || ms < delayMs {
			delayMs = ms
		}
	}
	if delayMs <= 0 {
		return 0, false
	}
	par, ok := argvParallelism(tool, argv)
	if !ok {
		return 0, false
	}
	rate := int(math.Ceil(float64(par) * 1000 / delayMs))
	if rate < 1 {
		rate = 1
	}
	return rate, true
}

// singleShotRate reports rate=1 for argv shapes that make
// exactly one connection/request by construction. Narrow
// allowlist, shape-checked; anything wider stays uncovered.
func singleShotRate(tool string, argv []string) bool {
	urls := 0
	for _, a := range argv {
		if strings.Contains(a, "://") {
			urls++
		}
	}
	switch tool {
	case "curl", "http", "httpie":
		return urls == 1
	case "openssl":
		return len(argv) > 2 && argv[1] == "s_client"
	case "whois":
		// exactly one bare object token (flags -I/--no-recursion
		// shape the same single query; -h would name a second
		// server host, refuse)
		objects := 0
		for _, a := range argv[1:] {
			if a == "-h" || a == "--host" {
				return false
			}
			if !strings.HasPrefix(a, "-") && hostnameRe.MatchString(strings.ToLower(a)) {
				objects++
			}
		}
		return objects == 1
	case "dig":
		// one query: no -f batch file
		for _, a := range argv {
			if a == "-f" {
				return false
			}
		}
		return true
	case "ncat":
		return true
	}
	return false
}

// rewritePacingForGrant raises pacing delays so the tool
// cannot outrun the granted lease slice:
// delayMs >= parallelism * 1000 / grant.
func rewritePacingForGrant(tool string, argv []string, grant int) []string {
	if argvHasNoRateOrPacingTool(argv) {
		return argv
	}
	par, ok := argvParallelism(tool, argv)
	if !ok || grant < 1 {
		return argv
	}
	wantMs := float64(par) * 1000 / float64(grant)
	out := append([]string{}, argv...)
	for i, a := range out {
		if a == "--" {
			break // NEXT16B: positional token rewrite nahi
		}
		name, val, hasVal := a, "", false
		if eq := strings.Index(a, "="); eq > 0 && strings.HasPrefix(a, "-") {
			name, val, hasVal = a[:eq], a[eq+1:], true
		}
		attached := false
		if !isPacingFlag(tool, name) {
			// NEXT18: attached pacing token bhi
			// grant par badhega, warna partial
			// grant use outrun karega.
			an, av, aok := attachedPacingFlag(tool, name)
			if !aok {
				continue
			}
			name, val, attached = an, av, true
		}
		if !hasVal && !attached && i+1 < len(out) {
			val = out[i+1]
		}
		curMs, ok := pacingDelayMs(tool, name, val)
		if ok && curMs >= wantMs {
			continue
		}
		var rendered string
		if name == "-Pause" || laneLPacingSeconds[tool][name] ||
			(name == "--delay" || name == "-delay") && delaySecondsTools[tool] {
			// seconds-valued flag: decimal seconds render
			rendered = strconv.FormatFloat(wantMs/1000, 'f', 3, 64)
		} else if laneLPacingDuration[tool][name] {
			// Go-duration flag (kr --delay, tlsx -delay):
			// bare number invalid argv, hamesha ms suffix
			rendered = strconv.Itoa(int(math.Ceil(wantMs))) + "ms"
		} else if tool == "gobuster" && (name == "--delay" || name == "-delay") {
			// gobuster --delay Go duration hai: bare "400"
			// invalid argv, help + exit 1 (suite 23 Dec,
			// laneH2 live runner). Unit hamesha ms.
			rendered = strconv.Itoa(int(math.Ceil(wantMs))) + "ms"
		} else {
			rendered = strconv.Itoa(int(math.Ceil(wantMs)))
		}
		if attached {
			out[i] = name + rendered
		} else if hasVal {
			out[i] = name + "=" + rendered
		} else if i+1 < len(out) {
			out[i+1] = rendered
		}
	}
	return out
}
